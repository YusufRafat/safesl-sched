
#include "vmlinux.h"
#include "shared.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_TRACKED_CPUS 1024

struct task_state {
    __u64 runnable_since_ns;
    __u64 last_arrival_ns;
    __u64 run_start_ns;
    __u64 last_wait_ns;

    __u32 priority;
    __u32 queued_cpu;

    __u8 is_queued;
    __u8 has_runnable_timestamp;
    __u8 has_run_start;
    __u8 has_wait;
};

/* Per-thread scheduling state. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct task_state);
} task_states SEC(".maps");

/* Approximate per-CPU runnable queue counters. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_TRACKED_CPUS);
    __type(key, __u32);
    __type(value, __u64);
} cpu_queue_depth SEC(".maps");

/* Scheduler samples sent to userspace. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

/* Counts samples that could not be reserved in the ring buffer. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lost_events SEC(".maps");


/* ---------------------------------------------------------
 * Queue-depth helpers
 * --------------------------------------------------------- */

static __always_inline void queue_increment(__u32 cpu)
{
    if (cpu >= MAX_TRACKED_CPUS)
        return;

    __u64 *depth =
        bpf_map_lookup_elem(&cpu_queue_depth, &cpu);

    if (depth)
        __sync_fetch_and_add(depth, 1);
}


static __always_inline void queue_decrement(__u32 cpu)
{
    if (cpu >= MAX_TRACKED_CPUS)
        return;

    __u64 *depth =
        bpf_map_lookup_elem(&cpu_queue_depth, &cpu);

    if (depth) {
        __u64 old = __sync_fetch_and_sub(depth, 1);

        /* Prevent the counter from remaining underflowed. */
        if (old == 0)
            __sync_fetch_and_add(depth, 1);
    }
}


static __always_inline __u32 get_queue_depth(__u32 cpu)
{
    if (cpu >= MAX_TRACKED_CPUS)
        return QUEUE_DEPTH_UNKNOWN;

    __u64 *depth =
        bpf_map_lookup_elem(&cpu_queue_depth, &cpu);

    if (!depth)
        return QUEUE_DEPTH_UNKNOWN;

    return (__u32)*depth;
}


/* ---------------------------------------------------------
 * Ring-buffer loss counter
 * --------------------------------------------------------- */

static __always_inline void count_lost_event(void)
{
    __u32 key = 0;

    __u64 *counter =
        bpf_map_lookup_elem(&lost_events, &key);

    if (counter)
        __sync_fetch_and_add(counter, 1);
}


/* ---------------------------------------------------------
 * Wakeup handling
 * --------------------------------------------------------- */

static __always_inline int record_wakeup(
    pid_t pid,
    int priority,
    int target_cpu
)
{
    if (target_cpu < 0 ||
        target_cpu >= MAX_TRACKED_CPUS)
        return 0;

    __u32 tid = (__u32)pid;
    __u32 cpu = (__u32)target_cpu;

    __u64 now = bpf_ktime_get_ns();

    struct task_state *stored;
    struct task_state new_state = {};

    stored = bpf_map_lookup_elem(&task_states, &tid);

    if (stored) {

        if (!stored->is_queued) {
            queue_increment(cpu);

            stored->queued_cpu = cpu;
            stored->is_queued = 1;
        }

        if (!stored->has_runnable_timestamp) {
            stored->runnable_since_ns = now;
            stored->last_arrival_ns = now;
            stored->has_runnable_timestamp = 1;
        }

        stored->priority = (__u32)priority;

    } else {

        new_state.runnable_since_ns = now;
        new_state.last_arrival_ns = now;

        new_state.priority = (__u32)priority;

        new_state.has_runnable_timestamp = 1;

        new_state.queued_cpu = cpu;
        new_state.is_queued = 1;

        if (bpf_map_update_elem(
                &task_states,
                &tid,
                &new_state,
                BPF_ANY
            ) == 0) {

            queue_increment(cpu);
        }
    }

    return 0;
}


SEC("tp/sched/sched_wakeup")
int handle_sched_wakeup(
    struct trace_event_raw_sched_wakeup_template *ctx
)
{
    return record_wakeup(
        ctx->pid,
        ctx->prio,
        ctx->target_cpu
    );
}


SEC("tp/sched/sched_wakeup_new")
int handle_sched_wakeup_new(
    struct trace_event_raw_sched_wakeup_template *ctx
)
{
    return record_wakeup(
        ctx->pid,
        ctx->prio,
        ctx->target_cpu
    );
}


/* ---------------------------------------------------------
 * Task migration
 * --------------------------------------------------------- */

SEC("tp/sched/sched_migrate_task")
int handle_sched_migrate_task(
    struct trace_event_raw_sched_migrate_task *ctx
)
{
    __u32 tid = (__u32)ctx->pid;

    int orig_cpu = ctx->orig_cpu;
    int dest_cpu = ctx->dest_cpu;

    if (orig_cpu < 0 ||
        orig_cpu >= MAX_TRACKED_CPUS ||
        dest_cpu < 0 ||
        dest_cpu >= MAX_TRACKED_CPUS)
        return 0;

    if (orig_cpu == dest_cpu)
        return 0;

    struct task_state *state =
        bpf_map_lookup_elem(&task_states, &tid);

    if (!state)
        return 0;

    if (!state->is_queued)
        return 0;

    if (state->queued_cpu != (__u32)orig_cpu)
        return 0;

    queue_decrement((__u32)orig_cpu);
    queue_increment((__u32)dest_cpu);

    state->queued_cpu = (__u32)dest_cpu;

    return 0;
}


/* ---------------------------------------------------------
 * Context switch
 * --------------------------------------------------------- */

SEC("raw_tp/sched_switch")
int BPF_PROG(
    handle_sched_switch,
    bool preempt,
    struct task_struct *prev,
    struct task_struct *next,
    unsigned int prev_state_raw
)
{
    __u64 now = bpf_ktime_get_ns();

    __u32 cpu = bpf_get_smp_processor_id();

    __u32 current_queue_depth =
        get_queue_depth(cpu);

    __u32 prev_tid =
        BPF_CORE_READ(prev, pid);

    __u32 next_tid =
        BPF_CORE_READ(next, pid);

    __u32 prev_priority =
        BPF_CORE_READ(prev, prio);

    __u32 next_priority =
        BPF_CORE_READ(next, prio);


    /* -----------------------------------------------------
     * Previous task
     * ----------------------------------------------------- */

    struct task_state prev_state = {};

    struct task_state *stored_prev =
        bpf_map_lookup_elem(&task_states, &prev_tid);

    if (stored_prev)
        prev_state = *stored_prev;


    /* Do not emit idle-task samples. */
    if (prev_tid != 0) {

        struct sched_sample *sample =
            bpf_ringbuf_reserve(
                &events,
                sizeof(*sample),
                0
            );

        if (sample) {

            __builtin_memset(
                sample,
                0,
                sizeof(*sample)
            );

            sample->pid = prev_tid;
            sample->core_id = cpu;
            sample->priority = prev_priority;

            /* Actual time this sample was generated. */
            sample->event_timestamp_ns = now;


            /* Queue depth. */
            if (current_queue_depth != QUEUE_DEPTH_UNKNOWN) {

                sample->queue_depth =
                    current_queue_depth;

                sample->flags |= QUEUE_DEPTH_VALID;

            } else {

                sample->queue_depth =
                    QUEUE_DEPTH_UNKNOWN;
            }


            /* Last runnable arrival time. */
            if (prev_state.has_runnable_timestamp ||
                prev_state.last_arrival_ns != 0) {

                sample->arrival_timestamp_ns =
                    prev_state.last_arrival_ns;
            }


            /* Last waiting time. */
            if (prev_state.has_wait) {

                sample->wait_time_ns =
                    prev_state.last_wait_ns;

                sample->flags |= WAIT_VALID;
            }


            /* Current CPU burst duration. */
            if (prev_state.has_run_start &&
                now >= prev_state.run_start_ns) {

                sample->burst_time_ns =
                    now - prev_state.run_start_ns;

                sample->flags |= BURST_VALID;
            }


            sample->prev_state_raw =
                prev_state_raw;


            /* Classify why the previous task stopped running. */
            if (preempt) {

                sample->preempt_state =
                    PREEMPT_STATE_PREEMPTED;

            } else if (prev_state_raw != 0) {

                sample->preempt_state =
                    PREEMPT_STATE_BLOCKED;

            } else {

                sample->preempt_state =
                    PREEMPT_STATE_NONPREEMPTED_RUNNABLE;
            }


            bpf_ringbuf_submit(sample, 0);

        } else {

            /* Ring buffer was full or reservation failed. */
            count_lost_event();
        }


        /* Reset previous task's running measurements. */
        prev_state.run_start_ns = 0;
        prev_state.has_run_start = 0;

        prev_state.has_wait = 0;
        prev_state.last_wait_ns = 0;

        prev_state.priority = prev_priority;


        if (prev_state_raw == 0) {

            /* Previous task is still runnable. */
            if (!prev_state.is_queued) {

                queue_increment(cpu);

                prev_state.queued_cpu = cpu;
                prev_state.is_queued = 1;
            }

            prev_state.runnable_since_ns = now;
            prev_state.last_arrival_ns = now;
            prev_state.has_runnable_timestamp = 1;

        } else {

            /* Previous task blocked or slept. */
            if (prev_state.is_queued) {

                queue_decrement(
                    prev_state.queued_cpu
                );

                prev_state.is_queued = 0;
            }

            prev_state.runnable_since_ns = 0;

            /* Clear stale arrival information. */
            prev_state.last_arrival_ns = 0;

            prev_state.has_runnable_timestamp = 0;
        }


        bpf_map_update_elem(
            &task_states,
            &prev_tid,
            &prev_state,
            BPF_ANY
        );
    }


    /* -----------------------------------------------------
     * Next task
     * ----------------------------------------------------- */

    if (next_tid != 0) {

        struct task_state next_state = {};

        struct task_state *stored_next =
            bpf_map_lookup_elem(
                &task_states,
                &next_tid
            );

        if (stored_next)
            next_state = *stored_next;


        /* Calculate how long the task waited before running. */
        if (next_state.has_runnable_timestamp &&
            now >= next_state.runnable_since_ns) {

            next_state.last_wait_ns =
                now - next_state.runnable_since_ns;

            next_state.has_wait = 1;

        } else {

            next_state.has_wait = 0;
            next_state.last_wait_ns = 0;
        }


        /* Remove it from the waiting queue. */
        if (next_state.is_queued) {

            queue_decrement(
                next_state.queued_cpu
            );

            next_state.is_queued = 0;
        }


        /* Mark the beginning of its new CPU burst. */
        next_state.run_start_ns = now;
        next_state.has_run_start = 1;

        next_state.priority = next_priority;

        next_state.runnable_since_ns = 0;
        next_state.has_runnable_timestamp = 0;


        bpf_map_update_elem(
            &task_states,
            &next_tid,
            &next_state,
            BPF_ANY
        );
    }

    return 0;
}


/* ---------------------------------------------------------
 * Process exit
 * --------------------------------------------------------- */

SEC("raw_tp/sched_process_exit")
int BPF_PROG(
    handle_sched_process_exit,
    struct task_struct *task
)
{
    __u32 tid =
        BPF_CORE_READ(task, pid);

    struct task_state *state =
        bpf_map_lookup_elem(&task_states, &tid);

    if (state && state->is_queued)
        queue_decrement(state->queued_cpu);

    bpf_map_delete_elem(&task_states, &tid);

    return 0;
}
