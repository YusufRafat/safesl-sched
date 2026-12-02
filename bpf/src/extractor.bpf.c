#include "vmlinux.h"
#include "shared.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <linux/bpf.h>
char LICENSE[] SEC("license") = "GPL";

/* -------------------- Configuration -------------------- */

#define QUEUE_DEPTH_UNKNOWN 0xFFFFFFFF

enum preempt_state {
    TASK_BLOCKED = 0,
    TASK_PREEMPTED = 1,
    TASK_RUNNABLE_NONPREEMPT = 2,
    TASK_STATE_UNKNOWN = 3,
};

/* Flags tell userspace which measurements are valid. */
enum sample_flags {
    WAIT_VALID       = 1 << 0,
    BURST_VALID      = 1 << 1,
    QUEUE_DEPTH_VALID = 1 << 2,
};

struct task_state {
    __u64 runnable_since_ns;
    __u64 last_arrival_ns;
    __u64 run_start_ns;
    __u64 last_wait_ns;

    __u32 priority;

    __u8 has_runnable_timestamp;
    __u8 has_run_start;
    __u8 has_wait;
};


struct sched_sample {
    __u32 pid;          
    __u32 core_id;
    __u32 queue_depth;
    __u32 priority;

    __u64 arrival_timestamp_ns;
    __u64 wait_time_ns;
    __u64 burst_time_ns;

    __u8 preempt_state;
    __u8 flags;
};


/* Internal state indexed by TID. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct task_state);
} task_states SEC(".maps");

/* Completed samples sent to userspace. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

/* -------------------- Hook 1: sched_wakeup -------------------- */

static __always_inline int record_wakeup(struct task_struct *task)
{
    __u32 tid = BPF_CORE_READ(task, pid);
    __u32 priority = BPF_CORE_READ(task, prio);

    __u64 now = bpf_ktime_get_ns();

    struct task_state *stored;
    struct task_state new_state = {};

    stored = bpf_map_lookup_elem(&task_states, &tid);

    if (stored) {
        /*
         * Don't overwrite the original arrival time if the task
         * is already recorded as runnable.
         */
        if (!stored->has_runnable_timestamp) {
            stored->runnable_since_ns = now;
            stored->last_arrival_ns = now;
            stored->has_runnable_timestamp = 1;
        }

        stored->priority = priority;
    } else {
        new_state.runnable_since_ns = now;
        new_state.last_arrival_ns = now;
        new_state.priority = priority;
        new_state.has_runnable_timestamp = 1;

        bpf_map_update_elem(
            &task_states,
            &tid,
            &new_state,
            BPF_ANY
        );
    }

    return 0;
}

SEC("raw_tp/sched_wakeup")
int BPF_PROG(handle_sched_wakeup, struct task_struct *task)
{
    return record_wakeup(task);
}

/* A newly created task can become runnable through this event too. */
SEC("raw_tp/sched_wakeup_new")
int BPF_PROG(handle_sched_wakeup_new, struct task_struct *task)
{
    return record_wakeup(task);
}

/* -------------------- Hook 2: sched_switch -------------------- */

SEC("raw_tp/sched_switch")
int BPF_PROG(
    handle_sched_switch,
    bool preempt,
    struct task_struct *prev,
    struct task_struct *next
)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 cpu = bpf_get_smp_processor_id();

    __u32 prev_tid = BPF_CORE_READ(prev, pid);
    __u32 next_tid = BPF_CORE_READ(next, pid);

    __u32 prev_priority = BPF_CORE_READ(prev, prio);
    __u32 next_priority = BPF_CORE_READ(next, prio);

    /*
     * PART A:
     * The previous task is leaving the CPU.
     * Calculate its completed CPU burst.
     */

    struct task_state prev_state = {};
    struct task_state *stored_prev;

    stored_prev = bpf_map_lookup_elem(&task_states, &prev_tid);

    if (stored_prev)
        prev_state = *stored_prev;

    struct sched_sample *sample;

    sample = bpf_ringbuf_reserve(
        &events,
        sizeof(*sample),
        0
    );

    if (sample) {
        __builtin_memset(sample, 0, sizeof(*sample));

        sample->pid = prev_tid;
        sample->core_id = cpu;
        sample->priority = prev_priority;

        /* We haven't implemented queue-depth accounting yet. */
        sample->queue_depth = QUEUE_DEPTH_UNKNOWN;

        if (prev_state.has_runnable_timestamp ||
            prev_state.last_arrival_ns != 0) {
            sample->arrival_timestamp_ns =
                prev_state.last_arrival_ns;
        }

        if (prev_state.has_wait) {
            sample->wait_time_ns = prev_state.last_wait_ns;
            sample->flags |= WAIT_VALID;
        }

        if (prev_state.has_run_start && now >= prev_state.run_start_ns) {
            sample->burst_time_ns =
                now - prev_state.run_start_ns;

            sample->flags |= BURST_VALID;
        }

        /*
         * Classify why the previous task stopped running.
         *
         * TASK_RUNNING is zero. A non-zero state generally
         * indicates that the task blocked or slept.
         */
        __u64 old_task_state = BPF_CORE_READ(prev, __state);

        if (preempt) {
            sample->preempt_state = TASK_PREEMPTED;
        } else if (old_task_state != 0) {
            sample->preempt_state = TASK_BLOCKED;
        } else {
            /*
             * This means it remained runnable but the switch
             * was not marked as preemption.
             * It does NOT prove that it voluntarily yielded.
             */
            sample->preempt_state = TASK_RUNNABLE_NONPREEMPT;
        }

        bpf_ringbuf_submit(sample, 0);
    }
/*
     * Update the previous task's state.
     */
    prev_state.run_start_ns = 0;
    prev_state.has_run_start = 0;
    prev_state.has_wait = 0;
    prev_state.last_wait_ns = 0;
    prev_state.priority = prev_priority;

    __u64 old_task_state = BPF_CORE_READ(prev, __state);

    if (old_task_state == 0) {
        /*
         * The task remains runnable after being switched out.
         * It starts waiting for CPU time again.
         */
        prev_state.runnable_since_ns = now;
        prev_state.last_arrival_ns = now;
        prev_state.has_runnable_timestamp = 1;
    } else {
        /*
         * The task blocked. Its next wake-up will establish
         * a new runnable timestamp.
         */
        prev_state.runnable_since_ns = 0;
        prev_state.has_runnable_timestamp = 0;
    }

    bpf_map_update_elem(
        &task_states,
        &prev_tid,
        &prev_state,
        BPF_ANY
    );


     /*
     * PART B:
     * The next task is starting to run.
     * Calculate how long it waited in the runnable state.
     */

    struct task_state next_state = {};
    struct task_state *stored_next;

    stored_next = bpf_map_lookup_elem(&task_states, &next_tid);

    if (stored_next)
        next_state = *stored_next;

    if (next_state.has_runnable_timestamp &&
        now >= next_state.runnable_since_ns) {

        next_state.last_wait_ns =
            now - next_state.runnable_since_ns;

        next_state.has_wait = 1;
    } else {
        next_state.has_wait = 0;
        next_state.last_wait_ns = 0;
    }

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

    return 0;
}

/* -------------------- Cleanup: task exit -------------------- */

SEC("raw_tp/sched_process_exit")
int BPF_PROG(handle_sched_process_exit, struct task_struct *task)
{
    __u32 tid = BPF_CORE_READ(task, pid);

    bpf_map_delete_elem(&task_states, &tid);

    return 0;
}



