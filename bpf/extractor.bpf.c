#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <linux/bpf.h>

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




