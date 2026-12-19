#ifndef SAFESL_SHARED_H
#define SAFESL_SHARED_H

enum preempt_state {
    PREEMPT_STATE_UNKNOWN = 0,
    PREEMPT_STATE_PREEMPTED = 1,
    PREEMPT_STATE_BLOCKED = 2,
    PREEMPT_STATE_NONPREEMPTED_RUNNABLE = 3
};
#define QUEUE_DEPTH_UNKNOWN 0xFFFFFFFF
/* Flags tell userspace which measurements are valid. */
enum sample_flags {
    WAIT_VALID        = 1U << 0,
    BURST_VALID       = 1U << 1,
    QUEUE_DEPTH_VALID = 1U << 2
};

struct sched_sample {
    unsigned int pid;
    int core_id;
    int queue_depth;
    int priority;

    unsigned long long event_timestamp_ns;
    unsigned long long arrival_timestamp_ns;
    unsigned long long wait_time_ns;
    unsigned long long burst_time_ns;

    unsigned int preempt_state;
    unsigned int flags;

    unsigned int prev_state_raw;
    unsigned int reserved;
};

#endif