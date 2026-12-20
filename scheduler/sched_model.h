/* Simplified, bit-exact equivalent of SafeSL-Sched Cell 7 sched_model.h */
#ifndef SAFESL_SCHED_MODEL_H
#define SAFESL_SCHED_MODEL_H

#ifdef __BPF__
#include "/home/yusuf/safesl-sched/bpf/vmlinux.h"
#else
#include <stdint.h>
typedef int32_t s32;
typedef uint64_t u64;
#endif

/* Class labels: 0 = Critical/VIP, 1 = Normal, 2 = Batch */
/* preempt_code: 1 = PREEMPTED, 2 = BLOCKED, 3 = RUNNABLE_NONPREEMPT */
#define SAFESL_CLASS_CRITICAL 0
#define SAFESL_CLASS_NORMAL   1
#define SAFESL_CLASS_BATCH    2

static __inline int safesl_predict_class(
    s32 queue_depth,
    s32 priority,
    u64 wait_time_ns,
    u64 burst_time_ns,
    s32 preempt_code
) {
    (void)priority;

    if (burst_time_ns <= 230070ULL) {
        if (queue_depth > 0 && preempt_code <= 2 &&
            wait_time_ns > 2515ULL && burst_time_ns <= 24479ULL)
            return SAFESL_CLASS_CRITICAL;
        return SAFESL_CLASS_NORMAL;
    }

    if (burst_time_ns > 1899795ULL || wait_time_ns > 287509ULL)
        return SAFESL_CLASS_BATCH;

    if (burst_time_ns <= 925910ULL)
        return (wait_time_ns > 15873ULL) ? SAFESL_CLASS_BATCH : SAFESL_CLASS_NORMAL;

    return (wait_time_ns <= 10874ULL) ? SAFESL_CLASS_BATCH : SAFESL_CLASS_NORMAL;
}

#endif /* SAFESL_SCHED_MODEL_H */