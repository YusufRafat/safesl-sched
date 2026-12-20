// SPDX-License-Identifier: GPL-2.0
/*
 * SafeSL-Sched: constraint-aware sched_ext BPF scheduler
 * Wired directly to Cell 7's verifier-safe integer tree (sched_model.h).
 *
 * Build notes:
 *   - Linux 6.13+ (default): uses scx_bpf_dsq_insert / scx_bpf_dsq_move_to_local
 *   - Linux 6.12:            add -DSAFESL_SCX_PRE_613 to clang flags
 */

#include "/home/yusuf/safesl-sched/bpf/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

/* Clang -target bpf defines lowercase __bpf__; sched_model.h checks __BPF__. */
#ifndef __BPF__
#define __BPF__ 1
#endif
#include "sched_model.h"

char _license[] SEC("license") = "GPL";

/* ---- Shared DSQs & Policy Constants ---- */
#define DSQ_CRITICAL           1ULL
#define DSQ_NORMAL             2ULL
#define DSQ_BATCH              3ULL

#define SAFESL_CLASS_NONE      (-1)
#define SAFESL_MAX_CPUS        256U

/* preempt_code encoding (must match extractor.bpf.c / training data) */
#define PREEMPT_PREEMPTED           1
#define PREEMPT_BLOCKED             2
#define PREEMPT_RUNNABLE_NONPREEMPT 3

/* Per-class time slices (ns) */
#define SLICE_CRITICAL_NS      2000000ULL   /*  2 ms */
#define SLICE_NORMAL_NS        5000000ULL   /*  5 ms */
#define SLICE_BATCH_NS         10000000ULL  /* 10 ms */

/* Anti-starvation thresholds */
#define W_MAX_NS               2500000ULL   /* 2.5 ms (matches W_MAX_US = 2500) */
#define MAX_CRIT_STREAK        4U
#define MAX_NON_BATCH_STREAK   8U

#define SAFESL_ENOMEM          12

/* ---- sched_ext kfunc declarations (standalone vmlinux.h build) ---- */
extern s32  scx_bpf_create_dsq(u64 dsq_id, s32 node) __ksym;
extern s32  scx_bpf_select_cpu_dfl(struct task_struct *p, s32 prev_cpu,
                                   u64 wake_flags, bool *is_idle) __ksym;
extern s32  scx_bpf_dsq_nr_queued(u64 dsq_id) __ksym;
extern s32  scx_bpf_task_cpu(const struct task_struct *p) __ksym;
extern void scx_bpf_kick_cpu(s32 cpu, u64 flags) __ksym;

#ifdef SAFESL_SCX_PRE_613
extern void scx_bpf_dispatch(struct task_struct *p, u64 dsq_id,
                             u64 slice, u64 enq_flags) __ksym;
extern bool scx_bpf_consume(u64 dsq_id) __ksym;

static __always_inline void safesl_dsq_insert(struct task_struct *p,
                                              u64 dsq_id, u64 slice,
                                              u64 enq_flags)
{
    scx_bpf_dispatch(p, dsq_id, slice, enq_flags);
}

static __always_inline bool safesl_dsq_move_to_local(u64 dsq_id)
{
    return scx_bpf_consume(dsq_id);
}
#else
extern void scx_bpf_dsq_insert(struct task_struct *p, u64 dsq_id,
                               u64 slice, u64 enq_flags) __ksym;
extern bool scx_bpf_dsq_move_to_local(u64 dsq_id) __ksym;

static __always_inline void safesl_dsq_insert(struct task_struct *p,
                                              u64 dsq_id, u64 slice,
                                              u64 enq_flags)
{
    scx_bpf_dsq_insert(p, dsq_id, slice, enq_flags);
}

static __always_inline bool safesl_dsq_move_to_local(u64 dsq_id)
{
    return scx_bpf_dsq_move_to_local(dsq_id);
}
#endif

/* ---- Per-Task, Per-CPU & Telemetry Maps ---- */
struct task_ctx {
    u64 enqueued_at_ns;
    u64 run_start_ns;
    u64 last_wait_ns;
    u64 last_burst_ns;
    s32 last_preempt_code;
    s32 last_class;
    u8  has_history;
    u8  pad[7];
};

struct cpu_state {
    s32 cur_class;
    u32 crit_streak;
    u32 non_batch_streak;
    u32 pad;
};

struct safesl_stats {
    u64 enq_critical;
    u64 enq_normal;
    u64 enq_batch;
    u64 enq_cold_start;
    u64 enq_direct_idle;
    u64 starve_rescues;
    u64 preempt_kicks;
};

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct task_ctx);
} task_ctx_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SAFESL_MAX_CPUS);
    __type(key, u32);
    __type(value, struct cpu_state);
} cpu_state_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct safesl_stats);
} stats_map SEC(".maps");

/* Exposed in .bss for user-space loader diagnostics */
volatile int exit_kind = 0;

static __always_inline struct safesl_stats *get_stats(void)
{
    u32 key = 0;
    return bpf_map_lookup_elem(&stats_map, &key);
}

static __always_inline struct cpu_state *get_cpu_state(s32 cpu)
{
    u32 key = (u32)cpu;
    if (cpu < 0 || key >= SAFESL_MAX_CPUS)
        return NULL;
    return bpf_map_lookup_elem(&cpu_state_map, &key);
}

/* ---- sched_ext Callbacks ---- */

SEC("struct_ops.s/safesl_init_task")
s32 BPF_PROG(safesl_init_task, struct task_struct *p,
             struct scx_init_task_args *args)
{
    struct task_ctx *tctx;
    (void)args;

    tctx = bpf_task_storage_get(&task_ctx_map, p, 0,
                                BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!tctx)
        return -SAFESL_ENOMEM;

    /* Explicitly default to NORMAL because SAFESL_CLASS_CRITICAL == 0. */
    tctx->last_class = SAFESL_CLASS_NORMAL;
    return 0;
}

SEC("struct_ops/safesl_select_cpu")
s32 BPF_PROG(safesl_select_cpu, struct task_struct *p, s32 prev_cpu,
             u64 wake_flags)
{
    bool is_idle = false;
    s32 cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);

    if (is_idle) {
        struct task_ctx *tctx = bpf_task_storage_get(&task_ctx_map, p, 0, 0);
        struct safesl_stats *st = get_stats();

        if (tctx) {
            /* Idle core fast path: actual queueing wait is 0 ns. */
            tctx->enqueued_at_ns = 0;
            tctx->last_wait_ns   = 0;
            tctx->last_class     = SAFESL_CLASS_NORMAL;
        }
        if (st)
            st->enq_direct_idle++;

        safesl_dsq_insert(p, SCX_DSQ_LOCAL, SLICE_NORMAL_NS, 0);
    }

    return cpu;
}

SEC("struct_ops/safesl_enqueue")
void BPF_PROG(safesl_enqueue, struct task_struct *p, u64 enq_flags)
{
    struct task_ctx *tctx;
    struct safesl_stats *st = get_stats();
    u64 now = bpf_ktime_get_ns();
    s32 cls = SAFESL_CLASS_NORMAL;
    u64 dsq_id = DSQ_NORMAL;
    u64 slice_ns = SLICE_NORMAL_NS;
    s32 target_cpu = scx_bpf_task_cpu(p);

    /* Keep per-CPU pinned kthreads on their owning CPU local DSQ. */
    if (p->nr_cpus_allowed == 1 && target_cpu >= 0) {
        safesl_dsq_insert(p, SCX_DSQ_LOCAL_ON | (u64)target_cpu,
                          SLICE_NORMAL_NS, enq_flags);
        return;
    }

    tctx = bpf_task_storage_get(&task_ctx_map, p, 0, 0);
    if (!tctx || !tctx->has_history) {
        /* Cold start: no prior burst yet -> default NORMAL. */
        if (st)
            st->enq_cold_start++;
    } else {
        s32 queue_depth = scx_bpf_dsq_nr_queued(DSQ_CRITICAL) +
                          scx_bpf_dsq_nr_queued(DSQ_NORMAL) +
                          scx_bpf_dsq_nr_queued(DSQ_BATCH);
        if (queue_depth < 0)
            queue_depth = 0;

        cls = safesl_predict_class(
            queue_depth,
            p->prio,
            tctx->last_wait_ns,
            tctx->last_burst_ns,
            tctx->last_preempt_code
        );

        /* Deterministic starvation ceiling matching W_MAX_US = 2500 us. */
        if (cls == SAFESL_CLASS_BATCH && tctx->last_wait_ns >= W_MAX_NS) {
            cls = SAFESL_CLASS_NORMAL;
            if (st)
                st->starve_rescues++;
        }
    }

    if (tctx) {
        tctx->enqueued_at_ns = now;
        tctx->last_class     = cls;
    }

    if (cls == SAFESL_CLASS_CRITICAL) {
        dsq_id   = DSQ_CRITICAL;
        slice_ns = SLICE_CRITICAL_NS;
        if (st)
            st->enq_critical++;
    } else if (cls == SAFESL_CLASS_BATCH) {
        dsq_id   = DSQ_BATCH;
        slice_ns = SLICE_BATCH_NS;
        if (st)
            st->enq_batch++;
    } else {
        if (st)
            st->enq_normal++;
    }

    safesl_dsq_insert(p, dsq_id, slice_ns, enq_flags);

    /* Only preempt target CPU if it is currently running a BATCH task. */
    if (cls == SAFESL_CLASS_CRITICAL && target_cpu >= 0) {
        struct cpu_state *cs = get_cpu_state(target_cpu);
        if (cs && cs->cur_class == SAFESL_CLASS_BATCH) {
            scx_bpf_kick_cpu(target_cpu, SCX_KICK_PREEMPT);
            if (st)
                st->preempt_kicks++;
        }
    }
}

SEC("struct_ops/safesl_dispatch")
void BPF_PROG(safesl_dispatch, s32 cpu, struct task_struct *prev)
{
    struct cpu_state *cs = get_cpu_state(cpu);
    bool has_crit   = scx_bpf_dsq_nr_queued(DSQ_CRITICAL) > 0;
    bool has_normal = scx_bpf_dsq_nr_queued(DSQ_NORMAL) > 0;
    bool has_batch  = scx_bpf_dsq_nr_queued(DSQ_BATCH) > 0;
    (void)prev;

    if (!cs) {
        if (has_crit && safesl_dsq_move_to_local(DSQ_CRITICAL))
            return;
        if (has_normal && safesl_dsq_move_to_local(DSQ_NORMAL))
            return;
        if (has_batch)
            safesl_dsq_move_to_local(DSQ_BATCH);
        return;
    }

    /* Guarantee forward progress for BATCH under sustained load (max 8 skips). */
    if (has_batch && cs->non_batch_streak >= MAX_NON_BATCH_STREAK) {
        if (safesl_dsq_move_to_local(DSQ_BATCH)) {
            cs->non_batch_streak = 0;
            cs->crit_streak = 0;
            return;
        }
    }

    /* Cap consecutive CRITICAL bursts to prevent starving NORMAL. */
    if (has_crit && cs->crit_streak < MAX_CRIT_STREAK) {
        if (safesl_dsq_move_to_local(DSQ_CRITICAL)) {
            cs->crit_streak++;
            cs->non_batch_streak++;
            return;
        }
    }

    if (has_normal && safesl_dsq_move_to_local(DSQ_NORMAL)) {
        cs->crit_streak = 0;
        cs->non_batch_streak++;
        return;
    }

    if (has_batch && safesl_dsq_move_to_local(DSQ_BATCH)) {
        cs->crit_streak = 0;
        cs->non_batch_streak = 0;
        return;
    }

    /* Fallback: never leave CPU idle if only CRITICAL tasks remain. */
    if (has_crit && safesl_dsq_move_to_local(DSQ_CRITICAL)) {
        cs->crit_streak++;
        cs->non_batch_streak++;
    }
}

SEC("struct_ops/safesl_running")
void BPF_PROG(safesl_running, struct task_struct *p)
{
    u64 now = bpf_ktime_get_ns();
    struct task_ctx *tctx = bpf_task_storage_get(&task_ctx_map, p, 0, 0);
    struct cpu_state *cs  = get_cpu_state(scx_bpf_task_cpu(p));

    if (tctx) {
        if (tctx->enqueued_at_ns > 0 && now >= tctx->enqueued_at_ns)
            tctx->last_wait_ns = now - tctx->enqueued_at_ns;
        tctx->enqueued_at_ns = 0;
        tctx->run_start_ns   = now;

        if (cs)
            cs->cur_class = tctx->last_class;
    } else if (cs) {
        cs->cur_class = SAFESL_CLASS_NORMAL;
    }
}

SEC("struct_ops/safesl_stopping")
void BPF_PROG(safesl_stopping, struct task_struct *p, bool runnable)
{
    u64 now = bpf_ktime_get_ns();
    struct task_ctx *tctx = bpf_task_storage_get(&task_ctx_map, p, 0, 0);
    struct cpu_state *cs  = get_cpu_state(scx_bpf_task_cpu(p));

    if (cs)
        cs->cur_class = SAFESL_CLASS_NONE;

    if (!tctx)
        return;

    if (tctx->run_start_ns > 0 && now >= tctx->run_start_ns)
        tctx->last_burst_ns = now - tctx->run_start_ns;
    tctx->run_start_ns = 0;

    if (!runnable)
        tctx->last_preempt_code = PREEMPT_BLOCKED;
    else if (p->scx.slice == 0)
        tctx->last_preempt_code = PREEMPT_PREEMPTED;
    else
        tctx->last_preempt_code = PREEMPT_RUNNABLE_NONPREEMPT;

    tctx->has_history = 1;
}

SEC("struct_ops.s/safesl_init")
s32 BPF_PROG(safesl_init)
{
    s32 ret;

    ret = scx_bpf_create_dsq(DSQ_CRITICAL, -1);
    if (ret < 0)
        return ret;
    ret = scx_bpf_create_dsq(DSQ_NORMAL, -1);
    if (ret < 0)
        return ret;
    return scx_bpf_create_dsq(DSQ_BATCH, -1);
}

SEC("struct_ops/safesl_exit")
void BPF_PROG(safesl_exit, struct scx_exit_info *ei)
{
    exit_kind = (int)ei->kind;
}

SEC(".struct_ops.link")
struct sched_ext_ops safesl_ops = {
    .select_cpu = (void *)safesl_select_cpu,
    .enqueue    = (void *)safesl_enqueue,
    .dispatch   = (void *)safesl_dispatch,
    .running    = (void *)safesl_running,
    .stopping   = (void *)safesl_stopping,
    .init_task  = (void *)safesl_init_task,
    .init       = (void *)safesl_init,
    .exit       = (void *)safesl_exit,
    .name       = "safesl_sched",
};