# SafeSL-Sched

**SafeSL-Sched** is a constraint-aware, learned Linux CPU scheduler that bridges offline mathematical optimization with real-time, verifier-safe kernel execution via **eBPF** (`libbpf` CO-RE) and **`sched_ext`**. It captures per-task scheduling telemetry (`sched_wakeup`, `sched_switch`) over ring buffers, solves optimal 4-core dispatch schedules offline with Google OR-Tools CP-SAT, and compiles the resulting `max_depth=5` decision tree into pure integer C—delivering **37%–81% lower mean P99 tail latency** and **+8%–460% higher throughput** compared to EEVDF across tested load tiers while guaranteeing bounded starvation via deterministic wait ceilings and dispatch streak caps.

## Architecture Overview

```text
Kernel Tracepoints (sched_wakeup, sched_switch)
        │
        ▼
eBPF Ring-Buffer Collector (bpf/src/extractor.bpf.c)
        │
        ▼
Offline CP-SAT Oracle & Model Training (ml/safesl_sched.ipynb)
  (2,214 4-core windows, 44,280 rows -> depth=5, 59 nodes, zero floats/loops)
        │
        ▼
scheduler/sched_model.h  ──►  scheduler/safesl_sched.bpf.c  ──►  scheduler/safesl_loader.c
```

### Runtime Feature Contract (`portable_5`)

`safesl_predict_class()` classifies each queued task into **Critical (`0`)**, **Normal (`1`)**, or **Batch (`2`)** using only portable, per-task and runqueue features (no `core_id` overfitting):

| Feature | Type | Description |
| :--- | :--- | :--- |
| `queue_depth` | `s32` | Total runnable tasks queued across SafeSL DSQs |
| `priority` | `s32` | Task scheduling priority (`p->prio`; unused by final tree) |
| `wait_time_ns` | `u64` | Previous queueing wait time in nanoseconds |
| `burst_time_ns` | `u64` | Previous CPU execution burst duration in nanoseconds |
| `preempt_code` | `s32` | `1` = `PREEMPTED`, `2` = `BLOCKED`, `3` = `RUNNABLE_NONPREEMPT` |

## Repository Layout

```text
safesl-sched/
├── bpf/
│   ├── Makefile                 # Build rules for the eBPF telemetry collector
│   └── src/
│       ├── extractor.bpf.c      # Ring-buffer tracepoint collector (sched_wakeup, sched_switch)
│       ├── main.c               # Userspace collector loader
│       └── shared.h             # Shared structs & event definitions
├── evaluation/
│   └── systems_benchmark.c      # Tier 0 / 1 / 2 workload benchmark
├── ml/
│   └── safesl_sched.ipynb       # CP-SAT oracle, feature ablation, tree sweep & C header export
├── scheduler/
│   ├── makefile                 # Clang + bpftool + GCC build rules for sched_ext
│   ├── safesl_sched.bpf.c       # sched_ext BPF scheduler
│   ├── safesl_loader.c          # Userspace loader & live stats printer
│   └── sched_model.h            # Verifier-safe integer decision tree
├── scripts/
│   └── setup_vm.sh              # VM environment setup script
└── .gitignore
```

## Model & Oracle Highlights

* **Offline CP-SAT Oracle (v2):** Solved `2,214` 4-core contention windows (`1,967` `OPTIMAL`, `247` `FEASIBLE`, `0` skipped), reducing contended short-task ($\le 50\,\mu\text{s}$) dispatch wait from $72.2\,\mu\text{s} \to 0.6\,\mu\text{s}$ **mean** (`-99.17%`) and $672.7\,\mu\text{s} \to 2.0\,\mu\text{s}$ **p95** (`-99.70%`) compared to FIFO.
* **Selected eBPF Model:** `DecisionTreeClassifier` (`max_depth=5`, `class_weight=(2.5, 1, 1.5)`, `59` nodes), exported to branch-only integer C with **`6,400 / 6,400` (`100.0000%`)** bit-exact parity against `scikit-learn`.
* **Held-Out Test Metrics (`n = 6,400`):**
  * **Accuracy:** `0.7744` | **Macro-F1:** `0.6537` (vs. `0.2666` / `0.3596` burst heuristic and `0.6798` / `0.6374` `HistGradBoost`)
  * **Per-Class F1:** `0:Critical = 0.3316`, `1:Normal = 0.8456`, `2:Batch = 0.7839`
  * **Severe `0 <-> 2` Errors:** `22 / 6,400` (`0.34%`); `Batch -> Critical` misclassifications reduced to **`1 / 1,085` (`0.09%`)**
  * **Per-Tier Accuracy:** Tier 0 = `0.9919`, Tier 1 = `0.7640`, Tier 2 = `0.7371`, Contended-only = `0.7165`

## Safety & Anti-Starvation Guardrails

SafeSL-Sched enforces deterministic kernel-side guardrails around ML predictions:

1. **Idle Fast Path:** Wakeups targeting an idle CPU bypass ML inference and go directly to `SCX_DSQ_LOCAL`, resetting `last_wait_ns = 0`. Per-CPU pinned threads (`nr_cpus_allowed == 1`) stay on `SCX_DSQ_LOCAL_ON`.
2. **Cold-Start Default:** Tasks without execution history default to `SAFESL_CLASS_NORMAL` (`1`).
3. **Wait Ceiling (`W_MAX_NS = 2.5 ms`):** Any `BATCH` task whose prior wait reaches $\ge 2{,}500{,}000\,\text{ns}$ is force-promoted to `NORMAL` inside `enqueue()`.
4. **Bounded Dispatch Ratios:** `dispatch()` caps consecutive `CRITICAL` picks at `MAX_CRIT_STREAK = 4` and guarantees at least one `BATCH` dispatch every `MAX_NON_BATCH_STREAK = 8` non-batch picks (worst-case flood sequence: `C C C C N C C C B`).
5. **Conservative Preemption:** `scx_bpf_kick_cpu(..., SCX_KICK_PREEMPT)` only fires when a `CRITICAL` task arrives on a CPU currently running `BATCH`.
6. **Per-Class Time Slices:** `2 ms` (`CRITICAL`), `5 ms` (`NORMAL`), `10 ms` (`BATCH`).

## Prerequisites

* **Linux Kernel `6.12+`** with `CONFIG_SCHED_CLASS_EXT=y` and BTF enabled (`/sys/kernel/btf/vmlinux`).
* **`clang`**, **`gcc`**, **`zlib1g-dev`**, **`libelf-dev`**.
* **Matching `bpftool` and `libbpf`:** If `bpftool` (e.g., `v7.7.0` using `libbpf v1.7`) emits `map->link` in `safesl_sched.skel.h`, ensure a matching `libbpf` is installed in `/usr/local`:

```bash
git clone --depth 1 https://github.com/libbpf/libbpf.git /tmp/libbpf
make -C /tmp/libbpf/src
sudo make -C /tmp/libbpf/src install \
    PREFIX=/usr/local LIBDIR=/usr/local/lib INCLUDEDIR=/usr/local/include
sudo ldconfig
```

*(On Linux `6.12` kernels that still use `scx_bpf_dispatch` / `scx_bpf_consume`, add `-DSAFESL_SCX_PRE_613` to the `clang` flags in `scheduler/makefile`.)*

## Build & Run

```bash
cd scheduler

# 1. (Optional) Regenerate vmlinux.h for the current kernel
# bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

# 2. Clean build
make clean && make

# 3. Verify linkage against the matching libbpf
ldd ./safesl_loader | grep libbpf

# 4. Attach SafeSL-Sched (Ctrl+C cleanly detaches and restores EEVDF)
sudo ./safesl_loader
```

In a **second terminal**, verify that `sched_ext` is active:

```bash
cat /sys/kernel/sched_ext/state      # enabled
cat /sys/kernel/sched_ext/root/ops   # safesl_sched
```

The loader prints aggregated per-CPU counters every second:

```text
crit=105 norm=857 batch=210 | idle=14815 cold=35 rescue=1 kick=24
```

## Evaluation: SafeSL-Sched vs. EEVDF

Clean-run benchmark comparison using `evaluation/systems_benchmark.c` across 4 vCPUs (`baseline_metrics_20261220_200835.csv` vs. `baseline_metrics_20261220_200926.csv`):

| Load Tier | Scheduler | `n` | P99 Mean (ms) | P99 Median (ms) | P99 Std (ms) | Mean Throughput (req/s) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **Tier 0** (`0c / 0vm`) | EEVDF | 39 | 1.314 | 1.191 | 0.442 | 50,068.9 |
| **Tier 0** (`0c / 0vm`) | **SafeSL-Sched** | 41 | **0.828** (`-37.0%`) | **0.695** (`-41.6%`) | 0.307 | **54,112.3** (`+8.1%`) |
| **Tier 1** (`4c / 1vm / 1584 MiB`) | EEVDF | 8 | 17.657 | 17.831 | 1.170 | 7,658.4 |
| **Tier 1** (`4c / 1vm / 1584 MiB`) | **SafeSL-Sched** | 20 | **4.459** (`-74.7%`) | **4.359** (`-75.6%`) | 0.294 | **22,442.7** (`+193.0%`) |
| **Tier 2** (`8c / 2vm / 3961 MiB`) | EEVDF | 3 | 53.076 | 66.559 | 24.021 | 2,185.0 |
| **Tier 2** (`8c / 2vm / 3961 MiB`) | **SafeSL-Sched** | 11 | **10.030** (`-81.1%`) | **10.855** (`-83.7%`) | 2.593 | **12,231.3** (`+459.8%`) |

> **Note:** On the live run, `92.7%` of enqueues took the idle fast path; among the remaining `1,172` ML-classified events, the runtime class split was **`9.0%` Critical / `73.1%` Normal / `17.9%` Batch** — closely matching the held-out test distribution (`11.2%` / `71.9%` / `17.0%`). Because the benchmark logs more iterations when latency is lower, Tier 2 EEVDF has `n = 3` in this run; fixed-sample runs are recommended for tighter Tier 2 confidence intervals.

## License

The BPF scheduler (`scheduler/safesl_sched.bpf.c`) is licensed under **GPL-2.0** (required for `sched_ext` / Linux BPF helpers).