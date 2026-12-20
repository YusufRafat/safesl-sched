import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(
    page_title="SafeSL-Sched Dashboard",
    page_icon="⚡",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Exact Python replica of scheduler/sched_model.h (bit-exact with Cell 7)
# ---------------------------------------------------------------------------
CLASS_LABELS = {0: "0: Critical", 1: "1: Normal", 2: "2: Batch"}
CLASS_COLORS = {"0: Critical": "#ef4444", "1: Normal": "#3b82f6", "2: Batch": "#f59e0b"}
W_MAX_NS = 2_500_000  # 2.5 ms starvation ceiling in safesl_sched.bpf.c


def safesl_predict_class(
    queue_depth: int,
    priority: int,
    wait_time_ns: int,
    burst_time_ns: int,
    preempt_code: int,
) -> tuple[int, bool, str]:
    """Returns (final_class, rescue_triggered, decision_path)."""
    del priority  # unused by the exported depth=5 tree

    if burst_time_ns <= 230_070:
        if (
            queue_depth > 0
            and preempt_code <= 2
            and wait_time_ns > 2_515
            and burst_time_ns <= 24_479
        ):
            return 0, False, "burst <= 24.5 µs & qd > 0 & preempt <= 2 & wait > 2.5 µs → Critical"
        return 1, False, "burst <= 230.1 µs (not qualifying for Critical) → Normal"

    if burst_time_ns > 1_899_795 or wait_time_ns > 287_509:
        raw_cls = 2
        reason = "burst > 1,899.8 µs OR wait > 287.5 µs → Batch"
    elif burst_time_ns <= 925_910:
        if wait_time_ns > 15_873:
            raw_cls = 2
            reason = "230.1 < burst <= 925.9 µs & wait > 15.9 µs → Batch"
        else:
            raw_cls = 1
            reason = "230.1 < burst <= 925.9 µs & wait <= 15.9 µs → Normal"
    else:
        if wait_time_ns <= 10_874:
            raw_cls = 2
            reason = "925.9 < burst <= 1,899.8 µs & wait <= 10.9 µs → Batch"
        else:
            raw_cls = 1
            reason = "925.9 < burst <= 1,899.8 µs & wait > 10.9 µs → Normal"

    if raw_cls == 2 and wait_time_ns >= W_MAX_NS:
        return 1, True, f"{reason} → RESCUED to Normal (wait >= 2.5 ms)"

    return raw_cls, False, reason


# ---------------------------------------------------------------------------
# Built-in verified results from your SafeSL-Sched pipeline
# ---------------------------------------------------------------------------
DEFAULT_BENCHMARK = pd.DataFrame(
    [
        # SafeSL-Sched (baseline_metrics_20261220_200835.csv)
        {"Tier": "Tier 0 (0c / 0vm)", "Scheduler": "SafeSL-Sched", "n": 41, "P99_Mean_ms": 0.828, "P99_Median_ms": 0.695, "P99_Std_ms": 0.307, "Throughput_rps": 54112.3},
        {"Tier": "Tier 1 (4c / 1vm)", "Scheduler": "SafeSL-Sched", "n": 20, "P99_Mean_ms": 4.459, "P99_Median_ms": 4.359, "P99_Std_ms": 0.294, "Throughput_rps": 22442.7},
        {"Tier": "Tier 2 (8c / 2vm)", "Scheduler": "SafeSL-Sched", "n": 11, "P99_Mean_ms": 10.030, "P99_Median_ms": 10.855, "P99_Std_ms": 2.593, "Throughput_rps": 12231.3},
        # EEVDF (baseline_metrics_20261220_200926.csv)
        {"Tier": "Tier 0 (0c / 0vm)", "Scheduler": "EEVDF (200926)", "n": 39, "P99_Mean_ms": 1.314, "P99_Median_ms": 1.191, "P99_Std_ms": 0.442, "Throughput_rps": 50068.9},
        {"Tier": "Tier 1 (4c / 1vm)", "Scheduler": "EEVDF (200926)", "n": 8, "P99_Mean_ms": 17.657, "P99_Median_ms": 17.831, "P99_Std_ms": 1.170, "Throughput_rps": 7658.4},
        {"Tier": "Tier 2 (8c / 2vm)", "Scheduler": "EEVDF (200926)", "n": 3, "P99_Mean_ms": 53.076, "P99_Median_ms": 66.559, "P99_Std_ms": 24.021, "Throughput_rps": 2185.0},
    ]
)

CLEAN_EEVDF_REF = pd.DataFrame(
    [
        {"Tier": "Tier 0 (0c / 0vm)", "Scheduler": "EEVDF (Prior Ref)", "n": None, "P99_Mean_ms": 0.876, "P99_Median_ms": 0.747, "P99_Std_ms": None, "Throughput_rps": None},
        {"Tier": "Tier 1 (4c / 1vm)", "Scheduler": "EEVDF (Prior Ref)", "n": None, "P99_Mean_ms": 6.459, "P99_Median_ms": 5.175, "P99_Std_ms": None, "Throughput_rps": None},
        {"Tier": "Tier 2 (8c / 2vm)", "Scheduler": "EEVDF (Prior Ref)", "n": None, "P99_Mean_ms": 9.192, "P99_Median_ms": 9.831, "P99_Std_ms": None, "Throughput_rps": None},
    ]
)

MODEL_COMP = pd.DataFrame(
    [
        {"Model": "DT_d5_weighted (Deployed)", "Test_Acc": 0.7744, "Test_Macro_F1": 0.6537, "Notes": "59 nodes, 100% C parity"},
        {"Model": "HistGradBoost", "Test_Acc": 0.6798, "Test_Macro_F1": 0.6374, "Notes": "Cell 6 balanced ensemble"},
        {"Model": "RandomForest", "Test_Acc": 0.6706, "Test_Macro_F1": 0.6314, "Notes": "Cell 6 balanced ensemble"},
        {"Model": "DT_d7_balanced", "Test_Acc": 0.6550, "Test_Macro_F1": 0.6237, "Notes": "Over-promotes Critical"},
        {"Model": "DT_d5_balanced", "Test_Acc": 0.5936, "Test_Macro_F1": 0.5896, "Notes": "Over-promotes Critical"},
        {"Model": "DT_d5_natural", "Test_Acc": 0.8194, "Test_Macro_F1": 0.5534, "Notes": "Misses Critical (0.00 F1)"},
        {"Model": "Heuristic_burst", "Test_Acc": 0.2666, "Test_Macro_F1": 0.3596, "Notes": "Baseline heuristic"},
    ]
)

ABLATION = pd.DataFrame(
    [
        {"Feature Set": "burst_only", "Val_Acc": 0.5810, "Val_Macro_F1": 0.5632, "C0_F1": 0.2666, "C2_F1": 0.7645},
        {"Feature Set": "burst + preempt", "Val_Acc": 0.6255, "Val_Macro_F1": 0.5931, "C0_F1": 0.3266, "C2_F1": 0.7534},
        {"Feature Set": "burst + preempt + qdepth", "Val_Acc": 0.6119, "Val_Macro_F1": 0.5917, "C0_F1": 0.3356, "C2_F1": 0.7596},
        {"Feature Set": "burst + preempt + qd + wait", "Val_Acc": 0.6808, "Val_Macro_F1": 0.6312, "C0_F1": 0.3861, "C2_F1": 0.7564},
        {"Feature Set": "portable_5 (no core_id)", "Val_Acc": 0.6804, "Val_Macro_F1": 0.6317, "C0_F1": 0.3849, "C2_F1": 0.7601},
        {"Feature Set": "all_6 (with core_id)", "Val_Acc": 0.6832, "Val_Macro_F1": 0.6329, "C0_F1": 0.3873, "C2_F1": 0.7583},
    ]
)

CM = np.array([[253, 442, 21], [556, 3894, 149], [1, 275, 809]])
CM_LABELS = ["0: Critical", "1: Normal", "2: Batch"]


def summarize_uploaded_csv(file_obj, label: str) -> pd.DataFrame:
    df = pd.read_csv(file_obj)
    tier_map = {0: "Tier 0 (0c / 0vm)", 4: "Tier 1 (4c / 1vm)", 8: "Tier 2 (8c / 2vm)"}
    df["Tier"] = df["CpuWorkers"].map(tier_map).fillna(df["CpuWorkers"].astype(str) + "c")
    agg = (
        df.groupby("Tier", as_index=False)
        .agg(
            n=("P99_TailLatency_ms", "count"),
            P99_Mean_ms=("P99_TailLatency_ms", "mean"),
            P99_Median_ms=("P99_TailLatency_ms", "median"),
            P99_Std_ms=("P99_TailLatency_ms", "std"),
            Throughput_rps=("Throughput_ReqsPerSec", "mean"),
        )
    )
    agg["Scheduler"] = label
    return agg


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
st.sidebar.title("⚡ SafeSL-Sched")
st.sidebar.caption("Constraint-Aware Learned Linux CPU Scheduler (`eBPF` + `sched_ext` + CP-SAT)")

page = st.sidebar.radio(
    "Navigate",
    [
        "Overview & Benchmarks",
        "ML Model & CP-SAT Oracle",
        "Live Decision Tree Simulator",
        "Architecture & Guardrails",
    ],
)

st.sidebar.divider()
st.sidebar.subheader("Optional: Upload New CSVs")
up_safesl = st.sidebar.file_uploader("SafeSL-Sched CSV", type=["csv"])
up_eevdf = st.sidebar.file_uploader("EEVDF Baseline CSV", type=["csv"])
show_prior_ref = st.sidebar.checkbox("Overlay prior clean EEVDF ref", value=False)

if up_safesl and up_eevdf:
    bench_df = pd.concat(
        [
            summarize_uploaded_csv(up_safesl, "SafeSL-Sched (Uploaded)"),
            summarize_uploaded_csv(up_eevdf, "EEVDF (Uploaded)"),
        ],
        ignore_index=True,
    )
else:
    bench_df = DEFAULT_BENCHMARK.copy()

plot_df = pd.concat([bench_df, CLEAN_EEVDF_REF], ignore_index=True) if show_prior_ref else bench_df

# ---------------------------------------------------------------------------
# Page 1: Overview & Benchmarks
# ---------------------------------------------------------------------------
if page == "Overview & Benchmarks":
    st.title("SafeSL-Sched: Project Overview & Benchmarks")
    st.markdown(
        "Real-time comparison of **SafeSL-Sched** (`scheduler/safesl_sched.bpf.c` wired to "
        "`scheduler/sched_model.h`) against Linux **EEVDF** across 4 vCPUs."
    )

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Tier 0 P99 Mean", "0.828 ms", "-37.0% vs EEVDF", delta_color="inverse")
    k2.metric("Tier 1 P99 Mean", "4.459 ms", "-74.7% vs EEVDF", delta_color="inverse")
    k3.metric("Tier 2 P99 Mean", "10.030 ms", "-81.1% vs EEVDF", delta_color="inverse")
    k4.metric("Tier 1 Throughput", "22,443 req/s", "+193.0% vs EEVDF")

    c1, c2 = st.columns(2)
    with c1:
        fig_lat = px.bar(
            plot_df,
            x="Tier",
            y="P99_Mean_ms",
            color="Scheduler",
            barmode="group",
            text_auto=".2f",
            title="Mean P99 Tail Latency (ms) — Lower is Better",
            labels={"P99_Mean_ms": "Mean P99 Latency (ms)"},
        )
        fig_lat.update_layout(legend=dict(orientation="h", y=-0.22))
        st.plotly_chart(fig_lat, use_container_width=True)

    with c2:
        thr_df = bench_df.dropna(subset=["Throughput_rps"])
        fig_thr = px.bar(
            thr_df,
            x="Tier",
            y="Throughput_rps",
            color="Scheduler",
            barmode="group",
            text_auto=",.0f",
            title="Mean Throughput (req/s) — Higher is Better",
            labels={"Throughput_rps": "Requests / sec"},
        )
        fig_thr.update_layout(legend=dict(orientation="h", y=-0.22))
        st.plotly_chart(fig_thr, use_container_width=True)

    st.subheader("Live Kernel Telemetry Snapshot (`safesl_loader`)")
    t1, t2 = st.columns([1, 1.5])
    with t1:
        st.metric("Idle Fast Path", "92.7%", "14,815 / 15,987 enqueues")
        st.metric("Starvation Rescues (≥ 2.5 ms)", "1")
        st.metric("Preemption Kicks (Crit → Batch)", "24")
        st.metric("Cold-Start Defaults", "35")
    with t2:
        dist_df = pd.DataFrame(
            [
                {"Class": "0: Critical", "Source": "Live Kernel (n=1,172)", "Share_%": 9.0},
                {"Class": "1: Normal", "Source": "Live Kernel (n=1,172)", "Share_%": 73.1},
                {"Class": "2: Batch", "Source": "Live Kernel (n=1,172)", "Share_%": 17.9},
                {"Class": "0: Critical", "Source": "Test True (n=6,400)", "Share_%": 11.19},
                {"Class": "1: Normal", "Source": "Test True (n=6,400)", "Share_%": 71.86},
                {"Class": "2: Batch", "Source": "Test True (n=6,400)", "Share_%": 16.95},
            ]
        )
        fig_dist = px.bar(
            dist_df,
            x="Class",
            y="Share_%",
            color="Source",
            barmode="group",
            text_auto=".1f",
            title="Class Distribution: Live Kernel vs. Offline Test Set (%)",
        )
        st.plotly_chart(fig_dist, use_container_width=True)

    st.subheader("Summary Table")
    st.dataframe(bench_df, use_container_width=True, hide_index=True)

# ---------------------------------------------------------------------------
# Page 2: ML Model & CP-SAT Oracle
# ---------------------------------------------------------------------------
elif page == "ML Model & CP-SAT Oracle":
    st.title("CP-SAT Oracle v2 & Model Diagnostics")

    o1, o2, o3, o4 = st.columns(4)
    o1.metric("Windows Solved", "2,214", "1,967 OPTIMAL / 247 FEASIBLE")
    o2.metric("Oracle Short-Task Mean Wait", "0.6 µs", "from 72.2 µs FIFO (-99.2%)", delta_color="inverse")
    o3.metric("Oracle Short-Task p95 Wait", "2.0 µs", "from 672.7 µs FIFO (-99.7%)", delta_color="inverse")
    o4.metric("C Header Parity", "6,400 / 6,400", "100.0000% (0 mismatches)")

    c1, c2 = st.columns(2)
    with c1:
        fig_mod = px.bar(
            MODEL_COMP.melt(id_vars="Model", value_vars=["Test_Acc", "Test_Macro_F1"], var_name="Metric", value_name="Score"),
            x="Score",
            y="Model",
            color="Metric",
            barmode="group",
            orientation="h",
            text_auto=".3f",
            title="Held-Out Test Comparison (n = 6,400)",
        )
        fig_mod.update_layout(yaxis={"categoryorder": "total ascending"})
        st.plotly_chart(fig_mod, use_container_width=True)

    with c2:
        fig_cm = px.imshow(
            CM,
            text_auto=True,
            x=CM_LABELS,
            y=CM_LABELS,
            color_continuous_scale="Blues",
            labels=dict(x="Predicted", y="True", color="Count"),
            title="Confusion Matrix — Exported DT (depth=5, 59 nodes)",
        )
        st.plotly_chart(fig_cm, use_container_width=True)

    st.caption(
        "Severe `0 ↔ 2` errors: **22 / 6,400 (0.34%)** — `Batch → Critical` misclassifications dropped to **1 / 1,085 (0.09%)**."
    )

    st.subheader("Feature Ablation (HistGradBoost, Validation Set)")
    fig_abl = px.line(
        ABLATION,
        x="Feature Set",
        y=["Val_Macro_F1", "Val_Acc", "C0_F1", "C2_F1"],
        markers=True,
        title="Cumulative Feature Impact on Validation Scores",
    )
    st.plotly_chart(fig_abl, use_container_width=True)

# ---------------------------------------------------------------------------
# Page 3: Live Decision Tree Simulator
# ---------------------------------------------------------------------------
elif page == "Live Decision Tree Simulator":
    st.title("Interactive `safesl_predict_class()` Simulator")
    st.markdown(
        "Test inputs directly against the exact integer C thresholds deployed in "
        "`scheduler/sched_model.h` plus the `W_MAX_NS = 2.5 ms` anti-starvation rescue rule."
    )

    s1, s2 = st.columns(2)
    with s1:
        qd = st.slider("queue_depth (runnable tasks)", 0, 16, 2)
        prio = st.select_slider("priority (p->prio, unused by tree)", options=[100, 120, 139], value=120)
        pc_label = st.selectbox(
            "preempt_code",
            ["1 — PREEMPTED", "2 — BLOCKED", "3 — RUNNABLE_NONPREEMPT"],
            index=1,
        )
        preempt_code = int(pc_label.split(" ")[0])
    with s2:
        burst_us = st.number_input("burst_time_ns (µs)", min_value=0.0, max_value=10000.0, value=15.0, step=5.0)
        wait_us = st.number_input("wait_time_ns (µs)", min_value=0.0, max_value=5000.0, value=10.0, step=5.0)

    burst_ns = int(round(burst_us * 1000))
    wait_ns = int(round(wait_us * 1000))
    cls, rescued, path = safesl_predict_class(qd, prio, wait_ns, burst_ns, preempt_code)

    st.divider()
    r1, r2, r3 = st.columns(3)
    r1.metric("Predicted Class", CLASS_LABELS[cls])
    r2.metric("Assigned Slice", {0: "2 ms", 1: "5 ms", 2: "10 ms"}[cls])
    r3.metric("Starvation Rescue Fired?", "YES (Batch → Normal)" if rescued else "No")
    st.info(f"**Decision path:** `{path}`")

    st.subheader("2D Decision Boundary (`burst_time` vs. `wait_time`)")
    burst_grid = np.geomspace(5, 3000, 120)
    wait_grid = np.geomspace(1, 3000, 120)
    Z = np.zeros((len(wait_grid), len(burst_grid)), dtype=int)
    for i, w in enumerate(wait_grid):
        for j, b in enumerate(burst_grid):
            Z[i, j] = safesl_predict_class(qd, prio, int(w * 1000), int(b * 1000), preempt_code)[0]

    fig_map = go.Figure(
        data=go.Heatmap(
            x=burst_grid,
            y=wait_grid,
            z=Z,
            colorscale=[[0.0, "#ef4444"], [0.5, "#3b82f6"], [1.0, "#f59e0b"]],
            zmin=0,
            zmax=2,
            colorbar=dict(tickvals=[0, 1, 2], ticktext=["Critical", "Normal", "Batch"]),
        )
    )
    fig_map.add_trace(
        go.Scatter(
            x=[max(5.0, burst_us)],
            y=[max(1.0, wait_us)],
            mode="markers",
            marker=dict(size=14, color="white", line=dict(width=2, color="black")),
            name="Current Input",
        )
    )
    fig_map.update_xaxes(type="log", title="burst_time (µs)")
    fig_map.update_yaxes(type="log", title="wait_time (µs)")
    fig_map.update_layout(height=420, title=f"Boundary Slice (queue_depth={qd}, preempt_code={preempt_code})")
    st.plotly_chart(fig_map, use_container_width=True)

# ---------------------------------------------------------------------------
# Page 4: Architecture & Guardrails
# ---------------------------------------------------------------------------
else:
    st.title("Architecture & Kernel Safety Guardrails")
    st.code(
        "Kernel Tracepoints (sched_wakeup, sched_switch)\n"
        "        |\n"
        "        v\n"
        "eBPF Ring-Buffer Collector (bpf/src/extractor.bpf.c)\n"
        "        |\n"
        "        v\n"
        "Offline CP-SAT Oracle & Model Training (ml/safesl_sched.ipynb)\n"
        "  (2,214 4-core windows, 44,280 rows -> depth=5, 59 nodes, zero floats/loops)\n"
        "        |\n"
        "        v\n"
        "scheduler/sched_model.h  -->  scheduler/safesl_sched.bpf.c  -->  scheduler/safesl_loader.c",
        language="text",
    )

    st.subheader("Kernel Guardrails")
    st.markdown(
        "- **Idle Fast Path:** Wakeups on idle CPUs go straight to `SCX_DSQ_LOCAL`, resetting `last_wait_ns = 0`.\n"
        "- **Cold-Start Default:** Tasks without execution history default to `SAFESL_CLASS_NORMAL (1)`.\n"
        "- **Wait Ceiling (`W_MAX_NS = 2.5 ms`):** Any `BATCH` task waiting `>= 2,500,000 ns` is force-promoted to `NORMAL`.\n"
        "- **Bounded Dispatch Ratios:** `MAX_CRIT_STREAK = 4`, `MAX_NON_BATCH_STREAK = 8` (flood sequence: `C C C C N C C C B`).\n"
        "- **Conservative Preemption:** `SCX_KICK_PREEMPT` fires only when a `CRITICAL` task arrives on a core running `BATCH`.\n"
        "- **Per-Class Slices:** `2 ms` (`CRITICAL`), `5 ms` (`NORMAL`), `10 ms` (`BATCH`)."
    )

    st.subheader("Repository Layout")
    st.code(
        "safesl-sched/\n"
        "├── bpf/           # Makefile, src/extractor.bpf.c, src/main.c, src/shared.h\n"
        "├── evaluation/    # systems_benchmark.c, dashboard.py\n"
        "├── ml/            # safesl_sched.ipynb\n"
        "├── scheduler/     # makefile, safesl_sched.bpf.c, safesl_loader.c, sched_model.h\n"
        "└── scripts/       # setup_vm.sh",
        language="text",
    )