# SafeSL-Sched: Automated Systems Benchmarking Suite

This repository contains the automated workload generator for **SafeSL-Sched**. The suite is designed to stress and exercise systems on Ubuntu VMs under controlled, randomized CPU and memory contention to support kernel scheduler evaluation (such as the default Linux scheduler versus custom schedulers like `SafeSL-Sched`).

## Table of Contents

1. [Prerequisites & Installation](#1-prerequisites--installation)
2. [Component Breakdown](#2-component-breakdown)
   * `systems_benchmark.c`
3. [Standalone Comparison Reference (Unloaded Baseline)](#3-standalone-comparison-reference-unloaded-baseline)
4. [How to Run the Full Workflow](#4-how-to-run-the-full-workflow)
5. [Configuration & Tuning](#5-configuration--tuning)

## 1. Prerequisites & Installation

Before running the benchmark workload generator, ensure your target Ubuntu environment has the required dependencies installed. Run the following commands in your terminal:

```bash
# Update package lists and install required tools
sudo apt update
sudo apt install -y redis-server redis-tools stress-ng gcc
```

* `redis-server` & `redis-tools`: Provides the target in-memory database and the native RESP traffic generator (`redis-benchmark`).
* `stress-ng`: Used for injecting controlled, multi-threaded CPU and memory background noise.
* `gcc`: Compiles the C workload harness (`systems_benchmark.c`).

## 2. Component Breakdown

### A. `systems_benchmark.c` (The Workload Generator)

`systems_benchmark.c` is a C program that orchestrates the workload test cycle across multiple iterations. For every test iteration, the program performs the following sequence:

1. **Spins up an isolated instance of `redis-server`** with persistence disabled (`--save "" --appendonly no`) to keep execution strictly in-memory.
2. **Launches `stress-ng` in the background**, dynamically calculating memory tiers based on available RAM (`10%`, `18%`, and `25%` of available RAM), capping CPU workers safely via `sysconf(_SC_NPROCESSORS_ONLN)` (`online_cpus - 1`, up to `4`), and applying randomized CPU and memory workers along with safe memory thresholds (`--oom-avoid`) to prevent system crashes or disk swapping.
3. **Hammers Redis using `redis-benchmark`** continuously throughout the test window (with a short `50 ms` pause between runs to help preserve system responsiveness).
4. **Cleans up** by terminating background stress and database processes safely before starting the next iteration (and handles `SIGINT` / `SIGTERM` cleanly).

This C version focuses solely on workload orchestration and contention generation—it does not calculate or log throughput/latency metrics or write a CSV file.

## 3. Standalone Comparison Reference (Unloaded Baseline)

To observe how an unloaded `redis-benchmark` run behaves without background contention, you can run a standalone reference check before running the automated workload generator.

Run this single-line command in your terminal:

```bash
redis-server --daemonize yes --save "" --appendonly no && redis-benchmark -h 127.0.0.1 -p 6379 -t get -n 100000 -c 50 --precision 3
```

* **What to analyze:** Observe how quickly `redis-benchmark` completes and the `throughput summary` and latency lines printed to stdout.
* **Expected Result:** When you run `systems_benchmark` afterward under `stress-ng` CPU and memory contention, `redis-benchmark` experiences background CPU and memory pressure from the workload generator.

## 4. How to Run the Full Workflow

1. **Navigate to the benchmarks directory** (`benchmarks/systems_benchmark.c`) in your workspace.
2. **Compile the C workload generator:**
   ```bash
   gcc -O3 systems_benchmark.c -o systems_benchmark
   ```
3. **Execute the workload generator:**
   ```bash
   ./systems_benchmark
   ```
4. **Clean up the compiled binary** before committing changes:
   ```bash
   rm -f systems_benchmark
   ```

## 5. Configuration & Tuning

At the top of `systems_benchmark.c`, you can adjust the test scale constants depending on whether you are verifying or running longer workload tests:

* `#define ITERATIONS 2` — Set to a low number (e.g., `2`) for quick verification. Increase (e.g., `20+`) for longer multi-run test sweeps.
* `#define TEST_DURATION 10` — Duration (in seconds) of `stress-ng` and `redis-benchmark` pressure per iteration. Increase (e.g., `60`) for longer sustained runs.