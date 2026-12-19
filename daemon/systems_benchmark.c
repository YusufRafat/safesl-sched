#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ITERATIONS 2
#define TEST_DURATION 10
#define STRESS_SAFETY_MARGIN 30          /* stress-ng self-destructs at TEST_DURATION + 30 s */
#define REDIS_PORT 6380
#define METRICS_CSV "baseline_metrics.csv"
#define BENCH_OUTPUT_MAX 4096

#define STR_(x) #x
#define STR(x) STR_(x)                   /* STR(6380) -> "6380" */

static volatile sig_atomic_t interrupted = 0;

typedef struct {
    double rps;
    double p99_ms;
} BenchResult;

static void handle_signal(int sig) {
    (void)sig;
    interrupted = 1;
}

static long get_avail_ram_mb(void) {
    long page_size = sysconf(_SC_PAGESIZE);
    long avail_pages = sysconf(_SC_AVPHYS_PAGES);
    if (page_size <= 0 || avail_pages <= 0) {
        return 1024;
    }
    unsigned long long total_bytes =
        (unsigned long long)page_size * (unsigned long long)avail_pages;
    return (long)(total_bytes / (1024ULL * 1024ULL));
}

static int get_online_cpus(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? (int)n : 1;
}

/* Oversubscribe on purpose: up to 2x more runnable CPU workers than cores,
 * so the scheduler has to make real decisions instead of using idle cores. */
static int get_safe_max_cpu_workers(void) {
    return get_online_cpus() * 2;
}

static int rand_range(int min_val, int max_val) {
    if (max_val <= min_val) {
        return min_val;
    }
    return min_val + (rand() % (max_val - min_val + 1));
}

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Same clock as bpf_ktime_get_ns(), so rows can be lined up with kernel traces. */
static uint64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR && !interrupted) {
    }
}

/* Start a child process.
 *   stdout_fd >= 0 : child's stdout goes into that fd (e.g. a pipe)
 *   stdout_fd <  0 : child's stdout is discarded
 *   new_pgrp       : child becomes leader of its own process group
 * The child's stderr is always discarded. */
static pid_t spawn_process(char *const argv[], int stdout_fd, bool new_pgrp) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        if (new_pgrp) {
            setpgid(0, 0);
        }
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            if (stdout_fd < 0) {
                dup2(devnull, STDOUT_FILENO);
            }
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        if (stdout_fd >= 0) {
            dup2(stdout_fd, STDOUT_FILENO);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (new_pgrp) {
        setpgid(pid, pid);   /* parent does it too, so there is no race */
    }
    return pid;
}

static void wait_blocking(pid_t pid) {
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
}

static void stop_process(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    int status = 0;
    pid_t res = waitpid(pid, &status, WNOHANG);
    if (res == 0) {
        kill(pid, SIGTERM);
        waitpid(pid, &status, 0);
    }
}

/* Stop a whole process group: SIGTERM first, SIGKILL if it is still alive after ~2 s. */
static void stop_process_group(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    kill(-pid, SIGTERM);                       /* negative pid = the whole group */
    int status = 0;
    for (int i = 0; i < 20; ++i) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid || (r < 0 && errno != EINTR)) {
            return;                            /* leader reaped (or nothing to reap) */
        }
        struct timespec nap = {0, 100 * 1000000L};
        nanosleep(&nap, NULL);
    }
    kill(-pid, SIGKILL);
    wait_blocking(pid);
}

/* Split one CSV line in place; strips the double quotes around fields. */
static int split_csv(char *line, char *fields[], int max_fields) {
    int n = 0;
    char *p = line;
    while (*p && n < max_fields) {
        if (*p == '"') {
            fields[n++] = ++p;
            while (*p && *p != '"') {
                ++p;
            }
            if (*p) {
                *p++ = '\0';
            }
            if (*p == ',') {
                ++p;
            }
        } else {
            fields[n++] = p;
            while (*p && *p != ',') {
                ++p;
            }
            if (*p == ',') {
                *p++ = '\0';
            }
        }
    }
    return n;
}

/* Find the GET row in redis-benchmark's --csv output and pull out rps + p99.
 * Columns are located by header name, so a column reorder won't break us. */
static bool parse_bench_csv(char *text, BenchResult *out) {
    int rps_col = 1;
    int p99_col = -1;
    char *save = NULL;

    for (char *line = strtok_r(text, "\r\n", &save); line != NULL;
         line = strtok_r(NULL, "\r\n", &save)) {
        char *f[16];
        int n = split_csv(line, f, 16);
        if (n < 2) {
            continue;
        }
        if (strcmp(f[0], "test") == 0) {                 /* header row (Redis 7+) */
            for (int i = 0; i < n; ++i) {
                if (strcmp(f[i], "rps") == 0) {
                    rps_col = i;
                } else if (strcmp(f[i], "p99_latency_ms") == 0) {
                    p99_col = i;
                }
            }
            continue;
        }
        if (strcmp(f[0], "GET") == 0 && rps_col < n) {
            out->rps = atof(f[rps_col]);
            out->p99_ms = (p99_col >= 0 && p99_col < n) ? atof(f[p99_col]) : -1.0;
            return p99_col >= 0;                         /* no p99 column = old redis-benchmark */
        }
    }
    return false;
}

/* One redis-benchmark run. SET runs first (seeds the keys), then GET hits them. */
static bool run_benchmark_batch(BenchResult *out) {
    char *bench_argv[] = {
        "redis-benchmark", "-h", "127.0.0.1", "-p", STR(REDIS_PORT),
        "-t", "set,get", "-r", "10000", "-n", "10000", "-c", "50", "--csv",
        NULL
    };

    int pfd[2];
    if (pipe(pfd) < 0) {
        perror("pipe");
        return false;
    }
    fcntl(pfd[0], F_SETFD, FD_CLOEXEC);   /* don't leak these into the exec'd program; */
    fcntl(pfd[1], F_SETFD, FD_CLOEXEC);   /* dup2() inside the child clears the flag on stdout */

    pid_t pid = spawn_process(bench_argv, pfd[1], false);
    close(pfd[1]);                        /* parent must close the write end, or read() never sees EOF */
    if (pid < 0) {
        close(pfd[0]);
        return false;
    }

    char buf[BENCH_OUTPUT_MAX];
    size_t len = 0;
    while (len < sizeof(buf) - 1) {
        ssize_t n = read(pfd[0], buf + len, sizeof(buf) - 1 - len);
        if (n > 0) {
            len += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR && !interrupted) {
            continue;
        }
        break;                            /* EOF, error, or Ctrl-C */
    }
    buf[len] = '\0';
    close(pfd[0]);

    if (interrupted) {
        kill(pid, SIGTERM);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (interrupted || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return false;
    }
    return parse_bench_csv(buf, out);
}

int main(void) {
    struct sigaction sa;
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    srand((unsigned int)time(NULL) ^ (unsigned int)getpid());

    long avail_mb = get_avail_ram_mb();
    long vm_tier_mb[3] = {
        avail_mb * 10 / 100,
        avail_mb * 18 / 100,
        avail_mb * 25 / 100,
    };
    if (vm_tier_mb[0] < 64)  vm_tier_mb[0] = 64;
    if (vm_tier_mb[1] < 128) vm_tier_mb[1] = 128;
    if (vm_tier_mb[2] < 192) vm_tier_mb[2] = 192;

    char vm_tier_str[3][32];
    for (int t = 0; t < 3; ++t) {
        snprintf(vm_tier_str[t], sizeof(vm_tier_str[t]), "%ldM", vm_tier_mb[t]);
    }

    int min_cpu = get_online_cpus();
    int max_cpu = get_safe_max_cpu_workers();

    FILE *csv = fopen(METRICS_CSV, "w");
    if (!csv) {
        perror("fopen " METRICS_CSV);
        return 1;
    }
    fprintf(csv, "Throughput_ReqsPerSec,P99_TailLatency_ms,StartMonoNs,EndMonoNs,"
                 "CpuWorkers,VmWorkers,VmBytes\n");
    fflush(csv);

    printf("==================================================\n");
    printf("   SAFESL-SCHED: SYSTEMS WORKLOAD GENERATOR\n");
    printf("   Auto-scaled VM Memory Tiers: [%s, %s, %s]\n",
           vm_tier_str[0], vm_tier_str[1], vm_tier_str[2]);
    printf("   CPU workers per iteration: %d..%d (cores: %d)\n",
           min_cpu, max_cpu, min_cpu);
    printf("==================================================\n\n");

    int exit_code = 0;

    for (int i = 1; i <= ITERATIONS && !interrupted; ++i) {
        printf("[+] --- Starting Test Iteration %d/%d ---\n", i, ITERATIONS);

        printf("[*] Launching VIP application (redis-server on port %d)...\n", REDIS_PORT);
        char *redis_argv[] = {
            "redis-server", "--port", STR(REDIS_PORT), "--save", "", "--appendonly", "no",
            NULL
        };
        pid_t redis_pid = spawn_process(redis_argv, -1, false);
        sleep_ms(1000);
        if (interrupted) {
            stop_process(redis_pid);
            break;
        }

        /* waitpid(..., WNOHANG) == 0  ->  child exists and is still running.
         * Anything else means redis already died (e.g. port busy) or fork failed. */
        int redis_status = 0;
        if (redis_pid <= 0 || waitpid(redis_pid, &redis_status, WNOHANG) != 0) {
            fprintf(stderr, "[!] redis-server is not running after startup "
                            "(is port %d already in use?)\n", REDIS_PORT);
            exit_code = 1;
            break;                       /* already reaped, nothing to stop */
        }

        int cpu_workers = rand_range(min_cpu, max_cpu);
        int vm_workers = rand_range(1, 2);
        int tier = rand_range(0, 2);
        unsigned long long vm_bytes = (unsigned long long)vm_tier_mb[tier] * 1024ULL * 1024ULL;

        char cpu_arg[16], vm_arg[16], timeout_arg[32];
        snprintf(cpu_arg, sizeof(cpu_arg), "%d", cpu_workers);
        snprintf(vm_arg, sizeof(vm_arg), "%d", vm_workers);
        snprintf(timeout_arg, sizeof(timeout_arg), "%ds", TEST_DURATION + STRESS_SAFETY_MARGIN);

        printf("[*] Injecting background pressure: --cpu %d --vm %d --vm-bytes %s\n",
               cpu_workers, vm_workers, vm_tier_str[tier]);

        char *stress_argv[] = {
            "stress-ng",
            "--cpu", cpu_arg,
            "--vm", vm_arg,
            "--vm-bytes", vm_tier_str[tier],
            "--oom-avoid",
            "--timeout", timeout_arg,    /* safety net only; we kill it ourselves below */
            NULL
        };
        pid_t stress_pid = spawn_process(stress_argv, -1, true);   /* own process group */

        printf("[*] Hammering Redis with redis-benchmark for ~%ds...\n", TEST_DURATION);
        double start_time = now_seconds();
        while (!interrupted && (now_seconds() - start_time) < TEST_DURATION) {
            BenchResult res = {0.0, 0.0};
            uint64_t t_start = now_mono_ns();
            bool ok = run_benchmark_batch(&res);
            uint64_t t_end = now_mono_ns();

            if (ok) {
                fprintf(csv, "%.2f,%.3f,%" PRIu64 ",%" PRIu64 ",%d,%d,%llu\n",
                        res.rps, res.p99_ms, t_start, t_end,
                        cpu_workers, vm_workers, vm_bytes);
                fflush(csv);
            } else if (!interrupted) {
                fprintf(stderr, "[!] benchmark batch failed or had no GET/p99 data "
                                "(needs redis-benchmark >= 7.0); row skipped\n");
            }
            sleep_ms(50);
        }

        printf("[*] Stopping background noise and database...\n");
        stop_process_group(stress_pid);
        stop_process(redis_pid);

        printf("[✓] Iteration %d Complete\n\n", i);
    }

    fclose(csv);
    printf("[+] All tests finished! Metrics in %s\n", METRICS_CSV);
    return exit_code;
}
