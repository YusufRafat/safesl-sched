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
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_DURATION_SEC  10
#define MAX_DURATION_SEC      3600
#define STRESS_SAFETY_MARGIN  30      /* stress-ng self-destructs at duration + 30 s */
#define REDIS_PORT            6380
#define KEYSPACE_SIZE         10000
#define WARMUP_REQUESTS       100000  /* 10x keyspace -> ~99.995% keys populated */
#define BENCH_REQUESTS        10000
#define BENCH_CLIENTS         50
#define BENCH_OUTPUT_MAX      4096
#define NUM_TIERS             3
#define CSV_PATH_MAX          512

#define STR_(x) #x
#define STR(x) STR_(x)

static volatile sig_atomic_t interrupted = 0;

typedef struct {
    double rps;
    double p99_ms;
} BenchResult;

typedef struct {
    const char *name;
    int cpu_workers;
    int vm_workers;
    long vm_mb;
} LoadTier;

typedef struct {
    const char *out_path;
    int duration_sec;
    bool overwrite;
} Config;

static void handle_signal(int sig) {
    (void)sig;
    interrupted = 1;
}

static void print_usage(const char *prog) {
    printf("Usage: %s [options]\n"
           "Options:\n"
           "  -o, --out <path>       Output CSV path (default: baseline_metrics_<timestamp>.csv)\n"
           "  -d, --duration <sec>   Duration per load tier in seconds (default: %d, max: %d)\n"
           "      --overwrite        Allow overwriting an existing file passed to --out\n"
           "  -h, --help             Show this help message\n",
           prog, DEFAULT_DURATION_SEC, MAX_DURATION_SEC);
}

static bool parse_positive_int(const char *s, int max_val, int *out) {
    if (!s || *s == '\0') {
        return false;
    }
    char *end = NULL;
    errno = 0;
    long val = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || val < 1 || val > max_val) {
        return false;
    }
    *out = (int)val;
    return true;
}

static bool parse_args(int argc, char *argv[], Config *cfg, bool *showed_help) {
    cfg->out_path = NULL;
    cfg->duration_sec = DEFAULT_DURATION_SEC;
    cfg->overwrite = false;
    *showed_help = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            *showed_help = true;
            return true;
        }
        if (strcmp(argv[i], "--overwrite") == 0) {
            cfg->overwrite = true;
            continue;
        }
        if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--out") == 0) &&
            i + 1 < argc) {
            cfg->out_path = argv[++i];
            continue;
        }
        if ((strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--duration") == 0) &&
            i + 1 < argc) {
            if (!parse_positive_int(argv[++i], MAX_DURATION_SEC, &cfg->duration_sec)) {
                fprintf(stderr, "[!] Invalid duration: %s (must be 1..%d)\n",
                        argv[i], MAX_DURATION_SEC);
                return false;
            }
            continue;
        }
        fprintf(stderr, "[!] Unknown or incomplete option: %s\n", argv[i]);
        print_usage(argv[0]);
        return false;
    }
    return true;
}

/* Total physical RAM stays constant across runs (unlike _SC_AVPHYS_PAGES),
 * so EEVDF and SafeSL-Sched receive the exact same VmBytes schedule. */
static long get_total_ram_mb(void) {
    long page_size = sysconf(_SC_PAGESIZE);
    long total_pages = sysconf(_SC_PHYS_PAGES);
    if (page_size <= 0 || total_pages <= 0) {
        return 1024;
    }
    unsigned long long total_bytes =
        (unsigned long long)page_size * (unsigned long long)total_pages;
    return (long)(total_bytes / (1024ULL * 1024ULL));
}

static long get_avail_ram_mb(void) {
    long page_size = sysconf(_SC_PAGESIZE);
    long avail_pages = sysconf(_SC_AVPHYS_PAGES);
    if (page_size <= 0 || avail_pages <= 0) {
        return 1024;
    }
    unsigned long long avail_bytes =
        (unsigned long long)page_size * (unsigned long long)avail_pages;
    return (long)(avail_bytes / (1024ULL * 1024ULL));
}

static int get_online_cpus(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? (int)n : 1;
}

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Same clock as bpf_ktime_get_ns(), so rows align with kernel traces. */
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
        if (stdout_fd >= 0 && stdout_fd != STDOUT_FILENO) {
            dup2(stdout_fd, STDOUT_FILENO);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    if (new_pgrp) {
        setpgid(pid, pid);   /* parent sets it too to avoid a race */
    }
    return pid;
}

static void wait_blocking(pid_t pid) {
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
}

/* Returns true only if the child still exists and has not exited yet.
 * If it already exited, waitpid(WNOHANG) reaps it here. */
static bool is_process_alive(pid_t pid) {
    if (pid <= 0) {
        return false;
    }
    int status = 0;
    pid_t r;
    do {
        r = waitpid(pid, &status, WNOHANG);
    } while (r < 0 && errno == EINTR);
    return r == 0;
}

static void stop_process(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    if (is_process_alive(pid)) {
        kill(pid, SIGTERM);
        wait_blocking(pid);
    }
}

/* Stop an entire process group: SIGTERM first, SIGKILL after ~2 s. */
static void stop_process_group(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    kill(-pid, SIGTERM);
    int status = 0;
    for (int i = 0; i < 20; ++i) {
        pid_t r;
        do {
            r = waitpid(pid, &status, WNOHANG);
        } while (r < 0 && errno == EINTR);
        if (r == pid || r < 0) {
            return;
        }
        struct timespec nap = {0, 100 * 1000000L};
        while (nanosleep(&nap, &nap) == -1 && errno == EINTR) {
        }
    }
    kill(-pid, SIGKILL);
    wait_blocking(pid);
}

static FILE *open_csv_file(const Config *cfg, char *resolved_path, size_t path_sz) {
    int fd = -1;

    if (cfg->out_path != NULL) {
        int written = snprintf(resolved_path, path_sz, "%s", cfg->out_path);
        if (written < 0 || (size_t)written >= path_sz) {
            fprintf(stderr, "[!] Output path is too long\n");
            return NULL;
        }
        int flags = O_WRONLY | O_CREAT | (cfg->overwrite ? O_TRUNC : O_EXCL);
        fd = open(resolved_path, flags, 0644);
        if (fd < 0) {
            if (errno == EEXIST) {
                fprintf(stderr, "[!] '%s' already exists. Pass --overwrite or pick a new -o path.\n",
                        resolved_path);
            } else {
                perror("open output CSV");
            }
            return NULL;
        }
    } else {
        time_t now = time(NULL);
        struct tm tm_now;
        localtime_r(&now, &tm_now);
        char stamp[32];
        strftime(stamp, sizeof(stamp), "%Y%m%d_%H%M%S", &tm_now);

        for (int suffix = 0; suffix < 100; ++suffix) {
            if (suffix == 0) {
                snprintf(resolved_path, path_sz, "baseline_metrics_%s.csv", stamp);
            } else {
                snprintf(resolved_path, path_sz, "baseline_metrics_%s_%d.csv", stamp, suffix);
            }
            fd = open(resolved_path, O_WRONLY | O_CREAT | O_EXCL, 0644);
            if (fd >= 0 || errno != EEXIST) {
                break;
            }
        }
        if (fd < 0) {
            perror("open default output CSV");
            return NULL;
        }
    }

    FILE *csv = fdopen(fd, "w");
    if (!csv) {
        perror("fdopen output CSV");
        close(fd);
        return NULL;
    }
    return csv;
}

static bool warmup_redis(void) {
    char *warmup_argv[] = {
        "redis-benchmark", "-h", "127.0.0.1", "-p", STR(REDIS_PORT),
        "-t", "set", "-r", STR(KEYSPACE_SIZE), "-n", STR(WARMUP_REQUESTS),
        "-c", STR(BENCH_CLIENTS),
        NULL
    };

    pid_t pid = spawn_process(warmup_argv, -1, false);
    if (pid < 0) {
        return false;
    }

    int status = 0;
    bool sent_term = false;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        if (interrupted && !sent_term) {
            kill(pid, SIGTERM);
            sent_term = true;
        }
    }
    return !interrupted && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* Split one CSV line in place; strips surrounding double quotes. */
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

static bool parse_double_field(const char *s, double *out) {
    if (!s || *s == '\0') {
        return false;
    }
    char *end = NULL;
    errno = 0;
    double val = strtod(s, &end);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out = val;
    return true;
}

/* Find the GET row in redis-benchmark --csv output and extract rps + p99. */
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
        if (strcmp(f[0], "test") == 0) {
            for (int i = 0; i < n; ++i) {
                if (strcmp(f[i], "rps") == 0) {
                    rps_col = i;
                } else if (strcmp(f[i], "p99_latency_ms") == 0) {
                    p99_col = i;
                }
            }
            continue;
        }
        if (strcmp(f[0], "GET") == 0 && rps_col < n && p99_col >= 0 && p99_col < n) {
            double rps = 0.0;
            double p99 = 0.0;
            if (!parse_double_field(f[rps_col], &rps) ||
                !parse_double_field(f[p99_col], &p99)) {
                return false;
            }
            if (rps <= 0.0 || p99 <= 0.0) {
                return false;
            }
            out->rps = rps;
            out->p99_ms = p99;
            return true;
        }
    }
    return false;
}

/* Runs one GET-only batch against the pre-seeded keyspace.
 * [t_start, t_end] wraps only the redis-benchmark child lifetime. */
static bool run_benchmark_batch(BenchResult *out, uint64_t *t_start, uint64_t *t_end) {
    char *bench_argv[] = {
        "redis-benchmark", "-h", "127.0.0.1", "-p", STR(REDIS_PORT),
        "-t", "get", "-r", STR(KEYSPACE_SIZE), "-n", STR(BENCH_REQUESTS),
        "-c", STR(BENCH_CLIENTS), "--csv",
        NULL
    };

    int pfd[2];
    if (pipe(pfd) < 0) {
        perror("pipe");
        return false;
    }
    fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pfd[1], F_SETFD, FD_CLOEXEC);

    *t_start = now_mono_ns();
    pid_t pid = spawn_process(bench_argv, pfd[1], false);
    close(pfd[1]);
    if (pid < 0) {
        *t_end = now_mono_ns();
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
        break;
    }
    buf[len] = '\0';
    close(pfd[0]);

    if (interrupted) {
        kill(pid, SIGTERM);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    *t_end = now_mono_ns();

    if (interrupted || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return false;
    }
    return parse_bench_csv(buf, out);
}

int main(int argc, char *argv[]) {
    Config cfg;
    bool showed_help = false;
    if (!parse_args(argc, argv, &cfg, &showed_help)) {
        return 1;
    }
    if (showed_help) {
        return 0;
    }

    struct sigaction sa = {0};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGINT, &sa, NULL) < 0 || sigaction(SIGTERM, &sa, NULL) < 0) {
        perror("sigaction");
        return 1;
    }

    int online_cpus = get_online_cpus();
    long total_ram_mb = get_total_ram_mb();
    long avail_ram_mb = get_avail_ram_mb();

    long vm_tier1_mb = total_ram_mb * 10 / 100;
    long vm_tier2_mb = total_ram_mb * 25 / 100;
    if (vm_tier1_mb < 64)  vm_tier1_mb = 64;
    if (vm_tier2_mb < 192) vm_tier2_mb = 192;

    LoadTier tiers[NUM_TIERS] = {
        {"idle_baseline",        0,               0, 0},
        {"contention",           online_cpus,     1, vm_tier1_mb},
        {"heavy_oversubscription", online_cpus * 2, 2, vm_tier2_mb},
    };

    char resolved_csv[CSV_PATH_MAX];
    FILE *csv = open_csv_file(&cfg, resolved_csv, sizeof(resolved_csv));
    if (!csv) {
        return 1;
    }
    fprintf(csv, "Iteration,CoreCount,CpuWorkers,VmWorkers,VmBytes,"
                 "StartMonoNs,EndMonoNs,Throughput_ReqsPerSec,P99_TailLatency_ms\n");
    fflush(csv);

    printf("==================================================\n");
    printf("   SAFESL-SCHED: EVALUATION WORKLOAD HARNESS\n");
    printf("   Cores: %d | Total RAM: %ld MB | Duration/tier: %ds\n",
           online_cpus, total_ram_mb, cfg.duration_sec);
    printf("   Output CSV: %s\n", resolved_csv);
    printf("   Tiers: [0] 0c/0vm  [1] %dc/1vm/%ldM  [2] %dc/2vm/%ldM\n",
           tiers[1].cpu_workers, tiers[1].vm_mb,
           tiers[2].cpu_workers, tiers[2].vm_mb);
    printf("==================================================\n\n");

    int exit_code = 0;
    long total_rows = 0;

    for (int tier_idx = 0; tier_idx < NUM_TIERS && !interrupted; ++tier_idx) {
        const LoadTier *tier = &tiers[tier_idx];
        bool has_stress = (tier->cpu_workers > 0 || tier->vm_workers > 0);
        unsigned long long vm_bytes =
            has_stress ? (unsigned long long)tier->vm_mb * 1024ULL * 1024ULL : 0ULL;

        printf("[+] --- Tier %d/%d: %s ---\n", tier_idx, NUM_TIERS - 1, tier->name);

        printf("[*] Launching isolated redis-server on port %d...\n", REDIS_PORT);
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
        if (!is_process_alive(redis_pid)) {
            fprintf(stderr, "[!] redis-server is not running after startup "
                            "(is port %d already in use?)\n", REDIS_PORT);
            exit_code = 1;
            break;
        }

        printf("[*] Warming up keyspace (%d SETs across %d keys)...\n",
               WARMUP_REQUESTS, KEYSPACE_SIZE);
        if (!warmup_redis()) {
            stop_process(redis_pid);
            if (!interrupted) {
                fprintf(stderr, "[!] Redis warmup SET failed\n");
                exit_code = 1;
            }
            break;
        }

        pid_t stress_pid = -1;
        if (has_stress) {
            if (tier->vm_mb > avail_ram_mb * 60 / 100) {
                fprintf(stderr, "[!] Warning: tier %d requests %ldM VM pressure "
                                "with %ldM currently available (--oom-avoid enabled)\n",
                        tier_idx, tier->vm_mb, avail_ram_mb);
            }
            char cpu_arg[16], vm_arg[16], vm_bytes_arg[32], timeout_arg[32];
            snprintf(cpu_arg, sizeof(cpu_arg), "%d", tier->cpu_workers);
            snprintf(vm_arg, sizeof(vm_arg), "%d", tier->vm_workers);
            snprintf(vm_bytes_arg, sizeof(vm_bytes_arg), "%ldM", tier->vm_mb);
            snprintf(timeout_arg, sizeof(timeout_arg), "%ds",
                     cfg.duration_sec + STRESS_SAFETY_MARGIN);

            printf("[*] Starting stress-ng: --cpu %d --vm %d --vm-bytes %s\n",
                   tier->cpu_workers, tier->vm_workers, vm_bytes_arg);

            char *stress_argv[] = {
                "stress-ng",
                "--cpu", cpu_arg,
                "--vm", vm_arg,
                "--vm-bytes", vm_bytes_arg,
                "--oom-avoid",
                "--timeout", timeout_arg,
                NULL
            };
            stress_pid = spawn_process(stress_argv, -1, true);
            sleep_ms(200);
            if (interrupted) {
                stop_process_group(stress_pid);
                stop_process(redis_pid);
                break;
            }
            if (!is_process_alive(stress_pid)) {
                fprintf(stderr, "[!] stress-ng failed to start or exited early "
                                "during tier %d\n", tier_idx);
                stop_process(redis_pid);
                exit_code = 1;
                break;
            }
        } else {
            printf("[*] Idle baseline tier (no stress-ng)\n");
        }

        printf("[*] Running GET benchmark batches for ~%ds...\n", cfg.duration_sec);
        double start_time = now_seconds();
        while (!interrupted && (now_seconds() - start_time) < cfg.duration_sec) {
            BenchResult res = {0.0, 0.0};
            uint64_t t_start = 0;
            uint64_t t_end = 0;
            bool ok = run_benchmark_batch(&res, &t_start, &t_end);

            if (has_stress && !interrupted && !is_process_alive(stress_pid)) {
                fprintf(stderr, "[!] stress-ng exited unexpectedly during tier %d\n",
                        tier_idx);
                stress_pid = -1;
                exit_code = 1;
                break;
            }

            if (ok && t_end > t_start) {
                fprintf(csv, "%d,%d,%d,%d,%llu,%" PRIu64 ",%" PRIu64 ",%.2f,%.3f\n",
                        tier_idx, online_cpus, tier->cpu_workers, tier->vm_workers,
                        vm_bytes, t_start, t_end, res.rps, res.p99_ms);
                fflush(csv);
                ++total_rows;
            } else if (!interrupted) {
                fprintf(stderr, "[!] benchmark batch failed or lacked valid GET/p99 data "
                                "(needs redis-benchmark >= 7.0); row skipped\n");
            }
            sleep_ms(50);
        }

        printf("[*] Stopping background noise and database...\n");
        if (stress_pid > 0) {
            stop_process_group(stress_pid);
        }
        stop_process(redis_pid);

        if (exit_code != 0) {
            break;
        }
        printf("[✓] Tier %d complete\n\n", tier_idx);
    }

    if (ferror(csv) != 0) {
        fprintf(stderr, "[!] Write error on %s\n", resolved_csv);
        exit_code = 1;
    }
    if (fclose(csv) != 0) {
        perror("fclose output CSV");
        exit_code = 1;
    }
    if (!interrupted && exit_code == 0 && total_rows == 0) {
        fprintf(stderr, "[!] No valid benchmark rows were recorded\n");
        exit_code = 1;
    }

    printf("[+] Finished (%ld rows) -> %s\n", total_rows, resolved_csv);
    return exit_code;
}