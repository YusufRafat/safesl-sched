#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ITERATIONS 2
#define TEST_DURATION 10

static volatile sig_atomic_t interrupted = 0;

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

static int get_safe_max_cpu_workers(void) {
    long online_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    int max_workers = (online_cpus > 1) ? (int)(online_cpus - 1) : 1;
    if (max_workers > 4) {
        max_workers = 4;
    }
    return max_workers;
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

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR && !interrupted) {
    }
}

static pid_t spawn_quiet(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    return pid;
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

int main(void) {
    struct sigaction sa;
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    srand((unsigned int)time(NULL) ^ (unsigned int)getpid());

    long avail_mb = get_avail_ram_mb();
    long m10 = avail_mb * 10 / 100;
    long m18 = avail_mb * 18 / 100;
    long m25 = avail_mb * 25 / 100;
    if (m10 < 64) m10 = 64;
    if (m18 < 128) m18 = 128;
    if (m25 < 192) m25 = 192;

    char vm_tier_1[32], vm_tier_2[32], vm_tier_3[32];
    snprintf(vm_tier_1, sizeof(vm_tier_1), "%ldM", m10);
    snprintf(vm_tier_2, sizeof(vm_tier_2), "%ldM", m18);
    snprintf(vm_tier_3, sizeof(vm_tier_3), "%ldM", m25);
    const char *vm_options[3] = {vm_tier_1, vm_tier_2, vm_tier_3};

    int max_cpu = get_safe_max_cpu_workers();
    int min_cpu = (max_cpu >= 2) ? 2 : 1;

    printf("==================================================\n");
    printf("   SAFESL-SCHED: SYSTEMS WORKLOAD GENERATOR\n");
    printf("   Auto-scaled VM Memory Tiers: [%s, %s, %s]\n",
           vm_options[0], vm_options[1], vm_options[2]);
    printf("==================================================\n\n");

    for (int i = 1; i <= ITERATIONS && !interrupted; ++i) {
        printf("[+] --- Starting Test Iteration %d/%d ---\n", i, ITERATIONS);

        printf("[*] Launching VIP application (redis-server)...\n");
        char *redis_argv[] = {
            "redis-server", "--port", "6379", "--save", "", "--appendonly", "no",
            NULL
        };
        pid_t redis_pid = spawn_quiet(redis_argv);
        sleep_ms(1000);
        if (interrupted) {
            stop_process(redis_pid);
            break;
        }

        int cpu_workers = rand_range(min_cpu, max_cpu);
        int vm_workers = rand_range(1, 2);
        const char *vm_bytes = vm_options[rand_range(0, 2)];

        char cpu_arg[16], vm_arg[16], vm_bytes_arg[32], timeout_arg[32];
        snprintf(cpu_arg, sizeof(cpu_arg), "%d", cpu_workers);
        snprintf(vm_arg, sizeof(vm_arg), "%d", vm_workers);
        snprintf(vm_bytes_arg, sizeof(vm_bytes_arg), "%s", vm_bytes);
        snprintf(timeout_arg, sizeof(timeout_arg), "%ds", TEST_DURATION);

        printf("[*] Injecting background pressure: --cpu %d --vm %d --vm-bytes %s\n",
               cpu_workers, vm_workers, vm_bytes);

        char *stress_argv[] = {
            "stress-ng",
            "--cpu", cpu_arg,
            "--vm", vm_arg,
            "--vm-bytes", vm_bytes_arg,
            "--oom-avoid",
            "--timeout", timeout_arg,
            NULL
        };
        pid_t stress_pid = spawn_quiet(stress_argv);

        printf("[*] Hammering Redis with redis-benchmark for ~%ds...\n", TEST_DURATION);
        double start_time = now_seconds();
        while (!interrupted && (now_seconds() - start_time) < TEST_DURATION) {
            char *bench_argv[] = {
                "redis-benchmark", "-h", "127.0.0.1", "-p", "6379",
                "-t", "get", "-n", "100000", "-c", "50", "--precision", "3",
                NULL
            };
            pid_t bench_pid = spawn_quiet(bench_argv);
            if (bench_pid > 0) {
                int status = 0;
                waitpid(bench_pid, &status, 0);
            }
            sleep_ms(50);
        }

        printf("[*] Stopping background noise and database...\n");
        stop_process(stress_pid);
        stop_process(redis_pid);

        printf("[✓] Iteration %d Complete\n\n", i);
    }

    printf("[+] All tests finished!\n");
    return 0;
}
