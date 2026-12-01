#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t running = 1;

static void handle_signal(int sig) {
    (void)sig;
    running = 0;
}

static void *worker_loop(void *arg) {
    (void)arg;
    uint64_t acc = 0x9e3779b97f4a7c15ULL;
    struct timespec pause_time = {0, 2000000L};

    while (running) {
        for (int i = 0; i < 50000; ++i) {
            acc ^= acc << 13;
            acc ^= acc >> 7;
            acc ^= acc << 17;
            acc = acc * 2654435761ULL + (uint64_t)i;
        }
        nanosleep(&pause_time, NULL);
    }

    return (void *)(uintptr_t)acc;
}

static long default_thread_count(void) {
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    if (cores <= 1) {
        return 1;
    }
    return cores - 1;
}

int main(int argc, char **argv) {
    struct sigaction sa;
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    long num_threads = default_thread_count();
    if (argc > 1) {
        long requested = strtol(argv[1], NULL, 10);
        if (requested > 0) {
            long cores = sysconf(_SC_NPROCESSORS_ONLN);
            if (cores > 1 && requested >= cores) {
                num_threads = cores - 1;
            } else {
                num_threads = requested;
            }
        }
    }

    pthread_t *threads = malloc((size_t)num_threads * sizeof(pthread_t));
    if (!threads) {
        return 1;
    }

    for (long i = 0; i < num_threads; ++i) {
        if (pthread_create(&threads[i], NULL, worker_loop, NULL) != 0) {
            running = 0;
            for (long j = 0; j < i; ++j) {
                pthread_join(threads[j], NULL);
            }
            free(threads);
            return 1;
        }
    }

    for (long i = 0; i < num_threads; ++i) {
        pthread_join(threads[i], NULL);
    }

    free(threads);
    return 0;
}
