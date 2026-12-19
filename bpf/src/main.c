
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <errno.h>

#include <bpf/libbpf.h>

#include "extractor.skel.h"
#include "shared.h"

static volatile sig_atomic_t exiting = 0;
static FILE *csv_file = NULL;
static unsigned long written_rows = 0;


/* ---------------------------------------------------------
 * Signal handling
 * --------------------------------------------------------- */

static void handle_signal(int signal)
{
    (void)signal;
    exiting = 1;
}


/* ---------------------------------------------------------
 * Preemption-state names
 * --------------------------------------------------------- */

static const char *get_preempt_name(unsigned int state)
{
    switch (state) {

        case PREEMPT_STATE_BLOCKED:
            return "BLOCKED";

        case PREEMPT_STATE_PREEMPTED:
            return "PREEMPTED";

        case PREEMPT_STATE_NONPREEMPTED_RUNNABLE:
            return "RUNNABLE_NONPREEMPT";

        default:
            return "UNKNOWN";
    }
}


/* ---------------------------------------------------------
 * Ring-buffer callback
 * --------------------------------------------------------- */

static int handle_event(
    void *ctx,
    void *data,
    size_t data_size
)
{
    (void)ctx;

    if (!csv_file || data_size < sizeof(struct sched_sample))
        return 0;

    const struct sched_sample *event = data;

    int queue_depth =
        event->queue_depth == QUEUE_DEPTH_UNKNOWN
        ? -1
        : (int)event->queue_depth;


    fprintf(
        csv_file,
        "%u,%d,%d,%d,%llu,%llu,%llu,%llu,%s,%u,%u\n",

        event->pid,
        event->core_id,
        queue_depth,
        event->priority,

        (unsigned long long)event->event_timestamp_ns,
        (unsigned long long)event->arrival_timestamp_ns,
        (unsigned long long)event->wait_time_ns,
        (unsigned long long)event->burst_time_ns,

        get_preempt_name(event->preempt_state),

        event->flags,
        event->prev_state_raw
    );


    /* Flush periodically instead of on every scheduler event. */
    written_rows++;

    if (written_rows % 2048 == 0)
        fflush(csv_file);

    return 0;
}


/* ---------------------------------------------------------
 * Read and report lost ring-buffer events
 * --------------------------------------------------------- */

static void report_lost_events(struct extractor_bpf *skel)
{
    int possible_cpus = libbpf_num_possible_cpus();

    if (possible_cpus < 0) {
        fprintf(
            stderr,
            "Could not determine the number of possible CPUs\n"
        );
        return;
    }

    int map_fd = bpf_map__fd(skel->maps.lost_events);

    if (map_fd < 0) {
        fprintf(stderr, "Could not access lost_events map\n");
        return;
    }

    unsigned int key = 0;

    /*
     * Per-CPU map values are stored in 8-byte aligned slots.
     * Each slot contains one unsigned long long counter.
     */
    size_t stride = sizeof(unsigned long long);

    unsigned long long *values =
        calloc((size_t)possible_cpus, stride);

    if (!values) {
        perror("calloc");
        return;
    }

    if (bpf_map_lookup_elem(map_fd, &key, values) != 0) {
        perror("Reading lost_events map");
        free(values);
        return;
    }

    unsigned long long total_lost = 0;

    for (int cpu = 0; cpu < possible_cpus; cpu++) {
        total_lost += values[cpu];
    }

    printf(
        "Ring-buffer reservation failures: %llu\n",
        total_lost
    );

    free(values);
}


/* ---------------------------------------------------------
 * Main
 * --------------------------------------------------------- */

int main(int argc, char **argv)
{
    struct extractor_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;

    int err = 0;
    int exit_status = 0;

    const char *csv_path =
        (argc > 1) ? argv[1] : "scheduler_data.csv";


    /* Register termination signals using sigaction. */
    struct sigaction sa = {};

    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGINT, &sa, NULL) != 0 ||
        sigaction(SIGTERM, &sa, NULL) != 0) {

        perror("sigaction");
        return 1;
    }


    /* Open output CSV. */
    csv_file = fopen(csv_path, "w");

    if (!csv_file) {
        perror("Failed to create CSV file");
        return 1;
    }


    /* Write CSV header. */
    fprintf(
        csv_file,
        "pid,core_id,queue_depth,priority,"
        "event_timestamp_ns,arrival_timestamp_ns,"
        "wait_time_ns,burst_time_ns,preempt_state,"
        "flags,prev_state_raw\n"
    );

    fflush(csv_file);


    /* Open BPF skeleton. */
    skel = extractor_bpf__open();

    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        exit_status = 1;
        goto cleanup;
    }


    /* Load BPF program. */
    err = extractor_bpf__load(skel);

    if (err) {
        fprintf(
            stderr,
            "Failed to load BPF program: %d\n",
            err
        );

        exit_status = 1;
        goto cleanup;
    }


    /* Attach scheduler hooks. */
    err = extractor_bpf__attach(skel);

    if (err) {
        fprintf(
            stderr,
            "Failed to attach BPF programs: %d\n",
            err
        );

        exit_status = 1;
        goto cleanup;
    }


    /* Create ring-buffer reader. */
    rb = ring_buffer__new(
        bpf_map__fd(skel->maps.events),
        handle_event,
        NULL,
        NULL
    );

    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        exit_status = 1;
        goto cleanup;
    }


    printf("Tracing scheduler events...\n");
    printf("Writing samples to: %s\n", csv_path);
    printf("Press Ctrl+C to stop.\n");


    /* Poll ring buffer until termination. */
    while (!exiting) {

        err = ring_buffer__poll(rb, 100);

        if (err == -EINTR) {

            if (exiting) {
                err = 0;
                break;
            }

            continue;
        }

        if (err < 0) {
            fprintf(
                stderr,
                "Ring buffer polling error: %d\n",
                err
            );

            exit_status = 1;
            break;
        }
    }


    printf("\nStopping collector...\n");


    /* Stop consuming events before reading the final counter. */
    ring_buffer__free(rb);
    rb = NULL;


    /* Report how many events could not be reserved. */
    report_lost_events(skel);


    printf("Total CSV rows written: %lu\n", written_rows);


cleanup:

    if (rb)
        ring_buffer__free(rb);

    if (skel)
        extractor_bpf__destroy(skel);

    if (csv_file) {
        fflush(csv_file);
        fclose(csv_file);
        csv_file = NULL;
    }

    printf("CSV saved: %s\n", csv_path);

    return exit_status;
}
