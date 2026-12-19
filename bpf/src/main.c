
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>

#include <bpf/libbpf.h>

#include "extractor.skel.h"
#include "shared.h"

static volatile sig_atomic_t exiting = 0;
static FILE *csv_file = NULL;

static void handle_signal(int signal)
{
    exiting = 1;
}

static const char *get_preempt_name(unsigned char state)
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

static int handle_event(
    void *ctx,
    void *data,
    size_t data_size
)
{
    const struct sched_sample *event = data;

    if (data_size < sizeof(*event))
        return 0;

    int queue_depth =
        event->queue_depth == QUEUE_DEPTH_UNKNOWN
        ? -1
        : (int)event->queue_depth;

    /*
     * Write one CSV row for every received event.
     */
    fprintf(
        csv_file,
        "%u,%u,%d,%u,%llu,%llu,%llu,%s,%u\n",

        event->pid,
        event->core_id,
        queue_depth,
        event->priority,

        (unsigned long long)event->arrival_timestamp_ns,
        (unsigned long long)event->wait_time_ns,
        (unsigned long long)event->burst_time_ns,

        get_preempt_name(event->preempt_state),
        event->flags
    );

    /*
     * Flush so recent samples are saved even if
     * the program is interrupted.
     */
    fflush(csv_file);

    return 0;
}

int main(void)
{
    struct extractor_bpf *skel;
    struct ring_buffer *rb = NULL;

    int err = 0;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    /*
     * Open CSV file.
     * "w" creates a new file or overwrites an existing one.
     */
    csv_file = fopen("scheduler_data.csv", "w");

    if (!csv_file) {
        perror("Failed to create CSV file");
        return 1;
    }

    /*
     * Write CSV header.
     */
    fprintf(
        csv_file,
        "pid,core_id,queue_depth,priority,"
        "arrival_timestamp_ns,wait_time_ns,"
        "burst_time_ns,preempt_state,flags\n"
    );

    fflush(csv_file);

    /* Open BPF skeleton. */
    skel = extractor_bpf__open();

    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        err = 1;
        goto cleanup_file;
    }

    /* Load BPF program. */
    err = extractor_bpf__load(skel);

    if (err) {
        fprintf(stderr, "Failed to load BPF program: %d\n", err);
        goto cleanup_skel;
    }

    /* Attach scheduler hooks. */
    err = extractor_bpf__attach(skel);

    if (err) {
        fprintf(stderr, "Failed to attach BPF programs: %d\n", err);
        goto cleanup_skel;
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
        err = 1;
        goto cleanup_skel;
    }

    printf("Tracing scheduler events...\n");
    printf("Writing samples to scheduler_data.csv\n");
    printf("Press Ctrl+C to stop.\n");

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);

        if (err == -EINTR) {
            err = 0;
            break;
        }

        if (err < 0) {
            fprintf(stderr, "Ring buffer error: %d\n", err);
            break;
        }
    }

    printf("\nStopping collector...\n");

    ring_buffer__free(rb);
    extractor_bpf__destroy(skel);
    fclose(csv_file);

    printf("CSV saved: scheduler_data.csv\n");

    return err < 0 ? 1 : 0;

cleanup_skel:
    extractor_bpf__destroy(skel);

cleanup_file:
    fclose(csv_file);

    return 1;
}
