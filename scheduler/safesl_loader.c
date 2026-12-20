#include <bpf/libbpf.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "safesl_sched.skel.h"

struct safesl_stats {
    uint64_t enq_critical;
    uint64_t enq_normal;
    uint64_t enq_batch;
    uint64_t enq_cold_start;
    uint64_t enq_direct_idle;
    uint64_t starve_rescues;
    uint64_t preempt_kicks;
};

static volatile sig_atomic_t stop = 0;
static void on_sig(int sig) { (void)sig; stop = 1; }

int main(void)
{
    struct safesl_sched_bpf *skel;
    struct bpf_link *link;
    int nr_cpus = libbpf_num_possible_cpus();
    struct safesl_stats *vals;
    int err = 0;

    if (nr_cpus <= 0) {
        fprintf(stderr, "Failed to query CPU count\n");
        return 1;
    }

    vals = calloc((size_t)nr_cpus, sizeof(*vals));
    if (!vals)
        return 1;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    skel = safesl_sched_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "open_and_load failed (check dmesg / verifier log)\n");
        free(vals);
        return 1;
    }

    link = bpf_map__attach_struct_ops(skel->maps.safesl_ops);
    if (!link) {
        fprintf(stderr, "attach_struct_ops failed (is kernel >= 6.12 with CONFIG_SCHED_CLASS_EXT=y?)\n");
        err = 1;
        goto cleanup;
    }

    printf("SafeSL-Sched attached. Ctrl+C to detach and return to EEVDF.\n");
    while (!stop) {
        uint32_t key = 0;
        struct safesl_stats tot = {0};
        sleep(1);

        if (bpf_map__lookup_elem(skel->maps.stats_map, &key, sizeof(key),
                                 vals, (size_t)nr_cpus * sizeof(*vals), 0) == 0) {
            for (int i = 0; i < nr_cpus; i++) {
                tot.enq_critical    += vals[i].enq_critical;
                tot.enq_normal      += vals[i].enq_normal;
                tot.enq_batch       += vals[i].enq_batch;
                tot.enq_cold_start  += vals[i].enq_cold_start;
                tot.enq_direct_idle += vals[i].enq_direct_idle;
                tot.starve_rescues  += vals[i].starve_rescues;
                tot.preempt_kicks   += vals[i].preempt_kicks;
            }
            printf("crit=%llu norm=%llu batch=%llu | idle=%llu cold=%llu rescue=%llu kick=%llu\n",
                   (unsigned long long)tot.enq_critical,
                   (unsigned long long)tot.enq_normal,
                   (unsigned long long)tot.enq_batch,
                   (unsigned long long)tot.enq_direct_idle,
                   (unsigned long long)tot.enq_cold_start,
                   (unsigned long long)tot.starve_rescues,
                   (unsigned long long)tot.preempt_kicks);
        }
    }

    bpf_link__destroy(link);
    printf("Detached (exit_kind=%d).\n", skel->bss->exit_kind);

cleanup:
    safesl_sched_bpf__destroy(skel);
    free(vals);
    return err;
}