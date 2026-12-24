#ifndef EH_POOL_H
#define EH_POOL_H

#include "eh_types.h"
#include "eh_walk.h"

typedef struct {
    uint64_t total_files;
    uint64_t hashed_files;
    uint64_t error_files;
    uint64_t total_bytes;
    double elapsed_sec;
    double throughput_mb_s;
} eh_run_stats;

/*
 * Hash all pending files in `list` using `num_threads` worker threads.
 * Displays live progress (files, bytes, elapsed time, throughput) on stderr
 * unless `show_progress` is false.
 */
bool eh_pool_hash_all(eh_file_list *list,
                      uint32_t alg_mask,
                      uint32_t num_threads,
                      bool follow_symlinks,
                      bool show_progress,
                      eh_run_stats *out_stats);

#endif /* EH_POOL_H */
