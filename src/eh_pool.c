#include "eh_pool.h"
#include "eh_hash.h"
#include "eh_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    eh_file_list *list;
    uint32_t alg_mask;
    bool follow_symlinks;
    eh_atomic_i64 next_index;
    eh_atomic_i64 files_done;
    eh_atomic_i64 bytes_done;
    eh_atomic_i64 finished;
    double start_time;
    uint64_t total_bytes;
    bool is_tty;
} pool_context;

static void chunk_progress_cb(uint64_t bytes_delta, void *user_ctx) {
    pool_context *ctx = (pool_context *)user_ctx;
    eh_atomic_add(&ctx->bytes_done, (int64_t)bytes_delta);
}

static void worker_run(pool_context *ctx) {
    size_t count = ctx->list->count;

    /* Allocate one streaming buffer per worker thread to avoid per-file malloc/mmap thrashing */
    uint8_t *io_buf = (uint8_t *)malloc(EH_STREAM_BUF_SIZE);
    size_t io_buf_size = io_buf ? EH_STREAM_BUF_SIZE : 0u;

    for (;;) {
        int64_t idx = eh_atomic_add(&ctx->next_index, 1) - 1;
        if (idx < 0 || (size_t)idx >= count) {
            break;
        }
        eh_file_result *item = &ctx->list->items[(size_t)idx];
        if (item->status == EH_STATUS_OK) {
            eh_hash_file_ex(item, ctx->alg_mask, ctx->follow_symlinks,
                            io_buf, io_buf_size, chunk_progress_cb, ctx);
        }
        eh_atomic_add(&ctx->files_done, 1);
    }

    free(io_buf);
}

static void worker_thread_entry(void *arg) {
    worker_run((pool_context *)arg);
    /* Only call OPENSSL_thread_stop() on spawned worker threads, never on the main thread */
    eh_crypto_thread_cleanup();
}

static void print_progress_line(const pool_context *ctx, bool final_line) {
    int64_t done_files = eh_atomic_load(&ctx->files_done);
    int64_t done_bytes = eh_atomic_load(&ctx->bytes_done);
    double elapsed = eh_platform_now_sec() - ctx->start_time;
    if (elapsed < 0.000001) elapsed = 0.000001;

    double mb_done = (double)done_bytes / (1024.0 * 1024.0);
    double mb_total = (double)ctx->total_bytes / (1024.0 * 1024.0);
    double throughput = mb_done / elapsed;

    if (ctx->is_tty) {
        fprintf(stderr,
                "\rProgress: %lld/%zu files | %.2f / %.2f MiB | Elapsed: %.2fs | %.2f MiB/s%s",
                (long long)done_files, ctx->list->count,
                mb_done, mb_total, elapsed, throughput,
                final_line ? "\n" : "   ");
    } else if (final_line) {
        fprintf(stderr,
                "Completed: %lld/%zu files | %.2f MiB | Elapsed: %.3fs | Throughput: %.2f MiB/s\n",
                (long long)done_files, ctx->list->count,
                mb_done, elapsed, throughput);
    }
    fflush(stderr);
}

static void progress_monitor_main(void *arg) {
    pool_context *ctx = (pool_context *)arg;
    uint32_t ticks = 0;
    while (eh_atomic_load(&ctx->finished) == 0) {
        eh_platform_sleep_ms(10);
        if (eh_atomic_load(&ctx->finished) != 0) break;
        ticks++;
        if (ticks >= 10 && ctx->is_tty) {
            ticks = 0;
            print_progress_line(ctx, false);
        }
    }
}

bool eh_pool_hash_all(eh_file_list *list,
                      uint32_t alg_mask,
                      uint32_t num_threads,
                      bool follow_symlinks,
                      bool show_progress,
                      eh_run_stats *out_stats) {
    if (!list) return false;
    if (num_threads == 0) num_threads = 1;
    if (num_threads > EH_MAX_THREADS) num_threads = EH_MAX_THREADS;
    if (list->count > 0 && (uint64_t)num_threads > (uint64_t)list->count) {
        num_threads = (uint32_t)list->count;
    }

    pool_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.list = list;
    ctx.alg_mask = alg_mask;
    ctx.follow_symlinks = follow_symlinks;
    ctx.total_bytes = list->total_bytes;
    ctx.start_time = eh_platform_now_sec();
    ctx.is_tty = eh_platform_stderr_is_tty();
    eh_atomic_store(&ctx.next_index, 0);
    eh_atomic_store(&ctx.files_done, 0);
    eh_atomic_store(&ctx.bytes_done, 0);
    eh_atomic_store(&ctx.finished, 0);

    eh_thread_t *progress_thread = NULL;
    if (show_progress && ctx.is_tty && list->count > 0) {
        progress_thread = eh_thread_create(progress_monitor_main, &ctx);
    }

    if (num_threads <= 1 || list->count <= 1) {
        worker_run(&ctx);
    } else {
        eh_thread_t **workers = (eh_thread_t **)calloc(num_threads, sizeof(eh_thread_t *));
        if (!workers) {
            eh_atomic_store(&ctx.finished, 1);
            if (progress_thread) eh_thread_join(progress_thread);
            return false;
        }
        uint32_t launched = 0;
        for (uint32_t i = 0; i < num_threads; ++i) {
            workers[i] = eh_thread_create(worker_thread_entry, &ctx);
            if (!workers[i]) {
                break;
            }
            launched++;
        }
        if (launched == 0) {
            worker_run(&ctx);
        } else {
            for (uint32_t i = 0; i < launched; ++i) {
                eh_thread_join(workers[i]);
            }
        }
        free(workers);
    }

    eh_atomic_store(&ctx.finished, 1);
    if (progress_thread) {
        eh_thread_join(progress_thread);
    }
    if (show_progress && list->count > 0) {
        print_progress_line(&ctx, true);
    }

    double elapsed = eh_platform_now_sec() - ctx.start_time;
    if (elapsed < 0.0) elapsed = 0.0;

    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
        out_stats->total_files = (uint64_t)list->count;
        out_stats->elapsed_sec = elapsed;
        for (size_t i = 0; i < list->count; ++i) {
            if (list->items[i].status == EH_STATUS_OK) {
                out_stats->hashed_files++;
                uint64_t sum = 0;
                if (!eh_add_overflow_u64(out_stats->total_bytes, list->items[i].bytes_read, &sum)) {
                    out_stats->total_bytes = sum;
                }
            } else {
                out_stats->error_files++;
            }
        }
        if (elapsed > 0.000001) {
            out_stats->throughput_mb_s =
                ((double)out_stats->total_bytes / (1024.0 * 1024.0)) / elapsed;
        }
    }
    return true;
}
