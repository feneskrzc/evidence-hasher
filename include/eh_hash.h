#ifndef EH_HASH_H
#define EH_HASH_H

#include "eh_types.h"
#include "eh_platform.h"

/* Progress callback invoked after each read chunk */
typedef void (*eh_chunk_progress_cb)(uint64_t bytes_delta, void *user_ctx);

#define EH_STREAM_BUF_SIZE (1024u * 1024u)

/*
 * Hash a single file in read-only streaming mode, computing all algorithms in
 * `alg_mask` in a single read pass. Performs pre-read and post-read metadata
 * checks (TOCTOU protection) to detect files modified during hashing.
 * Optional caller-owned `io_buf` of size `io_buf_size` avoids per-file malloc.
 */
void eh_hash_file_ex(eh_file_result *result,
                     uint32_t alg_mask,
                     bool follow_symlinks,
                     uint8_t *io_buf,
                     size_t io_buf_size,
                     eh_chunk_progress_cb progress_cb,
                     void *progress_ctx);

void eh_hash_file(eh_file_result *result,
                  uint32_t alg_mask,
                  eh_chunk_progress_cb progress_cb,
                  void *progress_ctx);

/* Release OpenSSL per-thread state before a worker thread exits */
void eh_crypto_thread_cleanup(void);

/*
 * Hash an in-memory buffer for all algorithms in `alg_mask`.
 * Used for unit testing standard hash test vectors and block boundaries.
 */
bool eh_hash_buffer(const uint8_t *data, size_t len, uint32_t alg_mask,
                    char out_digests[EH_ALG_COUNT][EH_MAX_HEX_LEN],
                    char *err_buf, size_t err_size);

/* Constant-time case-insensitive hex digest comparison */
bool eh_hex_equals_ct(const char *a, const char *b);
bool eh_hex_is_valid(const char *s, size_t expected_len);

/* Format OpenSSL and zlib runtime version strings */
void eh_crypto_versions(char *buf, size_t buf_size);

#endif /* EH_HASH_H */
