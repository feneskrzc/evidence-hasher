#include "eh_hash.h"
#include "eh_platform.h"

#include <ctype.h>
#include <inttypes.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

static const EVP_MD *get_evp_md(eh_alg_id id) {
    switch (id) {
        case EH_ALG_MD5:      return EVP_md5();
        case EH_ALG_SHA1:     return EVP_sha1();
        case EH_ALG_SHA256:   return EVP_sha256();
        case EH_ALG_SHA512:   return EVP_sha512();
        case EH_ALG_SHA3_256: return EVP_sha3_256();
        case EH_ALG_SHA3_512: return EVP_sha3_512();
        case EH_ALG_BLAKE2B:  return EVP_blake2b512();
        case EH_ALG_CRC32:
        default:
            return NULL;
    }
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out) {
    static const char hex_chars[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[i * 2]     = hex_chars[(in[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = hex_chars[in[i] & 0x0Fu];
    }
    out[len * 2] = '\0';
}

typedef struct {
    EVP_MD_CTX *ctx[EH_ALG_COUNT];
    uLong crc_val;
    uint32_t mask;
} eh_multi_ctx;

static bool multi_ctx_init(eh_multi_ctx *m, uint32_t alg_mask,
                           char *err_buf, size_t err_size) {
    memset(m, 0, sizeof(*m));
    m->mask = alg_mask;
    m->crc_val = crc32(0L, Z_NULL, 0);

    for (int i = 0; i < EH_ALG_COUNT; ++i) {
        eh_alg_id id = (eh_alg_id)i;
        if ((alg_mask & (1u << i)) == 0) continue;
        if (id == EH_ALG_CRC32) continue;

        const EVP_MD *md = get_evp_md(id);
        if (!md) {
            snprintf(err_buf, err_size, "Unsupported EVP algorithm: %d", i);
            goto fail;
        }
        m->ctx[i] = EVP_MD_CTX_new();
        if (!m->ctx[i]) {
            snprintf(err_buf, err_size, "EVP_MD_CTX_new failed");
            goto fail;
        }
        if (EVP_DigestInit_ex(m->ctx[i], md, NULL) != 1) {
            snprintf(err_buf, err_size, "EVP_DigestInit_ex failed for %s",
                     eh_alg_get_info(id)->name);
            goto fail;
        }
    }
    return true;

fail:
    for (int i = 0; i < EH_ALG_COUNT; ++i) {
        if (m->ctx[i]) {
            EVP_MD_CTX_free(m->ctx[i]);
            m->ctx[i] = NULL;
        }
    }
    return false;
}

static bool multi_ctx_update(eh_multi_ctx *m, const uint8_t *buf, size_t len,
                             char *err_buf, size_t err_size) {
    if (len == 0) return true;

    for (int i = 0; i < EH_ALG_COUNT; ++i) {
        if ((m->mask & (1u << i)) == 0) continue;
        if (i == EH_ALG_CRC32) {
            size_t offset = 0;
            while (offset < len) {
                size_t step = len - offset;
                if (step > 0x40000000u) step = 0x40000000u;
                m->crc_val = crc32(m->crc_val, buf + offset, (uInt)step);
                offset += step;
            }
            continue;
        }
        if (EVP_DigestUpdate(m->ctx[i], buf, len) != 1) {
            snprintf(err_buf, err_size, "EVP_DigestUpdate failed for %s",
                     eh_alg_get_info((eh_alg_id)i)->name);
            return false;
        }
    }
    return true;
}

static bool multi_ctx_final(eh_multi_ctx *m,
                            char out_digests[EH_ALG_COUNT][EH_MAX_HEX_LEN],
                            char *err_buf, size_t err_size) {
    for (int i = 0; i < EH_ALG_COUNT; ++i) {
        if ((m->mask & (1u << i)) == 0) {
            out_digests[i][0] = '\0';
            continue;
        }
        if (i == EH_ALG_CRC32) {
            uint32_t v = (uint32_t)(m->crc_val & 0xFFFFFFFFUL);
            snprintf(out_digests[i], EH_MAX_HEX_LEN, "%08" PRIx32, v);
            continue;
        }
        uint8_t digest[EVP_MAX_MD_SIZE];
        unsigned int dlen = 0;
        if (EVP_DigestFinal_ex(m->ctx[i], digest, &dlen) != 1) {
            snprintf(err_buf, err_size, "EVP_DigestFinal_ex failed for %s",
                     eh_alg_get_info((eh_alg_id)i)->name);
            return false;
        }
        if (dlen > EH_MAX_DIGEST_BYTES) {
            snprintf(err_buf, err_size, "Unexpected digest length %u", dlen);
            return false;
        }
        bytes_to_hex(digest, (size_t)dlen, out_digests[i]);
    }
    return true;
}

static void multi_ctx_free(eh_multi_ctx *m) {
    for (int i = 0; i < EH_ALG_COUNT; ++i) {
        if (m->ctx[i]) {
            EVP_MD_CTX_free(m->ctx[i]);
            m->ctx[i] = NULL;
        }
    }
}

static bool stats_match_unchanged(const eh_file_stat *before,
                                  const eh_file_stat *after,
                                  uint64_t bytes_read) {
    if (before->size != after->size) return false;
    if (bytes_read != before->size) return false;
    if (before->mtime_sec != after->mtime_sec) return false;
    if (before->mtime_nsec != after->mtime_nsec) return false;
    if (before->ctime_sec != after->ctime_sec) return false;
    if (before->ctime_nsec != after->ctime_nsec) return false;
    if (before->id.valid) {
        if (!after->id.valid || !eh_file_id_equal(&before->id, &after->id)) {
            return false;
        }
    }
    return true;
}

static void clear_digests(eh_file_result *result) {
    result->computed_mask = 0;
    for (int i = 0; i < EH_ALG_COUNT; ++i) {
        result->digests[i][0] = '\0';
    }
}

void eh_hash_file_ex(eh_file_result *result,
                     uint32_t alg_mask,
                     bool follow_symlinks,
                     uint8_t *io_buf,
                     size_t io_buf_size,
                     eh_chunk_progress_cb progress_cb,
                     void *progress_ctx) {
    if (!result || !result->path) return;

    if (result->status != EH_STATUS_OK) {
        clear_digests(result);
        return;
    }

    double t_start = eh_platform_now_sec();
    char err_buf[EH_MAX_ERROR_LEN];
    err_buf[0] = '\0';

    eh_file_t *fh = eh_file_open_readonly(result->path, follow_symlinks, err_buf, sizeof(err_buf));
    if (!fh) {
        result->status = EH_STATUS_UNREADABLE;
        snprintf(result->error_msg, sizeof(result->error_msg), "%s", err_buf);
        clear_digests(result);
        result->elapsed_sec = eh_platform_now_sec() - t_start;
        return;
    }

    eh_file_stat st_before;
    if (!eh_file_stat_handle(fh, &st_before, err_buf, sizeof(err_buf))) {
        eh_file_close(fh);
        result->status = EH_STATUS_UNREADABLE;
        snprintf(result->error_msg, sizeof(result->error_msg), "%s", err_buf);
        clear_digests(result);
        result->elapsed_sec = eh_platform_now_sec() - t_start;
        return;
    }

    if (!follow_symlinks && st_before.is_symlink) {
        eh_file_close(fh);
        result->status = EH_STATUS_SYMLINK_SKIPPED;
        snprintf(result->error_msg, sizeof(result->error_msg),
                 "Symlink swap detected at open time; skipped to preserve forensic boundary");
        clear_digests(result);
        result->elapsed_sec = eh_platform_now_sec() - t_start;
        return;
    }

    if (!st_before.is_regular) {
        eh_file_close(fh);
        result->status = EH_STATUS_NOT_REGULAR_FILE;
        snprintf(result->error_msg, sizeof(result->error_msg), "Target is not a regular file");
        clear_digests(result);
        result->elapsed_sec = eh_platform_now_sec() - t_start;
        return;
    }

    result->size = st_before.size;
    result->bytes_read = 0;

    uint8_t *owned_buf = NULL;
    uint8_t *buf = io_buf;
    size_t buf_sz = io_buf_size;
    if (!buf || buf_sz == 0) {
        buf_sz = EH_STREAM_BUF_SIZE;
        owned_buf = (uint8_t *)malloc(buf_sz);
        if (!owned_buf) {
            eh_file_close(fh);
            result->status = EH_STATUS_CRYPTO_ERROR;
            snprintf(result->error_msg, sizeof(result->error_msg), "Out of memory allocating stream buffer");
            clear_digests(result);
            result->elapsed_sec = eh_platform_now_sec() - t_start;
            return;
        }
        buf = owned_buf;
    }

    eh_multi_ctx mctx;
    if (!multi_ctx_init(&mctx, alg_mask, err_buf, sizeof(err_buf))) {
        free(owned_buf);
        eh_file_close(fh);
        result->status = EH_STATUS_CRYPTO_ERROR;
        snprintf(result->error_msg, sizeof(result->error_msg), "%s", err_buf);
        clear_digests(result);
        result->elapsed_sec = eh_platform_now_sec() - t_start;
        return;
    }

    uint64_t total_read = 0;
    for (;;) {
        int64_t n = eh_file_read(fh, buf, buf_sz, err_buf, sizeof(err_buf));
        if (n < 0) {
            multi_ctx_free(&mctx);
            free(owned_buf);
            eh_file_close(fh);
            result->status = EH_STATUS_UNREADABLE;
            snprintf(result->error_msg, sizeof(result->error_msg), "%s", err_buf);
            clear_digests(result);
            result->elapsed_sec = eh_platform_now_sec() - t_start;
            return;
        }
        if (n == 0) {
            break;
        }

        uint64_t next_total = 0;
        if (eh_add_overflow_u64(total_read, (uint64_t)n, &next_total)) {
            multi_ctx_free(&mctx);
            free(owned_buf);
            eh_file_close(fh);
            result->status = EH_STATUS_MODIFIED_DURING_READ;
            snprintf(result->error_msg, sizeof(result->error_msg), "Byte counter overflow while reading file");
            clear_digests(result);
            result->elapsed_sec = eh_platform_now_sec() - t_start;
            return;
        }
        total_read = next_total;

        if (!multi_ctx_update(&mctx, buf, (size_t)n, err_buf, sizeof(err_buf))) {
            multi_ctx_free(&mctx);
            free(owned_buf);
            eh_file_close(fh);
            result->status = EH_STATUS_CRYPTO_ERROR;
            snprintf(result->error_msg, sizeof(result->error_msg), "%s", err_buf);
            clear_digests(result);
            result->elapsed_sec = eh_platform_now_sec() - t_start;
            return;
        }

        if (progress_cb) {
            progress_cb((uint64_t)n, progress_ctx);
        }
    }

    result->bytes_read = total_read;

    /* Post-read metadata check on open handle (in-place modification detection) */
    eh_file_stat st_after;
    bool stat_ok = eh_file_stat_handle(fh, &st_after, err_buf, sizeof(err_buf));

    /* Path-level check while handle is still open (atomic rename/replacement detection) */
    eh_file_stat st_path;
    bool path_ok = eh_path_stat(result->path, follow_symlinks, &st_path, NULL, 0);

    eh_file_close(fh);
    free(owned_buf);

    if (!stat_ok) {
        multi_ctx_free(&mctx);
        result->status = EH_STATUS_MODIFIED_DURING_READ;
        snprintf(result->error_msg, sizeof(result->error_msg),
                 "Post-read metadata verification failed: %s", err_buf);
        clear_digests(result);
        result->elapsed_sec = eh_platform_now_sec() - t_start;
        return;
    }

    if (!stats_match_unchanged(&st_before, &st_after, total_read) ||
        !path_ok ||
        !stats_match_unchanged(&st_before, &st_path, total_read)) {
        multi_ctx_free(&mctx);
        result->status = EH_STATUS_MODIFIED_DURING_READ;
        snprintf(result->error_msg, sizeof(result->error_msg),
                 "File changed during hashing; result discarded as unreliable");
        clear_digests(result);
        result->elapsed_sec = eh_platform_now_sec() - t_start;
        return;
    }

    if (!multi_ctx_final(&mctx, result->digests, err_buf, sizeof(err_buf))) {
        multi_ctx_free(&mctx);
        result->status = EH_STATUS_CRYPTO_ERROR;
        snprintf(result->error_msg, sizeof(result->error_msg), "%s", err_buf);
        clear_digests(result);
        result->elapsed_sec = eh_platform_now_sec() - t_start;
        return;
    }

    multi_ctx_free(&mctx);
    result->computed_mask = alg_mask;
    result->status = EH_STATUS_OK;
    result->error_msg[0] = '\0';
    result->elapsed_sec = eh_platform_now_sec() - t_start;
}

void eh_hash_file(eh_file_result *result,
                  uint32_t alg_mask,
                  eh_chunk_progress_cb progress_cb,
                  void *progress_ctx) {
    eh_hash_file_ex(result, alg_mask, true, NULL, 0, progress_cb, progress_ctx);
}

bool eh_hash_buffer(const uint8_t *data, size_t len, uint32_t alg_mask,
                    char out_digests[EH_ALG_COUNT][EH_MAX_HEX_LEN],
                    char *err_buf, size_t err_size) {
    char local_err[EH_MAX_ERROR_LEN];
    local_err[0] = '\0';
    char *eb = err_buf ? err_buf : local_err;
    size_t es = err_buf ? err_size : sizeof(local_err);

    if (len > 0 && data == NULL) {
        snprintf(eb, es, "NULL buffer provided with non-zero length");
        return false;
    }

    eh_multi_ctx mctx;
    if (!multi_ctx_init(&mctx, alg_mask, eb, es)) {
        return false;
    }
    if (len > 0) {
        if (!multi_ctx_update(&mctx, data, len, eb, es)) {
            multi_ctx_free(&mctx);
            return false;
        }
    }
    bool ok = multi_ctx_final(&mctx, out_digests, eb, es);
    multi_ctx_free(&mctx);
    return ok;
}

/* Branchless, locale-independent ASCII lowercase for constant-time hex comparison */
static unsigned char ascii_tolower_ct(unsigned char c) {
    unsigned char is_upper = (unsigned char)((c >= 'A') & (c <= 'Z'));
    return (unsigned char)(c | (is_upper << 5));
}

bool eh_hex_equals_ct(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb) return false;

    unsigned char diff = 0;
    for (size_t i = 0; i < la; ++i) {
        unsigned char ca = ascii_tolower_ct((unsigned char)a[i]);
        unsigned char cb = ascii_tolower_ct((unsigned char)b[i]);
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

bool eh_hex_is_valid(const char *s, size_t expected_len) {
    if (!s) return false;
    size_t len = strlen(s);
    if (expected_len > 0 && len != expected_len) return false;
    if (len == 0) return false;
    for (size_t i = 0; i < len; ++i) {
        if (!isxdigit((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

void eh_crypto_thread_cleanup(void) {
    OPENSSL_thread_stop();
}

void eh_crypto_versions(char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) return;
    snprintf(buf, buf_size, "%s | zlib %s",
             OpenSSL_version(OPENSSL_VERSION), zlibVersion());
}
