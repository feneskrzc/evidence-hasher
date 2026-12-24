#ifndef EH_TYPES_H
#define EH_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define EH_APP_NAME    "Evidence Hasher"
#define EH_APP_VERSION "1.0.0"
#define EH_SCHEMA_VER  "1.0"

/* Supported hash algorithm indices */
typedef enum {
    EH_ALG_MD5 = 0,
    EH_ALG_SHA1,
    EH_ALG_SHA256,
    EH_ALG_SHA512,
    EH_ALG_SHA3_256,
    EH_ALG_SHA3_512,
    EH_ALG_BLAKE2B,
    EH_ALG_CRC32,
    EH_ALG_COUNT
} eh_alg_id;

/* Bitmask for selected algorithms */
#define EH_MASK_MD5       (1u << EH_ALG_MD5)
#define EH_MASK_SHA1      (1u << EH_ALG_SHA1)
#define EH_MASK_SHA256    (1u << EH_ALG_SHA256)
#define EH_MASK_SHA512    (1u << EH_ALG_SHA512)
#define EH_MASK_SHA3_256  (1u << EH_ALG_SHA3_256)
#define EH_MASK_SHA3_512  (1u << EH_ALG_SHA3_512)
#define EH_MASK_BLAKE2B   (1u << EH_ALG_BLAKE2B)
#define EH_MASK_CRC32     (1u << EH_ALG_CRC32)
#define EH_MASK_ALL       ((1u << EH_ALG_COUNT) - 1u)

#define EH_MAX_DIGEST_BYTES 64
#define EH_MAX_HEX_LEN      (EH_MAX_DIGEST_BYTES * 2 + 1)
#define EH_MAX_ERROR_LEN    256
#define EH_MAX_THREADS      256

/* Per-file hashing outcome */
typedef enum {
    EH_STATUS_OK = 0,
    EH_STATUS_UNREADABLE,
    EH_STATUS_MODIFIED_DURING_READ,
    EH_STATUS_SYMLINK_LOOP,
    EH_STATUS_SYMLINK_SKIPPED,
    EH_STATUS_CRYPTO_ERROR,
    EH_STATUS_NOT_REGULAR_FILE
} eh_file_status;

/* Output report format */
typedef enum {
    EH_FMT_TABLE = 0,
    EH_FMT_CSV,
    EH_FMT_JSON
} eh_output_format;

/* Execution mode */
typedef enum {
    EH_MODE_HASH_FILE = 0,
    EH_MODE_HASH_DIR,
    EH_MODE_VERIFY_HASH,
    EH_MODE_VERIFY_MANIFEST
} eh_run_mode;

/* Program exit codes */
typedef enum {
    EH_EXIT_OK = 0,
    EH_EXIT_CLI_OR_FATAL = 1,
    EH_EXIT_VERIFY_FAILED = 2,
    EH_EXIT_HASH_ERRORS = 3
} eh_exit_code;

/* Algorithm metadata */
typedef struct {
    eh_alg_id id;
    uint32_t mask;
    const char *name;        /* Canonical lowercase name (e.g. "sha256") */
    const char *display;     /* Display header (e.g. "SHA-256") */
    size_t digest_bytes;
    bool cryptographically_weak;
} eh_alg_info;

/* Single file hashing record */
typedef struct {
    char *path;              /* Full or user-provided UTF-8 path */
    char *rel_path;          /* Normalized relative UTF-8 path (forward slashes) */
    uint64_t size;
    uint64_t bytes_read;
    eh_file_status status;
    uint32_t computed_mask;
    char digests[EH_ALG_COUNT][EH_MAX_HEX_LEN];
    char error_msg[EH_MAX_ERROR_LEN];
    double elapsed_sec;
} eh_file_result;

/* Duplicate group (grouped by SHA-256) */
typedef struct {
    char sha256[65];
    uint64_t file_size;
    size_t *indices;         /* Indices into results array */
    size_t count;
} eh_dup_group;

typedef struct {
    eh_dup_group *groups;
    size_t count;
    size_t total_duplicate_files;
    uint64_t wasted_bytes;
} eh_dup_report;

/* Manifest verification status per file */
typedef enum {
    EH_VERIFY_MATCHED = 0,
    EH_VERIFY_MODIFIED,
    EH_VERIFY_MISSING,
    EH_VERIFY_ADDED,
    EH_VERIFY_UNREADABLE,
    EH_VERIFY_MODIFIED_DURING_READ,
    EH_VERIFY_PATH_TRAVERSAL,
    EH_VERIFY_ERROR
} eh_verify_status;

typedef struct {
    char *rel_path;
    eh_verify_status status;
    uint64_t expected_size;
    uint64_t actual_size;
    char detail[EH_MAX_ERROR_LEN];
} eh_verify_item;

typedef struct {
    eh_verify_item *items;
    size_t count;
    size_t matched;
    size_t modified;
    size_t missing;
    size_t added;
    size_t errors;
    double elapsed_sec;
} eh_verify_report;

/* CLI configuration */
typedef struct {
    eh_run_mode mode;
    char *file_path;
    char *dir_path;
    bool recursive;
    uint32_t alg_mask;         /* Algorithms requested by user */
    uint32_t compute_mask;     /* Algorithms actually computed (adds SHA-256 for --duplicates) */
    bool alg_explicit;
    uint32_t threads;
    bool threads_explicit;
    bool find_duplicates;
    eh_output_format format;
    char *output_path;
    char *manifest_path;
    char *verify_manifest_path;
    char *verify_hash;
    bool no_progress;
    bool quiet;
    bool show_help;
    bool show_version;
} eh_config;

/* Safe checked allocation helpers */
bool eh_mul_overflow_size(size_t a, size_t b, size_t *out);
bool eh_add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out);

/* Algorithm lookup helpers */
const eh_alg_info *eh_alg_get_info(eh_alg_id id);
bool eh_alg_parse_name(const char *name, uint32_t *out_mask);
const char *eh_status_str(eh_file_status status);
const char *eh_verify_status_str(eh_verify_status status);

#endif /* EH_TYPES_H */
