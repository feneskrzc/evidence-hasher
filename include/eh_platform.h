#ifndef EH_PLATFORM_H
#define EH_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Opaque cross-platform handles */
typedef struct eh_file eh_file_t;
typedef struct eh_thread eh_thread_t;
typedef struct eh_mutex eh_mutex_t;

/* Unique file identity for symlink-loop & overwrite detection */
typedef struct {
    uint64_t dev_id;
    uint64_t file_id_hi;
    uint64_t file_id_lo;
    bool valid;
} eh_file_id;

/* File metadata snapshot for TOCTOU / live-mutation detection */
typedef struct {
    uint64_t size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t ctime_sec;
    int64_t ctime_nsec;
    eh_file_id id;
    bool is_regular;
    bool is_directory;
    bool is_symlink;
} eh_file_stat;

/* Directory entry returned during iteration */
typedef enum {
    EH_DIRENT_FILE = 0,
    EH_DIRENT_DIR,
    EH_DIRENT_SYMLINK_FILE,
    EH_DIRENT_SYMLINK_DIR,
    EH_DIRENT_OTHER,
    EH_DIRENT_ERROR
} eh_dirent_type;

typedef struct {
    char *name;         /* Entry basename in UTF-8 */
    eh_dirent_type type;
} eh_dirent;

/* Process / console initialization (UTF-8 console & argv on Windows) */
void eh_platform_init(void);
bool eh_platform_get_utf8_args(int argc, char **argv, int *out_argc, char ***out_argv);
void eh_platform_free_utf8_args(int argc, char **argv);

/* System info & timing */
uint32_t eh_platform_cpu_count(void);
double eh_platform_now_sec(void);
void eh_platform_sleep_ms(uint32_t ms);
bool eh_platform_stderr_is_tty(void);
void eh_platform_utc_iso8601(char *buf, size_t buf_size);

/* Read-only forensic file I/O (rejects non-regular files without blocking) */
eh_file_t *eh_file_open_readonly(const char *utf8_path, bool follow_symlinks,
                                 char *err_buf, size_t err_size);
bool eh_file_stat_handle(eh_file_t *f, eh_file_stat *out_stat,
                         char *err_buf, size_t err_size);
/* Returns bytes read, 0 on EOF, -1 on error */
int64_t eh_file_read(eh_file_t *f, void *buf, size_t len,
                     char *err_buf, size_t err_size);
void eh_file_close(eh_file_t *f);

/* Path stat & canonicalization (never modifies target) */
bool eh_path_stat(const char *utf8_path, bool follow_symlinks,
                  eh_file_stat *out_stat, char *err_buf, size_t err_size);
bool eh_path_is_symlink(const char *utf8_path);
char *eh_path_canonical(const char *utf8_path, char *err_buf, size_t err_size);
/* Resolve path even if the final file does not yet exist (canonicalizes nearest existing ancestor) */
char *eh_path_resolve_target(const char *utf8_path, char *err_buf, size_t err_size);
bool eh_path_is_equal_or_inside(const char *child_canonical, const char *parent_canonical);
bool eh_file_id_equal(const eh_file_id *a, const eh_file_id *b);

/* UTF-8 aware stdio FILE* open (for writing reports/manifests) */
FILE *eh_fopen_utf8(const char *utf8_path, const char *mode);

/* Directory listing */
bool eh_dir_list(const char *utf8_dir, eh_dirent **out_entries, size_t *out_count,
                 char *err_buf, size_t err_size);
void eh_dir_list_free(eh_dirent *entries, size_t count);

/* Threading & Synchronization */
typedef void (*eh_thread_fn)(void *arg);
eh_thread_t *eh_thread_create(eh_thread_fn fn, void *arg);
void eh_thread_join(eh_thread_t *t);

eh_mutex_t *eh_mutex_create(void);
void eh_mutex_lock(eh_mutex_t *m);
void eh_mutex_unlock(eh_mutex_t *m);
void eh_mutex_destroy(eh_mutex_t *m);

/* Atomic 64-bit counters (8-byte aligned for 32-bit/64-bit safety) */
typedef struct {
    _Alignas(8) volatile int64_t value;
} eh_atomic_i64;

int64_t eh_atomic_load(const eh_atomic_i64 *a);
int64_t eh_atomic_add(eh_atomic_i64 *a, int64_t delta);
void eh_atomic_store(eh_atomic_i64 *a, int64_t val);

/* Portable case-insensitive ASCII string comparison */
int eh_strcasecmp(const char *a, const char *b);
char *eh_strdup(const char *s);

#endif /* EH_PLATFORM_H */
