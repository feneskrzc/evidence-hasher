#ifndef EH_WALK_H
#define EH_WALK_H

#include "eh_types.h"

typedef struct {
    eh_file_result *items;
    size_t count;
    size_t capacity;
    uint64_t total_bytes;
} eh_file_list;

void eh_file_list_init(eh_file_list *list);
void eh_file_list_free(eh_file_list *list);

/*
 * Discover files to hash from a single file or a directory (optionally recursive).
 * Detects symlink/reparse loops, skips directory symlinks safely, records
 * unreadable subdirectories or loop anomalies explicitly, and sorts entries
 * lexicographically by normalized path for deterministic output.
 */
bool eh_discover_file(const char *file_path, eh_file_list *out_list,
                      char *err_buf, size_t err_size);
bool eh_discover_directory(const char *dir_path, bool recursive,
                           eh_file_list *out_list,
                           char *err_buf, size_t err_size);

/* Sort a file list deterministically by rel_path */
void eh_file_list_sort(eh_file_list *list);

/* Normalize path separators to forward slashes */
char *eh_normalize_rel_path(const char *path);

#endif /* EH_WALK_H */
