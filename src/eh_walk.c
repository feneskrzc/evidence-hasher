#include "eh_walk.h"
#include "eh_platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void eh_file_list_init(eh_file_list *list) {
    if (!list) return;
    memset(list, 0, sizeof(*list));
}

void eh_file_list_free(eh_file_list *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; ++i) {
        free(list->items[i].path);
        free(list->items[i].rel_path);
    }
    free(list->items);
    memset(list, 0, sizeof(*list));
}

static bool file_list_push(eh_file_list *list,
                           const char *full_path,
                           const char *rel_path,
                           uint64_t size,
                           eh_file_status status,
                           const char *err_msg) {
    if (list->count == list->capacity) {
        size_t new_cap = (list->capacity == 0) ? 64u : 0u;
        if (list->capacity > 0 && eh_mul_overflow_size(list->capacity, 2u, &new_cap)) {
            return false;
        }
        size_t alloc_bytes = 0;
        if (eh_mul_overflow_size(new_cap, sizeof(eh_file_result), &alloc_bytes)) {
            return false;
        }
        eh_file_result *tmp = (eh_file_result *)realloc(list->items, alloc_bytes);
        if (!tmp) {
            return false;
        }
        list->items = tmp;
        list->capacity = new_cap;
    }

    eh_file_result *item = &list->items[list->count];
    memset(item, 0, sizeof(*item));
    item->path = eh_strdup(full_path);
    item->rel_path = eh_strdup(rel_path);
    if (!item->path || !item->rel_path) {
        free(item->path);
        free(item->rel_path);
        return false;
    }
    item->size = size;
    item->status = status;
    if (err_msg && err_msg[0] != '\0') {
        snprintf(item->error_msg, sizeof(item->error_msg), "%s", err_msg);
    }
    list->count++;

    if (status == EH_STATUS_OK) {
        uint64_t sum = 0;
        if (!eh_add_overflow_u64(list->total_bytes, size, &sum)) {
            list->total_bytes = sum;
        }
    }
    return true;
}

char *eh_normalize_rel_path(const char *path) {
    if (!path) return NULL;
    char *out = eh_strdup(path);
    if (!out) return NULL;
    for (char *p = out; *p; ++p) {
        if (*p == '\\') *p = '/';
    }
    return out;
}

static const char *extract_basename(const char *path) {
    const char *start = path;
#if defined(_WIN32)
    /* Strip leading drive specifier (e.g. C:foo.txt) */
    if (isalpha((unsigned char)start[0]) && start[1] == ':') {
        start += 2;
    }
#endif
    const char *last = start;
    for (const char *p = start; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            if (*(p + 1) != '\0') {
                last = p + 1;
            }
        }
    }
    return last;
}

static char *join_os_path(const char *dir, const char *name) {
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);
    bool has_sep = (dlen > 0 && (dir[dlen - 1] == '/' || dir[dlen - 1] == '\\'));
    char *out = (char *)malloc(dlen + (has_sep ? 0 : 1) + nlen + 1);
    if (!out) return NULL;
    memcpy(out, dir, dlen);
    size_t pos = dlen;
    if (!has_sep) {
#if defined(_WIN32)
        out[pos++] = '\\';
#else
        out[pos++] = '/';
#endif
    }
    memcpy(out + pos, name, nlen + 1);
    return out;
}

static char *join_rel_path(const char *rel_prefix, const char *name) {
    if (!rel_prefix || rel_prefix[0] == '\0') {
        return eh_strdup(name);
    }
    size_t plen = strlen(rel_prefix);
    size_t nlen = strlen(name);
    char *out = (char *)malloc(plen + 1 + nlen + 1);
    if (!out) return NULL;
    memcpy(out, rel_prefix, plen);
    out[plen] = '/';
    memcpy(out + plen + 1, name, nlen + 1);
    return out;
}

/* Open-addressed O(1) hash set of directory IDs for symlink/reparse loop prevention */
typedef struct {
    eh_file_id *slots;
    size_t capacity; /* Power of 2 */
    size_t count;
} dir_id_table;

static uint64_t hash_file_id(const eh_file_id *id) {
    uint64_t h = id->dev_id ^ (id->file_id_hi * 0x9E3779B97F4A7C15ULL) ^
                 (id->file_id_lo * 0xBF58476D1CE4E5B9ULL);
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    h *= 0x94D049BB133111EBULL;
    h ^= h >> 31;
    return h;
}

static void dir_id_table_free(dir_id_table *t) {
    free(t->slots);
    t->slots = NULL;
    t->capacity = 0;
    t->count = 0;
}

static bool dir_id_table_grow(dir_id_table *t) {
    size_t new_cap = (t->capacity == 0) ? 64u : 0u;
    if (t->capacity > 0 && eh_mul_overflow_size(t->capacity, 2u, &new_cap)) {
        return false;
    }
    size_t bytes = 0;
    if (eh_mul_overflow_size(new_cap, sizeof(eh_file_id), &bytes)) {
        return false;
    }
    eh_file_id *nslots = (eh_file_id *)calloc(new_cap, sizeof(eh_file_id));
    if (!nslots) return false;

    size_t mask = new_cap - 1u;
    for (size_t i = 0; i < t->capacity; ++i) {
        if (!t->slots[i].valid) continue;
        size_t idx = (size_t)(hash_file_id(&t->slots[i]) & mask);
        while (nslots[idx].valid) {
            idx = (idx + 1u) & mask;
        }
        nslots[idx] = t->slots[i];
    }

    free(t->slots);
    t->slots = nslots;
    t->capacity = new_cap;
    return true;
}

static bool dir_id_table_contains(const dir_id_table *t, const eh_file_id *id) {
    if (!id || !id->valid || t->capacity == 0) return false;
    size_t mask = t->capacity - 1u;
    size_t idx = (size_t)(hash_file_id(id) & mask);
    while (t->slots[idx].valid) {
        if (eh_file_id_equal(&t->slots[idx], id)) {
            return true;
        }
        idx = (idx + 1u) & mask;
    }
    return false;
}

static bool dir_id_table_insert(dir_id_table *t, const eh_file_id *id) {
    if (!id || !id->valid) return true;
    if (t->capacity == 0 || (t->count + 1u) * 2u >= t->capacity) {
        if (!dir_id_table_grow(t)) return false;
    }
    size_t mask = t->capacity - 1u;
    size_t idx = (size_t)(hash_file_id(id) & mask);
    while (t->slots[idx].valid) {
        if (eh_file_id_equal(&t->slots[idx], id)) {
            return true;
        }
        idx = (idx + 1u) & mask;
    }
    t->slots[idx] = *id;
    t->count++;
    return true;
}

/* Active ancestor stack (bounded by EH_MAX_WALK_DEPTH) */
#define EH_MAX_WALK_DEPTH 512

typedef struct {
    eh_file_id ids[EH_MAX_WALK_DEPTH + 2];
    size_t count;
} ancestor_stack;

static bool ancestor_contains(const ancestor_stack *s, const eh_file_id *id) {
    if (!id || !id->valid) return false;
    for (size_t i = 0; i < s->count; ++i) {
        if (eh_file_id_equal(&s->ids[i], id)) return true;
    }
    return false;
}

static bool walk_recursive(const char *dir_path,
                           const char *rel_prefix,
                           bool recursive,
                           int depth,
                           ancestor_stack *ancestors,
                           dir_id_table *visited_all,
                           eh_file_list *out_list) {
    if (depth > EH_MAX_WALK_DEPTH) {
        return file_list_push(out_list, dir_path,
                              (rel_prefix && rel_prefix[0]) ? rel_prefix : ".",
                              0, EH_STATUS_SYMLINK_LOOP,
                              "Maximum directory recursion depth exceeded");
    }

    char err_buf[EH_MAX_ERROR_LEN];
    err_buf[0] = '\0';

    eh_file_stat dir_st;
    bool have_dir_st = eh_path_stat(dir_path, true, &dir_st, err_buf, sizeof(err_buf));
    if (have_dir_st && dir_st.id.valid) {
        if (ancestor_contains(ancestors, &dir_st.id)) {
            return file_list_push(out_list, dir_path,
                                  (rel_prefix && rel_prefix[0]) ? rel_prefix : ".",
                                  0, EH_STATUS_SYMLINK_LOOP,
                                  "Directory symlink/reparse loop detected and blocked");
        }
        if (dir_id_table_contains(visited_all, &dir_st.id)) {
            return file_list_push(out_list, dir_path,
                                  (rel_prefix && rel_prefix[0]) ? rel_prefix : ".",
                                  0, EH_STATUS_SYMLINK_LOOP,
                                  "Duplicate/cyclic directory reference blocked");
        }
        if (!dir_id_table_insert(visited_all, &dir_st.id)) {
            return false;
        }
        ancestors->ids[ancestors->count++] = dir_st.id;
    }

    eh_dirent *entries = NULL;
    size_t count = 0;
    if (!eh_dir_list(dir_path, &entries, &count, err_buf, sizeof(err_buf))) {
        if (have_dir_st && dir_st.id.valid && ancestors->count > 0) {
            ancestors->count--;
        }
        return file_list_push(out_list, dir_path,
                              (rel_prefix && rel_prefix[0]) ? rel_prefix : ".",
                              0, EH_STATUS_UNREADABLE, err_buf);
    }

    bool ok = true;
    for (size_t i = 0; i < count && ok; ++i) {
        char *child_full = join_os_path(dir_path, entries[i].name);
        char *child_rel = join_rel_path(rel_prefix, entries[i].name);
        if (!child_full || !child_rel) {
            free(child_full);
            free(child_rel);
            ok = false;
            break;
        }

        switch (entries[i].type) {
            case EH_DIRENT_FILE: {
                eh_file_stat fst;
                err_buf[0] = '\0';
                if (eh_path_stat(child_full, false, &fst, err_buf, sizeof(err_buf))) {
                    if (fst.is_symlink) {
                        ok = file_list_push(out_list, child_full, child_rel, 0,
                                            EH_STATUS_SYMLINK_SKIPPED,
                                            "Symlink skipped to preserve forensic boundary");
                    } else if (!fst.is_regular) {
                        ok = file_list_push(out_list, child_full, child_rel, 0,
                                            EH_STATUS_NOT_REGULAR_FILE,
                                            "Skipped non-regular filesystem object");
                    } else {
                        ok = file_list_push(out_list, child_full, child_rel,
                                            fst.size, EH_STATUS_OK, NULL);
                    }
                } else {
                    ok = file_list_push(out_list, child_full, child_rel,
                                        0, EH_STATUS_UNREADABLE, err_buf);
                }
                break;
            }
            case EH_DIRENT_DIR: {
                if (recursive) {
                    ok = walk_recursive(child_full, child_rel, recursive,
                                        depth + 1, ancestors, visited_all, out_list);
                }
                break;
            }
            case EH_DIRENT_SYMLINK_DIR: {
                /* Only inspect/report directory symlinks when traversing recursively */
                if (!recursive) {
                    break;
                }
                eh_file_stat target_st;
                bool is_loop = false;
                if (eh_path_stat(child_full, true, &target_st, NULL, 0)) {
                    if (ancestor_contains(ancestors, &target_st.id) ||
                        dir_id_table_contains(visited_all, &target_st.id)) {
                        is_loop = true;
                    }
                } else {
                    is_loop = true;
                }
                if (is_loop) {
                    ok = file_list_push(out_list, child_full, child_rel, 0,
                                        EH_STATUS_SYMLINK_LOOP,
                                        "Directory symlink/reparse point cycle or broken link blocked");
                } else {
                    ok = file_list_push(out_list, child_full, child_rel, 0,
                                        EH_STATUS_SYMLINK_SKIPPED,
                                        "Directory symlink/reparse point skipped (not traversed)");
                }
                break;
            }
            case EH_DIRENT_SYMLINK_FILE: {
                eh_file_stat target_st;
                err_buf[0] = '\0';
                if (!eh_path_stat(child_full, true, &target_st, err_buf, sizeof(err_buf))) {
                    ok = file_list_push(out_list, child_full, child_rel, 0,
                                        EH_STATUS_SYMLINK_LOOP,
                                        "Broken or cyclic file symlink blocked");
                } else if (target_st.is_directory) {
                    if (recursive) {
                        bool is_loop = ancestor_contains(ancestors, &target_st.id) ||
                                       dir_id_table_contains(visited_all, &target_st.id);
                        ok = file_list_push(out_list, child_full, child_rel, 0,
                                            is_loop ? EH_STATUS_SYMLINK_LOOP : EH_STATUS_SYMLINK_SKIPPED,
                                            is_loop ? "Directory symlink loop blocked"
                                                    : "Directory symlink skipped (not traversed)");
                    }
                } else {
                    ok = file_list_push(out_list, child_full, child_rel, 0,
                                        EH_STATUS_SYMLINK_SKIPPED,
                                        "File symlink skipped to preserve forensic boundary");
                }
                break;
            }
            case EH_DIRENT_ERROR: {
                eh_file_stat probe;
                err_buf[0] = '\0';
                (void)eh_path_stat(child_full, false, &probe, err_buf, sizeof(err_buf));
                ok = file_list_push(out_list, child_full, child_rel, 0,
                                    EH_STATUS_UNREADABLE,
                                    err_buf[0] ? err_buf : "Cannot inspect directory entry");
                break;
            }
            case EH_DIRENT_OTHER:
            default: {
                ok = file_list_push(out_list, child_full, child_rel, 0,
                                    EH_STATUS_NOT_REGULAR_FILE,
                                    "Skipped non-regular filesystem object");
                break;
            }
        }

        free(child_full);
        free(child_rel);
    }

    eh_dir_list_free(entries, count);

    if (have_dir_st && dir_st.id.valid && ancestors->count > 0) {
        ancestors->count--;
    }
    return ok;
}

static int compare_file_results(const void *a, const void *b) {
    const eh_file_result *ra = (const eh_file_result *)a;
    const eh_file_result *rb = (const eh_file_result *)b;
    const char *pa = ra->rel_path ? ra->rel_path : "";
    const char *pb = rb->rel_path ? rb->rel_path : "";
    return strcmp(pa, pb);
}

void eh_file_list_sort(eh_file_list *list) {
    if (!list || list->count < 2) return;
    qsort(list->items, list->count, sizeof(eh_file_result), compare_file_results);
}

bool eh_discover_file(const char *file_path, eh_file_list *out_list,
                      char *err_buf, size_t err_size) {
    if (!file_path || !out_list) {
        snprintf(err_buf, err_size, "Invalid file path");
        return false;
    }

    eh_file_stat st;
    if (!eh_path_stat(file_path, true, &st, err_buf, err_size)) {
        return false;
    }
    if (st.is_directory) {
        snprintf(err_buf, err_size, "Path is a directory; use --directory instead: %s", file_path);
        return false;
    }
    if (!st.is_regular) {
        snprintf(err_buf, err_size, "Path is not a regular file (FIFO/device rejected): %s", file_path);
        return false;
    }

    const char *base = extract_basename(file_path);
    if (!file_list_push(out_list, file_path, base, st.size, EH_STATUS_OK, NULL)) {
        snprintf(err_buf, err_size, "Out of memory");
        return false;
    }
    return true;
}

bool eh_discover_directory(const char *dir_path, bool recursive,
                           eh_file_list *out_list,
                           char *err_buf, size_t err_size) {
    if (!dir_path || !out_list) {
        snprintf(err_buf, err_size, "Invalid directory path");
        return false;
    }

    eh_file_stat st;
    if (!eh_path_stat(dir_path, true, &st, err_buf, err_size)) {
        return false;
    }
    if (!st.is_directory) {
        snprintf(err_buf, err_size, "Path is not a directory: %s", dir_path);
        return false;
    }

    ancestor_stack ancestors;
    memset(&ancestors, 0, sizeof(ancestors));
    dir_id_table visited_all;
    memset(&visited_all, 0, sizeof(visited_all));

    bool ok = walk_recursive(dir_path, "", recursive, 0, &ancestors, &visited_all, out_list);

    dir_id_table_free(&visited_all);

    if (!ok) {
        snprintf(err_buf, err_size, "Out of memory during directory traversal");
        return false;
    }

    eh_file_list_sort(out_list);
    return true;
}
