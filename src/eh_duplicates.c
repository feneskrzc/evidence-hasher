#include "eh_duplicates.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    size_t idx;
    const char *sha256;
    const char *rel_path;
} dup_entry;

static int cmp_dup_entry(const void *a, const void *b) {
    const dup_entry *ea = (const dup_entry *)a;
    const dup_entry *eb = (const dup_entry *)b;
    int c = strcmp(ea->sha256, eb->sha256);
    if (c != 0) return c;
    return strcmp(ea->rel_path ? ea->rel_path : "", eb->rel_path ? eb->rel_path : "");
}

bool eh_find_duplicates(const eh_file_list *list, eh_dup_report *out_report) {
    if (!list || !out_report) return false;
    memset(out_report, 0, sizeof(*out_report));

    if (list->count < 2) {
        return true;
    }

    size_t eligible = 0;
    for (size_t i = 0; i < list->count; ++i) {
        if (list->items[i].status == EH_STATUS_OK &&
            (list->items[i].computed_mask & EH_MASK_SHA256) != 0 &&
            list->items[i].digests[EH_ALG_SHA256][0] != '\0') {
            eligible++;
        }
    }
    if (eligible < 2) {
        return true;
    }

    size_t alloc_bytes = 0;
    if (eh_mul_overflow_size(eligible, sizeof(dup_entry), &alloc_bytes)) {
        return false;
    }
    dup_entry *entries = (dup_entry *)malloc(alloc_bytes);
    if (!entries) return false;

    size_t pos = 0;
    for (size_t i = 0; i < list->count; ++i) {
        if (list->items[i].status == EH_STATUS_OK &&
            (list->items[i].computed_mask & EH_MASK_SHA256) != 0 &&
            list->items[i].digests[EH_ALG_SHA256][0] != '\0') {
            entries[pos].idx = i;
            entries[pos].sha256 = list->items[i].digests[EH_ALG_SHA256];
            entries[pos].rel_path = list->items[i].rel_path;
            pos++;
        }
    }

    qsort(entries, eligible, sizeof(dup_entry), cmp_dup_entry);

    /* First pass: count duplicate groups */
    size_t group_count = 0;
    size_t i = 0;
    while (i < eligible) {
        size_t j = i + 1;
        while (j < eligible && strcmp(entries[i].sha256, entries[j].sha256) == 0) {
            j++;
        }
        if (j - i >= 2) {
            group_count++;
        }
        i = j;
    }

    if (group_count == 0) {
        free(entries);
        return true;
    }

    size_t gbytes = 0;
    if (eh_mul_overflow_size(group_count, sizeof(eh_dup_group), &gbytes)) {
        free(entries);
        return false;
    }
    eh_dup_group *groups = (eh_dup_group *)calloc(group_count, sizeof(eh_dup_group));
    if (!groups) {
        free(entries);
        return false;
    }

    size_t g = 0;
    i = 0;
    while (i < eligible) {
        size_t j = i + 1;
        while (j < eligible && strcmp(entries[i].sha256, entries[j].sha256) == 0) {
            j++;
        }
        size_t cnt = j - i;
        if (cnt >= 2) {
            size_t ibytes = 0;
            if (eh_mul_overflow_size(cnt, sizeof(size_t), &ibytes)) {
                out_report->groups = groups;
                out_report->count = g;
                eh_dup_report_free(out_report);
                free(entries);
                return false;
            }
            groups[g].indices = (size_t *)malloc(ibytes);
            if (!groups[g].indices) {
                out_report->groups = groups;
                out_report->count = g;
                eh_dup_report_free(out_report);
                free(entries);
                return false;
            }
            memcpy(groups[g].sha256, entries[i].sha256, 65);
            groups[g].file_size = list->items[entries[i].idx].size;
            groups[g].count = cnt;
            for (size_t k = 0; k < cnt; ++k) {
                groups[g].indices[k] = entries[i + k].idx;
            }
            out_report->total_duplicate_files += cnt;
            uint64_t wasted = 0;
            uint64_t dup_copies = (uint64_t)(cnt - 1);
            if (groups[g].file_size == 0 || dup_copies <= UINT64_MAX / groups[g].file_size) {
                wasted = groups[g].file_size * dup_copies;
                uint64_t next_wasted = 0;
                if (!eh_add_overflow_u64(out_report->wasted_bytes, wasted, &next_wasted)) {
                    out_report->wasted_bytes = next_wasted;
                }
            }
            g++;
        }
        i = j;
    }

    free(entries);
    out_report->groups = groups;
    out_report->count = group_count;
    return true;
}

void eh_dup_report_free(eh_dup_report *report) {
    if (!report) return;
    for (size_t i = 0; i < report->count; ++i) {
        free(report->groups[i].indices);
    }
    free(report->groups);
    memset(report, 0, sizeof(*report));
}
