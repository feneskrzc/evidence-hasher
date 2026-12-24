#ifndef EH_MANIFEST_H
#define EH_MANIFEST_H

#include "eh_types.h"
#include "eh_walk.h"

/* Write a JSON hash manifest containing only cleanly hashed entries */
bool eh_manifest_write(const char *manifest_path,
                       const eh_file_list *list,
                       uint32_t alg_mask,
                       bool recursive,
                       char *err_buf, size_t err_size);

/* Validate that a manifest relative path is safe against path traversal */
bool eh_manifest_path_is_safe(const char *rel_path);

/* Verify a directory against a JSON hash manifest */
bool eh_manifest_verify(const char *manifest_path,
                        const char *target_dir,
                        uint32_t num_threads,
                        bool show_progress,
                        eh_verify_report *out_report,
                        char *err_buf, size_t err_size);

void eh_verify_report_free(eh_verify_report *report);

#endif /* EH_MANIFEST_H */
