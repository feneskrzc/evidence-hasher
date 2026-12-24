#ifndef EH_FORMAT_H
#define EH_FORMAT_H

#include "eh_types.h"
#include "eh_walk.h"
#include "eh_pool.h"
#include <stdio.h>

/* String escaping utilities (exposed for unit tests) */
bool eh_json_write_escaped(FILE *out, const char *str);
bool eh_csv_write_field(FILE *out, const char *str, bool formula_guard);

/* Write hashing report in Table, CSV, or JSON format */
bool eh_format_hash_report(FILE *out,
                           eh_output_format fmt,
                           const eh_file_list *list,
                           uint32_t alg_mask,
                           const eh_run_stats *stats,
                           const eh_dup_report *dups);

/* Write manifest verification report in Table, CSV, or JSON format */
bool eh_format_verify_report(FILE *out,
                             eh_output_format fmt,
                             const eh_verify_report *report,
                             const char *manifest_path,
                             const char *target_dir);

/* Write single-file hash verification result */
bool eh_format_single_verify(FILE *out,
                             eh_output_format fmt,
                             const eh_file_result *res,
                             eh_alg_id alg,
                             const char *expected_hex,
                             bool matched);

#endif /* EH_FORMAT_H */
