#include "eh_format.h"
#include "eh_platform.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Decode and validate one UTF-8 sequence starting at p; returns sequence length or 0 if invalid */
static size_t utf8_valid_seq_len(const unsigned char *p) {
    unsigned char b0 = p[0];
    if (b0 < 0x80u) return 1;
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if ((p[1] & 0xC0u) == 0x80u) return 2;
        return 0;
    }
    if (b0 == 0xE0u) {
        if (p[1] >= 0xA0u && p[1] <= 0xBFu && (p[2] & 0xC0u) == 0x80u) return 3;
        return 0;
    }
    if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
        if ((p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) return 3;
        return 0;
    }
    if (b0 == 0xEDu) {
        /* Reject UTF-16 surrogates U+D800..U+DFFF */
        if (p[1] >= 0x80u && p[1] <= 0x9Fu && (p[2] & 0xC0u) == 0x80u) return 3;
        return 0;
    }
    if (b0 == 0xF0u) {
        if (p[1] >= 0x90u && p[1] <= 0xBFu && (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u) return 4;
        return 0;
    }
    if (b0 >= 0xF1u && b0 <= 0xF3u) {
        if ((p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u) return 4;
        return 0;
    }
    if (b0 == 0xF4u) {
        if (p[1] >= 0x80u && p[1] <= 0x8Fu && (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u) return 4;
        return 0;
    }
    return 0;
}

/* RFC 8259 compliant JSON string writer (writes enclosing quotes; replaces invalid UTF-8 with \ufffd) */
bool eh_json_write_escaped(FILE *out, const char *str) {
    if (!out) return false;
    if (fputc('"', out) == EOF) return false;
    if (str) {
        const unsigned char *p = (const unsigned char *)str;
        while (*p) {
            unsigned char c = *p;
            if (c < 0x80u) {
                switch (c) {
                    case '"':  if (fputs("\\\"", out) == EOF) return false; break;
                    case '\\': if (fputs("\\\\", out) == EOF) return false; break;
                    case '\b': if (fputs("\\b", out) == EOF) return false; break;
                    case '\f': if (fputs("\\f", out) == EOF) return false; break;
                    case '\n': if (fputs("\\n", out) == EOF) return false; break;
                    case '\r': if (fputs("\\r", out) == EOF) return false; break;
                    case '\t': if (fputs("\\t", out) == EOF) return false; break;
                    default:
                        if (c < 0x20u) {
                            if (fprintf(out, "\\u%04x", (unsigned int)c) < 0) return false;
                        } else {
                            if (fputc((int)c, out) == EOF) return false;
                        }
                        break;
                }
                p++;
            } else {
                size_t seq = utf8_valid_seq_len(p);
                if (seq == 0) {
                    if (fputs("\\ufffd", out) == EOF) return false;
                    p++;
                } else {
                    if (fwrite(p, 1, seq, out) != seq) return false;
                    p += seq;
                }
            }
        }
    }
    return fputc('"', out) != EOF;
}

static bool csv_needs_formula_guard(const char *str) {
    if (!str || str[0] == '\0') return false;
    const unsigned char *p = (const unsigned char *)str;
    if (*p == '=' || *p == '+' || *p == '-' || *p == '@' || *p == '|' ||
        *p == '\t' || *p == '\r' || *p == '\n' || *p == '\v' || *p == '\f') {
        return true;
    }
    while (*p && isspace(*p)) {
        p++;
    }
    return (*p == '=' || *p == '+' || *p == '-' || *p == '@' || *p == '|');
}

/* RFC 4180 CSV field writer with OWASP CSV formula-injection neutralization */
bool eh_csv_write_field(FILE *out, const char *str, bool formula_guard) {
    if (!out) return false;
    if (!str) str = "";

    bool prefix_quote = formula_guard && csv_needs_formula_guard(str);
    bool must_quote = prefix_quote;
    for (const char *p = str; *p && !must_quote; ++p) {
        if (*p == ',' || *p == '"' || *p == '\n' || *p == '\r') {
            must_quote = true;
        }
    }

    if (!must_quote) {
        return fputs(str, out) != EOF;
    }

    if (fputc('"', out) == EOF) return false;
    if (prefix_quote) {
        if (fputc('\'', out) == EOF) return false;
    }
    for (const char *p = str; *p; ++p) {
        if (*p == '"') {
            if (fputs("\"\"", out) == EOF) return false;
        } else {
            if (fputc((unsigned char)*p, out) == EOF) return false;
        }
    }
    return fputc('"', out) != EOF;
}

static bool flush_and_check(FILE *out) {
    return (fflush(out) == 0) && (ferror(out) == 0);
}

static bool format_hash_table(FILE *out,
                              const eh_file_list *list,
                              uint32_t alg_mask,
                              const eh_run_stats *stats,
                              const eh_dup_report *dups) {
    fprintf(out, "================================================================================\n");
    fprintf(out, "%s v%s - Forensic Hash Report\n", EH_APP_NAME, EH_APP_VERSION);
    fprintf(out, "================================================================================\n");

    if (list->count == 0) {
        fprintf(out, "(No files found)\n");
    }

    for (size_t i = 0; i < list->count; ++i) {
        const eh_file_result *r = &list->items[i];
        fprintf(out, "File   : %s\n", r->rel_path ? r->rel_path : "");
        fprintf(out, "Size   : %" PRIu64 " bytes\n", r->size);
        fprintf(out, "Status : %s\n", eh_status_str(r->status));
        if (r->status == EH_STATUS_OK) {
            for (int a = 0; a < EH_ALG_COUNT; ++a) {
                if ((alg_mask & (1u << a)) == 0) continue;
                const eh_alg_info *info = eh_alg_get_info((eh_alg_id)a);
                fprintf(out, "%-8s: %s%s\n",
                        info->display,
                        r->digests[a],
                        info->cryptographically_weak ? "  [weak/non-cryptographic]" : "");
            }
        } else if (r->error_msg[0] != '\0') {
            fprintf(out, "Detail : %s\n", r->error_msg);
        }
        fprintf(out, "--------------------------------------------------------------------------------\n");
    }

    if (dups) {
        fprintf(out, "\nDuplicate File Groups (by SHA-256): %zu group(s), %zu file(s), %" PRIu64 " redundant bytes\n",
                dups->count, dups->total_duplicate_files, dups->wasted_bytes);
        for (size_t g = 0; g < dups->count; ++g) {
            fprintf(out, "  Group #%zu | SHA-256: %s | Size: %" PRIu64 " bytes | Count: %zu\n",
                    g + 1, dups->groups[g].sha256, dups->groups[g].file_size, dups->groups[g].count);
            for (size_t k = 0; k < dups->groups[g].count; ++k) {
                size_t idx = dups->groups[g].indices[k];
                const char *rp = list->items[idx].rel_path;
                fprintf(out, "    - %s\n", rp ? rp : "");
            }
        }
        fprintf(out, "--------------------------------------------------------------------------------\n");
    }

    if (stats) {
        fprintf(out, "Summary: %" PRIu64 " total | %" PRIu64 " hashed | %" PRIu64 " errors | %" PRIu64 " bytes | %.3fs | %.2f MiB/s\n",
                stats->total_files, stats->hashed_files, stats->error_files,
                stats->total_bytes, stats->elapsed_sec, stats->throughput_mb_s);
    }

    return flush_and_check(out);
}

static bool format_hash_csv(FILE *out,
                            const eh_file_list *list,
                            uint32_t alg_mask,
                            const eh_dup_report *dups) {
    /* O(N) precomputed lookup table from file index -> 1-based duplicate group ID */
    size_t *file_to_group = NULL;
    if (dups && list->count > 0) {
        size_t bytes = 0;
        if (!eh_mul_overflow_size(list->count, sizeof(size_t), &bytes)) {
            file_to_group = (size_t *)calloc(list->count, sizeof(size_t));
        }
        if (!file_to_group) return false;
        for (size_t g = 0; g < dups->count; ++g) {
            for (size_t k = 0; k < dups->groups[g].count; ++k) {
                size_t idx = dups->groups[g].indices[k];
                if (idx < list->count) {
                    file_to_group[idx] = g + 1u;
                }
            }
        }
    }

    fputs("path,size,status", out);
    for (int a = 0; a < EH_ALG_COUNT; ++a) {
        if ((alg_mask & (1u << a)) == 0) continue;
        fprintf(out, ",%s", eh_alg_get_info((eh_alg_id)a)->name);
    }
    if (dups) {
        fputs(",duplicate_group", out);
    }
    fputs(",error\n", out);

    for (size_t i = 0; i < list->count; ++i) {
        const eh_file_result *r = &list->items[i];
        eh_csv_write_field(out, r->rel_path ? r->rel_path : "", true);
        fprintf(out, ",%" PRIu64 ",", r->size);
        eh_csv_write_field(out, eh_status_str(r->status), false);

        for (int a = 0; a < EH_ALG_COUNT; ++a) {
            if ((alg_mask & (1u << a)) == 0) continue;
            fputc(',', out);
            if (r->status == EH_STATUS_OK) {
                eh_csv_write_field(out, r->digests[a], false);
            }
        }

        if (dups) {
            size_t gid = file_to_group ? file_to_group[i] : 0u;
            if (gid > 0u) {
                fprintf(out, ",%zu", gid);
            } else {
                fputc(',', out);
            }
        }

        fputc(',', out);
        eh_csv_write_field(out, r->error_msg, true);
        fputc('\n', out);
    }

    free(file_to_group);
    return flush_and_check(out);
}

static bool format_hash_json(FILE *out,
                             const eh_file_list *list,
                             uint32_t alg_mask,
                             const eh_run_stats *stats,
                             const eh_dup_report *dups) {
    char ts[32];
    eh_platform_utc_iso8601(ts, sizeof(ts));

    fputs("{\n", out);
    fputs("  \"tool\": ", out);
    eh_json_write_escaped(out, EH_APP_NAME);
    fputs(",\n  \"version\": ", out);
    eh_json_write_escaped(out, EH_APP_VERSION);
    fputs(",\n  \"generated_utc\": ", out);
    eh_json_write_escaped(out, ts);

    fputs(",\n  \"algorithms\": [", out);
    bool first_alg = true;
    for (int a = 0; a < EH_ALG_COUNT; ++a) {
        if ((alg_mask & (1u << a)) == 0) continue;
        if (!first_alg) fputs(", ", out);
        eh_json_write_escaped(out, eh_alg_get_info((eh_alg_id)a)->name);
        first_alg = false;
    }
    fputs("],\n", out);

    if (stats) {
        fprintf(out,
                "  \"summary\": {\n"
                "    \"total_files\": %" PRIu64 ",\n"
                "    \"hashed_files\": %" PRIu64 ",\n"
                "    \"error_files\": %" PRIu64 ",\n"
                "    \"total_bytes\": %" PRIu64 ",\n"
                "    \"elapsed_seconds\": %.6f,\n"
                "    \"throughput_mib_per_sec\": %.3f\n"
                "  },\n",
                stats->total_files, stats->hashed_files, stats->error_files,
                stats->total_bytes, stats->elapsed_sec, stats->throughput_mb_s);
    }

    fputs("  \"files\": [\n", out);
    for (size_t i = 0; i < list->count; ++i) {
        const eh_file_result *r = &list->items[i];
        fputs("    {\n", out);
        fputs("      \"path\": ", out);
        eh_json_write_escaped(out, r->rel_path ? r->rel_path : "");
        fprintf(out, ",\n      \"size\": %" PRIu64 ",\n", r->size);
        fputs("      \"status\": ", out);
        eh_json_write_escaped(out, eh_status_str(r->status));
        fputs(",\n      \"hashes\": {", out);
        if (r->status == EH_STATUS_OK) {
            bool first_h = true;
            for (int a = 0; a < EH_ALG_COUNT; ++a) {
                if ((alg_mask & (1u << a)) == 0) continue;
                if (!first_h) fputs(",", out);
                fputs("\n        ", out);
                eh_json_write_escaped(out, eh_alg_get_info((eh_alg_id)a)->name);
                fputs(": ", out);
                eh_json_write_escaped(out, r->digests[a]);
                first_h = false;
            }
            if (!first_h) fputs("\n      ", out);
        }
        fputs("}", out);
        if (r->error_msg[0] != '\0') {
            fputs(",\n      \"error\": ", out);
            eh_json_write_escaped(out, r->error_msg);
        }
        fputs("\n    }", out);
        if (i + 1 < list->count) fputc(',', out);
        fputc('\n', out);
    }
    fputs("  ]", out);

    if (dups) {
        fputs(",\n  \"duplicate_groups\": [\n", out);
        for (size_t g = 0; g < dups->count; ++g) {
            fputs("    {\n", out);
            fputs("      \"sha256\": ", out);
            eh_json_write_escaped(out, dups->groups[g].sha256);
            fprintf(out, ",\n      \"size\": %" PRIu64 ",\n", dups->groups[g].file_size);
            fputs("      \"files\": [", out);
            for (size_t k = 0; k < dups->groups[g].count; ++k) {
                if (k > 0) fputs(", ", out);
                size_t idx = dups->groups[g].indices[k];
                const char *rp = list->items[idx].rel_path;
                eh_json_write_escaped(out, rp ? rp : "");
            }
            fputs("]\n    }", out);
            if (g + 1 < dups->count) fputc(',', out);
            fputc('\n', out);
        }
        fputs("  ]\n", out);
    } else {
        fputc('\n', out);
    }

    fputs("}\n", out);
    return flush_and_check(out);
}

bool eh_format_hash_report(FILE *out,
                           eh_output_format fmt,
                           const eh_file_list *list,
                           uint32_t alg_mask,
                           const eh_run_stats *stats,
                           const eh_dup_report *dups) {
    if (!out || !list) return false;
    switch (fmt) {
        case EH_FMT_TABLE: return format_hash_table(out, list, alg_mask, stats, dups);
        case EH_FMT_CSV:   return format_hash_csv(out, list, alg_mask, dups);
        case EH_FMT_JSON:  return format_hash_json(out, list, alg_mask, stats, dups);
        default:           return false;
    }
}

bool eh_format_verify_report(FILE *out,
                             eh_output_format fmt,
                             const eh_verify_report *report,
                             const char *manifest_path,
                             const char *target_dir) {
    if (!out || !report) return false;
    bool all_ok = (report->modified == 0 && report->missing == 0 &&
                   report->added == 0 && report->errors == 0);

    if (fmt == EH_FMT_TABLE) {
        fprintf(out, "================================================================================\n");
        fprintf(out, "%s v%s - Manifest Verification Report\n", EH_APP_NAME, EH_APP_VERSION);
        fprintf(out, "Manifest  : %s\n", manifest_path ? manifest_path : "");
        fprintf(out, "Directory : %s\n", target_dir ? target_dir : "");
        fprintf(out, "Result    : %s\n", all_ok ? "VERIFIED (ALL INTEGRITY CHECKS PASSED)" : "FAILED (DISCREPANCIES DETECTED)");
        fprintf(out, "================================================================================\n");
        for (size_t i = 0; i < report->count; ++i) {
            const eh_verify_item *it = &report->items[i];
            fprintf(out, "[%-22s] %s", eh_verify_status_str(it->status),
                    it->rel_path ? it->rel_path : "");
            if (it->detail[0] != '\0') {
                fprintf(out, "  -- %s", it->detail);
            }
            fputc('\n', out);
        }
        fprintf(out, "--------------------------------------------------------------------------------\n");
        fprintf(out, "Matched: %zu | Modified: %zu | Missing: %zu | Added: %zu | Errors: %zu | Elapsed: %.3fs\n",
                report->matched, report->modified, report->missing,
                report->added, report->errors, report->elapsed_sec);
        return flush_and_check(out);
    }

    if (fmt == EH_FMT_CSV) {
        fputs("path,status,expected_size,actual_size,detail\n", out);
        for (size_t i = 0; i < report->count; ++i) {
            const eh_verify_item *it = &report->items[i];
            eh_csv_write_field(out, it->rel_path ? it->rel_path : "", true);
            fputc(',', out);
            eh_csv_write_field(out, eh_verify_status_str(it->status), false);
            fprintf(out, ",%" PRIu64 ",%" PRIu64 ",", it->expected_size, it->actual_size);
            eh_csv_write_field(out, it->detail, true);
            fputc('\n', out);
        }
        return flush_and_check(out);
    }

    fputs("{\n", out);
    fputs("  \"tool\": ", out);
    eh_json_write_escaped(out, EH_APP_NAME);
    fputs(",\n  \"version\": ", out);
    eh_json_write_escaped(out, EH_APP_VERSION);
    fputs(",\n  \"manifest\": ", out);
    eh_json_write_escaped(out, manifest_path ? manifest_path : "");
    fputs(",\n  \"directory\": ", out);
    eh_json_write_escaped(out, target_dir ? target_dir : "");
    fprintf(out, ",\n  \"verified\": %s,\n", all_ok ? "true" : "false");
    fprintf(out,
            "  \"summary\": {\n"
            "    \"matched\": %zu,\n"
            "    \"modified\": %zu,\n"
            "    \"missing\": %zu,\n"
            "    \"added\": %zu,\n"
            "    \"errors\": %zu,\n"
            "    \"elapsed_seconds\": %.6f\n"
            "  },\n",
            report->matched, report->modified, report->missing,
            report->added, report->errors, report->elapsed_sec);
    fputs("  \"entries\": [\n", out);
    for (size_t i = 0; i < report->count; ++i) {
        const eh_verify_item *it = &report->items[i];
        fputs("    {\n      \"path\": ", out);
        eh_json_write_escaped(out, it->rel_path ? it->rel_path : "");
        fputs(",\n      \"status\": ", out);
        eh_json_write_escaped(out, eh_verify_status_str(it->status));
        fprintf(out, ",\n      \"expected_size\": %" PRIu64 ",\n      \"actual_size\": %" PRIu64,
                it->expected_size, it->actual_size);
        if (it->detail[0] != '\0') {
            fputs(",\n      \"detail\": ", out);
            eh_json_write_escaped(out, it->detail);
        }
        fputs("\n    }", out);
        if (i + 1 < report->count) fputc(',', out);
        fputc('\n', out);
    }
    fputs("  ]\n}\n", out);
    return flush_and_check(out);
}

bool eh_format_single_verify(FILE *out,
                             eh_output_format fmt,
                             const eh_file_result *res,
                             eh_alg_id alg,
                             const char *expected_hex,
                             bool matched) {
    if (!out || !res) return false;
    const eh_alg_info *info = eh_alg_get_info(alg);

    if (fmt == EH_FMT_TABLE) {
        fprintf(out, "================================================================================\n");
        fprintf(out, "%s v%s - Hash Verification\n", EH_APP_NAME, EH_APP_VERSION);
        fprintf(out, "================================================================================\n");
        fprintf(out, "File      : %s\n", res->path ? res->path : "");
        fprintf(out, "Algorithm : %s\n", info ? info->display : "unknown");
        fprintf(out, "Status    : %s\n", eh_status_str(res->status));
        fprintf(out, "Expected  : %s\n", expected_hex ? expected_hex : "");
        fprintf(out, "Computed  : %s\n", res->status == EH_STATUS_OK ? res->digests[alg] : "(unavailable)");
        fprintf(out, "Match     : %s\n", matched ? "MATCH" : "MISMATCH");
        if (res->error_msg[0] != '\0') {
            fprintf(out, "Detail    : %s\n", res->error_msg);
        }
        return flush_and_check(out);
    }

    if (fmt == EH_FMT_CSV) {
        fputs("path,algorithm,status,expected,computed,match,error\n", out);
        eh_csv_write_field(out, res->path ? res->path : "", true);
        fputc(',', out);
        eh_csv_write_field(out, info ? info->name : "", false);
        fputc(',', out);
        eh_csv_write_field(out, eh_status_str(res->status), false);
        fputc(',', out);
        eh_csv_write_field(out, expected_hex ? expected_hex : "", false);
        fputc(',', out);
        eh_csv_write_field(out, res->status == EH_STATUS_OK ? res->digests[alg] : "", false);
        fprintf(out, ",%s,", matched ? "true" : "false");
        eh_csv_write_field(out, res->error_msg, true);
        fputc('\n', out);
        return flush_and_check(out);
    }

    fputs("{\n  \"path\": ", out);
    eh_json_write_escaped(out, res->path ? res->path : "");
    fputs(",\n  \"algorithm\": ", out);
    eh_json_write_escaped(out, info ? info->name : "");
    fputs(",\n  \"status\": ", out);
    eh_json_write_escaped(out, eh_status_str(res->status));
    fputs(",\n  \"expected\": ", out);
    eh_json_write_escaped(out, expected_hex ? expected_hex : "");
    fputs(",\n  \"computed\": ", out);
    eh_json_write_escaped(out, res->status == EH_STATUS_OK ? res->digests[alg] : "");
    fprintf(out, ",\n  \"match\": %s", matched ? "true" : "false");
    if (res->error_msg[0] != '\0') {
        fputs(",\n  \"error\": ", out);
        eh_json_write_escaped(out, res->error_msg);
    }
    fputs("\n}\n", out);
    return flush_and_check(out);
}
