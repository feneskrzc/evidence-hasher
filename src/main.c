#include "eh_cli.h"
#include "eh_duplicates.h"
#include "eh_format.h"
#include "eh_hash.h"
#include "eh_manifest.h"
#include "eh_platform.h"
#include "eh_pool.h"
#include "eh_walk.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool select_verify_algorithm(const eh_config *cfg, eh_alg_id *out_alg,
                                    char *err_buf, size_t err_size) {
    size_t hex_len = strlen(cfg->verify_hash);
    if (!eh_hex_is_valid(cfg->verify_hash, 0)) {
        snprintf(err_buf, err_size, "--verify-hash value is not valid hexadecimal");
        return false;
    }

    int match_count = 0;
    eh_alg_id chosen = EH_ALG_SHA256;

    for (int a = 0; a < EH_ALG_COUNT; ++a) {
        if ((cfg->alg_mask & (1u << a)) == 0) continue;
        const eh_alg_info *info = eh_alg_get_info((eh_alg_id)a);
        if (info->digest_bytes * 2 == hex_len) {
            chosen = (eh_alg_id)a;
            match_count++;
        }
    }

    if (match_count == 1) {
        *out_alg = chosen;
        return true;
    }
    if (match_count > 1) {
        snprintf(err_buf, err_size,
                 "Ambiguous --verify-hash length (%zu hex chars) across selected algorithms; specify a single --algorithm",
                 hex_len);
        return false;
    }
    snprintf(err_buf, err_size,
             "Expected hash length (%zu hex chars) does not match selected algorithm(s)",
             hex_len);
    return false;
}

static FILE *open_output_stream(const char *output_path) {
    if (!output_path) return stdout;
    return eh_fopen_utf8(output_path, "wb");
}

static bool close_output_stream(const char *output_path, FILE *fp) {
    if (!output_path || !fp) return true;
    return fclose(fp) == 0;
}

int main(int argc, char **argv) {
    eh_platform_init();

    int uargc = 0;
    char **uargv = NULL;
    if (!eh_platform_get_utf8_args(argc, argv, &uargc, &uargv)) {
        fprintf(stderr, "Fatal: failed to decode command-line arguments as UTF-8\n");
        return EH_EXIT_CLI_OR_FATAL;
    }

    eh_config cfg;
    eh_config_init(&cfg);
    char err_buf[EH_MAX_ERROR_LEN];
    err_buf[0] = '\0';

    if (!eh_cli_parse(uargc, uargv, &cfg, err_buf, sizeof(err_buf))) {
        fprintf(stderr, "Error: %s\n", err_buf);
        eh_config_free(&cfg);
        eh_platform_free_utf8_args(uargc, uargv);
        return EH_EXIT_CLI_OR_FATAL;
    }

    if (cfg.show_help) {
        eh_cli_print_help();
        eh_config_free(&cfg);
        eh_platform_free_utf8_args(uargc, uargv);
        return EH_EXIT_OK;
    }

    if (cfg.show_version) {
        eh_cli_print_version();
        eh_config_free(&cfg);
        eh_platform_free_utf8_args(uargc, uargv);
        return EH_EXIT_OK;
    }

    /* Prevent writing report or manifest over source evidence or colliding with each other */
    if (!eh_cli_check_output_safety(&cfg, err_buf, sizeof(err_buf))) {
        fprintf(stderr, "Security error: %s\n", err_buf);
        eh_config_free(&cfg);
        eh_platform_free_utf8_args(uargc, uargv);
        return EH_EXIT_CLI_OR_FATAL;
    }

    int exit_code = EH_EXIT_OK;

    if (cfg.mode == EH_MODE_VERIFY_MANIFEST) {
        if (cfg.output_path) {
            eh_file_stat out_probe;
            if (eh_path_stat(cfg.output_path, false, &out_probe, NULL, 0)) {
                eh_file_list check_list;
                eh_file_list_init(&check_list);
                if (eh_discover_directory(cfg.dir_path, true, &check_list, NULL, 0)) {
                    if (!eh_cli_check_output_against_list(&cfg, &check_list, err_buf, sizeof(err_buf))) {
                        fprintf(stderr, "Security error: %s\n", err_buf);
                        eh_file_list_free(&check_list);
                        eh_config_free(&cfg);
                        eh_platform_free_utf8_args(uargc, uargv);
                        return EH_EXIT_CLI_OR_FATAL;
                    }
                }
                eh_file_list_free(&check_list);
            }
        }
        eh_verify_report report;
        if (!eh_manifest_verify(cfg.verify_manifest_path, cfg.dir_path,
                                cfg.threads, !cfg.no_progress,
                                &report, err_buf, sizeof(err_buf))) {
            fprintf(stderr, "Error: %s\n", err_buf);
            exit_code = EH_EXIT_CLI_OR_FATAL;
        } else {
            FILE *out_fp = open_output_stream(cfg.output_path);
            if (!out_fp) {
                fprintf(stderr, "Error: cannot open output file for writing: %s\n", cfg.output_path);
                exit_code = EH_EXIT_CLI_OR_FATAL;
            } else {
                bool wrote = eh_format_verify_report(out_fp, cfg.format, &report,
                                                     cfg.verify_manifest_path, cfg.dir_path);
                bool closed = close_output_stream(cfg.output_path, out_fp);
                if (!wrote || !closed) {
                    fprintf(stderr, "Error: failed writing verification report\n");
                    exit_code = EH_EXIT_CLI_OR_FATAL;
                } else if (report.modified > 0 || report.missing > 0 ||
                           report.added > 0 || report.errors > 0) {
                    exit_code = EH_EXIT_VERIFY_FAILED;
                }
            }
            eh_verify_report_free(&report);
        }
    } else if (cfg.mode == EH_MODE_VERIFY_HASH) {
        eh_alg_id target_alg = EH_ALG_SHA256;
        if (!select_verify_algorithm(&cfg, &target_alg, err_buf, sizeof(err_buf))) {
            fprintf(stderr, "Error: %s\n", err_buf);
            exit_code = EH_EXIT_CLI_OR_FATAL;
        } else {
            eh_file_list list;
            eh_file_list_init(&list);
            if (!eh_discover_file(cfg.file_path, &list, err_buf, sizeof(err_buf))) {
                fprintf(stderr, "Error: %s\n", err_buf);
                exit_code = EH_EXIT_CLI_OR_FATAL;
            } else {
                eh_run_stats stats;
                if (!eh_pool_hash_all(&list, (1u << target_alg), 1, true, !cfg.no_progress, &stats)) {
                    fprintf(stderr, "Error: hashing failed\n");
                    exit_code = EH_EXIT_CLI_OR_FATAL;
                } else {
                    const eh_file_result *res = &list.items[0];
                    bool matched = (res->status == EH_STATUS_OK) &&
                                   eh_hex_equals_ct(res->digests[target_alg], cfg.verify_hash);
                    FILE *out_fp = open_output_stream(cfg.output_path);
                    if (!out_fp) {
                        fprintf(stderr, "Error: cannot open output file for writing: %s\n", cfg.output_path);
                        exit_code = EH_EXIT_CLI_OR_FATAL;
                    } else {
                        bool wrote = eh_format_single_verify(out_fp, cfg.format, res,
                                                             target_alg, cfg.verify_hash, matched);
                        bool closed = close_output_stream(cfg.output_path, out_fp);
                        if (!wrote || !closed) {
                            fprintf(stderr, "Error: failed writing verification result\n");
                            exit_code = EH_EXIT_CLI_OR_FATAL;
                        } else if (res->status != EH_STATUS_OK) {
                            exit_code = EH_EXIT_HASH_ERRORS;
                        } else {
                            exit_code = matched ? EH_EXIT_OK : EH_EXIT_VERIFY_FAILED;
                        }
                    }
                }
            }
            eh_file_list_free(&list);
        }
    } else {
        /* EH_MODE_HASH_FILE or EH_MODE_HASH_DIR */
        eh_file_list list;
        eh_file_list_init(&list);
        bool is_single_file = (cfg.mode == EH_MODE_HASH_FILE);
        bool disc_ok = is_single_file
            ? eh_discover_file(cfg.file_path, &list, err_buf, sizeof(err_buf))
            : eh_discover_directory(cfg.dir_path, cfg.recursive, &list, err_buf, sizeof(err_buf));

        if (!disc_ok) {
            fprintf(stderr, "Error: %s\n", err_buf);
            exit_code = EH_EXIT_CLI_OR_FATAL;
        } else if (!eh_cli_check_output_against_list(&cfg, &list, err_buf, sizeof(err_buf))) {
            fprintf(stderr, "Security error: %s\n", err_buf);
            exit_code = EH_EXIT_CLI_OR_FATAL;
        } else {
            eh_run_stats stats;
            /* Only follow symlinks on explicit single --file; never inside --directory */
            if (!eh_pool_hash_all(&list, cfg.compute_mask, cfg.threads,
                                  is_single_file, !cfg.no_progress, &stats)) {
                fprintf(stderr, "Error: worker pool execution failed\n");
                exit_code = EH_EXIT_CLI_OR_FATAL;
            } else {
                eh_dup_report dups;
                bool have_dups = false;
                if (cfg.find_duplicates) {
                    if (!eh_find_duplicates(&list, &dups)) {
                        fprintf(stderr, "Error: duplicate analysis failed\n");
                        exit_code = EH_EXIT_CLI_OR_FATAL;
                    } else {
                        have_dups = true;
                    }
                }

                if (exit_code == EH_EXIT_OK && cfg.manifest_path) {
                    if (stats.error_files > 0 && !cfg.quiet) {
                        fprintf(stderr,
                                "Warning: %" PRIu64 " file(s) had errors and were excluded from manifest '%s'\n",
                                stats.error_files, cfg.manifest_path);
                    }
                    if (!eh_manifest_write(cfg.manifest_path, &list, cfg.alg_mask,
                                           cfg.recursive, err_buf, sizeof(err_buf))) {
                        fprintf(stderr, "Error: %s\n", err_buf);
                        exit_code = EH_EXIT_CLI_OR_FATAL;
                    } else if (!cfg.quiet) {
                        fprintf(stderr, "Manifest written: %s\n", cfg.manifest_path);
                    }
                }

                if (exit_code == EH_EXIT_OK) {
                    FILE *out_fp = open_output_stream(cfg.output_path);
                    if (!out_fp) {
                        fprintf(stderr, "Error: cannot open output file for writing: %s\n", cfg.output_path);
                        exit_code = EH_EXIT_CLI_OR_FATAL;
                    } else {
                        bool wrote = eh_format_hash_report(out_fp, cfg.format, &list, cfg.alg_mask,
                                                           &stats, have_dups ? &dups : NULL);
                        bool closed = close_output_stream(cfg.output_path, out_fp);
                        if (!wrote || !closed) {
                            fprintf(stderr, "Error: failed writing report\n");
                            exit_code = EH_EXIT_CLI_OR_FATAL;
                        } else if (stats.error_files > 0) {
                            exit_code = EH_EXIT_HASH_ERRORS;
                        }
                    }
                }

                if (have_dups) {
                    eh_dup_report_free(&dups);
                }
            }
        }
        eh_file_list_free(&list);
    }

    eh_config_free(&cfg);
    eh_platform_free_utf8_args(uargc, uargv);
    return exit_code;
}
