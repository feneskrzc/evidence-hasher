#include "eh_cli.h"
#include "eh_hash.h"
#include "eh_platform.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void eh_config_init(eh_config *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = EH_MODE_HASH_FILE;
    cfg->alg_mask = EH_MASK_SHA256;
    cfg->compute_mask = EH_MASK_SHA256;
    cfg->threads = eh_platform_cpu_count();
    cfg->format = EH_FMT_TABLE;
}

void eh_config_free(eh_config *cfg) {
    if (!cfg) return;
    free(cfg->file_path);
    free(cfg->dir_path);
    free(cfg->output_path);
    free(cfg->manifest_path);
    free(cfg->verify_manifest_path);
    free(cfg->verify_hash);
    memset(cfg, 0, sizeof(*cfg));
}

static bool assign_nonempty_opt(char **dst, const char *opt_name, const char *val,
                                char *err_buf, size_t err_size) {
    if (!val || val[0] == '\0') {
        snprintf(err_buf, err_size, "Option %s requires a non-empty value", opt_name);
        return false;
    }
    char *copy = eh_strdup(val);
    if (!copy) {
        snprintf(err_buf, err_size, "Out of memory");
        return false;
    }
    free(*dst);
    *dst = copy;
    return true;
}

static bool parse_alg_list(const char *arg, uint32_t *out_mask,
                           char *err_buf, size_t err_size) {
    if (!arg || arg[0] == '\0') {
        snprintf(err_buf, err_size, "Empty algorithm list");
        return false;
    }

    uint32_t mask = 0;
    const char *p = arg;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == 0 || len >= 32) {
            snprintf(err_buf, err_size, "Invalid algorithm name in '%s'", arg);
            return false;
        }
        char token[32];
        memcpy(token, p, len);
        token[len] = '\0';

        uint32_t single = 0;
        if (!eh_alg_parse_name(token, &single)) {
            snprintf(err_buf, err_size,
                     "Unknown algorithm '%s'. Supported: md5, sha1, sha256, sha512, sha3-256, sha3-512, blake2b, crc32, all",
                     token);
            return false;
        }
        mask |= single;

        if (!comma) break;
        p = comma + 1;
        if (*p == '\0') {
            snprintf(err_buf, err_size, "Trailing comma in algorithm list '%s'", arg);
            return false;
        }
    }

    *out_mask = mask;
    return true;
}

static bool parse_threads(const char *arg, uint32_t *out_threads,
                          char *err_buf, size_t err_size) {
    if (!arg || arg[0] == '\0') {
        snprintf(err_buf, err_size, "Invalid thread count");
        return false;
    }
    for (const char *p = arg; *p; ++p) {
        if (!isdigit((unsigned char)*p)) {
            snprintf(err_buf, err_size,
                     "Thread count must be a positive integer between 1 and %d", EH_MAX_THREADS);
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(arg, &end, 10);
    if (errno != 0 || !end || *end != '\0' || val == 0 || val > EH_MAX_THREADS) {
        snprintf(err_buf, err_size,
                 "Thread count must be an integer between 1 and %d", EH_MAX_THREADS);
        return false;
    }
    *out_threads = (uint32_t)val;
    return true;
}

static bool parse_format(const char *arg, eh_output_format *out_fmt,
                         char *err_buf, size_t err_size) {
    if (!arg || arg[0] == '\0') {
        snprintf(err_buf, err_size, "Missing format value");
        return false;
    }
    if (eh_strcasecmp(arg, "table") == 0) {
        *out_fmt = EH_FMT_TABLE;
        return true;
    }
    if (eh_strcasecmp(arg, "csv") == 0) {
        *out_fmt = EH_FMT_CSV;
        return true;
    }
    if (eh_strcasecmp(arg, "json") == 0) {
        *out_fmt = EH_FMT_JSON;
        return true;
    }
    snprintf(err_buf, err_size, "Unknown format '%s'. Supported: table, csv, json", arg);
    return false;
}

bool eh_cli_parse(int argc, char **argv, eh_config *cfg,
                  char *err_buf, size_t err_size) {
    if (!cfg) return false;
    if (argc <= 1) {
        cfg->show_help = true;
        return true;
    }

    uint32_t accumulated_algs = 0;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            cfg->show_help = true;
            return true;
        }
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--version") == 0) {
            cfg->show_version = true;
            return true;
        }
        if (strcmp(arg, "-f") == 0 || strcmp(arg, "--file") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option %s requires a file path", arg);
                return false;
            }
            if (!assign_nonempty_opt(&cfg->file_path, arg, argv[i], err_buf, err_size)) return false;
            continue;
        }
        if (strcmp(arg, "-d") == 0 || strcmp(arg, "--directory") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option %s requires a directory path", arg);
                return false;
            }
            if (!assign_nonempty_opt(&cfg->dir_path, arg, argv[i], err_buf, err_size)) return false;
            continue;
        }
        if (strcmp(arg, "-r") == 0 || strcmp(arg, "--recursive") == 0) {
            cfg->recursive = true;
            continue;
        }
        if (strcmp(arg, "-a") == 0 || strcmp(arg, "--algorithm") == 0 ||
            strcmp(arg, "--algorithms") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option %s requires an algorithm name or list", arg);
                return false;
            }
            uint32_t m = 0;
            if (!parse_alg_list(argv[i], &m, err_buf, err_size)) {
                return false;
            }
            accumulated_algs |= m;
            cfg->alg_explicit = true;
            continue;
        }
        if (strcmp(arg, "-t") == 0 || strcmp(arg, "--threads") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option %s requires a thread count", arg);
                return false;
            }
            if (!parse_threads(argv[i], &cfg->threads, err_buf, err_size)) {
                return false;
            }
            cfg->threads_explicit = true;
            continue;
        }
        if (strcmp(arg, "--duplicates") == 0) {
            cfg->find_duplicates = true;
            continue;
        }
        if (strcmp(arg, "--format") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option --format requires one of: table, csv, json");
                return false;
            }
            if (!parse_format(argv[i], &cfg->format, err_buf, err_size)) {
                return false;
            }
            continue;
        }
        if (strcmp(arg, "-o") == 0 || strcmp(arg, "--output") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option %s requires an output path", arg);
                return false;
            }
            if (!assign_nonempty_opt(&cfg->output_path, arg, argv[i], err_buf, err_size)) return false;
            continue;
        }
        if (strcmp(arg, "--manifest") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option --manifest requires an output file path");
                return false;
            }
            if (!assign_nonempty_opt(&cfg->manifest_path, arg, argv[i], err_buf, err_size)) return false;
            continue;
        }
        if (strcmp(arg, "--verify-manifest") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option --verify-manifest requires a manifest file path");
                return false;
            }
            if (!assign_nonempty_opt(&cfg->verify_manifest_path, arg, argv[i], err_buf, err_size)) return false;
            continue;
        }
        if (strcmp(arg, "--verify-hash") == 0) {
            if (++i >= argc) {
                snprintf(err_buf, err_size, "Option --verify-hash requires an expected hex digest");
                return false;
            }
            if (!assign_nonempty_opt(&cfg->verify_hash, arg, argv[i], err_buf, err_size)) return false;
            continue;
        }
        if (strcmp(arg, "--no-progress") == 0) {
            cfg->no_progress = true;
            continue;
        }
        if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
            cfg->quiet = true;
            cfg->no_progress = true;
            continue;
        }

        snprintf(err_buf, err_size, "Unknown argument: %s (use --help for usage)", arg);
        return false;
    }

    if (cfg->alg_explicit) {
        cfg->alg_mask = accumulated_algs;
    } else {
        cfg->alg_mask = EH_MASK_SHA256;
    }
    cfg->compute_mask = cfg->alg_mask;
    if (cfg->find_duplicates) {
        cfg->compute_mask |= EH_MASK_SHA256;
    }

    if (cfg->verify_manifest_path) {
        if (cfg->file_path || cfg->verify_hash || cfg->manifest_path ||
            cfg->find_duplicates || cfg->alg_explicit || cfg->recursive) {
            snprintf(err_buf, err_size,
                     "--verify-manifest cannot be combined with --file, --verify-hash, --manifest, --algorithm, --duplicates, or --recursive");
            return false;
        }
        if (!cfg->dir_path) {
            snprintf(err_buf, err_size,
                     "--verify-manifest requires --directory <PATH>");
            return false;
        }
        cfg->mode = EH_MODE_VERIFY_MANIFEST;
        return true;
    }

    if (cfg->file_path && cfg->dir_path) {
        snprintf(err_buf, err_size, "Specify either --file or --directory, not both");
        return false;
    }
    if (!cfg->file_path && !cfg->dir_path) {
        snprintf(err_buf, err_size, "Specify --file <PATH>, --directory <PATH>, or --verify-manifest <PATH>");
        return false;
    }

    if (cfg->file_path && cfg->recursive) {
        snprintf(err_buf, err_size, "--recursive can only be used with --directory");
        return false;
    }

    if (cfg->verify_hash) {
        if (!cfg->file_path) {
            snprintf(err_buf, err_size, "--verify-hash requires --file <PATH>");
            return false;
        }
        if (cfg->manifest_path || cfg->find_duplicates) {
            snprintf(err_buf, err_size, "--verify-hash cannot be combined with --manifest or --duplicates");
            return false;
        }
        cfg->mode = EH_MODE_VERIFY_HASH;
        return true;
    }

    if (cfg->file_path) {
        cfg->mode = EH_MODE_HASH_FILE;
        if (!cfg->threads_explicit) {
            cfg->threads = 1;
        }
    } else {
        cfg->mode = EH_MODE_HASH_DIR;
    }
    return true;
}

static bool check_single_output_against_evidence(const char *out_path,
                                                 const char *label,
                                                 const eh_config *cfg,
                                                 char *err_buf, size_t err_size) {
    if (!out_path) return true;

    /* Block writing through symlinks (prevents dangling-symlink redirection into evidence dir) */
    if (eh_path_is_symlink(out_path)) {
        snprintf(err_buf, err_size,
                 "Refusing to write %s '%s': destination is a symbolic link",
                 label, out_path);
        return false;
    }

    char *out_resolved = eh_path_resolve_target(out_path, err_buf, err_size);
    if (!out_resolved) {
        return false;
    }

    eh_file_stat out_st;
    bool out_exists = eh_path_stat(out_path, true, &out_st, NULL, 0);

    if (cfg->file_path) {
        char *src_canon = eh_path_canonical(cfg->file_path, NULL, 0);
        eh_file_stat src_st;
        bool src_ok = eh_path_stat(cfg->file_path, true, &src_st, NULL, 0);

        bool conflict = false;
        if (src_canon && eh_path_is_equal_or_inside(out_resolved, src_canon)) {
            conflict = true;
        }
        if (out_exists && src_ok && eh_file_id_equal(&out_st.id, &src_st.id)) {
            conflict = true;
        }
        free(src_canon);

        if (conflict) {
            free(out_resolved);
            snprintf(err_buf, err_size,
                     "Refusing to write %s '%s': target matches source evidence file '%s'",
                     label, out_path, cfg->file_path);
            return false;
        }
    }

    if (cfg->dir_path) {
        char *dir_canon = eh_path_canonical(cfg->dir_path, NULL, 0);
        if (dir_canon) {
            bool inside = eh_path_is_equal_or_inside(out_resolved, dir_canon);
            free(dir_canon);
            if (inside) {
                free(out_resolved);
                snprintf(err_buf, err_size,
                         "Refusing to write %s '%s': destination is inside source evidence directory '%s'",
                         label, out_path, cfg->dir_path);
                return false;
            }
        }
    }

    if (cfg->verify_manifest_path) {
        char *m_canon = eh_path_canonical(cfg->verify_manifest_path, NULL, 0);
        eh_file_stat m_st;
        bool m_ok = eh_path_stat(cfg->verify_manifest_path, true, &m_st, NULL, 0);
        bool same = false;
        if (m_canon && eh_path_is_equal_or_inside(out_resolved, m_canon)) {
            same = true;
        }
        if (out_exists && m_ok && eh_file_id_equal(&out_st.id, &m_st.id)) {
            same = true;
        }
        free(m_canon);
        if (same) {
            free(out_resolved);
            snprintf(err_buf, err_size,
                     "Refusing to write %s '%s': destination matches input manifest '%s'",
                     label, out_path, cfg->verify_manifest_path);
            return false;
        }
    }

    free(out_resolved);
    return true;
}

bool eh_cli_check_output_safety(const eh_config *cfg,
                                char *err_buf, size_t err_size) {
    if (!cfg) return false;
    if (!check_single_output_against_evidence(cfg->output_path, "output file", cfg, err_buf, err_size)) {
        return false;
    }
    if (!check_single_output_against_evidence(cfg->manifest_path, "manifest file", cfg, err_buf, err_size)) {
        return false;
    }

    /* Prevent --output and --manifest from targeting the same destination file (including hard links) */
    if (cfg->output_path && cfg->manifest_path) {
        char *o_res = eh_path_resolve_target(cfg->output_path, err_buf, err_size);
        char *m_res = eh_path_resolve_target(cfg->manifest_path, err_buf, err_size);
        bool collide = false;
        if (o_res && m_res &&
            eh_path_is_equal_or_inside(o_res, m_res) &&
            eh_path_is_equal_or_inside(m_res, o_res)) {
            collide = true;
        }
        eh_file_stat o_st, m_st;
        if (eh_path_stat(cfg->output_path, false, &o_st, NULL, 0) &&
            eh_path_stat(cfg->manifest_path, false, &m_st, NULL, 0) &&
            eh_file_id_equal(&o_st.id, &m_st.id)) {
            collide = true;
        }
        free(o_res);
        free(m_res);
        if (collide) {
            snprintf(err_buf, err_size,
                     "Refusing to use the same destination for both --output and --manifest");
            return false;
        }
    }

    return true;
}

static bool check_out_id_against_list(const char *out_path, const char *label,
                                      const eh_file_list *list,
                                      char *err_buf, size_t err_size) {
    if (!out_path || !list || list->count == 0) return true;
    eh_file_stat out_st;
    if (!eh_path_stat(out_path, false, &out_st, NULL, 0) || !out_st.id.valid) {
        return true;
    }
    for (size_t i = 0; i < list->count; ++i) {
        eh_file_stat f_st;
        if (eh_path_stat(list->items[i].path, false, &f_st, NULL, 0) &&
            eh_file_id_equal(&out_st.id, &f_st.id)) {
            snprintf(err_buf, err_size,
                     "Refusing to write %s '%s': destination is a hard link to source evidence '%s'",
                     label, out_path, list->items[i].rel_path);
            return false;
        }
    }
    return true;
}

bool eh_cli_check_output_against_list(const eh_config *cfg,
                                      const eh_file_list *list,
                                      char *err_buf, size_t err_size) {
    if (!cfg || !list) return true;
    if (!check_out_id_against_list(cfg->output_path, "output file", list, err_buf, err_size)) {
        return false;
    }
    if (!check_out_id_against_list(cfg->manifest_path, "manifest file", list, err_buf, err_size)) {
        return false;
    }
    return true;
}

void eh_cli_print_version(void) {
    char crypto_ver[160];
    eh_crypto_versions(crypto_ver, sizeof(crypto_ver));
    printf("%s %s\n", EH_APP_NAME, EH_APP_VERSION);
    printf("Crypto backend: %s\n", crypto_ver);
    printf("License: MIT | Developer: Fehmi Enes Kirazci\n");
}

void eh_cli_print_help(void) {
    printf(
        "%s v%s - Digital Forensics File & Directory Hashing Utility\n\n"
        "USAGE:\n"
        "  evidence-hasher --file <PATH> [OPTIONS]\n"
        "  evidence-hasher --directory <PATH> [OPTIONS]\n"
        "  evidence-hasher --verify-manifest <MANIFEST> --directory <PATH> [OPTIONS]\n\n"
        "OPTIONS:\n"
        "  -f, --file <PATH>            Hash a single file (strictly read-only)\n"
        "  -d, --directory <PATH>       Hash files in a directory (or verification root)\n"
        "  -r, --recursive              Recursively traverse subdirectories\n"
        "  -a, --algorithm <LIST>       Comma-separated algorithms (default: sha256)\n"
        "                               Supported: md5, sha1, sha256, sha512,\n"
        "                               sha3-256, sha3-512, blake2b, crc32, all\n"
        "  -t, --threads <N>            Worker thread count (1-%d, default: CPU count)\n"
        "      --duplicates             Group duplicate files by SHA-256 hash\n"
        "      --format <FMT>           Output format: table (default), csv, json\n"
        "  -o, --output <PATH>          Write report to file (blocks evidence overwrite)\n"
        "      --manifest <PATH>        Write JSON forensic hash manifest (relative paths)\n"
        "      --verify-manifest <P>    Verify directory integrity against JSON manifest\n"
        "      --verify-hash <HEX>      Verify single file against expected hex digest\n"
        "      --no-progress            Disable progress/throughput status on stderr\n"
        "  -q, --quiet                  Suppress informational stderr output\n"
        "  -h, --help                   Show this help message\n"
        "  -v, --version                Show version and cryptographic library info\n\n"
        "EXAMPLES:\n"
        "  evidence-hasher --file evidence.E01\n"
        "  evidence-hasher --file sample.bin --algorithm all\n"
        "  evidence-hasher --directory ./evidence --recursive\n"
        "  evidence-hasher --directory ./evidence --algorithm md5,sha256 --threads 8\n"
        "  evidence-hasher --directory ./evidence --duplicates\n"
        "  evidence-hasher --directory ./evidence --format csv --output hashes.csv\n"
        "  evidence-hasher --directory ./evidence --manifest evidence.json\n"
        "  evidence-hasher --verify-manifest evidence.json --directory ./evidence\n"
        "  evidence-hasher --file sample.bin --verify-hash <SHA256_HEX>\n\n"
        "CRYPTOGRAPHIC NOTE:\n"
        "  MD5, SHA-1, and CRC32 are provided for legacy forensic compatibility and\n"
        "  fast error detection only. They are NOT sufficient alone for secure\n"
        "  cryptographic integrity verification. Use SHA-256, SHA-512, SHA3-256,\n"
        "  SHA3-512, or BLAKE2b for evidentiary integrity.\n\n"
        "EXIT CODES:\n"
        "  0  Success / verification passed\n"
        "  1  CLI error or fatal runtime failure\n"
        "  2  Hash or manifest verification failed\n"
        "  3  One or more files unreadable, modified during hashing, or symlink loop\n",
        EH_APP_NAME, EH_APP_VERSION, EH_MAX_THREADS);
}
