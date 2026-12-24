#include "eh_manifest.h"
#include "eh_format.h"
#include "eh_hash.h"
#include "eh_platform.h"
#include "eh_pool.h"

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Maximum manifest file size (64 MiB) to defend against resource exhaustion */
#define EH_MAX_MANIFEST_BYTES (64u * 1024u * 1024u)
#define EH_MAX_JSON_DEPTH     32

/* ========================================================================= */
/* PATH TRAVERSAL PROTECTION                                                 */
/* ========================================================================= */

bool eh_manifest_path_is_safe(const char *rel_path) {
    if (!rel_path || rel_path[0] == '\0') {
        return false;
    }

    /* Canonical manifests strictly use forward-slash relative paths */
    if (rel_path[0] == '/' || rel_path[0] == '\\') {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)rel_path; *p; ++p) {
        if (*p < 0x20u || *p == ':' || *p == '\\') {
            return false;
        }
    }

    const char *seg_start = rel_path;
    for (;;) {
        const char *p = seg_start;
        while (*p && *p != '/') {
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 0) {
            return false; /* Reject empty segments (double or trailing slash) */
        }
        if ((seg_len == 1 && seg_start[0] == '.') ||
            (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.')) {
            return false; /* Reject "." and ".." segments */
        }
        if (*p == '\0') break;
        seg_start = p + 1;
    }

    return true;
}

/* ========================================================================= */
/* MANIFEST WRITER                                                           */
/* ========================================================================= */

bool eh_manifest_write(const char *manifest_path,
                       const eh_file_list *list,
                       uint32_t alg_mask,
                       bool recursive,
                       char *err_buf, size_t err_size) {
    if (!manifest_path || !list) {
        snprintf(err_buf, err_size, "Invalid arguments to manifest writer");
        return false;
    }

    FILE *fp = eh_fopen_utf8(manifest_path, "wb");
    if (!fp) {
        snprintf(err_buf, err_size, "Cannot create manifest file: %s", manifest_path);
        return false;
    }

    size_t valid_count = 0;
    for (size_t i = 0; i < list->count; ++i) {
        if (list->items[i].status == EH_STATUS_OK) {
            valid_count++;
        }
    }

    char ts[32];
    eh_platform_utc_iso8601(ts, sizeof(ts));

    fputs("{\n", fp);
    fputs("  \"schema_version\": ", fp);
    eh_json_write_escaped(fp, EH_SCHEMA_VER);
    fputs(",\n  \"tool\": ", fp);
    eh_json_write_escaped(fp, EH_APP_NAME);
    fputs(",\n  \"tool_version\": ", fp);
    eh_json_write_escaped(fp, EH_APP_VERSION);
    fputs(",\n  \"generated_utc\": ", fp);
    eh_json_write_escaped(fp, ts);
    fprintf(fp, ",\n  \"recursive\": %s", recursive ? "true" : "false");

    fputs(",\n  \"algorithms\": [", fp);
    bool first_alg = true;
    for (int a = 0; a < EH_ALG_COUNT; ++a) {
        if ((alg_mask & (1u << a)) == 0) continue;
        if (!first_alg) fputs(", ", fp);
        eh_json_write_escaped(fp, eh_alg_get_info((eh_alg_id)a)->name);
        first_alg = false;
    }
    fprintf(fp, "],\n  \"entry_count\": %zu,\n  \"entries\": [\n", valid_count);

    size_t written = 0;
    for (size_t i = 0; i < list->count; ++i) {
        const eh_file_result *r = &list->items[i];
        if (r->status != EH_STATUS_OK) continue;

        fputs("    {\n      \"path\": ", fp);
        eh_json_write_escaped(fp, r->rel_path ? r->rel_path : "");
        fprintf(fp, ",\n      \"size\": %" PRIu64 ",\n      \"hashes\": {", r->size);
        bool first_h = true;
        for (int a = 0; a < EH_ALG_COUNT; ++a) {
            if ((alg_mask & (1u << a)) == 0) continue;
            if (!first_h) fputs(",", fp);
            fputs("\n        ", fp);
            eh_json_write_escaped(fp, eh_alg_get_info((eh_alg_id)a)->name);
            fputs(": ", fp);
            eh_json_write_escaped(fp, r->digests[a]);
            first_h = false;
        }
        if (!first_h) fputs("\n      ", fp);
        fputs("}\n    }", fp);
        written++;
        if (written < valid_count) fputc(',', fp);
        fputc('\n', fp);
    }
    fputs("  ]\n}\n", fp);

    bool ok = (fflush(fp) == 0) && (ferror(fp) == 0);
    if (fclose(fp) != 0) ok = false;
    if (!ok) {
        snprintf(err_buf, err_size, "I/O error writing manifest file: %s", manifest_path);
    }
    return ok;
}

/* ========================================================================= */
/* STRICT MINIMAL JSON PARSER FOR MANIFESTS                                  */
/* ========================================================================= */

typedef struct {
    char *rel_path;
    uint64_t size;
    uint32_t alg_mask;
    char digests[EH_ALG_COUNT][EH_MAX_HEX_LEN];
    bool has_path;
    bool has_size;
    bool has_hashes;
} manifest_entry;

typedef struct {
    manifest_entry *entries;
    size_t count;
    size_t capacity;
    uint32_t alg_mask;
    bool recursive;
    bool has_recursive;
} parsed_manifest;

static void parsed_manifest_free(parsed_manifest *pm) {
    if (!pm) return;
    for (size_t i = 0; i < pm->count; ++i) {
        free(pm->entries[i].rel_path);
    }
    free(pm->entries);
    memset(pm, 0, sizeof(*pm));
}

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    int depth;
    char *err;
    size_t err_size;
} json_cursor;

static void jp_err(json_cursor *jc, const char *msg) {
    if (jc->err && jc->err_size > 0 && jc->err[0] == '\0') {
        snprintf(jc->err, jc->err_size, "Manifest JSON error at offset %zu: %s", jc->pos, msg);
    }
}

static void jp_skip_ws(json_cursor *jc) {
    while (jc->pos < jc->len) {
        char c = jc->src[jc->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            jc->pos++;
        } else {
            break;
        }
    }
}

static bool jp_expect(json_cursor *jc, char ch) {
    jp_skip_ws(jc);
    if (jc->pos >= jc->len || jc->src[jc->pos] != ch) {
        char msg[64];
        snprintf(msg, sizeof(msg), "expected '%c'", ch);
        jp_err(jc, msg);
        return false;
    }
    jc->pos++;
    return true;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool jp_parse_hex4(json_cursor *jc, uint32_t *out) {
    if (jc->pos + 4 > jc->len) {
        jp_err(jc, "truncated \\uXXXX escape");
        return false;
    }
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        int n = hex_nibble(jc->src[jc->pos++]);
        if (n < 0) {
            jp_err(jc, "invalid hex digit in \\uXXXX escape");
            return false;
        }
        v = (v << 4) | (uint32_t)n;
    }
    *out = v;
    return true;
}

static bool sb_append_byte(char **buf, size_t *len, size_t *cap, char b) {
    if (*len + 2 > *cap) {
        size_t ncap = (*cap == 0) ? 64u : 0u;
        if (*cap > 0 && eh_mul_overflow_size(*cap, 2u, &ncap)) return false;
        char *tmp = (char *)realloc(*buf, ncap);
        if (!tmp) return false;
        *buf = tmp;
        *cap = ncap;
    }
    (*buf)[(*len)++] = b;
    (*buf)[*len] = '\0';
    return true;
}

static bool sb_append_utf8(char **buf, size_t *len, size_t *cap, uint32_t cp) {
    if (cp == 0) return false;
    if (cp <= 0x7Fu) {
        return sb_append_byte(buf, len, cap, (char)cp);
    }
    if (cp <= 0x7FFu) {
        return sb_append_byte(buf, len, cap, (char)(0xC0u | (cp >> 6))) &&
               sb_append_byte(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    }
    if (cp <= 0xFFFFu) {
        return sb_append_byte(buf, len, cap, (char)(0xE0u | (cp >> 12))) &&
               sb_append_byte(buf, len, cap, (char)(0x80u | ((cp >> 6) & 0x3Fu))) &&
               sb_append_byte(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    }
    if (cp <= 0x10FFFFu) {
        return sb_append_byte(buf, len, cap, (char)(0xF0u | (cp >> 18))) &&
               sb_append_byte(buf, len, cap, (char)(0x80u | ((cp >> 12) & 0x3Fu))) &&
               sb_append_byte(buf, len, cap, (char)(0x80u | ((cp >> 6) & 0x3Fu))) &&
               sb_append_byte(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    }
    return false;
}

static bool validate_utf8_bytes(const unsigned char *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned char b0 = s[i];
        if (b0 < 0x80u) {
            i++;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= len || (s[i + 1] & 0xC0u) != 0x80u) return false;
            i += 2;
        } else if (b0 == 0xE0u) {
            if (i + 2 >= len || s[i + 1] < 0xA0u || s[i + 1] > 0xBFu || (s[i + 2] & 0xC0u) != 0x80u) return false;
            i += 3;
        } else if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
            if (i + 2 >= len || (s[i + 1] & 0xC0u) != 0x80u || (s[i + 2] & 0xC0u) != 0x80u) return false;
            i += 3;
        } else if (b0 == 0xEDu) {
            if (i + 2 >= len || s[i + 1] < 0x80u || s[i + 1] > 0x9Fu || (s[i + 2] & 0xC0u) != 0x80u) return false;
            i += 3;
        } else if (b0 == 0xF0u) {
            if (i + 3 >= len || s[i + 1] < 0x90u || s[i + 1] > 0xBFu || (s[i + 2] & 0xC0u) != 0x80u || (s[i + 3] & 0xC0u) != 0x80u) return false;
            i += 4;
        } else if (b0 >= 0xF1u && b0 <= 0xF3u) {
            if (i + 3 >= len || (s[i + 1] & 0xC0u) != 0x80u || (s[i + 2] & 0xC0u) != 0x80u || (s[i + 3] & 0xC0u) != 0x80u) return false;
            i += 4;
        } else if (b0 == 0xF4u) {
            if (i + 3 >= len || s[i + 1] < 0x80u || s[i + 1] > 0x8Fu || (s[i + 2] & 0xC0u) != 0x80u || (s[i + 3] & 0xC0u) != 0x80u) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

static char *jp_parse_string(json_cursor *jc) {
    if (!jp_expect(jc, '"')) return NULL;

    char *buf = (char *)malloc(64);
    if (!buf) {
        jp_err(jc, "out of memory");
        return NULL;
    }
    buf[0] = '\0';
    size_t len = 0;
    size_t cap = 64;

    while (jc->pos < jc->len) {
        unsigned char c = (unsigned char)jc->src[jc->pos++];
        if (c == '"') {
            if (!validate_utf8_bytes((const unsigned char *)buf, len)) {
                free(buf);
                jp_err(jc, "invalid UTF-8 byte sequence in string");
                return NULL;
            }
            return buf;
        }
        if (c < 0x20u) {
            free(buf);
            jp_err(jc, "unescaped control character in string");
            return NULL;
        }
        if (c == '\\') {
            if (jc->pos >= jc->len) {
                free(buf);
                jp_err(jc, "unterminated escape sequence");
                return NULL;
            }
            char esc = jc->src[jc->pos++];
            switch (esc) {
                case '"':  if (!sb_append_byte(&buf, &len, &cap, '"'))  goto oom; break;
                case '\\': if (!sb_append_byte(&buf, &len, &cap, '\\')) goto oom; break;
                case '/':  if (!sb_append_byte(&buf, &len, &cap, '/'))  goto oom; break;
                case 'b':  if (!sb_append_byte(&buf, &len, &cap, '\b')) goto oom; break;
                case 'f':  if (!sb_append_byte(&buf, &len, &cap, '\f')) goto oom; break;
                case 'n':  if (!sb_append_byte(&buf, &len, &cap, '\n')) goto oom; break;
                case 'r':  if (!sb_append_byte(&buf, &len, &cap, '\r')) goto oom; break;
                case 't':  if (!sb_append_byte(&buf, &len, &cap, '\t')) goto oom; break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!jp_parse_hex4(jc, &cp)) {
                        free(buf);
                        return NULL;
                    }
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (jc->pos + 2 > jc->len || jc->src[jc->pos] != '\\' || jc->src[jc->pos + 1] != 'u') {
                            free(buf);
                            jp_err(jc, "missing low surrogate in \\uXXXX");
                            return NULL;
                        }
                        jc->pos += 2;
                        uint32_t low = 0;
                        if (!jp_parse_hex4(jc, &low) || low < 0xDC00u || low > 0xDFFFu) {
                            free(buf);
                            jp_err(jc, "invalid low surrogate in \\uXXXX");
                            return NULL;
                        }
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        free(buf);
                        jp_err(jc, "unexpected low surrogate");
                        return NULL;
                    }
                    if (!sb_append_utf8(&buf, &len, &cap, cp)) {
                        free(buf);
                        jp_err(jc, "invalid Unicode codepoint or NUL in string");
                        return NULL;
                    }
                    break;
                }
                default:
                    free(buf);
                    jp_err(jc, "invalid escape character");
                    return NULL;
            }
        } else {
            if (!sb_append_byte(&buf, &len, &cap, (char)c)) goto oom;
        }
    }

    free(buf);
    jp_err(jc, "unterminated string");
    return NULL;

oom:
    free(buf);
    jp_err(jc, "out of memory");
    return NULL;
}

static bool jp_parse_uint64(json_cursor *jc, uint64_t *out) {
    jp_skip_ws(jc);
    if (jc->pos >= jc->len || !isdigit((unsigned char)jc->src[jc->pos])) {
        jp_err(jc, "expected unsigned integer");
        return false;
    }
    /* RFC 8259 forbids leading zeros like 01 */
    if (jc->src[jc->pos] == '0' && jc->pos + 1 < jc->len &&
        isdigit((unsigned char)jc->src[jc->pos + 1])) {
        jp_err(jc, "leading zeros are not permitted in JSON numbers");
        return false;
    }
    uint64_t v = 0;
    while (jc->pos < jc->len && isdigit((unsigned char)jc->src[jc->pos])) {
        uint64_t digit = (uint64_t)(jc->src[jc->pos] - '0');
        if (v > (UINT64_MAX - digit) / 10u) {
            jp_err(jc, "uint64 overflow");
            return false;
        }
        v = v * 10u + digit;
        jc->pos++;
    }
    *out = v;
    return true;
}

static bool jp_parse_bool(json_cursor *jc, bool *out) {
    jp_skip_ws(jc);
    if (jc->pos + 4 <= jc->len && memcmp(jc->src + jc->pos, "true", 4) == 0) {
        jc->pos += 4;
        *out = true;
        return true;
    }
    if (jc->pos + 5 <= jc->len && memcmp(jc->src + jc->pos, "false", 5) == 0) {
        jc->pos += 5;
        *out = false;
        return true;
    }
    jp_err(jc, "expected boolean value");
    return false;
}

static bool jp_skip_value(json_cursor *jc);

static bool jp_skip_value(json_cursor *jc) {
    jp_skip_ws(jc);
    if (jc->pos >= jc->len) {
        jp_err(jc, "unexpected end of input");
        return false;
    }
    if (jc->depth >= EH_MAX_JSON_DEPTH) {
        jp_err(jc, "maximum JSON nesting depth exceeded");
        return false;
    }
    char c = jc->src[jc->pos];
    if (c == '"') {
        char *s = jp_parse_string(jc);
        if (!s) return false;
        free(s);
        return true;
    }
    if (c == '{') {
        jc->pos++;
        jc->depth++;
        jp_skip_ws(jc);
        if (jc->pos < jc->len && jc->src[jc->pos] == '}') {
            jc->pos++;
            jc->depth--;
            return true;
        }
        for (;;) {
            char *k = jp_parse_string(jc);
            if (!k) return false;
            free(k);
            if (!jp_expect(jc, ':')) return false;
            if (!jp_skip_value(jc)) return false;
            jp_skip_ws(jc);
            if (jc->pos < jc->len && jc->src[jc->pos] == ',') {
                jc->pos++;
                continue;
            }
            if (jc->pos < jc->len && jc->src[jc->pos] == '}') {
                jc->pos++;
                jc->depth--;
                return true;
            }
            jp_err(jc, "expected ',' or '}' in object");
            return false;
        }
    }
    if (c == '[') {
        jc->pos++;
        jc->depth++;
        jp_skip_ws(jc);
        if (jc->pos < jc->len && jc->src[jc->pos] == ']') {
            jc->pos++;
            jc->depth--;
            return true;
        }
        for (;;) {
            if (!jp_skip_value(jc)) return false;
            jp_skip_ws(jc);
            if (jc->pos < jc->len && jc->src[jc->pos] == ',') {
                jc->pos++;
                continue;
            }
            if (jc->pos < jc->len && jc->src[jc->pos] == ']') {
                jc->pos++;
                jc->depth--;
                return true;
            }
            jp_err(jc, "expected ',' or ']' in array");
            return false;
        }
    }
    if (c == 't' && jc->pos + 4 <= jc->len && memcmp(jc->src + jc->pos, "true", 4) == 0) {
        jc->pos += 4;
        return true;
    }
    if (c == 'f' && jc->pos + 5 <= jc->len && memcmp(jc->src + jc->pos, "false", 5) == 0) {
        jc->pos += 5;
        return true;
    }
    if (c == 'n' && jc->pos + 4 <= jc->len && memcmp(jc->src + jc->pos, "null", 4) == 0) {
        jc->pos += 4;
        return true;
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        if (c == '-') jc->pos++;
        if (jc->pos >= jc->len || !isdigit((unsigned char)jc->src[jc->pos])) {
            jp_err(jc, "invalid number");
            return false;
        }
        if (jc->src[jc->pos] == '0' && jc->pos + 1 < jc->len &&
            isdigit((unsigned char)jc->src[jc->pos + 1])) {
            jp_err(jc, "leading zeros are not permitted in JSON numbers");
            return false;
        }
        while (jc->pos < jc->len && isdigit((unsigned char)jc->src[jc->pos])) jc->pos++;
        if (jc->pos < jc->len && jc->src[jc->pos] == '.') {
            jc->pos++;
            if (jc->pos >= jc->len || !isdigit((unsigned char)jc->src[jc->pos])) {
                jp_err(jc, "invalid number fraction");
                return false;
            }
            while (jc->pos < jc->len && isdigit((unsigned char)jc->src[jc->pos])) jc->pos++;
        }
        if (jc->pos < jc->len && (jc->src[jc->pos] == 'e' || jc->src[jc->pos] == 'E')) {
            jc->pos++;
            if (jc->pos < jc->len && (jc->src[jc->pos] == '+' || jc->src[jc->pos] == '-')) jc->pos++;
            if (jc->pos >= jc->len || !isdigit((unsigned char)jc->src[jc->pos])) {
                jp_err(jc, "invalid number exponent");
                return false;
            }
            while (jc->pos < jc->len && isdigit((unsigned char)jc->src[jc->pos])) jc->pos++;
        }
        return true;
    }

    jp_err(jc, "unexpected token");
    return false;
}

static bool parse_entry_hashes(json_cursor *jc, manifest_entry *entry) {
    if (!jp_expect(jc, '{')) return false;
    jp_skip_ws(jc);
    if (jc->pos < jc->len && jc->src[jc->pos] == '}') {
        jc->pos++;
        return true;
    }
    for (;;) {
        char *alg_name = jp_parse_string(jc);
        if (!alg_name) return false;
        if (!jp_expect(jc, ':')) {
            free(alg_name);
            return false;
        }
        char *hex = jp_parse_string(jc);
        if (!hex) {
            free(alg_name);
            return false;
        }
        uint32_t mask = 0;
        if (!eh_alg_parse_name(alg_name, &mask) || mask == EH_MASK_ALL) {
            free(alg_name);
            free(hex);
            jp_err(jc, "unknown algorithm in manifest entry");
            return false;
        }
        if ((entry->alg_mask & mask) != 0) {
            free(alg_name);
            free(hex);
            jp_err(jc, "duplicate algorithm key in manifest entry hashes");
            return false;
        }
        for (int a = 0; a < EH_ALG_COUNT; ++a) {
            if (mask == (1u << a)) {
                const eh_alg_info *info = eh_alg_get_info((eh_alg_id)a);
                if (!eh_hex_is_valid(hex, info->digest_bytes * 2)) {
                    free(alg_name);
                    free(hex);
                    jp_err(jc, "invalid digest hex length or characters in manifest");
                    return false;
                }
                snprintf(entry->digests[a], EH_MAX_HEX_LEN, "%s", hex);
                entry->alg_mask |= mask;
                break;
            }
        }
        free(alg_name);
        free(hex);

        jp_skip_ws(jc);
        if (jc->pos < jc->len && jc->src[jc->pos] == ',') {
            jc->pos++;
            continue;
        }
        if (jc->pos < jc->len && jc->src[jc->pos] == '}') {
            jc->pos++;
            return true;
        }
        jp_err(jc, "expected ',' or '}' in hashes object");
        return false;
    }
}

static bool parse_manifest_entry(json_cursor *jc, manifest_entry *entry) {
    memset(entry, 0, sizeof(*entry));
    if (!jp_expect(jc, '{')) return false;
    jp_skip_ws(jc);
    if (jc->pos < jc->len && jc->src[jc->pos] == '}') {
        jc->pos++;
        jp_err(jc, "empty manifest entry");
        return false;
    }

    for (;;) {
        char *key = jp_parse_string(jc);
        if (!key) goto fail;
        if (!jp_expect(jc, ':')) {
            free(key);
            goto fail;
        }

        if (strcmp(key, "path") == 0) {
            free(key);
            if (entry->has_path) {
                jp_err(jc, "duplicate 'path' key in manifest entry");
                goto fail;
            }
            entry->rel_path = jp_parse_string(jc);
            if (!entry->rel_path) goto fail;
            entry->has_path = true;
        } else if (strcmp(key, "size") == 0) {
            free(key);
            if (entry->has_size) {
                jp_err(jc, "duplicate 'size' key in manifest entry");
                goto fail;
            }
            if (!jp_parse_uint64(jc, &entry->size)) goto fail;
            entry->has_size = true;
        } else if (strcmp(key, "hashes") == 0) {
            free(key);
            if (entry->has_hashes) {
                jp_err(jc, "duplicate 'hashes' key in manifest entry");
                goto fail;
            }
            if (!parse_entry_hashes(jc, entry)) goto fail;
            entry->has_hashes = true;
        } else {
            free(key);
            if (!jp_skip_value(jc)) goto fail;
        }

        jp_skip_ws(jc);
        if (jc->pos < jc->len && jc->src[jc->pos] == ',') {
            jc->pos++;
            continue;
        }
        if (jc->pos < jc->len && jc->src[jc->pos] == '}') {
            jc->pos++;
            if (!entry->has_path || !entry->has_hashes || entry->alg_mask == 0) {
                jp_err(jc, "manifest entry missing required 'path' or 'hashes'");
                goto fail;
            }
            return true;
        }
        jp_err(jc, "expected ',' or '}' in manifest entry");
        goto fail;
    }

fail:
    free(entry->rel_path);
    entry->rel_path = NULL;
    return false;
}

static bool parse_manifest_json(const char *json_text, size_t json_len,
                                parsed_manifest *out_pm,
                                char *err_buf, size_t err_size) {
    memset(out_pm, 0, sizeof(*out_pm));
    out_pm->recursive = true; /* Default for manifests without explicit "recursive" field */
    if (err_buf && err_size > 0) err_buf[0] = '\0';

    json_cursor jc;
    memset(&jc, 0, sizeof(jc));
    jc.src = json_text;
    jc.len = json_len;
    jc.err = err_buf;
    jc.err_size = err_size;

    if (!jp_expect(&jc, '{')) return false;
    jp_skip_ws(&jc);
    if (jc.pos < jc.len && jc.src[jc.pos] == '}') {
        jp_err(&jc, "manifest JSON is empty");
        return false;
    }

    bool saw_entries = false;
    bool saw_algorithms = false;
    for (;;) {
        char *key = jp_parse_string(&jc);
        if (!key) goto fail;
        if (!jp_expect(&jc, ':')) {
            free(key);
            goto fail;
        }

        if (strcmp(key, "entries") == 0) {
            free(key);
            if (saw_entries) {
                jp_err(&jc, "duplicate 'entries' key in manifest");
                goto fail;
            }
            saw_entries = true;
            if (!jp_expect(&jc, '[')) goto fail;
            jp_skip_ws(&jc);
            if (jc.pos < jc.len && jc.src[jc.pos] == ']') {
                jc.pos++;
            } else {
                for (;;) {
                    if (out_pm->count == out_pm->capacity) {
                        size_t ncap = (out_pm->capacity == 0) ? 64u : 0u;
                        if (out_pm->capacity > 0 && eh_mul_overflow_size(out_pm->capacity, 2u, &ncap)) {
                            jp_err(&jc, "entry count overflow");
                            goto fail;
                        }
                        size_t bytes = 0;
                        if (eh_mul_overflow_size(ncap, sizeof(manifest_entry), &bytes)) {
                            jp_err(&jc, "entry allocation overflow");
                            goto fail;
                        }
                        manifest_entry *tmp = (manifest_entry *)realloc(out_pm->entries, bytes);
                        if (!tmp) {
                            jp_err(&jc, "out of memory");
                            goto fail;
                        }
                        out_pm->entries = tmp;
                        out_pm->capacity = ncap;
                    }
                    if (!parse_manifest_entry(&jc, &out_pm->entries[out_pm->count])) {
                        goto fail;
                    }
                    out_pm->alg_mask |= out_pm->entries[out_pm->count].alg_mask;
                    out_pm->count++;

                    jp_skip_ws(&jc);
                    if (jc.pos < jc.len && jc.src[jc.pos] == ',') {
                        jc.pos++;
                        continue;
                    }
                    if (jc.pos < jc.len && jc.src[jc.pos] == ']') {
                        jc.pos++;
                        break;
                    }
                    jp_err(&jc, "expected ',' or ']' in entries array");
                    goto fail;
                }
            }
        } else if (strcmp(key, "algorithms") == 0) {
            free(key);
            if (saw_algorithms) {
                jp_err(&jc, "duplicate 'algorithms' key in manifest");
                goto fail;
            }
            saw_algorithms = true;
            if (!jp_expect(&jc, '[')) goto fail;
            jp_skip_ws(&jc);
            if (jc.pos < jc.len && jc.src[jc.pos] == ']') {
                jc.pos++;
            } else {
                for (;;) {
                    char *alg = jp_parse_string(&jc);
                    if (!alg) goto fail;
                    uint32_t m = 0;
                    if (eh_alg_parse_name(alg, &m) && m != EH_MASK_ALL) {
                        out_pm->alg_mask |= m;
                    }
                    free(alg);
                    jp_skip_ws(&jc);
                    if (jc.pos < jc.len && jc.src[jc.pos] == ',') {
                        jc.pos++;
                        continue;
                    }
                    if (jc.pos < jc.len && jc.src[jc.pos] == ']') {
                        jc.pos++;
                        break;
                    }
                    jp_err(&jc, "expected ',' or ']' in algorithms array");
                    goto fail;
                }
            }
        } else if (strcmp(key, "recursive") == 0) {
            free(key);
            if (out_pm->has_recursive) {
                jp_err(&jc, "duplicate 'recursive' key in manifest");
                goto fail;
            }
            if (!jp_parse_bool(&jc, &out_pm->recursive)) goto fail;
            out_pm->has_recursive = true;
        } else {
            free(key);
            if (!jp_skip_value(&jc)) goto fail;
        }

        jp_skip_ws(&jc);
        if (jc.pos < jc.len && jc.src[jc.pos] == ',') {
            jc.pos++;
            continue;
        }
        if (jc.pos < jc.len && jc.src[jc.pos] == '}') {
            jc.pos++;
            break;
        }
        jp_err(&jc, "expected ',' or '}' in manifest root");
        goto fail;
    }

    jp_skip_ws(&jc);
    if (jc.pos != jc.len) {
        jp_err(&jc, "unexpected trailing content after JSON object");
        goto fail;
    }
    if (!saw_entries) {
        jp_err(&jc, "manifest missing 'entries' array");
        goto fail;
    }
    return true;

fail:
    parsed_manifest_free(out_pm);
    return false;
}

/* ========================================================================= */
/* MANIFEST VERIFIER                                                         */
/* ========================================================================= */

static int cmp_manifest_entry(const void *a, const void *b) {
    const manifest_entry *ea = (const manifest_entry *)a;
    const manifest_entry *eb = (const manifest_entry *)b;
    return strcmp(ea->rel_path ? ea->rel_path : "", eb->rel_path ? eb->rel_path : "");
}

static bool verify_report_push(eh_verify_report *rep, size_t *cap,
                               const char *rel_path,
                               eh_verify_status status,
                               uint64_t expected_size,
                               uint64_t actual_size,
                               const char *detail) {
    if (rep->count == *cap) {
        size_t ncap = (*cap == 0) ? 64u : 0u;
        if (*cap > 0 && eh_mul_overflow_size(*cap, 2u, &ncap)) return false;
        size_t bytes = 0;
        if (eh_mul_overflow_size(ncap, sizeof(eh_verify_item), &bytes)) return false;
        eh_verify_item *tmp = (eh_verify_item *)realloc(rep->items, bytes);
        if (!tmp) return false;
        rep->items = tmp;
        *cap = ncap;
    }

    eh_verify_item *it = &rep->items[rep->count];
    memset(it, 0, sizeof(*it));
    it->rel_path = eh_strdup(rel_path ? rel_path : "");
    if (!it->rel_path) return false;
    it->status = status;
    it->expected_size = expected_size;
    it->actual_size = actual_size;
    if (detail && detail[0] != '\0') {
        snprintf(it->detail, sizeof(it->detail), "%s", detail);
    }
    rep->count++;

    switch (status) {
        case EH_VERIFY_MATCHED:  rep->matched++;  break;
        case EH_VERIFY_MODIFIED: rep->modified++; break;
        case EH_VERIFY_MISSING:  rep->missing++;  break;
        case EH_VERIFY_ADDED:    rep->added++;    break;
        default:                 rep->errors++;   break;
    }
    return true;
}

#define PUSH_OR_FAIL(path_arg, st_arg, esz_arg, asz_arg, det_arg) do { \
    if (!verify_report_push(out_report, &rep_cap, (path_arg), (st_arg), (esz_arg), (asz_arg), (det_arg))) { \
        snprintf(err_buf, err_size, "Out of memory building verification report"); \
        goto fatal_oom; \
    } \
} while (0)

bool eh_manifest_verify(const char *manifest_path,
                        const char *target_dir,
                        uint32_t num_threads,
                        bool show_progress,
                        eh_verify_report *out_report,
                        char *err_buf, size_t err_size) {
    if (!manifest_path || !target_dir || !out_report) {
        snprintf(err_buf, err_size, "Invalid arguments to manifest verifier");
        return false;
    }
    memset(out_report, 0, sizeof(*out_report));
    double t_start = eh_platform_now_sec();

    /* Load manifest file read-only */
    eh_file_t *mf = eh_file_open_readonly(manifest_path, true, err_buf, err_size);
    if (!mf) {
        return false;
    }
    eh_file_stat mst;
    if (!eh_file_stat_handle(mf, &mst, err_buf, err_size)) {
        eh_file_close(mf);
        return false;
    }
    if (!mst.is_regular) {
        eh_file_close(mf);
        snprintf(err_buf, err_size, "Manifest path is not a regular file");
        return false;
    }
    if (mst.size > EH_MAX_MANIFEST_BYTES) {
        eh_file_close(mf);
        snprintf(err_buf, err_size, "Manifest exceeds maximum allowed size (64 MiB)");
        return false;
    }

    char *json_buf = (char *)malloc((size_t)mst.size + 1);
    if (!json_buf) {
        eh_file_close(mf);
        snprintf(err_buf, err_size, "Out of memory reading manifest");
        return false;
    }
    size_t total = 0;
    while (total < (size_t)mst.size) {
        int64_t n = eh_file_read(mf, json_buf + total, (size_t)mst.size - total, err_buf, err_size);
        if (n <= 0) {
            free(json_buf);
            eh_file_close(mf);
            if (n == 0) snprintf(err_buf, err_size, "Manifest modified/truncated while reading");
            return false;
        }
        total += (size_t)n;
    }
    /* Probe 1 extra byte to catch concurrent manifest growth */
    char probe_byte = 0;
    int64_t extra = eh_file_read(mf, &probe_byte, 1, err_buf, err_size);
    eh_file_close(mf);
    if (extra != 0) {
        free(json_buf);
        if (extra > 0) snprintf(err_buf, err_size, "Manifest grew while reading; aborted");
        return false;
    }
    json_buf[total] = '\0';

    parsed_manifest pm;
    if (!parse_manifest_json(json_buf, total, &pm, err_buf, err_size)) {
        free(json_buf);
        return false;
    }
    free(json_buf);

    char *root_canon = eh_path_canonical(target_dir, err_buf, err_size);
    if (!root_canon) {
        parsed_manifest_free(&pm);
        return false;
    }

    if (pm.count > 1) {
        qsort(pm.entries, pm.count, sizeof(manifest_entry), cmp_manifest_entry);
    }

    /* Respect manifest recursion scope (non-recursive vs recursive) */
    eh_file_list disk_files;
    eh_file_list_init(&disk_files);
    if (!eh_discover_directory(target_dir, pm.recursive, &disk_files, err_buf, err_size)) {
        free(root_canon);
        parsed_manifest_free(&pm);
        return false;
    }

    /* Hash discovered files strictly without following symlinks */
    uint32_t hash_mask = pm.alg_mask ? pm.alg_mask : EH_MASK_SHA256;
    if (!eh_pool_hash_all(&disk_files, hash_mask, num_threads, false, show_progress, NULL)) {
        eh_file_list_free(&disk_files);
        free(root_canon);
        parsed_manifest_free(&pm);
        snprintf(err_buf, err_size, "Failed to hash files during verification");
        return false;
    }

    bool *disk_seen = NULL;
    if (disk_files.count > 0) {
        disk_seen = (bool *)calloc(disk_files.count, sizeof(bool));
        if (!disk_seen) {
            eh_file_list_free(&disk_files);
            free(root_canon);
            parsed_manifest_free(&pm);
            snprintf(err_buf, err_size, "Out of memory");
            return false;
        }
    }

    size_t rep_cap = 0;

    for (size_t i = 0; i < pm.count; ++i) {
        const manifest_entry *me = &pm.entries[i];

        if (i > 0 && strcmp(pm.entries[i - 1].rel_path, me->rel_path) == 0) {
            PUSH_OR_FAIL(me->rel_path, EH_VERIFY_ERROR, me->size, 0,
                         "Duplicate entry path in manifest");
            continue;
        }

        /* Path traversal guard #1: strict syntactic validation (rejects "..", absolute, '\', ':') */
        if (!eh_manifest_path_is_safe(me->rel_path)) {
            PUSH_OR_FAIL(me->rel_path, EH_VERIFY_PATH_TRAVERSAL, me->size, 0,
                         "Unsafe relative path rejected (path traversal attempt)");
            continue;
        }

        /* Binary search in sorted disk_files */
        size_t lo = 0, hi = disk_files.count;
        size_t found = SIZE_MAX;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            int cmp = strcmp(disk_files.items[mid].rel_path, me->rel_path);
            if (cmp == 0) {
                found = mid;
                break;
            } else if (cmp < 0) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }

        /* Path traversal guard #2: canonical target containment check (fail closed on OOM) */
        size_t rlen = strlen(target_dir);
        size_t nlen = strlen(me->rel_path);
        char *joined = (char *)malloc(rlen + nlen + 2);
        if (!joined) {
            snprintf(err_buf, err_size, "Out of memory checking path containment");
            goto fatal_oom;
        }
        snprintf(joined, rlen + nlen + 2, "%s/%s", target_dir, me->rel_path);
        eh_file_stat probe_st;
        if (eh_path_stat(joined, true, &probe_st, NULL, 0)) {
            char *cand_canon = eh_path_canonical(joined, NULL, 0);
            if (!cand_canon || !eh_path_is_equal_or_inside(cand_canon, root_canon)) {
                free(cand_canon);
                free(joined);
                if (found != SIZE_MAX) disk_seen[found] = true;
                PUSH_OR_FAIL(me->rel_path, EH_VERIFY_PATH_TRAVERSAL, me->size, 0,
                             "Resolved path escapes target directory");
                continue;
            }
            free(cand_canon);
        }
        free(joined);

        if (found == SIZE_MAX) {
            PUSH_OR_FAIL(me->rel_path, EH_VERIFY_MISSING, me->size, 0,
                         "File missing from target directory");
            continue;
        }

        disk_seen[found] = true;
        const eh_file_result *df = &disk_files.items[found];

        if (df->status == EH_STATUS_MODIFIED_DURING_READ) {
            PUSH_OR_FAIL(me->rel_path, EH_VERIFY_MODIFIED_DURING_READ,
                         me->size, df->size, df->error_msg);
            continue;
        }
        if (df->status != EH_STATUS_OK) {
            PUSH_OR_FAIL(me->rel_path, EH_VERIFY_UNREADABLE,
                         me->size, df->size,
                         df->error_msg[0] ? df->error_msg : eh_status_str(df->status));
            continue;
        }

        bool mismatch = false;
        char detail[EH_MAX_ERROR_LEN];
        detail[0] = '\0';

        if (me->has_size && df->size != me->size) {
            mismatch = true;
            snprintf(detail, sizeof(detail), "Size mismatch (expected %" PRIu64 ", actual %" PRIu64 ")",
                     me->size, df->size);
        }

        for (int a = 0; a < EH_ALG_COUNT; ++a) {
            if ((me->alg_mask & (1u << a)) == 0) continue;
            if (!eh_hex_equals_ct(me->digests[a], df->digests[a])) {
                mismatch = true;
                if (detail[0] == '\0') {
                    snprintf(detail, sizeof(detail), "%s digest mismatch",
                             eh_alg_get_info((eh_alg_id)a)->display);
                } else {
                    size_t cur = strlen(detail);
                    snprintf(detail + cur, sizeof(detail) - cur, "; %s digest mismatch",
                             eh_alg_get_info((eh_alg_id)a)->display);
                }
            }
        }

        if (mismatch) {
            PUSH_OR_FAIL(me->rel_path, EH_VERIFY_MODIFIED, me->size, df->size, detail);
        } else {
            PUSH_OR_FAIL(me->rel_path, EH_VERIFY_MATCHED, me->size, df->size, "");
        }
    }

    for (size_t i = 0; i < disk_files.count; ++i) {
        if (disk_seen && disk_seen[i]) continue;
        const eh_file_result *df = &disk_files.items[i];
        if (df->status == EH_STATUS_SYMLINK_SKIPPED || df->status == EH_STATUS_SYMLINK_LOOP) {
            PUSH_OR_FAIL(df->rel_path, EH_VERIFY_ERROR, 0, 0, df->error_msg);
        } else {
            PUSH_OR_FAIL(df->rel_path, EH_VERIFY_ADDED, 0, df->size,
                         "Unexpected file not present in manifest");
        }
    }

    out_report->elapsed_sec = eh_platform_now_sec() - t_start;

    free(disk_seen);
    eh_file_list_free(&disk_files);
    free(root_canon);
    parsed_manifest_free(&pm);
    return true;

fatal_oom:
    eh_verify_report_free(out_report);
    free(disk_seen);
    eh_file_list_free(&disk_files);
    free(root_canon);
    parsed_manifest_free(&pm);
    return false;
}

void eh_verify_report_free(eh_verify_report *report) {
    if (!report) return;
    for (size_t i = 0; i < report->count; ++i) {
        free(report->items[i].rel_path);
    }
    free(report->items);
    memset(report, 0, sizeof(*report));
}
