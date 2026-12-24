#include "eh_cli.h"
#include "eh_duplicates.h"
#include "eh_format.h"
#include "eh_hash.h"
#include "eh_manifest.h"
#include "eh_platform.h"
#include "eh_pool.h"
#include "eh_types.h"
#include "eh_walk.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define EXPECT_TRUE(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

#define EXPECT_STREQ(actual, expected, msg) do { \
    if (strcmp((actual), (expected)) != 0) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n  actual  : %s\n  expected: %s\n", \
                __FILE__, __LINE__, (msg), (actual), (expected)); \
        g_failures++; \
    } \
} while (0)

static void test_standard_vectors(void) {
    char digests[EH_ALG_COUNT][EH_MAX_HEX_LEN];
    char err[EH_MAX_ERROR_LEN];

    /* 1. Empty input "" */
    EXPECT_TRUE(eh_hash_buffer((const uint8_t *)"", 0, EH_MASK_ALL, digests, err, sizeof(err)),
                "hash empty buffer");
    EXPECT_STREQ(digests[EH_ALG_MD5],
                 "d41d8cd98f00b204e9800998ecf8427e", "MD5 empty");
    EXPECT_STREQ(digests[EH_ALG_SHA1],
                 "da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-1 empty");
    EXPECT_STREQ(digests[EH_ALG_SHA256],
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256 empty");
    EXPECT_STREQ(digests[EH_ALG_SHA512],
                 "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                 "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", "SHA-512 empty");
    EXPECT_STREQ(digests[EH_ALG_SHA3_256],
                 "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", "SHA3-256 empty");
    EXPECT_STREQ(digests[EH_ALG_SHA3_512],
                 "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
                 "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26", "SHA3-512 empty");
    EXPECT_STREQ(digests[EH_ALG_BLAKE2B],
                 "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
                 "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce", "BLAKE2b empty");
    EXPECT_STREQ(digests[EH_ALG_CRC32],
                 "00000000", "CRC32 empty");

    /* 2. NIST standard "abc" */
    EXPECT_TRUE(eh_hash_buffer((const uint8_t *)"abc", 3, EH_MASK_ALL, digests, err, sizeof(err)),
                "hash 'abc'");
    EXPECT_STREQ(digests[EH_ALG_MD5],
                 "900150983cd24fb0d6963f7d28e17f72", "MD5 abc");
    EXPECT_STREQ(digests[EH_ALG_SHA1],
                 "a9993e364706816aba3e25717850c26c9cd0d89d", "SHA-1 abc");
    EXPECT_STREQ(digests[EH_ALG_SHA256],
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 abc");
    EXPECT_STREQ(digests[EH_ALG_SHA512],
                 "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                 "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", "SHA-512 abc");
    EXPECT_STREQ(digests[EH_ALG_SHA3_256],
                 "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", "SHA3-256 abc");
    EXPECT_STREQ(digests[EH_ALG_SHA3_512],
                 "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                 "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0", "SHA3-512 abc");
    EXPECT_STREQ(digests[EH_ALG_BLAKE2B],
                 "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                 "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923", "BLAKE2b abc");
    EXPECT_STREQ(digests[EH_ALG_CRC32],
                 "352441c2", "CRC32 abc");

    /* 3. IEEE 802.3 CRC32 check vector "123456789" */
    EXPECT_TRUE(eh_hash_buffer((const uint8_t *)"123456789", 9, EH_MASK_CRC32 | EH_MASK_SHA256,
                               digests, err, sizeof(err)), "hash '123456789'");
    EXPECT_STREQ(digests[EH_ALG_CRC32], "cbf43926", "CRC32 123456789");
    EXPECT_STREQ(digests[EH_ALG_SHA256],
                 "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225", "SHA-256 123456789");

    /* 4. 1,000,000 repetitions of 'a' (NIST FIPS 180-4 / 202 vector) */
    size_t million = 1000000u;
    uint8_t *a_buf = (uint8_t *)malloc(million);
    EXPECT_TRUE(a_buf != NULL, "alloc 1M buffer");
    if (a_buf) {
        memset(a_buf, 'a', million);
        EXPECT_TRUE(eh_hash_buffer(a_buf, million, EH_MASK_SHA1 | EH_MASK_SHA256 | EH_MASK_SHA3_256,
                                   digests, err, sizeof(err)), "hash 1M 'a'");
        EXPECT_STREQ(digests[EH_ALG_SHA1],
                     "34aa973cd4c4daa4f61eeb2bdbad27316534016f", "SHA-1 1M 'a'");
        EXPECT_STREQ(digests[EH_ALG_SHA256],
                     "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", "SHA-256 1M 'a'");
        EXPECT_STREQ(digests[EH_ALG_SHA3_256],
                     "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1", "SHA3-256 1M 'a'");
        free(a_buf);
    }
}

static void test_block_boundaries_and_streaming(void) {
    /*
     * Verify algorithm block boundaries (55/56/64/65 for MD5/SHA1/SHA256,
     * 71/72/73 for SHA3-512, 111/112/128/129 for SHA512/BLAKE2b,
     * 135/136/137 for SHA3-256, and 1 MiB +/- 1 for streaming chunk boundary)
     * by comparing file-stream hashing against in-memory buffer hashing.
     */
    const size_t sizes[] = {
        0, 1, 55, 56, 57, 63, 64, 65, 71, 72, 73,
        111, 112, 113, 127, 128, 129, 135, 136, 137,
        256, 1024, 65536, 1048575, 1048576, 1048577
    };
    const char *tmp_file = "eh_unit_boundary_tmp.bin";

    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); ++s) {
        size_t sz = sizes[s];
        uint8_t *buf = sz > 0 ? (uint8_t *)malloc(sz) : NULL;
        if (sz > 0) {
            EXPECT_TRUE(buf != NULL, "alloc boundary test buffer");
            if (!buf) continue;
            for (size_t i = 0; i < sz; ++i) {
                buf[i] = (uint8_t)((i * 131u + 17u) & 0xFFu);
            }
        }

        FILE *fp = eh_fopen_utf8(tmp_file, "wb");
        EXPECT_TRUE(fp != NULL, "create temp boundary file");
        if (fp) {
            if (sz > 0) {
                EXPECT_TRUE(fwrite(buf, 1, sz, fp) == sz, "write temp boundary file");
            }
            fclose(fp);
        }

        char mem_digests[EH_ALG_COUNT][EH_MAX_HEX_LEN];
        char err[EH_MAX_ERROR_LEN];
        EXPECT_TRUE(eh_hash_buffer(buf ? buf : (const uint8_t *)"", sz, EH_MASK_ALL,
                                   mem_digests, err, sizeof(err)), "hash boundary buffer");

        eh_file_result res;
        memset(&res, 0, sizeof(res));
        res.path = eh_strdup(tmp_file);
        res.rel_path = eh_strdup(tmp_file);
        res.status = EH_STATUS_OK;
        eh_hash_file(&res, EH_MASK_ALL, NULL, NULL);

        EXPECT_TRUE(res.status == EH_STATUS_OK, "stream hash boundary file OK");
        EXPECT_TRUE(res.size == (uint64_t)sz, "boundary file size match");
        for (int a = 0; a < EH_ALG_COUNT; ++a) {
            EXPECT_STREQ(res.digests[a], mem_digests[a], "stream vs memory digest match at boundary");
        }

        free(res.path);
        free(res.rel_path);
        free(buf);
    }

    remove(tmp_file);
}

static void test_path_traversal_guard(void) {
    /* Unsafe paths must be rejected */
    const char *bad_paths[] = {
        "",
        ".",
        "..",
        "../secret.txt",
        "subdir/../../secret.txt",
        "a/b/..",
        "a\\..\\b",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:\\Users\\victim\\file.txt",
        "C:relative.txt",
        "dir//file.txt",
        "dir/file.txt/",
        "file\nname.txt",
        "file\tname.txt",
        "sub/./file.txt"
    };
    for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        EXPECT_TRUE(!eh_manifest_path_is_safe(bad_paths[i]), "reject unsafe manifest path");
    }

    /* Safe paths must be accepted */
    const char *good_paths[] = {
        "evidence.E01",
        "subdir/nested/file.bin",
        "a/b/c/..file_starts_with_dots.txt",
        "türkçe_klasör/örnek_dosya_ğüşiöç.txt",
        "file with spaces (1).dat"
    };
    for (size_t i = 0; i < sizeof(good_paths) / sizeof(good_paths[0]); ++i) {
        EXPECT_TRUE(eh_manifest_path_is_safe(good_paths[i]), "accept safe manifest path");
    }
}

static void test_json_and_csv_escaping(void) {
    const char *tmp = "eh_unit_escape_tmp.txt";
    char buf[512];

    /* JSON escaping */
    FILE *fp = eh_fopen_utf8(tmp, "wb");
    EXPECT_TRUE(fp != NULL, "open tmp for json escape");
    if (fp) {
        eh_json_write_escaped(fp, "quote\"slash\\nl\ntab\tctrl\x01ok");
        fclose(fp);
        fp = eh_fopen_utf8(tmp, "rb");
        EXPECT_TRUE(fp != NULL, "reopen tmp for json escape");
        if (fp) {
            size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
            buf[n] = '\0';
            fclose(fp);
            EXPECT_STREQ(buf, "\"quote\\\"slash\\\\nl\\ntab\\tctrl\\u0001ok\"", "JSON RFC 8259 escape");
        }
    }

    /* CSV formula injection neutralization (including newline & pipe triggers) */
    const char *injections[] = {
        "=cmd|' /C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(A1:A2)",
        "  =1+1",
        "\n=1+1",
        "|calc"
    };
    for (size_t i = 0; i < sizeof(injections) / sizeof(injections[0]); ++i) {
        fp = eh_fopen_utf8(tmp, "wb");
        EXPECT_TRUE(fp != NULL, "open tmp for csv escape");
        if (fp) {
            eh_csv_write_field(fp, injections[i], true);
            fclose(fp);
            fp = eh_fopen_utf8(tmp, "rb");
            EXPECT_TRUE(fp != NULL, "reopen tmp for csv escape");
            if (fp) {
                size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
                buf[n] = '\0';
                fclose(fp);
                EXPECT_TRUE(n >= 3 && buf[0] == '"' && buf[1] == '\'' && buf[n - 1] == '"',
                            "CSV formula injection prefixed with single quote");
            }
        }
    }

    /* CSV normal quoting */
    fp = eh_fopen_utf8(tmp, "wb");
    if (fp) {
        eh_csv_write_field(fp, "hello, \"world\"", true);
        fclose(fp);
        fp = eh_fopen_utf8(tmp, "rb");
        EXPECT_TRUE(fp != NULL, "reopen tmp for csv quote");
        if (fp) {
            size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
            buf[n] = '\0';
            fclose(fp);
            EXPECT_STREQ(buf, "\"hello, \"\"world\"\"\"", "CSV RFC 4180 quote doubling");
        }
    }

    /* NULL buffer with non-zero length must fail cleanly */
    char digests[EH_ALG_COUNT][EH_MAX_HEX_LEN];
    char err[EH_MAX_ERROR_LEN];
    EXPECT_TRUE(!eh_hash_buffer(NULL, 16, EH_MASK_SHA256, digests, err, sizeof(err)),
                "reject NULL buffer with non-zero length");

    remove(tmp);
}

static void test_hex_and_overflow_helpers(void) {
    EXPECT_TRUE(eh_hex_equals_ct("aAbBcC01", "AAbbcc01"), "constant-time case-insensitive hex equal");
    EXPECT_TRUE(!eh_hex_equals_ct("aAbBcC01", "aAbBcC02"), "constant-time hex mismatch");
    EXPECT_TRUE(!eh_hex_equals_ct("abc", "abcd"), "hex length mismatch");
    EXPECT_TRUE(eh_hex_is_valid("0123456789abcdefABCDEF", 22), "valid hex");
    EXPECT_TRUE(!eh_hex_is_valid("0123456789abcdefg", 17), "invalid hex char");

    size_t sout = 0;
    EXPECT_TRUE(eh_mul_overflow_size(SIZE_MAX, 2, &sout), "size_t mul overflow detected");
    EXPECT_TRUE(!eh_mul_overflow_size(100, 200, &sout) && sout == 20000, "size_t mul normal");

    uint64_t uout = 0;
    EXPECT_TRUE(eh_add_overflow_u64(UINT64_MAX, 1, &uout), "uint64 add overflow detected");
    EXPECT_TRUE(!eh_add_overflow_u64(100, 250, &uout) && uout == 350, "uint64 add normal");
}

static void test_multithread_determinism_and_duplicates(void) {
    const char *names[6] = {
        "eh_unit_mt_0.bin",
        "eh_unit_mt_1.bin",
        "eh_unit_mt_2.bin",
        "eh_unit_mt_3.bin",
        "eh_unit_mt_4.bin",
        "eh_unit_mt_5.bin"
    };

    /* Create 6 files: files 0 & 3 identical, files 1 & 4 identical, files 2 & 5 unique */
    for (int i = 0; i < 6; ++i) {
        FILE *fp = eh_fopen_utf8(names[i], "wb");
        EXPECT_TRUE(fp != NULL, "create mt test file");
        if (fp) {
            uint8_t payload[4096];
            int pattern = (i == 3) ? 0 : (i == 4 ? 1 : i);
            for (size_t k = 0; k < sizeof(payload); ++k) {
                payload[k] = (uint8_t)((k + (size_t)pattern * 37u) & 0xFFu);
            }
            fwrite(payload, 1, sizeof(payload), fp);
            fclose(fp);
        }
    }

    eh_file_list list1, list8;
    eh_file_list_init(&list1);
    eh_file_list_init(&list8);
    char err[EH_MAX_ERROR_LEN];

    for (int i = 0; i < 6; ++i) {
        EXPECT_TRUE(eh_discover_file(names[i], &list1, err, sizeof(err)), "discover file for 1T");
        EXPECT_TRUE(eh_discover_file(names[i], &list8, err, sizeof(err)), "discover file for 8T");
    }
    eh_file_list_sort(&list1);
    eh_file_list_sort(&list8);

    eh_run_stats st1, st8;
    EXPECT_TRUE(eh_pool_hash_all(&list1, EH_MASK_ALL, 1, false, false, &st1), "pool 1 thread");
    EXPECT_TRUE(eh_pool_hash_all(&list8, EH_MASK_ALL, 8, false, false, &st8), "pool 8 threads");

    EXPECT_TRUE(list1.count == 6 && list8.count == 6, "same file count");
    for (size_t i = 0; i < 6; ++i) {
        EXPECT_TRUE(list1.items[i].status == EH_STATUS_OK, "1T OK");
        EXPECT_TRUE(list8.items[i].status == EH_STATUS_OK, "8T OK");
        EXPECT_STREQ(list1.items[i].rel_path, list8.items[i].rel_path, "deterministic ordering");
        for (int a = 0; a < EH_ALG_COUNT; ++a) {
            EXPECT_STREQ(list1.items[i].digests[a], list8.items[i].digests[a],
                         "1T vs 8T exact digest match");
        }
    }

    /* Duplicate detection */
    eh_dup_report dups;
    EXPECT_TRUE(eh_find_duplicates(&list8, &dups), "find duplicates");
    EXPECT_TRUE(dups.count == 2, "exactly 2 duplicate groups");
    EXPECT_TRUE(dups.total_duplicate_files == 4, "4 duplicate files total");
    EXPECT_TRUE(dups.wasted_bytes == 8192, "8192 redundant bytes");
    eh_dup_report_free(&dups);

    eh_file_list_free(&list1);
    eh_file_list_free(&list8);
    for (int i = 0; i < 6; ++i) {
        remove(names[i]);
    }
}

int main(void) {
    eh_platform_init();
    printf("Running Evidence Hasher C unit tests...\n");

    test_standard_vectors();
    test_block_boundaries_and_streaming();
    test_path_traversal_guard();
    test_json_and_csv_escaping();
    test_hex_and_overflow_helpers();
    test_multithread_determinism_and_duplicates();

    if (g_failures == 0) {
        printf("ALL UNIT TESTS PASSED.\n");
        return 0;
    }
    fprintf(stderr, "%d unit test assertion(s) FAILED.\n", g_failures);
    return 1;
}
