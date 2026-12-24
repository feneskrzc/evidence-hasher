#include "eh_types.h"
#include "eh_platform.h"

#include <limits.h>
#include <stddef.h>
#include <string.h>

static const eh_alg_info g_alg_table[EH_ALG_COUNT] = {
    { EH_ALG_MD5,      EH_MASK_MD5,      "md5",      "MD5",      16, true  },
    { EH_ALG_SHA1,     EH_MASK_SHA1,     "sha1",     "SHA-1",    20, true  },
    { EH_ALG_SHA256,   EH_MASK_SHA256,   "sha256",   "SHA-256",  32, false },
    { EH_ALG_SHA512,   EH_MASK_SHA512,   "sha512",   "SHA-512",  64, false },
    { EH_ALG_SHA3_256, EH_MASK_SHA3_256, "sha3-256", "SHA3-256", 32, false },
    { EH_ALG_SHA3_512, EH_MASK_SHA3_512, "sha3-512", "SHA3-512", 64, false },
    { EH_ALG_BLAKE2B,  EH_MASK_BLAKE2B,  "blake2b",  "BLAKE2b",  64, false },
    { EH_ALG_CRC32,    EH_MASK_CRC32,    "crc32",    "CRC32",     4, true  }
};

const eh_alg_info *eh_alg_get_info(eh_alg_id id) {
    if ((int)id < 0 || id >= EH_ALG_COUNT) {
        return NULL;
    }
    return &g_alg_table[id];
}

bool eh_alg_parse_name(const char *name, uint32_t *out_mask) {
    if (!name || !out_mask || name[0] == '\0') {
        return false;
    }

    if (eh_strcasecmp(name, "all") == 0) {
        *out_mask = EH_MASK_ALL;
        return true;
    }
    if (eh_strcasecmp(name, "md5") == 0) {
        *out_mask = EH_MASK_MD5;
        return true;
    }
    if (eh_strcasecmp(name, "sha1") == 0 || eh_strcasecmp(name, "sha-1") == 0) {
        *out_mask = EH_MASK_SHA1;
        return true;
    }
    if (eh_strcasecmp(name, "sha256") == 0 || eh_strcasecmp(name, "sha-256") == 0) {
        *out_mask = EH_MASK_SHA256;
        return true;
    }
    if (eh_strcasecmp(name, "sha512") == 0 || eh_strcasecmp(name, "sha-512") == 0) {
        *out_mask = EH_MASK_SHA512;
        return true;
    }
    if (eh_strcasecmp(name, "sha3-256") == 0 ||
        eh_strcasecmp(name, "sha3_256") == 0 ||
        eh_strcasecmp(name, "sha3256") == 0) {
        *out_mask = EH_MASK_SHA3_256;
        return true;
    }
    if (eh_strcasecmp(name, "sha3-512") == 0 ||
        eh_strcasecmp(name, "sha3_512") == 0 ||
        eh_strcasecmp(name, "sha3512") == 0) {
        *out_mask = EH_MASK_SHA3_512;
        return true;
    }
    if (eh_strcasecmp(name, "blake2b") == 0 ||
        eh_strcasecmp(name, "blake2b-512") == 0 ||
        eh_strcasecmp(name, "blake2b512") == 0) {
        *out_mask = EH_MASK_BLAKE2B;
        return true;
    }
    if (eh_strcasecmp(name, "crc32") == 0 || eh_strcasecmp(name, "crc-32") == 0) {
        *out_mask = EH_MASK_CRC32;
        return true;
    }

    return false;
}

const char *eh_status_str(eh_file_status status) {
    switch (status) {
        case EH_STATUS_OK:                   return "OK";
        case EH_STATUS_UNREADABLE:           return "UNREADABLE";
        case EH_STATUS_MODIFIED_DURING_READ: return "MODIFIED_DURING_HASH";
        case EH_STATUS_SYMLINK_LOOP:         return "SYMLINK_LOOP";
        case EH_STATUS_SYMLINK_SKIPPED:      return "SYMLINK_SKIPPED";
        case EH_STATUS_CRYPTO_ERROR:         return "CRYPTO_ERROR";
        case EH_STATUS_NOT_REGULAR_FILE:     return "NOT_REGULAR_FILE";
        default:                             return "UNKNOWN";
    }
}

const char *eh_verify_status_str(eh_verify_status status) {
    switch (status) {
        case EH_VERIFY_MATCHED:              return "MATCHED";
        case EH_VERIFY_MODIFIED:             return "MODIFIED";
        case EH_VERIFY_MISSING:              return "MISSING";
        case EH_VERIFY_ADDED:                return "ADDED";
        case EH_VERIFY_UNREADABLE:           return "UNREADABLE";
        case EH_VERIFY_MODIFIED_DURING_READ: return "MODIFIED_DURING_HASH";
        case EH_VERIFY_PATH_TRAVERSAL:       return "PATH_TRAVERSAL_BLOCKED";
        case EH_VERIFY_ERROR:                return "ERROR";
        default:                             return "UNKNOWN";
    }
}

bool eh_mul_overflow_size(size_t a, size_t b, size_t *out) {
    if (!out) {
        return true;
    }
    if (a != 0 && b > SIZE_MAX / a) {
        return true;
    }
    *out = a * b;
    return false;
}

bool eh_add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (!out) {
        return true;
    }
    if (b > UINT64_MAX - a) {
        return true;
    }
    *out = a + b;
    return false;
}
