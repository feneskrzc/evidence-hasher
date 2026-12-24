#if !defined(_WIN32)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#endif

#include "eh_platform.h"
#include "eh_types.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>
#include <shellapi.h>
#include <io.h>
#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK (0xA000000CL)
#endif
#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT (0xA0000003L)
#endif
#else
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

static void set_err(char *err_buf, size_t err_size, const char *msg) {
    if (err_buf && err_size > 0) {
        snprintf(err_buf, err_size, "%s", msg ? msg : "Unknown error");
    }
}

int eh_strcasecmp(const char *a, const char *b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        unsigned char ca = (unsigned char)tolower((unsigned char)*a);
        unsigned char cb = (unsigned char)tolower((unsigned char)*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)(unsigned char)tolower((unsigned char)*a) -
           (int)(unsigned char)tolower((unsigned char)*b);
}

char *eh_strdup(const char *s) {
    if (!s) return NULL;
    size_t len = strlen(s);
    char *copy = (char *)malloc(len + 1);
    if (!copy) return NULL;
    memcpy(copy, s, len + 1);
    return copy;
}

bool eh_file_id_equal(const eh_file_id *a, const eh_file_id *b) {
    if (!a || !b || !a->valid || !b->valid) {
        return false;
    }
    return a->dev_id == b->dev_id &&
           a->file_id_hi == b->file_id_hi &&
           a->file_id_lo == b->file_id_lo;
}

void eh_platform_utc_iso8601(char *buf, size_t buf_size) {
    if (!buf || buf_size == 0) return;
    time_t now = time(NULL);
    struct tm utc_tm;
#if defined(_WIN32)
    if (gmtime_s(&utc_tm, &now) != 0) {
        snprintf(buf, buf_size, "1970-01-01T00:00:00Z");
        return;
    }
#else
    if (!gmtime_r(&now, &utc_tm)) {
        snprintf(buf, buf_size, "1970-01-01T00:00:00Z");
        return;
    }
#endif
    strftime(buf, buf_size, "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
}

/* ========================================================================= */
/* WINDOWS IMPLEMENTATION                                                    */
/* ========================================================================= */
#if defined(_WIN32)

static INIT_ONCE g_qpc_once = INIT_ONCE_STATIC_INIT;
static LARGE_INTEGER g_qpc_freq = {0};

static BOOL CALLBACK init_qpc_freq(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    QueryPerformanceFrequency(&g_qpc_freq);
    return TRUE;
}

struct eh_file {
    HANDLE handle;
};

struct eh_thread {
    HANDLE handle;
    eh_thread_fn fn;
    void *arg;
};

struct eh_mutex {
    CRITICAL_SECTION cs;
};

static bool win_is_symlink_reparse_tag(DWORD tag) {
    return tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT;
}

static bool win_handle_is_symlink(HANDLE h, DWORD attrs) {
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        return false;
    }
    FILE_ATTRIBUTE_TAG_INFO tag_info;
    if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag_info, sizeof(tag_info))) {
        return win_is_symlink_reparse_tag(tag_info.ReparseTag);
    }
    /* Conservative fallback if tag query fails on a reparse point */
    return true;
}

static void set_win_err(char *err_buf, size_t err_size, const char *prefix, DWORD code) {
    if (!err_buf || err_size == 0) return;
    wchar_t wmsg[256];
    DWORD len = FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        wmsg, (DWORD)(sizeof(wmsg) / sizeof(wmsg[0])), NULL);
    if (len > 0) {
        while (len > 0 && (wmsg[len - 1] == L'\r' || wmsg[len - 1] == L'\n' || wmsg[len - 1] == L' ')) {
            wmsg[--len] = L'\0';
        }
        char utf8_msg[256];
        int n = WideCharToMultiByte(CP_UTF8, 0, wmsg, -1, utf8_msg, (int)sizeof(utf8_msg), NULL, NULL);
        if (n > 0) {
            snprintf(err_buf, err_size, "%s (Win32 error %lu: %s)",
                     prefix, (unsigned long)code, utf8_msg);
            return;
        }
    }
    snprintf(err_buf, err_size, "%s (Win32 error %lu)", prefix, (unsigned long)code);
}

static wchar_t *utf8_to_wide(const char *utf8) {
    if (!utf8) return NULL;
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (needed <= 0) return NULL;
    wchar_t *wide = (wchar_t *)malloc((size_t)needed * sizeof(wchar_t));
    if (!wide) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, wide, needed) <= 0) {
        free(wide);
        return NULL;
    }
    return wide;
}

static char *wide_to_utf8(const wchar_t *wide) {
    if (!wide) return NULL;
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) return NULL;
    char *utf8 = (char *)malloc((size_t)needed);
    if (!utf8) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, wide, -1, utf8, needed, NULL, NULL) <= 0) {
        free(utf8);
        return NULL;
    }
    return utf8;
}

/* Safe wrapper around GetFullPathNameW handling concurrent growth without UB */
static wchar_t *win_get_full_path_w(const wchar_t *wpath) {
    DWORD cap = GetFullPathNameW(wpath, 0, NULL, NULL);
    if (cap == 0) return NULL;

    for (int attempt = 0; attempt < 4; ++attempt) {
        size_t alloc_chars = (size_t)cap + 2u;
        wchar_t *buf = (wchar_t *)malloc(alloc_chars * sizeof(wchar_t));
        if (!buf) return NULL;
        DWORD got = GetFullPathNameW(wpath, (DWORD)alloc_chars, buf, NULL);
        if (got == 0) {
            free(buf);
            return NULL;
        }
        if (got < (DWORD)alloc_chars) {
            return buf;
        }
        free(buf);
        cap = got;
    }
    return NULL;
}

/* Safe wrapper around GetFinalPathNameByHandleW handling concurrent growth without UB */
static wchar_t *win_get_final_path_w(HANDLE h) {
    DWORD cap = GetFinalPathNameByHandleW(h, NULL, 0, FILE_NAME_NORMALIZED);
    if (cap == 0) return NULL;

    for (int attempt = 0; attempt < 4; ++attempt) {
        size_t alloc_chars = (size_t)cap + 2u;
        wchar_t *buf = (wchar_t *)malloc(alloc_chars * sizeof(wchar_t));
        if (!buf) return NULL;
        DWORD got = GetFinalPathNameByHandleW(h, buf, (DWORD)alloc_chars, FILE_NAME_NORMALIZED);
        if (got == 0) {
            free(buf);
            return NULL;
        }
        if (got < (DWORD)alloc_chars) {
            return buf;
        }
        free(buf);
        cap = got;
    }
    return NULL;
}

/* Convert UTF-8 path to wide path with \\?\ long-path support (relative & absolute) */
static wchar_t *utf8_path_to_wide_ext(const char *utf8_path) {
    wchar_t *w = utf8_to_wide(utf8_path);
    if (!w) return NULL;

    for (wchar_t *p = w; *p; ++p) {
        if (*p == L'/') *p = L'\\';
    }

    /* Do not alter device or already-extended namespaces */
    if (wcsncmp(w, L"\\\\?\\", 4) == 0 || wcsncmp(w, L"\\\\.\\", 4) == 0) {
        return w;
    }

    wchar_t *full = win_get_full_path_w(w);
    if (!full) {
        return w;
    }
    size_t flen = wcslen(full);
    if (flen < 240 || wcsncmp(full, L"\\\\?\\", 4) == 0 || wcsncmp(full, L"\\\\.\\", 4) == 0) {
        free(full);
        return w;
    }
    free(w);

    if (flen >= 2 && full[0] == L'\\' && full[1] == L'\\') {
        size_t alloc_len = flen + 7u;
        wchar_t *ext = (wchar_t *)malloc(alloc_len * sizeof(wchar_t));
        if (!ext) return full;
        wcscpy(ext, L"\\\\?\\UNC\\");
        wcscat(ext, full + 2);
        free(full);
        return ext;
    }

    size_t alloc_len = flen + 5u;
    wchar_t *ext = (wchar_t *)malloc(alloc_len * sizeof(wchar_t));
    if (!ext) return full;
    wcscpy(ext, L"\\\\?\\");
    wcscat(ext, full);
    free(full);
    return ext;
}

static void strip_win_extended_prefix(wchar_t *path) {
    if (!path) return;
    if (wcsncmp(path, L"\\\\?\\UNC\\", 8) == 0) {
        size_t rem = wcslen(path + 8);
        path[0] = L'\\';
        path[1] = L'\\';
        memmove(path + 2, path + 8, (rem + 1) * sizeof(wchar_t));
    } else if (wcsncmp(path, L"\\\\?\\", 4) == 0) {
        size_t rem = wcslen(path + 4);
        memmove(path, path + 4, (rem + 1) * sizeof(wchar_t));
    }
}

static int64_t filetime_to_i64(FILETIME ft) {
    uint64_t u = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    return (int64_t)u;
}

static bool fill_win_stat_from_handle(HANDLE h, eh_file_stat *out_stat,
                                      char *err_buf, size_t err_size) {
    memset(out_stat, 0, sizeof(*out_stat));

    DWORD ftype = GetFileType(h);
    if (ftype == FILE_TYPE_UNKNOWN && GetLastError() != NO_ERROR) {
        set_win_err(err_buf, err_size, "GetFileType failed", GetLastError());
        return false;
    }

    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info)) {
        set_win_err(err_buf, err_size, "GetFileInformationByHandle failed", GetLastError());
        return false;
    }

    out_stat->size = ((uint64_t)info.nFileSizeHigh << 32) | (uint64_t)info.nFileSizeLow;
    out_stat->mtime_sec = filetime_to_i64(info.ftLastWriteTime);
    out_stat->mtime_nsec = 0;

    /* Prefer ChangeTime (true metadata/write change time) over ftCreationTime */
    FILE_BASIC_INFO basic_info;
    if (GetFileInformationByHandleEx(h, FileBasicInfo, &basic_info, sizeof(basic_info)) &&
        basic_info.ChangeTime.QuadPart != 0) {
        out_stat->ctime_sec = (int64_t)basic_info.ChangeTime.QuadPart;
    } else {
        out_stat->ctime_sec = filetime_to_i64(info.ftCreationTime);
    }
    out_stat->ctime_nsec = 0;

    out_stat->id.dev_id = (uint64_t)info.dwVolumeSerialNumber;
    out_stat->id.file_id_hi = (uint64_t)info.nFileIndexHigh;
    out_stat->id.file_id_lo = (uint64_t)info.nFileIndexLow;
    out_stat->id.valid = true;
    out_stat->is_directory = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out_stat->is_symlink = win_handle_is_symlink(h, info.dwFileAttributes);
    /* Reject char devices (CON/NUL) and named pipes: require FILE_TYPE_DISK */
    out_stat->is_regular = (ftype == FILE_TYPE_DISK) && !out_stat->is_directory;
    return true;
}

void eh_platform_init(void) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    InitOnceExecuteOnce(&g_qpc_once, init_qpc_freq, NULL, NULL);
}

bool eh_platform_get_utf8_args(int argc, char **argv, int *out_argc, char ***out_argv) {
    (void)argc;
    (void)argv;
    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (!wargv || wargc <= 0) {
        return false;
    }

    char **uargv = (char **)calloc((size_t)wargc + 1, sizeof(char *));
    if (!uargv) {
        LocalFree(wargv);
        return false;
    }

    for (int i = 0; i < wargc; ++i) {
        uargv[i] = wide_to_utf8(wargv[i]);
        if (!uargv[i]) {
            eh_platform_free_utf8_args(wargc, uargv);
            LocalFree(wargv);
            return false;
        }
    }

    LocalFree(wargv);
    *out_argc = wargc;
    *out_argv = uargv;
    return true;
}

void eh_platform_free_utf8_args(int argc, char **argv) {
    if (!argv) return;
    for (int i = 0; i < argc; ++i) {
        free(argv[i]);
    }
    free(argv);
}

uint32_t eh_platform_cpu_count(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    uint32_t n = (uint32_t)si.dwNumberOfProcessors;
    if (n == 0) n = 1;
    if (n > EH_MAX_THREADS) n = EH_MAX_THREADS;
    return n;
}

double eh_platform_now_sec(void) {
    InitOnceExecuteOnce(&g_qpc_once, init_qpc_freq, NULL, NULL);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (double)now.QuadPart / (double)g_qpc_freq.QuadPart;
}

void eh_platform_sleep_ms(uint32_t ms) {
    Sleep(ms);
}

bool eh_platform_stderr_is_tty(void) {
    return _isatty(_fileno(stderr)) != 0;
}

eh_file_t *eh_file_open_readonly(const char *utf8_path, bool follow_symlinks,
                                 char *err_buf, size_t err_size) {
    wchar_t *wpath = utf8_path_to_wide_ext(utf8_path);
    if (!wpath) {
        set_err(err_buf, err_size, "Invalid UTF-8 path");
        return NULL;
    }

    DWORD flags = FILE_FLAG_SEQUENTIAL_SCAN;
    if (!follow_symlinks) {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }

    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        flags,
        NULL);
    DWORD err = GetLastError();

    if (h == INVALID_HANDLE_VALUE) {
        free(wpath);
        set_win_err(err_buf, err_size, "Cannot open file read-only", err);
        return NULL;
    }

    /*
     * If opened with FILE_FLAG_OPEN_REPARSE_POINT on a non-symlink reparse point
     * (e.g., WOF CompactOS compression, NTFS Dedup, OneDrive cloud files), re-open
     * without FILE_FLAG_OPEN_REPARSE_POINT so filter drivers serve the real bytes.
     */
    if (!follow_symlinks) {
        FILE_ATTRIBUTE_TAG_INFO tag_info;
        if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag_info, sizeof(tag_info)) &&
            (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
            !win_is_symlink_reparse_tag(tag_info.ReparseTag)) {
            CloseHandle(h);
            h = CreateFileW(
                wpath,
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                NULL,
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN,
                NULL);
            err = GetLastError();
            if (h == INVALID_HANDLE_VALUE) {
                free(wpath);
                set_win_err(err_buf, err_size, "Cannot open reparse-backed file read-only", err);
                return NULL;
            }
        }
    }
    free(wpath);

    /* Immediately reject non-disk devices (CON, named pipes, etc.) to prevent ReadFile hang */
    if (GetFileType(h) != FILE_TYPE_DISK) {
        CloseHandle(h);
        set_err(err_buf, err_size, "Target is not a regular disk file (special device or pipe rejected)");
        return NULL;
    }

    eh_file_t *f = (eh_file_t *)malloc(sizeof(eh_file_t));
    if (!f) {
        CloseHandle(h);
        set_err(err_buf, err_size, "Out of memory");
        return NULL;
    }
    f->handle = h;
    return f;
}

bool eh_file_stat_handle(eh_file_t *f, eh_file_stat *out_stat,
                         char *err_buf, size_t err_size) {
    if (!f || !out_stat) {
        set_err(err_buf, err_size, "Invalid handle");
        return false;
    }
    return fill_win_stat_from_handle(f->handle, out_stat, err_buf, err_size);
}

int64_t eh_file_read(eh_file_t *f, void *buf, size_t len,
                     char *err_buf, size_t err_size) {
    if (!f || !buf) {
        set_err(err_buf, err_size, "Invalid read arguments");
        return -1;
    }
    DWORD to_read = (len > (size_t)0x40000000u) ? (DWORD)0x40000000u : (DWORD)len;
    DWORD bytes_read = 0;
    if (!ReadFile(f->handle, buf, to_read, &bytes_read, NULL)) {
        DWORD err = GetLastError();
        if (err == ERROR_HANDLE_EOF) {
            return 0;
        }
        set_win_err(err_buf, err_size, "ReadFile failed", err);
        return -1;
    }
    return (int64_t)bytes_read;
}

void eh_file_close(eh_file_t *f) {
    if (!f) return;
    if (f->handle != INVALID_HANDLE_VALUE) {
        CloseHandle(f->handle);
    }
    free(f);
}

bool eh_path_stat(const char *utf8_path, bool follow_symlinks,
                  eh_file_stat *out_stat, char *err_buf, size_t err_size) {
    if (!utf8_path || !out_stat) {
        set_err(err_buf, err_size, "Invalid arguments");
        return false;
    }
    memset(out_stat, 0, sizeof(*out_stat));

    wchar_t *wpath = utf8_path_to_wide_ext(utf8_path);
    if (!wpath) {
        set_err(err_buf, err_size, "Invalid UTF-8 path");
        return false;
    }

    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS;
    if (!follow_symlinks) {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }

    HANDLE h = CreateFileW(
        wpath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        flags,
        NULL);
    DWORD err = GetLastError();

    if (h != INVALID_HANDLE_VALUE) {
        bool ok = fill_win_stat_from_handle(h, out_stat, err_buf, err_size);
        CloseHandle(h);
        free(wpath);
        return ok;
    }

    free(wpath);
    set_win_err(err_buf, err_size, "Cannot stat path", err);
    return false;
}

bool eh_path_is_symlink(const char *utf8_path) {
    eh_file_stat st;
    if (!eh_path_stat(utf8_path, false, &st, NULL, 0)) {
        return false;
    }
    return st.is_symlink;
}

char *eh_path_canonical(const char *utf8_path, char *err_buf, size_t err_size) {
    if (!utf8_path || utf8_path[0] == '\0') {
        set_err(err_buf, err_size, "Empty path");
        return NULL;
    }
    wchar_t *wpath = utf8_path_to_wide_ext(utf8_path);
    if (!wpath) {
        set_err(err_buf, err_size, "Invalid UTF-8 path");
        return NULL;
    }

    HANDLE h = CreateFileW(
        wpath,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        NULL);
    if (h != INVALID_HANDLE_VALUE) {
        wchar_t *final_w = win_get_final_path_w(h);
        CloseHandle(h);
        if (final_w) {
            free(wpath);
            strip_win_extended_prefix(final_w);
            char *utf8 = wide_to_utf8(final_w);
            free(final_w);
            return utf8;
        }
    }

    wchar_t *full_w = win_get_full_path_w(wpath);
    DWORD err = GetLastError();
    free(wpath);
    if (!full_w) {
        set_win_err(err_buf, err_size, "GetFullPathNameW failed", err);
        return NULL;
    }
    strip_win_extended_prefix(full_w);
    char *utf8 = wide_to_utf8(full_w);
    free(full_w);
    return utf8;
}

char *eh_path_resolve_target(const char *utf8_path, char *err_buf, size_t err_size) {
    if (!utf8_path || utf8_path[0] == '\0') {
        set_err(err_buf, err_size, "Empty path");
        return NULL;
    }

    eh_file_stat st;
    if (eh_path_stat(utf8_path, true, &st, NULL, 0)) {
        return eh_path_canonical(utf8_path, err_buf, err_size);
    }

    /* Stop recursion at drive root (e.g. Q:\ or Q:/) or bare root (\) */
    size_t ulen = strlen(utf8_path);
    if ((ulen == 1 && (utf8_path[0] == '\\' || utf8_path[0] == '/')) ||
        (ulen == 2 && isalpha((unsigned char)utf8_path[0]) && utf8_path[1] == ':') ||
        (ulen == 3 && isalpha((unsigned char)utf8_path[0]) && utf8_path[1] == ':' &&
         (utf8_path[2] == '\\' || utf8_path[2] == '/'))) {
        return eh_path_canonical(utf8_path, err_buf, err_size);
    }

    /* Walk up to the nearest existing ancestor so canonicalization never stays relative */
    const char *last_sep = NULL;
    for (const char *p = utf8_path; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            last_sep = p;
        }
    }

    char *parent_canon = NULL;
    const char *base = utf8_path;
    if (last_sep) {
        size_t plen = (size_t)(last_sep - utf8_path);
        if (plen == 0) {
            parent_canon = eh_path_canonical("\\", err_buf, err_size);
        } else {
            char *pdir = (char *)malloc(plen + 2);
            if (!pdir) {
                set_err(err_buf, err_size, "Out of memory");
                return NULL;
            }
            memcpy(pdir, utf8_path, plen);
            if (plen == 2 && pdir[1] == ':') {
                pdir[plen] = '\\';
                pdir[plen + 1] = '\0';
            } else {
                pdir[plen] = '\0';
            }
            parent_canon = eh_path_resolve_target(pdir, err_buf, err_size);
            free(pdir);
        }
        base = last_sep + 1;
    } else {
        parent_canon = eh_path_canonical(".", err_buf, err_size);
    }

    if (!parent_canon) {
        return eh_path_canonical(utf8_path, err_buf, err_size);
    }

    size_t plen = strlen(parent_canon);
    size_t blen = strlen(base);
    bool need_sep = (plen > 0 && parent_canon[plen - 1] != '\\' && parent_canon[plen - 1] != '/');
    char *joined = (char *)malloc(plen + (need_sep ? 1 : 0) + blen + 1);
    if (!joined) {
        free(parent_canon);
        set_err(err_buf, err_size, "Out of memory");
        return NULL;
    }
    memcpy(joined, parent_canon, plen);
    size_t pos = plen;
    if (need_sep) joined[pos++] = '\\';
    memcpy(joined + pos, base, blen + 1);
    free(parent_canon);
    return joined;
}

bool eh_path_is_equal_or_inside(const char *child_canonical, const char *parent_canonical) {
    if (!child_canonical || !parent_canonical) return false;

    wchar_t *wchild = utf8_to_wide(child_canonical);
    wchar_t *wparent = utf8_to_wide(parent_canonical);
    if (!wchild || !wparent) {
        free(wchild);
        free(wparent);
        return false;
    }

    for (wchar_t *p = wchild; *p; ++p) {
        if (*p == L'/') *p = L'\\';
    }
    for (wchar_t *p = wparent; *p; ++p) {
        if (*p == L'/') *p = L'\\';
    }

    size_t plen = wcslen(wparent);
    while (plen > 1 && wparent[plen - 1] == L'\\') {
        if (plen == 3 && wparent[1] == L':') break;
        plen--;
    }
    size_t clen = wcslen(wchild);
    while (clen > 1 && wchild[clen - 1] == L'\\') {
        if (clen == 3 && wchild[1] == L':') break;
        clen--;
    }

    bool res = false;
    if (clen >= plen) {
        /* NTFS-accurate Unicode ordinal case-insensitive comparison */
        if (CompareStringOrdinal(wchild, (int)plen, wparent, (int)plen, TRUE) == CSTR_EQUAL) {
            if (clen == plen) {
                res = true;
            } else if (plen > 0 && wparent[plen - 1] == L'\\') {
                res = true;
            } else if (wchild[plen] == L'\\') {
                res = true;
            }
        }
    }

    free(wchild);
    free(wparent);
    return res;
}

FILE *eh_fopen_utf8(const char *utf8_path, const char *mode) {
    if (!utf8_path || !mode) return NULL;
    wchar_t *wpath = utf8_path_to_wide_ext(utf8_path);
    wchar_t *wmode = utf8_to_wide(mode);
    if (!wpath || !wmode) {
        free(wpath);
        free(wmode);
        return NULL;
    }
    FILE *fp = _wfopen(wpath, wmode);
    free(wpath);
    free(wmode);
    return fp;
}

bool eh_dir_list(const char *utf8_dir, eh_dirent **out_entries, size_t *out_count,
                 char *err_buf, size_t err_size) {
    *out_entries = NULL;
    *out_count = 0;

    wchar_t *wdir = utf8_path_to_wide_ext(utf8_dir);
    if (!wdir) {
        set_err(err_buf, err_size, "Invalid UTF-8 directory path");
        return false;
    }

    size_t dlen = wcslen(wdir);
    wchar_t *pattern = (wchar_t *)malloc((dlen + 3) * sizeof(wchar_t));
    if (!pattern) {
        free(wdir);
        set_err(err_buf, err_size, "Out of memory");
        return false;
    }
    wcscpy(pattern, wdir);
    if (dlen > 0 && pattern[dlen - 1] != L'\\') {
        wcscat(pattern, L"\\*");
    } else {
        wcscat(pattern, L"*");
    }
    free(wdir);

    WIN32_FIND_DATAW ffd;
    HANDLE hFind = FindFirstFileW(pattern, &ffd);
    DWORD err = GetLastError();
    free(pattern);

    if (hFind == INVALID_HANDLE_VALUE) {
        if (err == ERROR_FILE_NOT_FOUND) {
            return true;
        }
        set_win_err(err_buf, err_size, "Cannot list directory", err);
        return false;
    }

    size_t cap = 32;
    size_t cnt = 0;
    eh_dirent *arr = (eh_dirent *)calloc(cap, sizeof(eh_dirent));
    if (!arr) {
        FindClose(hFind);
        set_err(err_buf, err_size, "Out of memory");
        return false;
    }

    BOOL more = TRUE;
    while (more) {
        if (wcscmp(ffd.cFileName, L".") != 0 && wcscmp(ffd.cFileName, L"..") != 0) {
            if (cnt == cap) {
                size_t new_cap = 0;
                size_t alloc_bytes = 0;
                if (eh_mul_overflow_size(cap, 2, &new_cap) ||
                    eh_mul_overflow_size(new_cap, sizeof(eh_dirent), &alloc_bytes)) {
                    eh_dir_list_free(arr, cnt);
                    FindClose(hFind);
                    set_err(err_buf, err_size, "Directory entry allocation overflow");
                    return false;
                }
                eh_dirent *tmp = (eh_dirent *)realloc(arr, alloc_bytes);
                if (!tmp) {
                    eh_dir_list_free(arr, cnt);
                    FindClose(hFind);
                    set_err(err_buf, err_size, "Out of memory");
                    return false;
                }
                arr = tmp;
                cap = new_cap;
            }

            char *name = wide_to_utf8(ffd.cFileName);
            if (!name) {
                eh_dir_list_free(arr, cnt);
                FindClose(hFind);
                set_err(err_buf, err_size, "UTF-8 conversion failed");
                return false;
            }

            bool is_dir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            bool is_reparse = (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            /* Only classify actual symlink/mount-point reparse points; allow WOF/Dedup/Cloud files */
            bool is_link = is_reparse && win_is_symlink_reparse_tag(ffd.dwReserved0);

            eh_dirent_type dt;
            if (is_link) {
                dt = is_dir ? EH_DIRENT_SYMLINK_DIR : EH_DIRENT_SYMLINK_FILE;
            } else if (is_dir) {
                dt = EH_DIRENT_DIR;
            } else {
                dt = EH_DIRENT_FILE;
            }

            arr[cnt].name = name;
            arr[cnt].type = dt;
            cnt++;
        }

        more = FindNextFileW(hFind, &ffd);
        if (!more) {
            DWORD ferr = GetLastError();
            if (ferr != ERROR_NO_MORE_FILES) {
                eh_dir_list_free(arr, cnt);
                FindClose(hFind);
                set_win_err(err_buf, err_size, "Directory enumeration interrupted", ferr);
                return false;
            }
        }
    }

    FindClose(hFind);
    *out_entries = arr;
    *out_count = cnt;
    return true;
}

static unsigned __stdcall win_thread_trampoline(void *param) {
    eh_thread_t *t = (eh_thread_t *)param;
    t->fn(t->arg);
    return 0;
}

eh_thread_t *eh_thread_create(eh_thread_fn fn, void *arg) {
    eh_thread_t *t = (eh_thread_t *)malloc(sizeof(eh_thread_t));
    if (!t) return NULL;
    t->fn = fn;
    t->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 0, win_thread_trampoline, t, 0, NULL);
    if (h == 0) {
        free(t);
        return NULL;
    }
    t->handle = (HANDLE)h;
    return t;
}

void eh_thread_join(eh_thread_t *t) {
    if (!t) return;
    if (t->handle) {
        WaitForSingleObject(t->handle, INFINITE);
        CloseHandle(t->handle);
    }
    free(t);
}

eh_mutex_t *eh_mutex_create(void) {
    eh_mutex_t *m = (eh_mutex_t *)malloc(sizeof(eh_mutex_t));
    if (!m) return NULL;
    InitializeCriticalSection(&m->cs);
    return m;
}

void eh_mutex_lock(eh_mutex_t *m) {
    if (m) EnterCriticalSection(&m->cs);
}

void eh_mutex_unlock(eh_mutex_t *m) {
    if (m) LeaveCriticalSection(&m->cs);
}

void eh_mutex_destroy(eh_mutex_t *m) {
    if (!m) return;
    DeleteCriticalSection(&m->cs);
    free(m);
}

int64_t eh_atomic_load(const eh_atomic_i64 *a) {
    return InterlockedCompareExchange64((volatile LONG64 *)&a->value, 0, 0);
}

int64_t eh_atomic_add(eh_atomic_i64 *a, int64_t delta) {
    return InterlockedExchangeAdd64((volatile LONG64 *)&a->value, (LONG64)delta) + delta;
}

void eh_atomic_store(eh_atomic_i64 *a, int64_t val) {
    InterlockedExchange64((volatile LONG64 *)&a->value, (LONG64)val);
}

/* ========================================================================= */
/* POSIX / LINUX IMPLEMENTATION                                              */
/* ========================================================================= */
#else

struct eh_file {
    int fd;
};

struct eh_thread {
    pthread_t tid;
    eh_thread_fn fn;
    void *arg;
};

struct eh_mutex {
    pthread_mutex_t mtx;
};

/* Thread-safe strerror_r wrapper (handles both GNU and XSI signatures) */
static void set_errno_err(char *err_buf, size_t err_size, const char *prefix, int errnum) {
    if (!err_buf || err_size == 0) return;
    char msg_buf[128];
    msg_buf[0] = '\0';
#if defined(__GLIBC__) && defined(_GNU_SOURCE)
    const char *msg = strerror_r(errnum, msg_buf, sizeof(msg_buf));
    snprintf(err_buf, err_size, "%s (errno %d: %s)", prefix, errnum, msg ? msg : "unknown");
#else
    if (strerror_r(errnum, msg_buf, sizeof(msg_buf)) == 0) {
        snprintf(err_buf, err_size, "%s (errno %d: %s)", prefix, errnum, msg_buf);
    } else {
        snprintf(err_buf, err_size, "%s (errno %d)", prefix, errnum);
    }
#endif
}

static void fill_posix_stat(const struct stat *st, eh_file_stat *out) {
    memset(out, 0, sizeof(*out));
    out->size = (st->st_size >= 0) ? (uint64_t)st->st_size : 0;
#if defined(__APPLE__)
    out->mtime_sec = (int64_t)st->st_mtimespec.tv_sec;
    out->mtime_nsec = (int64_t)st->st_mtimespec.tv_nsec;
    out->ctime_sec = (int64_t)st->st_ctimespec.tv_sec;
    out->ctime_nsec = (int64_t)st->st_ctimespec.tv_nsec;
#else
    out->mtime_sec = (int64_t)st->st_mtim.tv_sec;
    out->mtime_nsec = (int64_t)st->st_mtim.tv_nsec;
    out->ctime_sec = (int64_t)st->st_ctim.tv_sec;
    out->ctime_nsec = (int64_t)st->st_ctim.tv_nsec;
#endif
    out->id.dev_id = (uint64_t)st->st_dev;
    out->id.file_id_hi = 0;
    out->id.file_id_lo = (uint64_t)st->st_ino;
    out->id.valid = true;
    out->is_regular = S_ISREG(st->st_mode);
    out->is_directory = S_ISDIR(st->st_mode);
    out->is_symlink = S_ISLNK(st->st_mode);
}

void eh_platform_init(void) {
    /* Linux/POSIX operates in UTF-8 natively */
}

bool eh_platform_get_utf8_args(int argc, char **argv, int *out_argc, char ***out_argv) {
    char **copy = (char **)calloc((size_t)argc + 1, sizeof(char *));
    if (!copy) return false;
    for (int i = 0; i < argc; ++i) {
        copy[i] = eh_strdup(argv[i]);
        if (!copy[i]) {
            eh_platform_free_utf8_args(argc, copy);
            return false;
        }
    }
    *out_argc = argc;
    *out_argv = copy;
    return true;
}

void eh_platform_free_utf8_args(int argc, char **argv) {
    if (!argv) return;
    for (int i = 0; i < argc; ++i) {
        free(argv[i]);
    }
    free(argv);
}

uint32_t eh_platform_cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n <= 0) return 1;
    if (n > EH_MAX_THREADS) return EH_MAX_THREADS;
    return (uint32_t)n;
}

double eh_platform_now_sec(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0.0;
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

void eh_platform_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    nanosleep(&ts, NULL);
}

bool eh_platform_stderr_is_tty(void) {
    return isatty(STDERR_FILENO) != 0;
}

eh_file_t *eh_file_open_readonly(const char *utf8_path, bool follow_symlinks,
                                 char *err_buf, size_t err_size) {
    /* Always pass O_NONBLOCK to prevent permanent hang on FIFOs (named pipes) */
    int base_flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    base_flags |= O_CLOEXEC;
#endif
    if (!follow_symlinks) {
#ifdef O_NOFOLLOW
        base_flags |= O_NOFOLLOW;
#endif
    }

    int fd = -1;
#ifdef O_NOATIME
    /* Forensic best practice: preserve atime when caller owns file or has CAP_FOWNER */
    fd = open(utf8_path, base_flags | O_NOATIME);
    if (fd < 0 && (errno == EPERM || errno == EINVAL)) {
        fd = open(utf8_path, base_flags);
    }
#else
    fd = open(utf8_path, base_flags);
#endif

    if (fd < 0) {
        set_errno_err(err_buf, err_size, "Cannot open file read-only", errno);
        return NULL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        set_errno_err(err_buf, err_size, "fstat failed after open", e);
        return NULL;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        set_err(err_buf, err_size, "Target is not a regular file (FIFO/device/directory rejected)");
        return NULL;
    }

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK) != 0) {
        (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }

    eh_file_t *f = (eh_file_t *)malloc(sizeof(eh_file_t));
    if (!f) {
        close(fd);
        set_err(err_buf, err_size, "Out of memory");
        return NULL;
    }
    f->fd = fd;
    return f;
}

bool eh_file_stat_handle(eh_file_t *f, eh_file_stat *out_stat,
                         char *err_buf, size_t err_size) {
    if (!f || !out_stat) {
        set_err(err_buf, err_size, "Invalid file handle");
        return false;
    }
    struct stat st;
    if (fstat(f->fd, &st) != 0) {
        set_errno_err(err_buf, err_size, "fstat failed", errno);
        return false;
    }
    fill_posix_stat(&st, out_stat);
    return true;
}

int64_t eh_file_read(eh_file_t *f, void *buf, size_t len,
                     char *err_buf, size_t err_size) {
    if (!f || !buf) {
        set_err(err_buf, err_size, "Invalid read arguments");
        return -1;
    }
    for (;;) {
        ssize_t n = read(f->fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            set_errno_err(err_buf, err_size, "read failed", errno);
            return -1;
        }
        return (int64_t)n;
    }
}

void eh_file_close(eh_file_t *f) {
    if (!f) return;
    if (f->fd >= 0) {
        close(f->fd);
    }
    free(f);
}

bool eh_path_stat(const char *utf8_path, bool follow_symlinks,
                  eh_file_stat *out_stat, char *err_buf, size_t err_size) {
    if (!utf8_path || !out_stat) {
        set_err(err_buf, err_size, "Invalid arguments");
        return false;
    }
    struct stat st;
    int rc = follow_symlinks ? stat(utf8_path, &st) : lstat(utf8_path, &st);
    if (rc != 0) {
        set_errno_err(err_buf, err_size, "Cannot stat path", errno);
        return false;
    }
    fill_posix_stat(&st, out_stat);
    return true;
}

bool eh_path_is_symlink(const char *utf8_path) {
    struct stat st;
    if (lstat(utf8_path, &st) != 0) {
        return false;
    }
    return S_ISLNK(st.st_mode);
}

char *eh_path_canonical(const char *utf8_path, char *err_buf, size_t err_size) {
    if (!utf8_path || utf8_path[0] == '\0') {
        set_err(err_buf, err_size, "Empty path");
        return NULL;
    }
    char *resolved = realpath(utf8_path, NULL);
    if (!resolved) {
        set_errno_err(err_buf, err_size, "realpath failed", errno);
        return NULL;
    }
    return resolved;
}

char *eh_path_resolve_target(const char *utf8_path, char *err_buf, size_t err_size) {
    if (!utf8_path || utf8_path[0] == '\0') {
        set_err(err_buf, err_size, "Empty path");
        return NULL;
    }
    char *resolved = realpath(utf8_path, NULL);
    if (resolved) {
        return resolved;
    }

    const char *last_slash = strrchr(utf8_path, '/');
    char *parent_canon = NULL;
    const char *base = utf8_path;
    if (last_slash) {
        size_t plen = (size_t)(last_slash - utf8_path);
        if (plen == 0) {
            parent_canon = eh_strdup("/");
        } else {
            char *pdir = (char *)malloc(plen + 1);
            if (!pdir) {
                set_err(err_buf, err_size, "Out of memory");
                return NULL;
            }
            memcpy(pdir, utf8_path, plen);
            pdir[plen] = '\0';
            /* Recursively walk up to nearest existing ancestor */
            parent_canon = eh_path_resolve_target(pdir, err_buf, err_size);
            free(pdir);
        }
        base = last_slash + 1;
    } else {
        parent_canon = realpath(".", NULL);
        if (!parent_canon) {
            set_errno_err(err_buf, err_size, "Cannot resolve current directory", errno);
            return NULL;
        }
    }

    if (!parent_canon) {
        return NULL;
    }

    size_t plen = strlen(parent_canon);
    size_t blen = strlen(base);
    bool need_sep = (plen > 0 && parent_canon[plen - 1] != '/');
    char *joined = (char *)malloc(plen + (need_sep ? 1 : 0) + blen + 1);
    if (!joined) {
        free(parent_canon);
        set_err(err_buf, err_size, "Out of memory");
        return NULL;
    }
    memcpy(joined, parent_canon, plen);
    size_t pos = plen;
    if (need_sep) joined[pos++] = '/';
    memcpy(joined + pos, base, blen + 1);
    free(parent_canon);
    return joined;
}

bool eh_path_is_equal_or_inside(const char *child_canonical, const char *parent_canonical) {
    if (!child_canonical || !parent_canonical) return false;

    size_t plen = strlen(parent_canonical);
    while (plen > 1 && parent_canonical[plen - 1] == '/') {
        plen--;
    }
    size_t clen = strlen(child_canonical);
    while (clen > 1 && child_canonical[clen - 1] == '/') {
        clen--;
    }

    if (clen < plen) return false;
    if (memcmp(child_canonical, parent_canonical, plen) != 0) {
        return false;
    }
    if (clen == plen) return true;
    if (plen == 1 && parent_canonical[0] == '/') return true;
    return child_canonical[plen] == '/';
}

FILE *eh_fopen_utf8(const char *utf8_path, const char *mode) {
    return fopen(utf8_path, mode);
}

bool eh_dir_list(const char *utf8_dir, eh_dirent **out_entries, size_t *out_count,
                 char *err_buf, size_t err_size) {
    *out_entries = NULL;
    *out_count = 0;

    DIR *d = opendir(utf8_dir);
    if (!d) {
        set_errno_err(err_buf, err_size, "Cannot open directory", errno);
        return false;
    }

    size_t cap = 32;
    size_t cnt = 0;
    eh_dirent *arr = (eh_dirent *)calloc(cap, sizeof(eh_dirent));
    if (!arr) {
        closedir(d);
        set_err(err_buf, err_size, "Out of memory");
        return false;
    }

    size_t dlen = strlen(utf8_dir);
    for (;;) {
        errno = 0;
        struct dirent *de = readdir(d);
        if (!de) {
            if (errno != 0) {
                int rerr = errno;
                eh_dir_list_free(arr, cnt);
                closedir(d);
                set_errno_err(err_buf, err_size, "Directory enumeration failed", rerr);
                return false;
            }
            break;
        }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        if (cnt == cap) {
            size_t new_cap = 0;
            size_t alloc_bytes = 0;
            if (eh_mul_overflow_size(cap, 2, &new_cap) ||
                eh_mul_overflow_size(new_cap, sizeof(eh_dirent), &alloc_bytes)) {
                eh_dir_list_free(arr, cnt);
                closedir(d);
                set_err(err_buf, err_size, "Directory entry allocation overflow");
                return false;
            }
            eh_dirent *tmp = (eh_dirent *)realloc(arr, alloc_bytes);
            if (!tmp) {
                eh_dir_list_free(arr, cnt);
                closedir(d);
                set_err(err_buf, err_size, "Out of memory");
                return false;
            }
            arr = tmp;
            cap = new_cap;
        }

        size_t nlen = strlen(de->d_name);
        char *full = (char *)malloc(dlen + nlen + 2);
        if (!full) {
            eh_dir_list_free(arr, cnt);
            closedir(d);
            set_err(err_buf, err_size, "Out of memory");
            return false;
        }
        if (dlen > 0 && utf8_dir[dlen - 1] == '/') {
            snprintf(full, dlen + nlen + 2, "%s%s", utf8_dir, de->d_name);
        } else {
            snprintf(full, dlen + nlen + 2, "%s/%s", utf8_dir, de->d_name);
        }

        struct stat lst;
        eh_dirent_type dt = EH_DIRENT_ERROR;
        if (lstat(full, &lst) == 0) {
            if (S_ISLNK(lst.st_mode)) {
                struct stat st;
                if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
                    dt = EH_DIRENT_SYMLINK_DIR;
                } else {
                    dt = EH_DIRENT_SYMLINK_FILE;
                }
            } else if (S_ISDIR(lst.st_mode)) {
                dt = EH_DIRENT_DIR;
            } else if (S_ISREG(lst.st_mode)) {
                dt = EH_DIRENT_FILE;
            } else {
                dt = EH_DIRENT_OTHER;
            }
        }
        free(full);

        char *name_copy = eh_strdup(de->d_name);
        if (!name_copy) {
            eh_dir_list_free(arr, cnt);
            closedir(d);
            set_err(err_buf, err_size, "Out of memory");
            return false;
        }
        arr[cnt].name = name_copy;
        arr[cnt].type = dt;
        cnt++;
    }

    closedir(d);
    *out_entries = arr;
    *out_count = cnt;
    return true;
}

static void *posix_thread_trampoline(void *param) {
    eh_thread_t *t = (eh_thread_t *)param;
    t->fn(t->arg);
    return NULL;
}

eh_thread_t *eh_thread_create(eh_thread_fn fn, void *arg) {
    eh_thread_t *t = (eh_thread_t *)malloc(sizeof(eh_thread_t));
    if (!t) return NULL;
    t->fn = fn;
    t->arg = arg;
    if (pthread_create(&t->tid, NULL, posix_thread_trampoline, t) != 0) {
        free(t);
        return NULL;
    }
    return t;
}

void eh_thread_join(eh_thread_t *t) {
    if (!t) return;
    pthread_join(t->tid, NULL);
    free(t);
}

eh_mutex_t *eh_mutex_create(void) {
    eh_mutex_t *m = (eh_mutex_t *)malloc(sizeof(eh_mutex_t));
    if (!m) return NULL;
    if (pthread_mutex_init(&m->mtx, NULL) != 0) {
        free(m);
        return NULL;
    }
    return m;
}

void eh_mutex_lock(eh_mutex_t *m) {
    if (m) pthread_mutex_lock(&m->mtx);
}

void eh_mutex_unlock(eh_mutex_t *m) {
    if (m) pthread_mutex_unlock(&m->mtx);
}

void eh_mutex_destroy(eh_mutex_t *m) {
    if (!m) return;
    pthread_mutex_destroy(&m->mtx);
    free(m);
}

int64_t eh_atomic_load(const eh_atomic_i64 *a) {
    return __atomic_load_n(&a->value, __ATOMIC_SEQ_CST);
}

int64_t eh_atomic_add(eh_atomic_i64 *a, int64_t delta) {
    return __atomic_add_fetch(&a->value, delta, __ATOMIC_SEQ_CST);
}

void eh_atomic_store(eh_atomic_i64 *a, int64_t val) {
    __atomic_store_n(&a->value, val, __ATOMIC_SEQ_CST);
}

#endif /* _WIN32 */

void eh_dir_list_free(eh_dirent *entries, size_t count) {
    if (!entries) return;
    for (size_t i = 0; i < count; ++i) {
        free(entries[i].name);
    }
    free(entries);
}
