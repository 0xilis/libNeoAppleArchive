/*
 *  neo_aa_stream.c
 *  libNeoAppleArchive
 *
 *  Created by Snoolie Keffaber on 2026/11/20.
 */

#include "libNeoAppleArchive.h"
#include "libNeoAppleArchive_internal.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>

#define NEO_AA_IO_BUFFER_SIZE (1024 * 1024)

NEO_INTERNAL_API int neo_aa_copy_stream(FILE *src, FILE *dst, uint64_t bytes) {
    uint8_t *buffer = malloc(NEO_AA_IO_BUFFER_SIZE);

    if (!buffer) {
        NEO_AA_ErrorHeapAlloc();
        return -1;
    }

    while (bytes > 0) {
        size_t chunk = bytes > NEO_AA_IO_BUFFER_SIZE ? NEO_AA_IO_BUFFER_SIZE : (size_t)bytes;

        size_t received = fread(buffer, 1, chunk, src);

        if (received != chunk) {
            free(buffer);
            NEO_AA_LogError("received != chunk\n");
            return -1;
        }

        size_t written = 0;

        while (written < received) {
            size_t result = fwrite(buffer + written, 1, received - written, dst);

            if (result == 0) {
                free(buffer);
                return -1;
            }

            written += result;
        }

        bytes -= received;
    }

    free(buffer);
    return 0;
}

NEO_INTERNAL_API int neo_aa_read_exact(FILE *fp, void *buffer, size_t size) {
    uint8_t *ptr = (uint8_t *)buffer;

    while (size > 0) {
        size_t n = fread(ptr, 1, size, fp);

        if (n == 0) {
            if (ferror(fp) && errno == EINTR) {
                clearerr(fp);
                continue;
            }
            return -1;
        }

        ptr += n;
        size -= n;
    }

    return 0;
}

/*
 * Skip bytes without allocating memory.
 * The archive is a seekable regular file.
 */
NEO_INTERNAL_API int neo_aa_skip_stream(FILE *fp, uint64_t amount) {
    if (amount > (uint64_t)INT64_MAX) {
        return -1;
    }

    off_t current = ftello(fp);
    if (current < 0 || (uint64_t)current > (uint64_t)INT64_MAX - amount) {
        return -1;
    }

    return fseeko(fp, (off_t)((uint64_t)current + amount), SEEK_SET);
}

/* Reject absolute paths and traversal components. Does not check symlinks. */
NEO_INTERNAL_API int neo_aa_validate_archive_path(const char *path) {
    if (!path || !path[0] || path[0] == '/') {
        return -1;
    }

    const char *component = path;

    for (const char *p = path; ; p++) {
        if (*p == '\\') {
            return -1;
        }

        if (*p == '/' || *p == '\0') {
            size_t len = (size_t)(p - component);

            if (len == 0 || (len == 1 && component[0] == '.') || (len == 2 && component[0] == '.' && component[1] == '.')) {
                return -1;
            }

            if (*p == '\0') {
                break;
            }

            component = p + 1;
        }
    }

    return 0;
}

#if defined(_WIN32) || defined(WIN32)

#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

/* Convert a UTF-8 string to a dynamically allocated UTF-16 string. */
static wchar_t *neo_aa_utf8_to_wide(const char *str) {
    if (!str) {
        return NULL;
    }

    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, str, -1, NULL, 0);
    if (n <= 0) {
        return NULL;
    }

    wchar_t *result = malloc((size_t)n * sizeof(wchar_t));
    if (!result) {
        return NULL;
    }

    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, str, -1, result, n)) {
        free(result);
        return NULL;
    }

    return result;
}

NEO_INTERNAL_API int neo_aa_make_parent_directories(const char *root, const char *relativePath) {
    wchar_t *wideRoot = neo_aa_utf8_to_wide(root);
    wchar_t *wideRelative = neo_aa_utf8_to_wide(relativePath);

    if (!wideRoot || !wideRelative) {
        NEO_AA_LogError("failed to convert path to UTF-16\n");
        free(wideRoot);
        free(wideRelative);
        return -1;
    }

    /* Use Windows path separators. */
    for (wchar_t *p = wideRoot; *p; ++p) {
        if (*p == L'/') *p = L'\\';
    }

    for (wchar_t *p = wideRelative; *p; ++p) {
        if (*p == L'/') *p = L'\\';
    }

    size_t rootLen = wcslen(wideRoot);
    size_t relativeLen = wcslen(wideRelative);

    /* Remove trailing separators, preserving a drive root. */
    while (rootLen > 3 && wideRoot[rootLen - 1] == L'\\') {
        wideRoot[--rootLen] = L'\0';
    }

    int addSeparator = rootLen > 0 && wideRoot[rootLen - 1] != L'\\';

    if (rootLen > SIZE_MAX - relativeLen - 2) {
        free(wideRoot);
        free(wideRelative);
        return -1;
    }

    size_t fullLen = rootLen + (size_t)addSeparator + relativeLen;

    wchar_t *fullPath = malloc((fullLen + 1) * sizeof(wchar_t));
    if (!fullPath) {
        free(wideRoot);
        free(wideRelative);
        return -1;
    }

    memcpy(fullPath, wideRoot, rootLen * sizeof(wchar_t));

    size_t offset = rootLen;

    if (addSeparator) {
        fullPath[offset++] = L'\\';
    }

    memcpy(fullPath + offset, wideRelative, (relativeLen + 1) * sizeof(wchar_t));

    free(wideRoot);
    free(wideRelative);

    /* Convert to an absolute Windows path first. */
    DWORD absoluteLen = GetFullPathNameW(fullPath, 0, NULL, NULL);

    if (absoluteLen == 0) {
        NEO_AA_LogErrorF("GetFullPathNameW failed with %lu\n", (unsigned long)GetLastError());
        free(fullPath);
        return -1;
    }

    wchar_t *absolutePath = malloc((size_t)absoluteLen * sizeof(wchar_t));

    if (!absolutePath) {
        free(fullPath);
        return -1;
    }

    if (!GetFullPathNameW(fullPath, absoluteLen, absolutePath, NULL)) {
        free(absolutePath);
        free(fullPath);
        return -1;
    }

    free(fullPath);

    size_t absolutePathLen = wcslen(absolutePath);

    /* Add extended-length path prefix. */
    const wchar_t *prefix;
    size_t prefixLen;

    if (absolutePath[0] == L'\\' && absolutePath[1] == L'\\') {
        prefix = L"\\\\?\\UNC\\";
        prefixLen = 8;

        memmove(absolutePath, absolutePath + 2, (absolutePathLen - 1) * sizeof(wchar_t));

        absolutePathLen -= 2;
    } else {
        prefix = L"\\\\?\\";
        prefixLen = 4;
    }

    wchar_t *longPath = malloc((prefixLen + absolutePathLen + 1) * sizeof(wchar_t));

    if (!longPath) {
        free(absolutePath);
        return -1;
    }

    memcpy(longPath, prefix, prefixLen * sizeof(wchar_t));

    memcpy(longPath + prefixLen, absolutePath, (absolutePathLen + 1) * sizeof(wchar_t));

    free(absolutePath);

    size_t scanOffset;

    if (wcsncmp(longPath, L"\\\\?\\UNC\\", 8) == 0) {
        /* Skip UNC server and share components. */
        wchar_t *p = wcschr(longPath + 8, L'\\');

        if (!p || !(p = wcschr(p + 1, L'\\'))) {
            free(longPath);
            return -1;
        }

        scanOffset = (size_t)(p - longPath) + 1;
    } else {
        /* Skip \\?\C:\ */
        scanOffset = 7;
    }

    for (wchar_t *p = longPath + scanOffset; *p; ++p) {
        if (*p != L'\\') {
            continue;
        }

        *p = L'\0';

        if (!CreateDirectoryW(longPath, NULL)) {
            DWORD error = GetLastError();

            if (error != ERROR_ALREADY_EXISTS) {
                NEO_AA_LogErrorF("CreateDirectoryW failed with %lu\n",(unsigned long)error);

                *p = L'\\';
                free(longPath);
                return -1;
            }
        }

        DWORD attributes = GetFileAttributesW(longPath);

        if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)) {

            NEO_AA_LogError("parent path is not a directory\n");

            *p = L'\\';
            free(longPath);
            return -1;
        }

        *p = L'\\';
    }

    free(longPath);
    return 0;
}

#else

/*
 * Create missing parent directories.
 * This helper expects an already validated relative path.
 */
NEO_INTERNAL_API int neo_aa_make_parent_directories(const char *root,const char *relativePath) {
    char fullPath[PATH_MAX];

    int n = snprintf(fullPath, sizeof(fullPath), "%s/%s", root, relativePath);

    if (n < 0 || (size_t)n >= sizeof(fullPath)) {
        return -1;
    }

    for (char *p = fullPath + strlen(root) + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';

#if defined(_WIN32) || defined(WIN32)
            if (mkdir(fullPath) < 0 && errno != EEXIST) {
#else
            if (mkdir(fullPath, 0755) < 0 && errno != EEXIST) {
#endif
                return -1;
            }

            *p = '/';
        }
    }

    return 0;
}

#endif

/*
 * Read and apply an XAT blob.
 *
 * XAT data is kept separate from the file's DAT data.
 * The allocation is bounded to prevent an archive from
 * requesting an arbitrarily large allocation.
 */
#define NEO_AA_MAX_XATTR_BLOB (16ULL * 1024 * 1024)

NEO_INTERNAL_API int neo_aa_read_apply_xattrs(FILE *archive, uint64_t xattrSize, int fd) {
    if (!xattrSize) {
        return 0;
    }

    if (xattrSize > NEO_AA_MAX_XATTR_BLOB ||
        xattrSize > SIZE_MAX) {
        return -1;
    }

    uint8_t *blob = malloc((size_t)xattrSize);
    if (!blob) {
        return -1;
    }

    if (neo_aa_read_exact(archive, blob, (size_t)xattrSize)) {
        free(blob);
        return -1;
    }

    internal_do_not_call_apply_xattr_blob_to_fd(blob, (size_t)xattrSize, fd);

    free(blob);
    return 0;
}
