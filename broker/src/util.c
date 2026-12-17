#include "util.h"

#include "codec.h"
#include "hash.h"

#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char g_error[1024];

void err_set(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(g_error, sizeof(g_error), format, args);
    va_end(args);
}

void err_set_win(const char *what, unsigned long code)
{
    char message[512] = {0};
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
                             code, 0, message, sizeof(message), NULL);
    while (n > 0 && (message[n - 1] == '\r' || message[n - 1] == '\n' || message[n - 1] == '.'))
        message[--n] = 0;
    if (n == 0 && GetModuleHandleW(L"winhttp.dll")) {
        n = FormatMessageA(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
                           GetModuleHandleW(L"winhttp.dll"), code, 0, message, sizeof(message),
                           NULL);
        while (n > 0 && (message[n - 1] == '\r' || message[n - 1] == '\n' || message[n - 1] == '.'))
            message[--n] = 0;
    }
    snprintf(g_error, sizeof(g_error), "%s failed (0x%08lx%s%s)", what, code, n ? ": " : "",
             message);
}

const char *err_get(void)
{
    return g_error[0] ? g_error : "unknown error";
}

void out_bytes(void *handle, const void *data, size_t length)
{
    const char *p = (const char *)data;
    while (length > 0) {
        DWORD written = 0, chunk = length > 0x10000000u ? 0x10000000u : (DWORD)length;
        if (!WriteFile((HANDLE)handle, p, chunk, &written, NULL) || written == 0) return;
        p += written;
        length -= written;
    }
}

void out_text(const char *text)
{
    out_bytes(GetStdHandle(STD_OUTPUT_HANDLE), text, strlen(text));
}

void err_text(const char *text)
{
    out_bytes(GetStdHandle(STD_ERROR_HANDLE), text, strlen(text));
}

void eprintf(const char *format, ...)
{
    char buffer[2048];
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    err_text(buffer);
}

char *wide_to_utf8(const wchar_t *text)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
    char *out;
    if (n <= 0) return NULL;
    out = (char *)malloc((size_t)n);
    if (out && WideCharToMultiByte(CP_UTF8, 0, text, -1, out, n, NULL, NULL) <= 0) {
        free(out);
        return NULL;
    }
    return out;
}

wchar_t *utf8_to_wide(const char *text)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, text, -1, NULL, 0);
    wchar_t *out;
    if (n <= 0) return NULL;
    out = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (out && MultiByteToWideChar(CP_UTF8, 0, text, -1, out, n) <= 0) {
        free(out);
        return NULL;
    }
    return out;
}

int read_handle(void *handle, size_t max_bytes, uint8_t **data, size_t *length)
{
    HANDLE file = (HANDLE)handle;
    LARGE_INTEGER size;
    uint8_t *buffer = NULL;
    size_t done = 0;
    *data = NULL;
    *length = 0;
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0) {
        err_set_win("reading a file's size", GetLastError());
        return -1;
    }
    if ((unsigned long long)size.QuadPart > max_bytes) {
        /* Refused before anything is allocated for it. */
        err_set("file is larger than %zu bytes", max_bytes);
        return -1;
    }
    buffer = (uint8_t *)malloc((size_t)size.QuadPart + 1);
    if (!buffer) {
        err_set("out of memory");
        return -1;
    }
    while (done < (size_t)size.QuadPart) {
        DWORD got = 0;
        if (!ReadFile(file, buffer + done, (DWORD)((size_t)size.QuadPart - done), &got, NULL)
            || got == 0) {
            err_set_win("reading a file", GetLastError());
            free(buffer);
            return -1;
        }
        done += got;
    }
    buffer[done] = 0;
    *data = buffer;
    *length = done;
    return 0;
}

int read_file_max(const wchar_t *path, size_t max_bytes, uint8_t **data, size_t *length)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    int rc;
    *data = NULL;
    *length = 0;
    if (file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        err_set_win("opening a file", error);
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND
                   ? READ_FILE_MISSING : -1;
    }
    rc = read_handle(file, max_bytes, data, length);
    CloseHandle(file);
    return rc;
}

int read_file(const wchar_t *path, uint8_t **data, size_t *length)
{
    return read_file_max(path, (size_t)1 << 31, data, length);
}

int write_file_atomic(const wchar_t *path, const void *data, size_t length)
{
    wchar_t temp[MAX_PATH + 8];
    HANDLE file;
    DWORD written = 0;
    if (wcslen(path) + 5 > MAX_PATH) {
        err_set("state path is too long");
        return -1;
    }
    swprintf(temp, sizeof(temp) / sizeof(temp[0]), L"%s.tmp", path);
    file = CreateFileW(temp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        err_set_win("creating the state file", GetLastError());
        return -1;
    }
    if (length > 0xFFFFFFFFu || !WriteFile(file, data, (DWORD)length, &written, NULL)
        || written != length || !FlushFileBuffers(file)) {
        err_set_win("writing the state file", GetLastError());
        CloseHandle(file);
        DeleteFileW(temp);
        return -1;
    }
    CloseHandle(file);
    if (!MoveFileExW(temp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        err_set_win("replacing the state file", GetLastError());
        DeleteFileW(temp);
        return -1;
    }
    return 0;
}

int64_t now_ms(void)
{
    FILETIME ft;
    ULARGE_INTEGER t;
    GetSystemTimePreciseAsFileTime(&ft);
    t.LowPart = ft.dwLowDateTime;
    t.HighPart = ft.dwHighDateTime;
    return (int64_t)((t.QuadPart - 116444736000000000ULL) / 10000ULL);
}

void random_uuid(char out[37])
{
    uint8_t bytes[16];
    random_bytes(bytes, sizeof(bytes));
    bytes[6] = (uint8_t)((bytes[6] & 0x0F) | 0x40);
    bytes[8] = (uint8_t)((bytes[8] & 0x3F) | 0x80);
    format_uuid(out, bytes);
}
