#include "launch.h"

#include "hash.h"
#include "util.h"

#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>

static void append_quoted(wchar_t *out, size_t *n, const wchar_t *arg)
{
    const wchar_t *p;
    if (*arg && !wcspbrk(arg, L" \t\n\v\"")) {
        size_t len = wcslen(arg);
        memcpy(out + *n, arg, len * sizeof(wchar_t));
        *n += len;
        return;
    }
    out[(*n)++] = L'"';
    for (p = arg;; p++) {
        size_t slashes = 0, i;
        while (*p == L'\\') { p++; slashes++; }
        if (*p == 0) {
            for (i = 0; i < slashes * 2; i++) out[(*n)++] = L'\\';
            break;
        }
        if (*p == L'"') {
            for (i = 0; i < slashes * 2 + 1; i++) out[(*n)++] = L'\\';
            out[(*n)++] = L'"';
        } else {
            for (i = 0; i < slashes; i++) out[(*n)++] = L'\\';
            out[(*n)++] = *p;
        }
    }
    out[(*n)++] = L'"';
}

wchar_t *build_command_line(const wchar_t *exe, wchar_t **args, int argc)
{
    size_t total = wcslen(exe) * 2 + 4, n = 0;
    int i;
    wchar_t *out;
    for (i = 0; i < argc; i++) total += wcslen(args[i]) * 2 + 4;
    out = (wchar_t *)malloc(total * sizeof(wchar_t));
    if (!out) return NULL;
    append_quoted(out, &n, exe);
    for (i = 0; i < argc; i++) {
        out[n++] = L' ';
        append_quoted(out, &n, args[i]);
    }
    out[n] = 0;
    return out;
}

/* "\\?\C:\x" -> "C:\x" and "\\?\UNC\srv\x" -> "\\srv\x" when the result is
 * an ordinary path, so the child sees its own path in the usual form. */
static void plain_dos_path(wchar_t *path)
{
    size_t n = wcslen(path);
    if (n < 4 || wcsncmp(path, L"\\\\?\\", 4) != 0) return;
    if (n >= 7 && iswalpha(path[4]) && path[5] == L':' && path[6] == L'\\' && n - 4 < MAX_PATH) {
        memmove(path, path + 4, (n - 4 + 1) * sizeof(wchar_t));
    } else if (n >= 8 && _wcsnicmp(path + 4, L"UNC\\", 4) == 0 && n - 6 < MAX_PATH) {
        path[6] = L'\\';
        memmove(path + 1, path + 6, (n - 6 + 1) * sizeof(wchar_t));
    }
}

int launch_image_open(launch_image *image, const wchar_t *exe, uint8_t **data, size_t *length)
{
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE file;
    DWORD n, got;
    const DWORD flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;

    memset(image, 0, sizeof(*image));
    *data = NULL;
    *length = 0;
    /* FILE_SHARE_READ only: while this handle is open the file cannot be
     * written, replaced, renamed or deleted (each needs write or delete access,
     * which this handle does not share). */
    file = CreateFileW(exe, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        err_set_win("opening the program", GetLastError());
        return -1;
    }
    image->file = file;
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info)
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        err_set("%ls is not a regular file", exe);
        goto fail;
    }
    /* Started by the path this handle resolved to, not by ``exe``: a link or
     * junction on the way that is re-pointed later changes nothing. */
    n = GetFinalPathNameByHandleW(file, NULL, 0, flags);
    image->path = n ? (wchar_t *)malloc(((size_t)n + 1) * sizeof(wchar_t)) : NULL;
    got = image->path ? GetFinalPathNameByHandleW(file, image->path, n + 1, flags) : 0;
    if (!got || got > n) {
        err_set_win("resolving the program's final path", GetLastError());
        goto fail;
    }
    plain_dos_path(image->path);
    if (read_handle(file, (size_t)1 << 31, data, length)) goto fail;
    return 0;
fail:
    launch_image_close(image);
    return -1;
}

void launch_image_close(launch_image *image)
{
    if (image->file) CloseHandle((HANDLE)image->file);
    image->file = NULL;
    free(image->path);
    image->path = NULL;
}

static HANDLE inheritable_copy(HANDLE h)
{
    HANDLE copy = NULL;
    if (h == NULL || h == INVALID_HANDLE_VALUE) return NULL;
    if (!DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &copy, 0, TRUE,
                         DUPLICATE_SAME_ACCESS))
        return NULL;
    return copy;
}

typedef struct {
    HANDLE process;
    HANDLE stdin_write;           /* ours */
    HANDLE stdout_read;           /* ours, or NULL when the child writes to our stdout */
} child_proc;

/* Starts image->path with ``exe`` as argv[0], in the image's directory, and
 * releases the image handle once CreateProcessW has returned. */
static int start_child(launch_image *image, const wchar_t *exe, wchar_t **args, int argc,
                       int capture_stdout, child_proc *child)
{
    SECURITY_ATTRIBUTES inherit = {sizeof(SECURITY_ATTRIBUTES), NULL, TRUE};
    HANDLE in_read = NULL, out_write = NULL, err_copy = NULL, list[3];
    STARTUPINFOEXW si;
    PROCESS_INFORMATION pi;
    SIZE_T attr_size = 0;
    LPPROC_THREAD_ATTRIBUTE_LIST attrs = NULL;
    wchar_t *command = NULL, *directory = NULL, *slash = NULL;
    DWORD count = 0;
    int rc = -1;

    memset(child, 0, sizeof(*child));
    memset(&si, 0, sizeof(si));
    if (!image->file || !image->path) {
        err_set("the program was not opened for launch");
        return -1;
    }
    if (!CreatePipe(&in_read, &child->stdin_write, &inherit, 0)
        || !SetHandleInformation(child->stdin_write, HANDLE_FLAG_INHERIT, 0)) {
        err_set_win("creating the stdin pipe", GetLastError());
        goto done;
    }
    if (capture_stdout) {
        if (!CreatePipe(&child->stdout_read, &out_write, &inherit, 0)
            || !SetHandleInformation(child->stdout_read, HANDLE_FLAG_INHERIT, 0)) {
            err_set_win("creating the stdout pipe", GetLastError());
            goto done;
        }
    } else {
        out_write = inheritable_copy(GetStdHandle(STD_OUTPUT_HANDLE));
    }
    err_copy = inheritable_copy(GetStdHandle(STD_ERROR_HANDLE));

    list[count++] = in_read;
    if (out_write) list[count++] = out_write;
    if (err_copy) list[count++] = err_copy;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
    attrs = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_size);
    if (!attrs || !InitializeProcThreadAttributeList(attrs, 1, 0, &attr_size)
        || !UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, list,
                                      count * sizeof(HANDLE), NULL, NULL)) {
        err_set_win("preparing the child's handles", GetLastError());
        free(attrs);
        attrs = NULL;
        goto done;
    }
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = in_read;
    si.StartupInfo.hStdOutput = out_write;
    si.StartupInfo.hStdError = err_copy;
    si.lpAttributeList = attrs;

    command = build_command_line(exe, args, argc);
    directory = _wcsdup(image->path);
    if (directory) slash = wcsrchr(directory, L'\\');
    if (slash) *slash = 0;
    if (!command || !directory
        || !CreateProcessW(image->path, command, NULL, NULL, TRUE,
                           EXTENDED_STARTUPINFO_PRESENT, NULL, slash ? directory : NULL,
                           &si.StartupInfo, &pi)) {
        err_set_win("starting the program", GetLastError());
        goto done;
    }
    CloseHandle(pi.hThread);
    child->process = pi.hProcess;
    rc = 0;
done:
    /* The child's image section now pins the file; the lock is not needed. */
    launch_image_close(image);
    free(directory);
    if (attrs) {
        DeleteProcThreadAttributeList(attrs);
        free(attrs);
    }
    free(command);
    if (in_read) CloseHandle(in_read);
    if (out_write) CloseHandle(out_write);
    if (err_copy) CloseHandle(err_copy);
    if (rc) {
        if (child->stdin_write) CloseHandle(child->stdin_write);
        if (child->stdout_read) CloseHandle(child->stdout_read);
        memset(child, 0, sizeof(*child));
    }
    return rc;
}

static int write_all(HANDLE h, const uint8_t *data, size_t length)
{
    while (length) {
        DWORD written = 0;
        if (!WriteFile(h, data, (DWORD)(length > 0x10000 ? 0x10000 : length), &written, NULL))
            return -1;
        data += written;
        length -= written;
    }
    return 0;
}

static int finish(child_proc *child, unsigned long *exit_code)
{
    DWORD code = 0;
    WaitForSingleObject(child->process, INFINITE);
    GetExitCodeProcess(child->process, &code);
    CloseHandle(child->process);
    child->process = NULL;
    *exit_code = code;
    return 0;
}

int launch_static(launch_image *image, const wchar_t *exe, wchar_t **args, int argc,
                  uint8_t *frame, size_t frame_len, unsigned long *exit_code)
{
    child_proc child;
    if (start_child(image, exe, args, argc, 0, &child)) return -1;
    /* A child that exits early closes the pipe; that is its business. */
    write_all(child.stdin_write, frame, frame_len);
    /* The frame is the build's shard: gone from this process before the wait,
     * which lasts as long as the program runs. */
    secure_zero(frame, frame_len);
    CloseHandle(child.stdin_write);
    return finish(&child, exit_code);
}

/* Terminates the child if its hello has not arrived in time. */
typedef struct {
    HANDLE process;
    HANDLE reader;               /* the thread blocked reading the hello */
    HANDLE done;                 /* set by the reader once it stops waiting */
    DWORD timeout_ms;
    volatile LONG fired;
} hello_watchdog;

static DWORD WINAPI hello_watchdog_main(void *argument)
{
    hello_watchdog *w = (hello_watchdog *)argument;
    if (WaitForSingleObject(w->done, w->timeout_ms) != WAIT_TIMEOUT) return 0;
    InterlockedExchange(&w->fired, 1);
    TerminateProcess(w->process, 1);
    /* The read ends when the child's end of the pipe closes. If something else
     * still holds it (a grandchild), cancel the read until the reader gives up. */
    do {
        CancelSynchronousIo(w->reader);
    } while (WaitForSingleObject(w->done, 50) == WAIT_TIMEOUT);
    return 0;
}

int launch_bound(launch_image *image, const wchar_t *exe, wchar_t **args, int argc,
                 fetch_frame_fn fetch, void *context, unsigned long hello_timeout_ms,
                 unsigned long *exit_code)
{
    child_proc child;
    uint8_t hello[HELLO_SIZE], buffer[65536];
    size_t got = 0;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE), thread = NULL;
    hello_watchdog watchdog;
    sbuf frame;

    if (start_child(image, exe, args, argc, 1, &child)) return -1;
    memset(&watchdog, 0, sizeof(watchdog));
    watchdog.process = child.process;
    watchdog.timeout_ms = hello_timeout_ms;
    watchdog.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (watchdog.done
        && DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                           &watchdog.reader, THREAD_TERMINATE, FALSE, 0))
        thread = CreateThread(NULL, 0, hello_watchdog_main, &watchdog, 0, NULL);
    if (!thread) {
        err_set_win("starting the hello timer", GetLastError());
    } else {
        while (got < HELLO_SIZE && !watchdog.fired) {
            DWORD n = 0;
            if (!ReadFile(child.stdout_read, hello + got, (DWORD)(HELLO_SIZE - got), &n, NULL)
                || n == 0)
                break;
            got += n;
        }
        SetEvent(watchdog.done);
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
        if (watchdog.fired)
            err_set("the program sent no launch hello within %.1f s and was stopped (is its "
                    "launch config the one the packer wrote?)", hello_timeout_ms / 1000.0);
    }
    if (watchdog.reader) CloseHandle(watchdog.reader);
    if (watchdog.done) CloseHandle(watchdog.done);
    if (!thread || watchdog.fired) {
        TerminateProcess(child.process, 1);
        WaitForSingleObject(child.process, 5000);
        CloseHandle(child.process);
        CloseHandle(child.stdin_write);
        CloseHandle(child.stdout_read);
        secure_zero(hello, sizeof(hello));
        return -1;
    }
    if (got != HELLO_SIZE) {
        /* Not a launch-bound build after all: relay what it wrote. */
        CloseHandle(child.stdin_write);
        out_bytes(out, hello, got);
    } else {
        sb_init(&frame);
        if (fetch(context, hello, got, &frame) || frame.failed) {
            TerminateProcess(child.process, 1);
            WaitForSingleObject(child.process, 5000);
            CloseHandle(child.process);
            CloseHandle(child.stdin_write);
            CloseHandle(child.stdout_read);
            sb_free(&frame);
            return -1;
        }
        write_all(child.stdin_write, (const uint8_t *)frame.data, frame.len);
        CloseHandle(child.stdin_write);                /* the stub requires EOF */
        sb_free(&frame);
    }
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(child.stdout_read, buffer, sizeof(buffer), &n, NULL) || n == 0) break;
        out_bytes(out, buffer, n);
    }
    CloseHandle(child.stdout_read);
    secure_zero(hello, sizeof(hello));
    return finish(&child, exit_code);
}
