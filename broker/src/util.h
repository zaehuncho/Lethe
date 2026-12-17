/* Errors, console output, files, strings, time. Output goes through
 * WriteFile on the standard handles (binary, unbuffered): no CRT stdio, so a
 * relayed child's bytes are never translated or held in a CRT buffer. */
#ifndef LETHE_BROKER_UTIL_H
#define LETHE_BROKER_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

void err_set(const char *format, ...);
void err_set_win(const char *what, unsigned long code);     /* appends the system message */
const char *err_get(void);

void out_bytes(void *handle, const void *data, size_t length);
void out_text(const char *text);                /* stdout */
void err_text(const char *text);                /* stderr */
void eprintf(const char *format, ...);          /* stderr */

char *wide_to_utf8(const wchar_t *text);        /* malloc'd */
wchar_t *utf8_to_wide(const char *text);        /* malloc'd */

/* 0 on success, else non-zero with err_get() set: READ_FILE_MISSING when the
 * file or its directory does not exist, -1 for any other failure. */
#define READ_FILE_MISSING 1
int read_file(const wchar_t *path, uint8_t **data, size_t *length);   /* up to 2 GiB */
/* Refuses a file larger than max_bytes before allocating for it. */
int read_file_max(const wchar_t *path, size_t max_bytes, uint8_t **data, size_t *length);
/* The same, through an open file handle (HANDLE), read from its current position. */
int read_handle(void *handle, size_t max_bytes, uint8_t **data, size_t *length);
int write_file_atomic(const wchar_t *path, const void *data, size_t length);

int64_t now_ms(void);                           /* Unix epoch milliseconds */
void random_uuid(char out[37]);

#endif
