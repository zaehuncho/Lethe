/* Starting the packed EXE (shard_server/client.py run_launch_bound and
 * tools/shard_broker.py run). The child inherits exactly its three standard
 * handles (PROC_THREAD_ATTRIBUTE_HANDLE_LIST), nothing else of the broker's. */
#ifndef LETHE_BROKER_LAUNCH_H
#define LETHE_BROKER_LAUNCH_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

#include "codec.h"

/* The packed EXE, opened once. launch_image_open reads it (the broker measures
 * those bytes) through a handle that denies write and delete sharing, and the
 * launch functions start the child from the file's final path (links resolved)
 * while that handle is still open. So the program started is the file that
 * was measured: nobody can rewrite, replace, rename or delete it in between.
 * The handle is released as soon as the child process exists. */
typedef struct {
    void *file;                  /* HANDLE; NULL once released */
    wchar_t *path;               /* final path, malloc'd */
} launch_image;

int launch_image_open(launch_image *image, const wchar_t *exe, uint8_t **data, size_t *length);
void launch_image_close(launch_image *image);          /* idempotent; frees path */

/* How long a launch-bound child may take to send its hello before the broker
 * terminates it (a static build started as launch-bound never sends one, and
 * its stub waits for a frame that never comes). */
#define LAUNCH_HELLO_TIMEOUT_MS 30000

/* Static build: write the VSG3 frame to stdin, wipe ``frame`` at once (before
 * waiting for the child), close stdin; stdout is ours. ``exe`` is argv[0]. */
int launch_static(launch_image *image, const wchar_t *exe, wchar_t **args, int argc,
                  uint8_t *frame, size_t frame_len, unsigned long *exit_code);

/* Launch-bound build: read the 105-byte VSH4 hello from the child's stdout,
 * ask fetch() for the VSG4 frame, write it, close stdin, then relay the
 * child's stdout to ours until it exits. A child that ends its stdout before
 * a full hello is not launch-bound: whatever it wrote is relayed. A child that
 * sends no full hello within ``hello_timeout_ms``, or for which fetch() fails,
 * is terminated and launch_bound returns -1. */
typedef int (*fetch_frame_fn)(void *context, const uint8_t *hello, size_t hello_len, sbuf *frame);
int launch_bound(launch_image *image, const wchar_t *exe, wchar_t **args, int argc,
                 fetch_frame_fn fetch, void *context, unsigned long hello_timeout_ms,
                 unsigned long *exit_code);

/* CommandLineToArgvW-compatible quoting (exposed for tests). */
wchar_t *build_command_line(const wchar_t *exe, wchar_t **args, int argc);

#endif
