#ifndef LETHE_BROKER_FRAMES_H
#define LETHE_BROKER_FRAMES_H

/* Broker stdin frames, the only bytes a customer's machine feeds the stub
 * before any payload is decrypted. The parsers live here, apart from the
 * loader, so the native fuzz harness (fuzz/native) can drive exactly the code
 * the stub runs. CRT-free: windows.h only.
 *
 *   VSG3: magic4 | u16le 3 | u16le 32 | shard[32]                     (40 bytes)
 *   VSG4: magic4 | u16le 4 | u16le req_len | u16le resp_len | request | response
 *
 * The frame magics are per-pack values (g_lethe_markers), passed by the
 * caller so this file stays self-contained for the fuzz harness.
 *
 * Every function returns 0 on success and nonzero on any malformed input.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stddef.h>
#include <stdint.h>

#define LETHE_VSG3_FRAME_SIZE   40u
#define LETHE_VSG4_HEADER_SIZE  10u

typedef struct lethe_vsg4_view {
    const uint8_t *request;
    size_t request_size;
    const uint8_t *response;
    size_t response_size;
} lethe_vsg4_view;

/* Exactly LETHE_VSG3_FRAME_SIZE bytes with the fixed header; ``magic`` is the
 * expected 4-byte frame magic. ``shard`` is written only on success. */
int lethe_vsg3_parse(const uint8_t *frame, size_t size, uint8_t shard[32],
                     const uint8_t magic[4]);

/* Splits a VSG4 frame into borrowed request/response slices. The lengths must
 * add up to ``size`` exactly and stay within the KR2 maxima; the KR2 contents
 * are left to kr2_parse_request / kr2_cng_open_release_share. ``magic`` is the
 * expected 4-byte frame magic. */
int lethe_vsg4_parse(const uint8_t *frame, size_t size, lethe_vsg4_view *out,
                     const uint8_t magic[4]);

/* Reads one VSG3 frame from ``pipe`` and requires the writer to have closed
 * it (no trailing byte). ``shard`` is zeroed on failure. */
int lethe_vsg3_read(HANDLE pipe, uint8_t shard[32], const uint8_t magic[4]);

/* Reads until the writer closes ``pipe``. More than ``capacity`` bytes fails. */
int lethe_pipe_read_to_eof(HANDLE pipe, uint8_t *buffer, DWORD capacity,
                           DWORD *size);

#endif
