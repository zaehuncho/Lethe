/* Broker stdin frame parsers and pipe readers. See broker_frames.h. */
#include "broker_frames.h"
#include "key_release_protocol.h"

static void bf_zero(void *p, size_t n)
{
    volatile uint8_t *d = (volatile uint8_t *)p;
    while (n--) *d++ = 0;
}

static uint16_t bf_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

int lethe_vsg3_parse(const uint8_t *frame, size_t size, uint8_t shard[32],
                     const uint8_t magic[4])
{
    if (frame == NULL || shard == NULL || size != LETHE_VSG3_FRAME_SIZE)
        return 1;
    if (frame[0] != magic[0] || frame[1] != magic[1] || frame[2] != magic[2]
        || frame[3] != magic[3]
        || frame[4] != 3 || frame[5] != 0 || frame[6] != 32 || frame[7] != 0)
        return 1;
    for (size_t i = 0; i < 32; ++i)
        shard[i] = frame[8 + i];
    return 0;
}

int lethe_vsg4_parse(const uint8_t *frame, size_t size, lethe_vsg4_view *out,
                     const uint8_t magic[4])
{
    size_t req_len, resp_len;

    if (frame == NULL || out == NULL || size < LETHE_VSG4_HEADER_SIZE)
        return 1;
    if (frame[0] != magic[0] || frame[1] != magic[1] || frame[2] != magic[2] ||
        frame[3] != magic[3] || bf_le16(frame + 4) != 4)
        return 1;
    req_len = bf_le16(frame + 6);
    resp_len = bf_le16(frame + 8);
    /* Both lengths are u16, so the sum cannot overflow size_t. */
    if (LETHE_VSG4_HEADER_SIZE + req_len + resp_len != size ||
        req_len > KR2_MAX_REQUEST_SIZE || resp_len > KR2_MAX_RESPONSE_SIZE)
        return 1;
    out->request = frame + LETHE_VSG4_HEADER_SIZE;
    out->request_size = req_len;
    out->response = out->request + req_len;
    out->response_size = resp_len;
    return 0;
}

int lethe_vsg3_read(HANDLE pipe, uint8_t shard[32], const uint8_t magic[4])
{
    uint8_t frame[LETHE_VSG3_FRAME_SIZE];
    uint8_t extra = 0;
    DWORD total = 0;
    DWORD read = 0;
    int result = 1;

    if (shard == NULL)
        return 1;
    while (total < sizeof(frame)) {
        read = 0;
        if (!ReadFile(pipe, frame + total, (DWORD)(sizeof(frame) - total),
                      &read, NULL) || read == 0)
            goto done;
        total += read;
    }
    /* The write end is closed before process creation. If a byte remains, the
     * protocol is malformed rather than a valid grant prefix. Anonymous-pipe
     * EOF is reported as either a zero-byte successful read or
     * ERROR_BROKEN_PIPE, depending on the Windows pipe implementation. Both
     * are the required closed-writer condition; anything else is malformed. */
    read = 0;
    if (!ReadFile(pipe, &extra, 1, &read, NULL)) {
        if (GetLastError() != ERROR_BROKEN_PIPE)
            goto done;
    } else if (read != 0) {
        goto done;
    }
    result = lethe_vsg3_parse(frame, sizeof(frame), shard, magic);

done:
    bf_zero(frame, sizeof(frame));
    extra = 0;
    if (result != 0)
        bf_zero(shard, 32);
    return result;
}

int lethe_pipe_read_to_eof(HANDLE pipe, uint8_t *buffer, DWORD capacity,
                           DWORD *size)
{
    DWORD total = 0, got;
    uint8_t extra;

    if (buffer == NULL || size == NULL)
        return 1;
    for (;;) {
        got = 0;
        if (total == capacity) {
            if (!ReadFile(pipe, &extra, 1, &got, NULL))
                break;                                   /* broken pipe: EOF */
            if (got != 0)
                return 1;                                /* oversized */
            break;
        }
        if (!ReadFile(pipe, buffer + total, capacity - total, &got, NULL)) {
            if (GetLastError() != ERROR_BROKEN_PIPE)
                return 1;
            break;
        }
        if (got == 0)
            break;
        total += got;
    }
    *size = total;
    return 0;
}
