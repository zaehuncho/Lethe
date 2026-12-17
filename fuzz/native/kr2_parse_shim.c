/* ctypes entry point for the C/Python KR2 differential fuzz test
 * (tests/test_fuzz_native_frames.py): the stub's C parsers and
 * packer/key_release_protocol.py must accept exactly the same frames. */
#include <stddef.h>
#include <stdint.h>

#include "broker_frames.h"
#include "key_release_protocol.h"

#define LETHE_FUZZ_KR2_REQUEST    1
#define LETHE_FUZZ_KR2_RESPONSE   2
#define LETHE_FUZZ_KR2_TRANSCRIPT 3
#define LETHE_FUZZ_KR2_GRANT      4
#define LETHE_FUZZ_VSG4           5

/* Returns the kr2_status (0 = accepted); for VSG4, 0 or 1. */
__declspec(dllexport) int lethe_fuzz_parse(int kind, const uint8_t *data, size_t size)
{
    static const uint8_t empty = 0;
    kr2_request_view request;
    kr2_response_view response;
    kr2_transcript_view transcript;
    kr2_grant_view grant;
    lethe_vsg4_view frame;

    if (data == NULL)
        data = &empty;        /* ctypes passes NULL for b"" */
    switch (kind) {
    case LETHE_FUZZ_KR2_REQUEST:    return (int)kr2_parse_request(data, size, &request);
    case LETHE_FUZZ_KR2_RESPONSE:   return (int)kr2_parse_response(data, size, &response);
    case LETHE_FUZZ_KR2_TRANSCRIPT: return (int)kr2_parse_transcript(data, size, &transcript);
    case LETHE_FUZZ_KR2_GRANT:      return (int)kr2_parse_grant(data, size, &grant);
    case LETHE_FUZZ_VSG4:           return lethe_vsg4_parse(data, size, &frame,
                                                          (const uint8_t *)"VSG4");
    default:                        return -1;
    }
}
