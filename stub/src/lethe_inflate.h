/* Loader-side zlib inflate (vendored libdeflate decompressor). */
#ifndef LETHE_INFLATE_H
#define LETHE_INFLATE_H

#include <stddef.h>
#include <stdint.h>

/* Inflate one zlib (RFC 1950) stream into dst. Returns 0 only when the stream
 * is well formed, its Adler-32 matches, and it decompresses to exactly
 * dst_size bytes; nonzero otherwise (dst contents are then unspecified, the
 * caller wipes or discards them). */
int lethe_zlib_inflate(uint8_t *dst, size_t dst_size,
                       const uint8_t *src, size_t src_size);

#endif /* LETHE_INFLATE_H */
