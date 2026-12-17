/*
 * lethe_inflate.c -- the loader's zlib inflate on the vendored libdeflate
 * decompressor (stub/src/libdeflate, v1.26, unmodified).
 *
 * Freestanding / no-CRT: libdeflate's decompressor needs only the mem*
 * functions (stubrt.c) and the two default allocator hooks normally defined
 * by libdeflate's lib/utils.c, which is not compiled into the stub. The hooks
 * here use the process heap and wipe every block before it is freed, because
 * the decompressor state holds tables derived from protected data.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "lethe_inflate.h"
#include "libdeflate/libdeflate.h"

static void *lethe_deflate_malloc(size_t size)
{
    return HeapAlloc(GetProcessHeap(), 0, size ? size : 1);
}

static void lethe_deflate_free(void *block)
{
    SIZE_T size;
    if (!block)
        return;
    size = HeapSize(GetProcessHeap(), 0, block);
    if (size != (SIZE_T)-1)
        SecureZeroMemory(block, size);
    HeapFree(GetProcessHeap(), 0, block);
}

/* Normally defined in libdeflate's lib/utils.c. */
void *(*libdeflate_default_malloc_func)(size_t) = lethe_deflate_malloc;
void (*libdeflate_default_free_func)(void *) = lethe_deflate_free;

int lethe_zlib_inflate(uint8_t *dst, size_t dst_size,
                       const uint8_t *src, size_t src_size)
{
    struct libdeflate_decompressor *decompressor;
    enum libdeflate_result result;

    if ((!dst && dst_size) || (!src && src_size))
        return 1;
    decompressor = libdeflate_alloc_decompressor();
    if (!decompressor)
        return 1;
    /* A NULL actual-size pointer makes libdeflate require exactly dst_size
     * output bytes (LIBDEFLATE_SHORT_OUTPUT otherwise). */
    result = libdeflate_zlib_decompress(decompressor, src, src_size,
                                        dst, dst_size, NULL);
    libdeflate_free_decompressor(decompressor);
    return result == LIBDEFLATE_SUCCESS ? 0 : 1;
}
