/* memcpy-heavy loop: exercises the pass around calls to a well-known libc
 * intrinsic (memcpy may be lowered/inlined by the backend) plus repeated
 * array indexing that MBA substitution and bogus-control-flow touch. */
#include <stdio.h>
#include <string.h>

#define BUF_SIZE 256
#define ITERATIONS 10000

int main(void) {
    unsigned char src[BUF_SIZE];
    unsigned char dst[BUF_SIZE];

    for (int i = 0; i < BUF_SIZE; i++) {
        src[i] = (unsigned char)(i * 7 + 3);
    }

    unsigned long long checksum = 0;
    for (int iter = 0; iter < ITERATIONS; iter++) {
        memcpy(dst, src, BUF_SIZE);
        for (int i = 0; i < BUF_SIZE; i++) {
            checksum += dst[i];
        }
        src[iter % BUF_SIZE] ^= (unsigned char)(iter & 0xFF);
    }

    printf("%llu\n", checksum);
    return 0;
}
