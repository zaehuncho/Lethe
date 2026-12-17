/* Compute-bound kernels for measuring the runtime cost of each obfuscation
 * level (measure_obf.py). Each kernel runs long enough (~50-300 ms at -O2)
 * that process start-up is noise. Prints a checksum so the oracle property
 * (same output) is checked here too. Usage: bench_kernels [kernel-index]. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t crc_tab[256];

static uint64_t k_crc32(void) {
  for (uint32_t i = 0; i < 256; i++) {
    uint32_t c = i;
    for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    crc_tab[i] = c;
  }
  enum { N = 1 << 20 };
  static uint8_t buf[N];
  for (uint32_t i = 0; i < N; i++) buf[i] = (uint8_t)(i * 2654435761u >> 24);
  uint32_t c = 0xFFFFFFFFu;
  for (int rep = 0; rep < 24; rep++)
    for (uint32_t i = 0; i < N; i++) c = crc_tab[(c ^ buf[i]) & 0xFF] ^ (c >> 8);
  return c ^ 0xFFFFFFFFu;
}

static uint64_t k_sieve(void) {
  enum { N = 6000000 };
  static uint8_t comp[N + 1];
  memset(comp, 0, sizeof comp);
  uint64_t count = 0, sum = 0;
  for (uint32_t i = 2; i <= N; i++) {
    if (comp[i]) continue;
    count++;
    sum += i;
    for (uint64_t j = (uint64_t)i * i; j <= N; j += i) comp[j] = 1;
  }
  return count * 1000003u + sum;
}

static uint64_t k_vm(void) {
  /* a register VM with a dispatch switch: the classic flattening worst case */
  enum { ADD, SUB, XOR, MUL, SHR, JNZ, DEC, HALT };
  static const int code[][3] = {
      {MUL, 0, 1}, {ADD, 0, 2}, {XOR, 1, 0}, {SHR, 2, 3}, {ADD, 2, 1},
      {SUB, 3, 4}, {DEC, 5, 0}, {JNZ, 5, 0}, {HALT, 0, 0}};
  uint64_t r[6] = {1, 0x9E3779B97F4A7C15ull, 7, 3, 0, 4000000};
  r[4] = 3;
  int pc = 0;
  for (;;) {
    const int *in = code[pc++];
    switch (in[0]) {
    case ADD: r[in[1]] += r[in[2]]; break;
    case SUB: r[in[1]] -= r[in[2]]; break;
    case XOR: r[in[1]] ^= r[in[2]]; break;
    case MUL: r[in[1]] *= r[in[2]] | 1; break;
    case SHR: r[in[1]] >>= (r[in[2]] & 7); break;
    case DEC: r[in[1]]--; break;
    case JNZ: if (r[in[1]]) pc = in[2]; break;
    default: return r[0] ^ r[1] ^ r[2];
    }
  }
}

static int cmp_u32(const void *a, const void *b) {
  uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
  return (x > y) - (x < y);
}

static uint64_t k_sort(void) {
  enum { N = 600000 };
  uint32_t *v = (uint32_t *)malloc(N * sizeof *v);
  uint32_t s = 12345;
  for (int i = 0; i < N; i++) { s = s * 1664525u + 1013904223u; v[i] = s; }
  qsort(v, N, sizeof *v, cmp_u32);
  uint64_t h = 0;
  for (int i = 0; i < N; i += 97) h = h * 31 + v[i];
  free(v);
  return h;
}

static uint64_t k_mix64(void) {
  uint64_t a = 1, b = 2, c = 3, acc = 0;
  for (uint32_t i = 0; i < 30000000u; i++) {
    a += b ^ (c << 7);
    b -= a | (c >> 3);
    c ^= (a & 0xF0F0F0F0F0F0F0F0ull) + i;
    acc += (a ^ b) - (c & 0xFFFF);
  }
  return acc ^ a ^ b ^ c;
}

int main(int argc, char **argv) {
  uint64_t (*k[])(void) = {k_crc32, k_sieve, k_vm, k_sort, k_mix64};
  const char *names[] = {"crc32", "sieve", "vm", "sort", "mix64"};
  int n = (int)(sizeof k / sizeof k[0]);
  int only = argc > 1 ? atoi(argv[1]) : -1;
  uint64_t all = 0;
  for (int i = 0; i < n; i++) {
    if (only >= 0 && i != only) continue;
    uint64_t r = k[i]();
    printf("%s %llu\n", names[i], (unsigned long long)r);
    all ^= r;
  }
  return (int)(all & 0x3f);
}
