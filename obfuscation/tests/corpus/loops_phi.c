/* Loop shapes that leave many PHIs after -O2: multiple induction variables,
 * nested loops with early exits (break/continue), do-while, a sieve, matrix
 * multiply, insertion sort, and binary search. Flattening must demote every
 * PHI and cross-block value correctly. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NP 20000
static unsigned char composite[NP + 1];

static int sieve(void) {
  memset(composite, 0, sizeof composite);
  int count = 0;
  for (int i = 2; i <= NP; i++) {
    if (composite[i]) continue;
    count++;
    for (int j = i * 2; j <= NP; j += i) composite[j] = 1;
  }
  return count;
}

static uint32_t matmul(int n) {
  static uint32_t a[24][24], b[24][24], c[24][24];
  for (int i = 0; i < n; i++)
    for (int j = 0; j < n; j++) {
      a[i][j] = (uint32_t)(i * 31 + j * 17 + 1);
      b[i][j] = (uint32_t)(i ^ (j * 3)) + 2u;
    }
  for (int i = 0; i < n; i++)
    for (int j = 0; j < n; j++) {
      uint32_t s = 0;
      for (int k = 0; k < n; k++) s += a[i][k] * b[k][j];
      c[i][j] = s;
    }
  uint32_t h = 0;
  for (int i = 0; i < n; i++)
    for (int j = 0; j < n; j++) h = h * 31u + c[i][j];
  return h;
}

static void insertion_sort(int *v, int n) {
  for (int i = 1; i < n; i++) {
    int key = v[i], j = i - 1;
    while (j >= 0 && v[j] > key) { v[j + 1] = v[j]; j--; }
    v[j + 1] = key;
  }
}

static int bsearch_idx(const int *v, int n, int key) {
  int lo = 0, hi = n - 1;
  while (lo <= hi) {
    int mid = lo + (hi - lo) / 2;
    if (v[mid] == key) return mid;
    if (v[mid] < key) lo = mid + 1; else hi = mid - 1;
  }
  return -(lo + 1);
}

static long long multi_iv(int n) {
  long long a = 0, b = 1, c = 2;
  int i = 0, j = n;
  do {
    long long t = a + b * 3 - c;
    a = b; b = c; c = t % 100003;
    i += 2; j -= 3;
    if ((i + j) % 7 == 0) continue;
    if (i > j + 50) break;
  } while (i < n * 2);
  return a * 1000003LL + b * 31 + c + i - j;
}

static int nested_exit(int limit) {
  int found = 0;
  for (int x = 1; x < 60 && found < limit; x++) {
    for (int y = x; y < 60; y++) {
      int z2 = x * x + y * y, z = 1;
      while (z * z < z2) z++;
      if (z * z != z2) continue;
      found++;
      if (found >= limit) break;
    }
  }
  return found;
}

int main(void) {
  printf("primes<=%d: %d\n", NP, sieve());
  printf("matmul=%u\n", matmul(24));
  int v[300];
  uint32_t s = 7;
  for (int i = 0; i < 300; i++) { s = s * 1664525u + 1013904223u; v[i] = (int)(s >> 20) - 2048; }
  insertion_sort(v, 300);
  int hits = 0;
  long long pos = 0;
  for (int k = -2100; k < 2100; k += 37) { int r = bsearch_idx(v, 300, k); hits += r >= 0; pos += r; }
  printf("sorted %d..%d hits=%d pos=%lld\n", v[0], v[299], hits, pos);
  printf("multi_iv=%lld nested=%d\n", multi_iv(500), nested_exit(25));
  return (int)(pos & 0x3f);
}
