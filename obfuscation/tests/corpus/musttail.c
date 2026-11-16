/* [[clang::musttail]]: the call must stay immediately before its `ret`.
 * Flattening and block splitting must skip these functions. */
#include <stdio.h>

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

typedef unsigned long long u64;

NOINLINE static u64 step_odd(u64 x, int n);
NOINLINE static u64 step_even(u64 x, int n);

NOINLINE static u64 finish(u64 x, int n) { return x ^ (u64)(unsigned)n; }

NOINLINE static u64 step_even(u64 x, int n) {
  if (n <= 0)
    __attribute__((musttail)) return finish(x, n);
  x = x * 6364136223846793005ull + 1442695040888963407ull;
  if (x & 2)
    __attribute__((musttail)) return step_odd(x, n - 1);
  __attribute__((musttail)) return step_even(x ^ 0x9e3779b97f4a7c15ull, n - 1);
}

NOINLINE static u64 step_odd(u64 x, int n) {
  if (n <= 0)
    __attribute__((musttail)) return finish(x, -n);
  x ^= x >> 29;
  x *= 0xbf58476d1ce4e5b9ull;
  __attribute__((musttail)) return step_even(x, n - 1);
}

int main(void) {
  u64 acc = 0;
  for (int i = 0; i < 64; i++) {
    u64 r = step_even((u64)i * 0x100000001b3ull, 1000 + i * 37); /* deep: needs real tail calls */
    acc = acc * 31 + r;
    if (i % 16 == 0) printf("%d %llu\n", i, r);
  }
  printf("acc=%llu\n", acc);
  return (int)(acc % 61);
}
