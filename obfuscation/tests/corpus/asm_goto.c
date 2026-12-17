/* `asm goto` lowers to a `callbr` terminator with indirect destinations.
 * Flattening must skip the function; block splitting must not split a block
 * that ends in callbr. */
#include <stdio.h>

#if defined(__x86_64__) || defined(_M_X64)
static int classify(long long x) {
  asm goto("testq %0, %0\n\t"
           "jz %l[zero]\n\t"
           "js %l[negative]"
           : /* no outputs */
           : "r"(x)
           : "cc"
           : zero, negative);
  return (int)(x % 1000) + 1;
zero:
  return 0;
negative:
  return -(int)((-x) % 1000) - 1;
}
#else
static int classify(long long x) {
  return x == 0 ? 0 : x < 0 ? -(int)((-x) % 1000) - 1 : (int)(x % 1000) + 1;
}
#endif

int main(void) {
  long long vals[] = {0, 5, -5, 123456, -987654, 1, -1, 999, -1000, 0, 5000000000LL};
  unsigned acc = 0;
  for (unsigned i = 0; i < sizeof vals / sizeof vals[0]; i++) {
    int c = classify(vals[i]);
    printf("%lld -> %d\n", vals[i], c);
    acc = acc * 7u + (unsigned)c;
  }
  printf("acc=%u\n", acc);
  return (int)(acc & 0x3f);
}
