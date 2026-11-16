/* End-to-end exactness of the MBA rewrite: every add/sub/and/or/xor site
 * below is evaluated over ALL 65,536 uint8 operand pairs (and a sweep of
 * 16/32/64-bit values). Each static site is rewritten independently -- with
 * its own seed-driven choice of identity -- so with several copies per
 * opcode and the oracle's seed sweep every identity variant is exercised on
 * every input. Operands come through volatile reads so nothing is folded at
 * -O2 before the pass runs. */
#include <stdint.h>
#include <stdio.h>

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

static volatile uint64_t vseed = 0x9E3779B97F4A7C15ull;

#define SITES(T, a, b, acc)                                              \
  acc = acc * 31u + (T)(a + b); acc = acc * 31u + (T)(a - b);            \
  acc = acc * 31u + (T)(a & b); acc = acc * 31u + (T)(a | b);            \
  acc = acc * 31u + (T)(a ^ b);

#define SITES4(T, a, b, acc) \
  SITES(T, a, b, acc) SITES(T, b, a, acc) SITES(T, a, (T)~b, acc) SITES(T, (T)(a + 1), b, acc)

NOINLINE static uint64_t all_u8(void) {
  uint64_t acc = 0;
  for (unsigned i = 0; i < 256; i++) {
    for (unsigned j = 0; j < 256; j++) {
      uint8_t a = (uint8_t)(i ^ (uint8_t)vseed), b = (uint8_t)(j ^ (uint8_t)(vseed >> 8));
      uint8_t r = 0;
      SITES4(uint8_t, a, b, r)
      acc = acc * 1099511628211ull + r;
    }
  }
  return acc;
}

NOINLINE static uint64_t sweep_u16(void) {
  uint64_t acc = 0;
  uint32_t s = (uint32_t)vseed;
  for (unsigned n = 0; n < 200000; n++) {
    s = s * 1664525u + 1013904223u;
    uint16_t a = (uint16_t)(s >> 16), b = (uint16_t)(s ^ (s >> 7));
    uint16_t r = 0;
    SITES4(uint16_t, a, b, r)
    acc = acc * 1099511628211ull + r;
  }
  return acc;
}

NOINLINE static uint64_t sweep_u32(void) {
  uint64_t acc = 0;
  uint64_t s = vseed;
  for (unsigned n = 0; n < 200000; n++) {
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    uint32_t a = (uint32_t)s, b = (uint32_t)(s >> 32);
    if (n % 7 == 0) b = 0xFFFFFFFFu;
    if (n % 11 == 0) a = 0x80000000u;
    uint32_t r = 0;
    SITES4(uint32_t, a, b, r)
    acc = acc * 1099511628211ull + r;
  }
  return acc;
}

NOINLINE static uint64_t sweep_u64(void) {
  uint64_t acc = 0;
  uint64_t s = vseed ^ 0x123456789ull;
  for (unsigned n = 0; n < 200000; n++) {
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    uint64_t a = s, b = s * 0xD6E8FEB86659FD93ull;
    if (n % 5 == 0) b = ~0ull;
    if (n % 13 == 0) a = 0x8000000000000000ull;
    uint64_t r = 0;
    SITES4(uint64_t, a, b, r)
    acc = acc * 1099511628211ull + r;
  }
  return acc;
}

int main(void) {
  uint64_t a = all_u8(), b = sweep_u16(), c = sweep_u32(), d = sweep_u64();
  printf("u8=%016llx\nu16=%016llx\nu32=%016llx\nu64=%016llx\n", (unsigned long long)a,
         (unsigned long long)b, (unsigned long long)c, (unsigned long long)d);
  return (int)((a ^ b ^ c ^ d) & 0x7f);
}
