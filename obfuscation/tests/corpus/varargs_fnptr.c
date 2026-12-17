/* Variadic functions (va_start/va_arg/va_copy), function-pointer tables,
 * qsort with a comparator callback, structs passed and returned by value,
 * and bitfields. */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { int32_t a; double b; char tag[12]; } Rec;
typedef struct { unsigned lo : 5, mid : 11, hi : 16; } Bits;

static long long vsum(int n, ...) {
  va_list ap, ap2;
  va_start(ap, n);
  va_copy(ap2, ap);
  long long s = 0;
  for (int i = 0; i < n; i++) s += va_arg(ap, int) * (long long)(i + 1);
  for (int i = 0; i < n; i++) /* shift as unsigned: << of a negative is UB */
    s ^= (long long)((unsigned long long)(long long)va_arg(ap2, int) << (i % 13));
  va_end(ap2);
  va_end(ap);
  return s;
}

static int fmt_into(char *buf, size_t cap, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int r = vsnprintf(buf, cap, fmt, ap);
  va_end(ap);
  return r;
}

static Rec make_rec(int i) {
  Rec r;
  r.a = i * i - 50;
  r.b = i * 0.25;
  snprintf(r.tag, sizeof r.tag, "rec%02d", i);
  return r;
}

static Rec merge(Rec x, Rec y) {
  Rec r = x;
  r.a = x.a - y.a;
  r.b = x.b + y.b;
  r.tag[0] = y.tag[3];
  return r;
}

static int cmp_rec(const void *p, const void *q) {
  const Rec *x = (const Rec *)p, *y = (const Rec *)q;
  if (x->a != y->a) return x->a < y->a ? -1 : 1;
  return strcmp(x->tag, y->tag);
}

static int op_add(int a, int b) { return a + b; }
static int op_sub(int a, int b) { return a - b; }
static int op_mul(int a, int b) { return a * b; }
static int op_mix(int a, int b) { return (a ^ b) + (a & 15); }

int main(void) {
  printf("vsum=%lld %lld\n", vsum(5, 1, 2, 3, 4, 5), vsum(8, -1, 70000, 3, -4, 5, 6, 7, 8));
  char buf[64];
  int w = fmt_into(buf, sizeof buf, "%d|%s|%.3f|%x", 42, "abc", 2.5, 0xbeef);
  printf("%s (%d)\n", buf, w);

  Rec recs[20];
  for (int i = 0; i < 20; i++) recs[i] = make_rec((i * 7) % 20);
  qsort(recs, 20, sizeof recs[0], cmp_rec);
  Rec m = recs[0];
  for (int i = 1; i < 20; i++) m = merge(m, recs[i]);
  printf("first=%s last=%s merged a=%d b=%.2f tag=%s\n", recs[0].tag, recs[19].tag, m.a, m.b, m.tag);

  int (*ops[])(int, int) = {op_add, op_sub, op_mul, op_mix};
  int acc = 1;
  for (int i = 0; i < 40; i++) acc = ops[(i * 3 + acc) & 3](acc % 1000, i + 1);
  printf("ops acc=%d\n", acc);

  Bits b = {0, 0, 0};
  unsigned bsum = 0;
  for (unsigned i = 0; i < 100; i++) {
    b.lo += i; b.mid ^= i * 37u; b.hi += b.lo * 3u + b.mid;
    bsum = bsum * 3u + b.lo + b.mid + b.hi;
  }
  printf("bits %u %u %u %u\n", b.lo, b.mid, b.hi, bsum);
  return (acc & 0x1f) + (int)(bsum & 0x1f);
}
