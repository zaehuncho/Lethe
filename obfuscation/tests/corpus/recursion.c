/* Recursion in its common shapes: deep non-tail recursion (Ackermann),
 * mutual recursion, divide-and-conquer (quicksort), heap-allocated tree
 * recursion, and backtracking (8 queens). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

static unsigned ack(unsigned m, unsigned n) {
  if (m == 0) return n + 1;
  if (n == 0) return ack(m - 1, 1);
  return ack(m - 1, ack(m, n - 1));
}

NOINLINE static int is_odd(unsigned n);
NOINLINE static int is_even(unsigned n) { return n == 0 ? 1 : is_odd(n - 1); }
NOINLINE static int is_odd(unsigned n) { return n == 0 ? 0 : is_even(n - 1); }

static void quicksort(int32_t *a, int lo, int hi) {
  if (lo >= hi) return;
  int32_t pivot = a[lo + (hi - lo) / 2];
  int i = lo, j = hi;
  while (i <= j) {
    while (a[i] < pivot) i++;
    while (a[j] > pivot) j--;
    if (i <= j) {
      int32_t t = a[i]; a[i] = a[j]; a[j] = t;
      i++; j--;
    }
  }
  quicksort(a, lo, j);
  quicksort(a, i, hi);
}

typedef struct Tree { int key; struct Tree *l, *r; } Tree;

static Tree *insert(Tree *t, int key) {
  if (!t) {
    t = (Tree *)malloc(sizeof *t);
    t->key = key; t->l = t->r = NULL;
    return t;
  }
  if (key < t->key) t->l = insert(t->l, key);
  else if (key > t->key) t->r = insert(t->r, key);
  return t;
}
static long long tsum(const Tree *t, int depth) {
  return t ? (long long)t->key * (depth + 1) + tsum(t->l, depth + 1) + tsum(t->r, depth + 1) : 0;
}
static int height(const Tree *t) {
  if (!t) return 0;
  int a = height(t->l), b = height(t->r);
  return 1 + (a > b ? a : b);
}
static void tfree(Tree *t) { if (t) { tfree(t->l); tfree(t->r); free(t); } }

static int queens(int row, int n, unsigned cols, unsigned d1, unsigned d2) {
  if (row == n) return 1;
  int count = 0;
  for (int c = 0; c < n; c++) {
    unsigned a = 1u << c, b = 1u << (row + c), d = 1u << (row - c + n - 1);
    if ((cols & a) || (d1 & b) || (d2 & d)) continue;
    count += queens(row + 1, n, cols | a, d1 | b, d2 | d);
  }
  return count;
}

static unsigned long long hanoi(int n, int from, int to, int via, unsigned long long *sig) {
  if (n == 0) return 0;
  unsigned long long m = hanoi(n - 1, from, via, to, sig);
  *sig = *sig * 31 + (unsigned)(from * 3 + to);
  return m + 1 + hanoi(n - 1, via, to, from, sig);
}

int main(void) {
  printf("ack(2,3)=%u ack(3,3)=%u\n", ack(2, 3), ack(3, 3));
  /* depth kept modest: correctness must not depend on sibling-call TCO */
  printf("even(4001)=%d odd(777)=%d\n", is_even(4001), is_odd(777));

  int32_t arr[600];
  uint32_t x = 12345;
  for (int i = 0; i < 600; i++) { x = x * 1103515245u + 12345u; arr[i] = (int32_t)(x >> 7) - (1 << 23); }
  quicksort(arr, 0, 599);
  int sorted = 1;
  long long chk = 0;
  for (int i = 0; i < 600; i++) {
    if (i && arr[i - 1] > arr[i]) sorted = 0;
    chk = chk * 7 + arr[i] % 1000;
    chk %= 1000000007LL;
  }
  printf("sorted=%d chk=%lld min=%d max=%d\n", sorted, chk, arr[0], arr[599]);

  Tree *t = NULL;
  for (int i = 0; i < 300; i++) t = insert(t, (i * 7919) % 1009);
  printf("tree sum=%lld height=%d\n", tsum(t, 0), height(t));
  tfree(t);

  for (int n = 4; n <= 8; n++) printf("queens(%d)=%d\n", n, queens(0, n, 0, 0, 0));
  unsigned long long sig = 0;
  unsigned long long moves = hanoi(12, 0, 2, 1, &sig);
  printf("hanoi moves=%llu sig=%llu\n", moves, sig);
  return (int)(((chk % 101) + 101) % 101);
}
