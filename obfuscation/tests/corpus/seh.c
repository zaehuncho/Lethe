/* Windows structured exception handling: __try/__except with a filter that
 * reads a parent-frame local (llvm.localescape / localrecover), nested
 * __try/__finally (cleanup funclet on both normal and abnormal exit), and
 * RaiseException. Off Windows the same output is produced without SEH so the
 * file still compiles; the oracle only compares a build against itself. */
#include <stdio.h>

#if defined(_MSC_VER)
#include <windows.h>

static int filter(unsigned code, int *seen) {
  *seen = (int)(code & 0xffff);
  return code == 0xE0001234u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

static int guarded(int x) {
  int seen = 0;
  volatile int result = 0;
  __try {
    __try {
      if (x % 3 == 0)
        RaiseException(0xE0001234u, 0, 0, NULL);
      result = x * 2;
    } __finally {
      result += 1000;
    }
  } __except (filter(GetExceptionCode(), &seen)) {
    result = -x - seen;
  }
  return result;
}

static int leave_early(int x) {
  volatile int r = 0;
  __try {
    r = x;
    if (x & 1)
      __leave;
    r = x * 10;
  } __finally {
    r += AbnormalTermination() ? 100000 : 7;
  }
  return r;
}
#else
static int guarded(int x) { return x % 3 == 0 ? -x - 0x1234 : x * 2 + 1000; }
static int leave_early(int x) { return (x & 1) ? x + 7 : x * 10 + 7; }
#endif

int main(void) {
  int acc = 0;
  for (int i = 0; i < 20; i++) {
    int g = guarded(i), l = leave_early(i);
    printf("%d: %d %d\n", i, g, l);
    acc += g ^ l;
  }
  printf("acc=%d\n", acc);
  return acc & 0x7f;
}
