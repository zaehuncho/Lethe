/* Dynamic stack allocation OUTSIDE the entry block: alloca in a loop and a C99
 * VLA (stacksave/stackrestore per iteration). The pointer is used across
 * blocks, so flattening must demote it like any other cross-block value. */
#include <stdio.h>
#include <string.h>

#if defined(_MSC_VER)
#include <malloc.h>
#define STACK_ALLOC(n) _alloca(n)
#else
#include <alloca.h>
#define STACK_ALLOC(n) alloca(n)
#endif

static unsigned long long with_alloca(int n) {
  unsigned long long acc = 0;
  for (int round = 0; round < 6; round++) {
    int len = 16 + n * round;
    unsigned char *buf = (unsigned char *)STACK_ALLOC((size_t)len);
    for (int i = 0; i < len; i++)
      buf[i] = (unsigned char)(i * 13 + round);
    if (round & 1) {
      for (int i = 0; i < len; i++)
        acc += buf[i];
    } else {
      acc ^= (unsigned long long)buf[len - 1] * 977u + (unsigned)len;
    }
  }
  return acc;
}

static unsigned with_vla(int n) {
  unsigned h = 2166136261u;
  for (int k = 1; k <= n; k++) {
    unsigned vla[k * 3];
    for (int i = 0; i < k * 3; i++)
      vla[i] = (unsigned)(i * k) ^ h;
    for (int i = k * 3 - 1; i >= 0; i -= 2)
      h = (h ^ vla[i]) * 16777619u;
  }
  return h;
}

static size_t join_words(const char **words, int n, char *out) {
  size_t total = 0;
  for (int i = 0; i < n; i++) {
    size_t len = strlen(words[i]);
    char *tmp = (char *)STACK_ALLOC(len + 2);
    memcpy(tmp, words[i], len);
    tmp[len] = i + 1 < n ? '-' : '\0';
    tmp[len + 1] = '\0';
    memcpy(out + total, tmp, len + 1);
    total += len + 1;
  }
  out[total ? total - 1 : 0] = '\0';
  return total;
}

int main(void) {
  printf("alloca=%llu\n", with_alloca(9));
  printf("vla=%u\n", with_vla(40));
  const char *w[] = {"lethe", "obf", "dyn", "alloca"};
  char out[64];
  size_t n = join_words(w, 4, out);
  printf("%s %u\n", out, (unsigned)n);
  return (int)(with_vla(7) & 0x3f);
}
