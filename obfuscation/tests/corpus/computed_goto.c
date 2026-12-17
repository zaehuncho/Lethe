/* GNU labels-as-values: `goto *p` lowers to `indirectbr` and `&&label` to
 * `blockaddress`. Flattening must leave such a function intact (its blocks'
 * addresses escape into a table); the other transforms may still run. */
#include <stdio.h>

static unsigned interp(const unsigned char *code) {
  static void *const tbl[] = {&&op_inc, &&op_dec, &&op_dbl, &&op_xor, &&op_end};
  unsigned acc = 1;
  unsigned pc = 0;
  goto *tbl[code[pc++]];
op_inc:
  acc += 3;
  goto *tbl[code[pc++]];
op_dec:
  acc -= 1;
  goto *tbl[code[pc++]];
op_dbl:
  acc *= 2;
  goto *tbl[code[pc++]];
op_xor:
  acc ^= 0x5a5au + pc;
  goto *tbl[code[pc++]];
op_end:
  return acc;
}

int main(void) {
  unsigned char code[64];
  unsigned total = 0;
  for (int round = 0; round < 50; round++) {
    int n = 10 + round % 40;
    for (int i = 0; i < n; i++) code[i] = (unsigned char)((i * 7 + round) % 4);
    code[n] = 4;
    unsigned r = interp(code);
    total = total * 33u + r;
    if (round % 10 == 0) printf("round %d -> %u\n", round, r);
  }
  printf("total=%u\n", total);
  return (int)(total % 89);
}
