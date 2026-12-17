/* Switch-heavy code: a stack-machine bytecode interpreter (one big dispatch
 * switch in a loop, many PHIs), a tokenizer state machine (switch on state
 * nested with switch on character class), and a fall-through switch.
 * All arithmetic is unsigned 64-bit, so nothing here is UB. Flattening keeps
 * each switch but re-routes every case edge through the dispatcher. */
#include <stdint.h>
#include <stdio.h>

enum {
  OP_PUSH, OP_POP, OP_DUP, OP_SWAP, OP_OVER, OP_ADD, OP_SUB, OP_MUL, OP_DIV,
  OP_MOD, OP_AND, OP_OR, OP_XOR, OP_SHL, OP_SHR, OP_NEG, OP_INC, OP_DEC,
  OP_LT, OP_EQ, OP_JMP, OP_JZ, OP_JNZ, OP_LOAD, OP_STORE, OP_PRINT, OP_HALT
};

typedef struct { int op; int64_t arg; } Insn;

static Insn prog[256];
static int plen;
static int labels[16];
static int fix_at[64], fix_lbl[64], nfix;

static void E(int op, int64_t arg) { prog[plen].op = op; prog[plen].arg = arg; plen++; }
static void E0(int op) { E(op, 0); }
static void L(int l) { labels[l] = plen; }
static void J(int op, int l) { fix_at[nfix] = plen; fix_lbl[nfix] = l; nfix++; E(op, 0); }
static void link_prog(void) {
  for (int i = 0; i < nfix; i++) prog[fix_at[i]].arg = labels[fix_lbl[i]];
  nfix = 0;
}

static uint64_t g_printed;

static uint64_t run(const Insn *p, uint64_t *steps_out) {
  uint64_t st[64];
  uint64_t mem[16] = {0};
  int sp = 0, pc = 0;
  uint64_t steps = 0;
  for (;;) {
    Insn in = p[pc++];
    steps++;
    switch (in.op) {
    case OP_PUSH: st[sp++] = (uint64_t)in.arg; break;
    case OP_POP: sp--; break;
    case OP_DUP: st[sp] = st[sp - 1]; sp++; break;
    case OP_SWAP: { uint64_t t = st[sp - 1]; st[sp - 1] = st[sp - 2]; st[sp - 2] = t; break; }
    case OP_OVER: st[sp] = st[sp - 2]; sp++; break;
    case OP_ADD: sp--; st[sp - 1] += st[sp]; break;
    case OP_SUB: sp--; st[sp - 1] -= st[sp]; break;
    case OP_MUL: sp--; st[sp - 1] *= st[sp]; break;
    case OP_DIV: sp--; st[sp - 1] = st[sp] ? st[sp - 1] / st[sp] : 0; break;
    case OP_MOD: sp--; st[sp - 1] = st[sp] ? st[sp - 1] % st[sp] : 0; break;
    case OP_AND: sp--; st[sp - 1] &= st[sp]; break;
    case OP_OR: sp--; st[sp - 1] |= st[sp]; break;
    case OP_XOR: sp--; st[sp - 1] ^= st[sp]; break;
    case OP_SHL: sp--; st[sp - 1] <<= (st[sp] & 63); break;
    case OP_SHR: sp--; st[sp - 1] >>= (st[sp] & 63); break;
    case OP_NEG: st[sp - 1] = 0 - st[sp - 1]; break;
    case OP_INC: st[sp - 1]++; break;
    case OP_DEC: st[sp - 1]--; break;
    case OP_LT: sp--; st[sp - 1] = (int64_t)st[sp - 1] < (int64_t)st[sp]; break;
    case OP_EQ: sp--; st[sp - 1] = st[sp - 1] == st[sp]; break;
    case OP_JMP: pc = (int)in.arg; break;
    case OP_JZ: if (st[--sp] == 0) pc = (int)in.arg; break;
    case OP_JNZ: if (st[--sp] != 0) pc = (int)in.arg; break;
    case OP_LOAD: st[sp++] = mem[in.arg]; break;
    case OP_STORE: mem[in.arg] = st[--sp]; break;
    case OP_PRINT:
      g_printed = g_printed * 1000003u + st[sp - 1];
      printf("%llu\n", (unsigned long long)st[--sp]);
      break;
    case OP_HALT: *steps_out = steps; return mem[0];
    default: printf("bad op %d\n", in.op); *steps_out = steps; return ~0ull;
    }
  }
}

/* sum of primes below 200 (trial division) */
static void build_primes(void) {
  plen = 0;
  E(OP_PUSH, 2); E(OP_STORE, 0); E(OP_PUSH, 0); E(OP_STORE, 2);
  L(1); E(OP_LOAD, 0); E(OP_PUSH, 200); E0(OP_LT); J(OP_JZ, 9);
  E(OP_PUSH, 1); E(OP_STORE, 3); E(OP_PUSH, 2); E(OP_STORE, 1);
  L(2); E(OP_LOAD, 0); E(OP_LOAD, 1); E0(OP_DUP); E0(OP_MUL); E0(OP_LT); J(OP_JNZ, 3);
  E(OP_LOAD, 0); E(OP_LOAD, 1); E0(OP_MOD); J(OP_JNZ, 4);
  E(OP_PUSH, 0); E(OP_STORE, 3); J(OP_JMP, 3);
  L(4); E(OP_LOAD, 1); E0(OP_INC); E(OP_STORE, 1); J(OP_JMP, 2);
  L(3); E(OP_LOAD, 3); J(OP_JZ, 5);
  E(OP_LOAD, 2); E(OP_LOAD, 0); E0(OP_ADD); E(OP_STORE, 2);
  L(5); E(OP_LOAD, 0); E0(OP_INC); E(OP_STORE, 0); J(OP_JMP, 1);
  L(9); E(OP_LOAD, 2); E0(OP_PRINT); E0(OP_HALT);
  link_prog();
}

/* total Collatz steps for n = 1..30 */
static void build_collatz(void) {
  plen = 0;
  E(OP_PUSH, 1); E(OP_STORE, 0); E(OP_PUSH, 0); E(OP_STORE, 2);
  L(1); E(OP_LOAD, 0); E(OP_PUSH, 31); E0(OP_LT); J(OP_JZ, 9);
  E(OP_LOAD, 0); E(OP_STORE, 1);
  L(2); E(OP_LOAD, 1); E(OP_PUSH, 1); E0(OP_EQ); J(OP_JNZ, 3);
  E(OP_LOAD, 1); E(OP_PUSH, 1); E0(OP_AND); J(OP_JZ, 4);
  E(OP_LOAD, 1); E(OP_PUSH, 3); E0(OP_MUL); E0(OP_INC); E(OP_STORE, 1); J(OP_JMP, 5);
  L(4); E(OP_LOAD, 1); E(OP_PUSH, 1); E0(OP_SHR); E(OP_STORE, 1);
  L(5); E(OP_LOAD, 2); E0(OP_INC); E(OP_STORE, 2); J(OP_JMP, 2);
  L(3); E(OP_LOAD, 0); E0(OP_INC); E(OP_STORE, 0); J(OP_JMP, 1);
  L(9); E(OP_LOAD, 2); E0(OP_PRINT); E0(OP_HALT);
  link_prog();
}

/* fibonacci 0..89 folded into an accumulator, plus fib(90) */
static void build_fib(void) {
  plen = 0;
  E(OP_PUSH, 0); E(OP_STORE, 0); E(OP_PUSH, 1); E(OP_STORE, 1);
  E(OP_PUSH, 0); E(OP_STORE, 2); E(OP_PUSH, 0); E(OP_STORE, 3);
  L(1); E(OP_LOAD, 2); E(OP_PUSH, 90); E0(OP_LT); J(OP_JZ, 9);
  E(OP_LOAD, 3); E(OP_LOAD, 0); E0(OP_XOR); E(OP_PUSH, 3); E0(OP_MUL); E(OP_STORE, 3);
  E(OP_LOAD, 0); E(OP_LOAD, 1); E0(OP_ADD); E(OP_LOAD, 1); E(OP_STORE, 0); E(OP_STORE, 1);
  E(OP_LOAD, 2); E0(OP_INC); E(OP_STORE, 2); J(OP_JMP, 1);
  L(9); E(OP_LOAD, 3); E0(OP_PRINT); E(OP_LOAD, 0); E0(OP_PRINT); E0(OP_HALT);
  link_prog();
}

/* sum over k = 1..40 of gcd(k*k + 7, 3k + 12), Euclid with MOD */
static void build_gcd(void) {
  plen = 0;
  E(OP_PUSH, 1); E(OP_STORE, 0); E(OP_PUSH, 0); E(OP_STORE, 3);
  L(1); E(OP_LOAD, 0); E(OP_PUSH, 41); E0(OP_LT); J(OP_JZ, 9);
  E(OP_LOAD, 0); E0(OP_DUP); E0(OP_MUL); E(OP_PUSH, 7); E0(OP_ADD); E(OP_STORE, 1);
  E(OP_LOAD, 0); E(OP_PUSH, 3); E0(OP_MUL); E(OP_PUSH, 12); E0(OP_ADD); E(OP_STORE, 2);
  L(2); E(OP_LOAD, 2); J(OP_JZ, 3);
  E(OP_LOAD, 1); E(OP_LOAD, 2); E0(OP_MOD); E(OP_LOAD, 2); E(OP_STORE, 1); E(OP_STORE, 2);
  J(OP_JMP, 2);
  L(3); E(OP_LOAD, 3); E(OP_LOAD, 1); E0(OP_ADD); E(OP_STORE, 3);
  E(OP_LOAD, 0); E0(OP_INC); E(OP_STORE, 0); J(OP_JMP, 1);
  L(9); E(OP_LOAD, 3); E0(OP_PRINT); E0(OP_HALT);
  link_prog();
}

/* stack-shuffle ops: OVER, SWAP, NEG, DEC, SHL, OR, SUB, DIV */
static void build_misc(void) {
  plen = 0;
  E(OP_PUSH, 1000); E(OP_PUSH, 7); E0(OP_OVER); E0(OP_OVER); E0(OP_DIV); E0(OP_SWAP);
  E0(OP_POP); E0(OP_SWAP); E0(OP_SUB); E0(OP_NEG); E0(OP_DEC); E(OP_PUSH, 3); E0(OP_SHL);
  E(OP_PUSH, 5); E0(OP_OR); E0(OP_DUP); E0(OP_PRINT); E(OP_STORE, 0); E0(OP_HALT);
  link_prog();
}

/* tokenizer: state machine over characters */
enum { S_START, S_IDENT, S_NUM, S_OP, S_SPACE };

static int char_class(int c) {
  switch (c) {
  case ' ': case '\t': case '\n': return 0;
  case '0': case '1': case '2': case '3': case '4':
  case '5': case '6': case '7': case '8': case '9': return 1;
  case '+': case '-': case '*': case '/': case '=': case '(': case ')': return 2;
  default:
    return ((c | 32) >= 'a' && (c | 32) <= 'z') || c == '_' ? 3 : 4;
  }
}

static unsigned tokenize(const char *s, unsigned *counts) {
  int state = S_START;
  unsigned h = 2166136261u;
  for (const char *p = s;; p++) {
    int c = (unsigned char)*p;
    int cls = c ? char_class(c) : -1;
    int next;
    switch (state) {
    case S_START: case S_SPACE:
      switch (cls) {
      case 0: next = S_SPACE; break;
      case 1: next = S_NUM; break;
      case 2: next = S_OP; break;
      case 3: next = S_IDENT; break;
      default: next = S_START; break;
      }
      break;
    case S_IDENT:
      next = (cls == 3 || cls == 1) ? S_IDENT : cls == 0 ? S_SPACE : cls == 2 ? S_OP : S_START;
      break;
    case S_NUM:
      next = cls == 1 ? S_NUM : cls == 3 ? S_IDENT : cls == 0 ? S_SPACE : cls == 2 ? S_OP : S_START;
      break;
    default: /* S_OP: every operator char is its own token */
      next = cls == 0 ? S_SPACE : cls == 1 ? S_NUM : cls == 3 ? S_IDENT : cls == 2 ? S_OP : S_START;
      break;
    }
    if (next != state || state == S_OP) {
      counts[state]++;
      h = (h ^ (unsigned)state) * 16777619u;
    }
    if (!c) break;
    state = next;
  }
  return h;
}

/* days before month, classic fall-through */
static int days_before(int month, int leap) {
  int d = 0;
  switch (month) {
  case 12: d += 30; /* fall through */
  case 11: d += 31; /* fall through */
  case 10: d += 30; /* fall through */
  case 9: d += 31; /* fall through */
  case 8: d += 31; /* fall through */
  case 7: d += 30; /* fall through */
  case 6: d += 31; /* fall through */
  case 5: d += 30; /* fall through */
  case 4: d += 31; /* fall through */
  case 3: d += 28 + leap; /* fall through */
  case 2: d += 31; /* fall through */
  default: break;
  }
  return d;
}

int main(void) {
  void (*builders[])(void) = {build_primes, build_collatz, build_fib, build_gcd, build_misc};
  uint64_t total_steps = 0;
  for (int i = 0; i < 5; i++) {
    uint64_t steps = 0;
    builders[i]();
    uint64_t m0 = run(prog, &steps);
    printf("prog%d mem0=%llu steps=%llu\n", i, (unsigned long long)m0, (unsigned long long)steps);
    total_steps += steps;
  }
  unsigned counts[5] = {0};
  unsigned th = tokenize("let x1 = (alpha + 42) * beta_2 - 7/y\nz=x1*x1 + 100 ", counts);
  printf("tok %u %u %u %u %u %u\n", th, counts[0], counts[1], counts[2], counts[3], counts[4]);
  int dsum = 0;
  for (int m = 1; m <= 12; m++) dsum = dsum * 3 + days_before(m, m & 1);
  printf("days %d steps %llu printed %llu\n", dsum, (unsigned long long)total_steps,
         (unsigned long long)g_printed);
  return (int)(total_steps % 113);
}
