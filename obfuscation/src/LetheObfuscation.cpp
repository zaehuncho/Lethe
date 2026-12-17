//===- LetheObfuscation.cpp - Lethe custom compile-time obfuscator --------===//
//
// Lethe obfuscation pass  --  the "OLLVM but everything custom" layer.
//
// Lethe already PACKS the shipping PE (per-section deflate + AES-256-GCM,
// import elision, anti-debug, anti-dump).  Packing hides the code until it is
// unpacked in RAM.  This pass attacks the *other* half of the problem: once
// an analyst has unpacked the image, the machine code they recover should have
// no readable structure.  We do that at COMPILE TIME, in LLVM IR, before the
// backend ever emits x64 -- so there is no runtime unpack cost and nothing for
// a dumper to strip.
//
// Every knob is driven by a PER-BUILD SEED (env LETHE_OBF_SEED, or the
// -lethe-seed option), so two builds of the same source produce different
// flattened dispatchers, different opaque predicates, different bogus blocks,
// and a different subset of MBA rewrites.
//
// House rules (mirrored from Lethe's README / daedalus_mba.py):
//   * Correctness is NON-NEGOTIABLE.  Every transform here is semantics-
//     preserving by construction; where a classic textbook trick is only valid
//     over the integers Z (and would *break* under two's-complement wraparound
//     mod 2^n), we deliberately substitute an identity that is exact in
//     Z/2^n and say so at the call site.  See emitOpaqueTrue().
//   * Any construct a transform cannot provably handle is LEFT UNTOUCHED
//     (the function or block is skipped, never "best-effort" rewritten).
//   * The primary MBA identities are the ones daedalus_mba.py PROVES with an
//     oracle (a^b = (a|b) - (a&b), a+b = (a^b) + 2*(a&b), ...); the seed picks
//     between those and one alternate per opcode. Every identity and opaque
//     predicate is checked exhaustively by obfuscation/tests/test_identities.py.
//
// This file holds only the transforms.  The two front ends that run them are
// LetheObfDriver.cpp (standalone lethe-obf tool -- the working Windows flow)
// and LethePlugin.cpp (pass plugin, for hosts that support plugins).
//
// Built and validated against LLVM 18.1.8 (new PassManager, opaque pointers).
// API NOTE (LLVM >= 19): DemoteRegToStack / DemotePHIToStack take an
// std::optional<BasicBlock::iterator> AllocaPoint instead of Instruction*, and
// the Instruction-pointer insertion constructors are deprecated. We only use
// the defaulted AllocaPoint and IRBuilder insertion, which keeps this file
// source-compatible, but re-run the oracle when you move LLVM versions.
//
//===----------------------------------------------------------------------===//

#include "LetheObfuscation.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/Alignment.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/Local.h" // DemoteRegToStack / DemotePHIToStack,
                                         // removeUnreachableBlocks

#include <cstdint>
#include <cstdlib>
#include <random>
#include <string>
#include <unordered_set>
#include <vector>

using namespace llvm;

//===----------------------------------------------------------------------===//
// Command-line / environment configuration.
//
// Precedence for every knob:  explicit -lethe-* option  >  environment
// variable  >  built-in default.  Environment variables are the ergonomic path
// for a build pipeline; they are also the ONLY path that reaches a pass plugin
// loaded into a host that keeps its own private copy of LLVM's option registry
// (see obfuscation/BUILD.md, "Why not -fpass-plugin on Windows").
//===----------------------------------------------------------------------===//

static cl::opt<std::string>
    OptSeed("lethe-seed",
            cl::desc("Per-build obfuscation seed (decimal, 0x-hex, or any "
                     "string -- a non-numeric value is FNV-1a hashed). "
                     "Overrides $LETHE_OBF_SEED."),
            cl::init(""));

static cl::opt<int>
    OptLevel("lethe-obf-level",
             cl::desc("Obfuscation intensity 0..3 (0 = disabled). Overrides "
                      "$LETHE_OBF_LEVEL. Default 1."),
             cl::init(-1)); // -1 == "not set on the command line"

static cl::opt<bool> OptFlatten("lethe-flatten",
                                cl::desc("Enable control-flow flattening "
                                         "(env LETHE_OBF_FLATTEN)."),
                                cl::init(true));
static cl::opt<bool> OptOpaque("lethe-opaque",
                               cl::desc("Enable opaque-predicate insertion "
                                        "(env LETHE_OBF_OPAQUE)."),
                               cl::init(true));
static cl::opt<bool> OptMBA("lethe-mba",
                            cl::desc("Enable MBA arithmetic substitution "
                                     "(env LETHE_OBF_MBA)."),
                            cl::init(true));
static cl::opt<bool> OptBCF("lethe-bcf",
                            cl::desc("Enable bogus control flow / block split "
                                     "(env LETHE_OBF_BCF)."),
                            cl::init(true));
static cl::opt<bool> OptStrEnc("lethe-strenc",
                               cl::desc("Encrypt string constants; each is "
                                        "decrypted in place on first use "
                                        "(env LETHE_OBF_STRENC). Default off."),
                               cl::init(false));
static cl::opt<bool> OptStats("lethe-stats",
                              cl::desc("Print one report line per function to "
                                       "stderr (env LETHE_OBF_STATS)."),
                              cl::init(false));

namespace {

// FNV-1a 64 -- the same hash family Lethe's stub uses for import resolution.
// We use it both to fold a build-id string into a numeric seed and to spread
// the global seed per-function so every function gets its own PRNG stream.
uint64_t fnv1a64(StringRef S) {
  uint64_t H = 1469598103934665603ULL;
  for (unsigned char C : S) {
    H ^= C;
    H *= 1099511628211ULL;
  }
  return H;
}

// Parse "0"/"1"/"true"/"false"/"on"/"off"/"yes"/"no". Unknown text keeps the
// default and warns, so a typo never silently flips a transform.
bool envBool(const char *Name, bool Default) {
  const char *E = std::getenv(Name);
  if (!E)
    return Default;
  std::string L = StringRef(E).trim().lower();
  if (L == "1" || L == "true" || L == "on" || L == "yes")
    return true;
  if (L == "0" || L == "false" || L == "off" || L == "no")
    return false;
  errs() << "[lethe-obf] warning: ignoring " << Name << "='" << E
         << "' (expected 0/1/true/false)\n";
  return Default;
}

bool knob(const cl::opt<bool> &Opt, const char *Env) {
  if (Opt.getNumOccurrences())
    return Opt;
  return envBool(Env, Opt);
}

lethe::LetheConfig buildConfig() {
  lethe::LetheConfig C;

  // --- seed -------------------------------------------------------------
  bool HaveSeed = false;
  if (OptSeed.getNumOccurrences() && !OptSeed.getValue().empty()) {
    C.Seed = lethe::parseLetheSeed(OptSeed.getValue());
    HaveSeed = C.Seed != 0;
  }
  if (!HaveSeed) {
    if (const char *E = std::getenv("LETHE_OBF_SEED")) {
      C.Seed = lethe::parseLetheSeed(StringRef(E));
      HaveSeed = C.Seed != 0;
    }
  }
  if (!HaveSeed) {
    // Deliberate fixed fallback so a build without a seed is still
    // reproducible (never a *random* transform you cannot reproduce for a
    // crash repro). Pipelines SHOULD set LETHE_OBF_SEED per build.
    C.Seed = 0xC0FFEE1234ABCDEFULL;
    C.SeedIsFallback = true;
  }

  // --- level ------------------------------------------------------------
  int Lvl = 1;
  if (OptLevel.getNumOccurrences() && OptLevel >= 0) {
    Lvl = OptLevel;
  } else if (const char *E = std::getenv("LETHE_OBF_LEVEL")) {
    int V = 0;
    if (StringRef(E).trim().getAsInteger(10, V)) // TRUE on error
      errs() << "[lethe-obf] warning: ignoring LETHE_OBF_LEVEL='" << E
             << "' (expected 0..3); using 1\n";
    else
      Lvl = V;
  }
  if (Lvl < 0)
    Lvl = 0;
  if (Lvl > 3)
    Lvl = 3;
  C.Level = static_cast<unsigned>(Lvl);

  C.Flatten = knob(OptFlatten, "LETHE_OBF_FLATTEN");
  C.Opaque = knob(OptOpaque, "LETHE_OBF_OPAQUE");
  C.MBA = knob(OptMBA, "LETHE_OBF_MBA");
  C.BCF = knob(OptBCF, "LETHE_OBF_BCF");
  C.StrEnc = knob(OptStrEnc, "LETHE_OBF_STRENC");
  C.Stats = knob(OptStats, "LETHE_OBF_STATS");

  if (C.SeedIsFallback && C.Level > 0)
    errs() << "[lethe-obf] warning: no LETHE_OBF_SEED / -lethe-seed set; "
              "using the fixed fallback seed. Set a per-build seed so each "
              "release differs.\n";
  return C;
}

} // namespace

uint64_t lethe::parseLetheSeed(StringRef S) {
  S = S.trim();
  if (S.empty())
    return 0;
  uint64_t V = 0;
  if (S.starts_with("0x") || S.starts_with("0X")) {
    // getAsInteger returns TRUE on error.
    if (!S.drop_front(2).getAsInteger(16, V))
      return V ? V : 1;
    return fnv1a64(S);
  }
  if (!S.getAsInteger(10, V))
    return V ? V : 1;
  // Non-numeric (e.g. a git commit hash) -> hash it. This is the common
  // pipeline case: LETHE_OBF_SEED=<40-char sha>.
  return fnv1a64(S);
}

const lethe::LetheConfig &lethe::LetheConfig::get() {
  // Built once (thread-safe static init) on first use -- i.e. after the
  // host has parsed its command line -- and cached for the whole process.
  static const LetheConfig C = buildConfig();
  return C;
}

namespace {

// Clamp a per-transform probability so even level 3 leaves *some* untouched
// instructions (uniform saturation is itself a signature).
double scaledProb(double PerLevel, unsigned Level, double Cap) {
  double P = PerLevel * static_cast<double>(Level);
  return P > Cap ? Cap : P;
}

// Blocks the transforms themselves created. Tracked by pointer, never by name:
// release builds of clang discard IR value names, so a name check is a no-op
// there.
using ScaffoldSet = SmallPtrSet<const BasicBlock *, 32>;

//===----------------------------------------------------------------------===//
// Source-level opt-out:  __attribute__((annotate("lethe_skip")))  leaves a
// function completely untouched;  annotate("lethe_noflatten")  keeps the cheap
// transforms but skips flattening (use it on hot paths).
//===----------------------------------------------------------------------===//

enum : unsigned { AnnSkip = 1u, AnnNoFlatten = 2u };

unsigned annotationsFor(const Function &F) {
  const GlobalVariable *GA =
      F.getParent()->getNamedGlobal("llvm.global.annotations");
  if (!GA || !GA->hasInitializer())
    return 0;
  const auto *CA = dyn_cast<ConstantArray>(GA->getInitializer());
  if (!CA)
    return 0;
  unsigned Bits = 0;
  for (const Use &U : CA->operands()) {
    const auto *CS = dyn_cast<ConstantStruct>(U.get());
    if (!CS || CS->getNumOperands() < 2)
      continue;
    if (CS->getOperand(0)->stripPointerCasts() != &F)
      continue;
    const auto *Str =
        dyn_cast<GlobalVariable>(CS->getOperand(1)->stripPointerCasts());
    if (!Str || !Str->hasInitializer())
      continue;
    const auto *Data = dyn_cast<ConstantDataSequential>(Str->getInitializer());
    if (!Data || !Data->isCString())
      continue;
    StringRef S = Data->getAsCString();
    if (S == "lethe_skip")
      Bits |= AnnSkip;
    else if (S == "lethe_noflatten")
      Bits |= AnnNoFlatten;
  }
  return Bits;
}

bool hasMustTailCall(const Function &F) {
  for (const BasicBlock &BB : F)
    for (const Instruction &I : BB)
      if (const auto *CI = dyn_cast<CallInst>(&I))
        if (CI->isMustTailCall())
          return true;
  return false;
}

//===----------------------------------------------------------------------===//
// Opaque-value source.
//
// One private, NON-constant i32 global per module, read only through VOLATILE
// loads. Volatile is the load-bearing detail: it forbids the optimizer (and the
// backend) from assuming the stored value, so nothing can constant-propagate
// the initializer and fold our predicates away. A bogus block also volatile-
// STORES to it, which further poisons any "this global is never written"
// analysis. Private linkage keeps the name out of the object's symbol table.
//===----------------------------------------------------------------------===//

GlobalVariable *getOpaqueGlobal(Module &M, std::mt19937_64 &RNG) {
  const char *Name = "lethe.opaque";
  if (GlobalVariable *G = M.getGlobalVariable(Name, /*AllowInternal=*/true))
    return G;
  IntegerType *I32 = Type::getInt32Ty(M.getContext());
  Constant *Init = ConstantInt::get(I32, static_cast<uint32_t>(RNG() | 1u));
  auto *G = new GlobalVariable(M, I32, /*isConstant=*/false,
                               GlobalValue::PrivateLinkage, Init, Name);
  G->setAlignment(Align(4));
  return G;
}

// Build an i1 that is ALWAYS TRUE at runtime but opaque to the optimizer/solver.
//
// IMPORTANT CORRECTNESS NOTE: a predicate that is true over the INTEGERS Z is
// not automatically true under two's-complement wraparound mod 2^n, and a
// false "always true" predicate diverts real control flow into a bogus block
// -> miscompile. (For the record: 7*y*y - 1 != x*x happens to survive mod 2^n
// -- squares are 0/1/4 mod 8, 7y^2-1 is 3/6/7 mod 8 -- while x*x != 3*y*y is
// false at x = y = 0 in any ring; tests/test_identities.py pins both down.)
// We only use low-bit invariants whose proof is itself a mod-2^k argument
// (the low k bits of a sum/product mod 2^n depend only on the low k bits of
// the operands), checked exhaustively by tests/test_identities.py:
//     x*(x+1)   is even          -> product of consecutive integers
//     x*x + x   is even          -> == x*(x+1)
//     x*(x^1)   is even          -> x^1 is x+1 or x-1: consecutive again
//     x*x - x   is even          -> == x*(x-1)
//     (x|1)^2 == 1 (mod 8)       -> every odd square is 1 mod 8
// so the predicate is TRUE for every possible runtime value of the volatile-
// loaded x. All five survive both LLVM's IR optimizer (opt -O3) and the
// backend (llc -O3). The earlier "(x | (x+1)) & 1 == 1" form was dropped:
// InstCombine proves it, so it would fold under any IR re-optimization (LTO).
Value *emitOpaqueTrue(IRBuilder<> &B, GlobalVariable *G, std::mt19937_64 &RNG) {
  LoadInst *X = B.CreateLoad(B.getInt32Ty(), G, /*isVolatile=*/true, "lethe.op");
  Value *One = B.getInt32(1);
  Value *Zero = B.getInt32(0);
  switch (RNG() % 5) {
  case 0: { // (x*(x+1) & 1) == 0
    Value *T = B.CreateMul(X, B.CreateAdd(X, One));
    return B.CreateICmpEQ(B.CreateAnd(T, One), Zero);
  }
  case 1: { // ((x*x + x) & 1) == 0
    Value *T = B.CreateAdd(B.CreateMul(X, X), X);
    return B.CreateICmpEQ(B.CreateAnd(T, One), Zero);
  }
  case 2: { // (x*(x^1) & 1) == 0
    Value *T = B.CreateMul(X, B.CreateXor(X, One));
    return B.CreateICmpEQ(B.CreateAnd(T, One), Zero);
  }
  case 3: { // ((x*x - x) & 1) == 0
    Value *T = B.CreateSub(B.CreateMul(X, X), X);
    return B.CreateICmpEQ(B.CreateAnd(T, One), Zero);
  }
  default: { // (((x|1)*(x|1)) & 7) == 1
    Value *O = B.CreateOr(X, One);
    Value *T = B.CreateMul(O, O);
    return B.CreateICmpEQ(B.CreateAnd(T, B.getInt32(7)), One);
  }
  }
}

// A never-executed junk block that unconditionally branches to Target. Because
// it is guarded by an always-true opaque predicate it is dead at runtime, so its
// contents cannot affect behaviour; we only require WELL-FORMED IR. It uses
// nothing but fresh constants and a volatile load/store of the opaque global, so
// there are no dominance hazards. Any PHIs in Target get an undef incoming for
// this new predecessor edge -- correct precisely because the edge never fires.
BasicBlock *makeBogusBlock(Function &F, BasicBlock *Target, GlobalVariable *G,
                           std::mt19937_64 &RNG, ScaffoldSet &Scaffold) {
  LLVMContext &Ctx = F.getContext();
  BasicBlock *BB = BasicBlock::Create(Ctx, "lethe.bogus", &F);
  Scaffold.insert(BB);
  IRBuilder<> B(BB);
  LoadInst *X = B.CreateLoad(B.getInt32Ty(), G, /*isVolatile=*/true);
  Value *J = B.CreateMul(X, B.getInt32(static_cast<uint32_t>(RNG() | 1u)));
  J = B.CreateXor(J, B.getInt32(static_cast<uint32_t>(RNG())));
  B.CreateStore(J, G)->setVolatile(true);
  B.CreateBr(Target);
  for (PHINode &Phi : Target->phis())
    Phi.addIncoming(UndefValue::get(Phi.getType()), BB);
  return BB;
}

//===----------------------------------------------------------------------===//
// (c) MBA substitution.
//
// Rewrite integer Add/Sub/And/Or/Xor into mixed boolean-arithmetic identities
// that are EXACT in Z/2^n (the same identities daedalus_mba.py proves with its
// oracle). We snapshot the candidate binops first and only rewrite that
// snapshot, so the freshly-created MBA instructions are never re-expanded
// (no unbounded growth).
//===----------------------------------------------------------------------===//

unsigned substituteMBA(Function &F, std::mt19937_64 &RNG, unsigned Level) {
  const double Prob = scaledProb(0.35, Level, 0.9);
  std::uniform_real_distribution<double> Chance(0.0, 1.0);

  SmallVector<BinaryOperator *, 32> Work;
  for (BasicBlock &BB : F) {
    for (Instruction &I : BB) {
      auto *BO = dyn_cast<BinaryOperator>(&I);
      if (!BO)
        continue;
      auto *Ty = dyn_cast<IntegerType>(BO->getType());
      if (!Ty || Ty->getBitWidth() < 2) // i1 is pointless / degenerate here
        continue;
      switch (BO->getOpcode()) {
      case Instruction::Add:
      case Instruction::Sub:
      case Instruction::And:
      case Instruction::Or:
      case Instruction::Xor:
        Work.push_back(BO);
        break;
      default:
        break;
      }
    }
  }

  unsigned Count = 0;
  for (BinaryOperator *BO : Work) {
    if (Chance(RNG) > Prob)
      continue;
    IRBuilder<> B(BO);
    // Every identity below reads each operand TWICE. An SSA value that is
    // undef may legally differ between two uses, which would make the rewrite
    // a non-refinement of the original op; freezing pins one value. Freeze is
    // free in codegen (a register copy) and it also stops the DAG combiner
    // from pattern-matching the expansion straight back to the original op.
    auto Pin = [&](Value *V) -> Value * {
      return isa<Constant>(V) ? V : B.CreateFreeze(V);
    };
    Value *A = Pin(BO->getOperand(0));
    Value *C = Pin(BO->getOperand(1));
    Value *NV = nullptr;
    // Two exact identities per opcode, picked by the seed (all are checked
    // exhaustively over Z/2^8 and Z/2^16 by tests/test_identities.py, and
    // end to end by tests/corpus/mba_exhaustive.c).
    const bool Alt = RNG() & 1;
    switch (BO->getOpcode()) {
    case Instruction::Add:
      NV = Alt ? B.CreateAdd(B.CreateOr(A, C), B.CreateAnd(A, C)) // (a|b)+(a&b)
               : B.CreateAdd(B.CreateXor(A, C),                   // (a^b)+2(a&b)
                             B.CreateShl(B.CreateAnd(A, C), 1));
      break;
    case Instruction::Sub:
      NV = Alt ? B.CreateSub(B.CreateAnd(A, B.CreateNot(C)),       // (a&~b)-(~a&b)
                             B.CreateAnd(B.CreateNot(A), C))
               : B.CreateSub(B.CreateXor(A, C),                    // (a^b)-2(~a&b)
                             B.CreateShl(B.CreateAnd(B.CreateNot(A), C), 1));
      break;
    case Instruction::Xor:
      NV = Alt ? B.CreateSub(B.CreateAdd(A, C),                    // (a+b)-2(a&b)
                             B.CreateShl(B.CreateAnd(A, C), 1))
               : B.CreateSub(B.CreateOr(A, C), B.CreateAnd(A, C)); // (a|b)-(a&b)
      break;
    case Instruction::And:
      NV = Alt ? B.CreateSub(B.CreateAdd(A, C), B.CreateOr(A, C))  // (a+b)-(a|b)
               : B.CreateSub(B.CreateOr(A, C), B.CreateXor(A, C)); // (a|b)-(a^b)
      break;
    case Instruction::Or:
      NV = Alt ? B.CreateAdd(C, B.CreateAnd(A, B.CreateNot(C)))    // b+(a&~b)
               : B.CreateAdd(B.CreateAnd(A, C), B.CreateXor(A, C)); // (a&b)+(a^b)
      break;
    default:
      break;
    }
    if (NV) {
      // Note: we intentionally drop nsw/nuw/disjoint poison flags -- the
      // expansion uses plain wrapping arithmetic, which is always valid even
      // when the original op promised no-wrap.
      NV->takeName(BO);
      BO->replaceAllUsesWith(NV);
      BO->eraseFromParent();
      ++Count;
    }
  }
  return Count;
}

//===----------------------------------------------------------------------===//
// (b) Opaque predicates.
//
// Replace some unconditional branches `br Dest` with `br OPAQUE_TRUE, Dest,
// Bogus`. Runtime always takes Dest; the solver cannot prove that, so Bogus
// looks live and pollutes every reachability/def-use analysis.
//===----------------------------------------------------------------------===//

unsigned insertOpaquePredicates(Function &F, GlobalVariable *G,
                                std::mt19937_64 &RNG, unsigned Level,
                                ScaffoldSet &Scaffold) {
  const double Prob = scaledProb(0.25, Level, 0.85);
  std::uniform_real_distribution<double> Chance(0.0, 1.0);

  SmallVector<BranchInst *, 32> Uncond;
  for (BasicBlock &BB : F) {
    if (Scaffold.count(&BB))
      continue;
    auto *Br = dyn_cast<BranchInst>(BB.getTerminator());
    if (Br && Br->isUnconditional())
      Uncond.push_back(Br);
  }

  unsigned Count = 0;
  for (BranchInst *Br : Uncond) {
    if (Chance(RNG) > Prob)
      continue;
    BasicBlock *Dest = Br->getSuccessor(0);
    IRBuilder<> B(Br);
    Value *Pred = emitOpaqueTrue(B, G, RNG);
    BasicBlock *Bogus = makeBogusBlock(F, Dest, G, RNG, Scaffold);
    B.CreateCondBr(Pred, Dest, Bogus);
    Br->eraseFromParent();
    ++Count;
  }
  return Count;
}

//===----------------------------------------------------------------------===//
// (d) Bogus control flow / basic-block splitting.
//
// Split a block in two, then guard the tail behind an opaque-true predicate with
// a bogus alternate path. The split multiplies the number of blocks (great fuel
// for the flattener that runs afterwards) and the guard makes the trivial fall-
// through look like a real decision.
//===----------------------------------------------------------------------===//

// Instructions that must remain in the entry block: static allocas (moving one
// out makes it a dynamic, per-execution stack allocation) and llvm.localescape
// (verifier: entry block only; SEH filters recover the frame through it).
bool isEntryPinned(const Instruction &I) {
  if (isa<AllocaInst>(&I))
    return true;
  if (const auto *II = dyn_cast<IntrinsicInst>(&I))
    return II->getIntrinsicID() == Intrinsic::localescape;
  return false;
}

unsigned bogusControlFlow(Function &F, GlobalVariable *G, std::mt19937_64 &RNG,
                          unsigned Level, ScaffoldSet &Scaffold) {
  const double Prob = scaledProb(0.30, Level, 0.85);
  std::uniform_real_distribution<double> Chance(0.0, 1.0);

  // Snapshot the blocks that exist *now*. Skipped (left whole):
  //  * our own scaffold;
  //  * EH pads and blocks ending in anything but br/switch/ret/unreachable
  //    (invoke, callbr, indirectbr, resume, catchret, cleanupret, ...).
  // The entry block IS eligible, but only past its last static alloca /
  // llvm.localescape (both must stay in the entry block).
  SmallVector<BasicBlock *, 32> Blocks;
  for (BasicBlock &BB : F) {
    if (Scaffold.count(&BB) || BB.isEHPad())
      continue;
    const Instruction *T = BB.getTerminator();
    if (!isa<BranchInst>(T) && !isa<SwitchInst>(T) && !isa<ReturnInst>(T) &&
        !isa<UnreachableInst>(T))
      continue;
    Blocks.push_back(&BB);
  }

  unsigned Count = 0;
  for (BasicBlock *BB : Blocks) {
    if (Chance(RNG) > Prob)
      continue;

    // Choose a split point strictly between the PHIs and the terminator (and,
    // in the entry block, after every entry-pinned instruction).
    SmallVector<Instruction *, 16> Points;
    Instruction *Term = BB->getTerminator();
    const bool IsEntry = BB == &F.getEntryBlock();
    for (Instruction &I : *BB) {
      if (IsEntry && isEntryPinned(I)) {
        Points.clear(); // the tail may only start after the last one
        continue;
      }
      if (isa<PHINode>(&I) || &I == Term || I.isEHPad())
        continue;
      Points.push_back(&I);
    }
    if (Points.empty())
      continue;

    Instruction *SplitPt = Points[RNG() % Points.size()];
    // splitBasicBlock puts [SplitPt .. end] into Tail and leaves BB ending in an
    // unconditional branch to Tail. Splitting past all PHIs guarantees Tail has
    // no PHIs, so adding a bogus predecessor to it is trivially safe.
    BasicBlock *Tail = BB->splitBasicBlock(SplitPt->getIterator(), "lethe.tail");

    Instruction *Uncond = BB->getTerminator(); // the auto-inserted br Tail
    IRBuilder<> B(Uncond);
    Value *Pred = emitOpaqueTrue(B, G, RNG);
    BasicBlock *Bogus = makeBogusBlock(F, Tail, G, RNG, Scaffold);
    B.CreateCondBr(Pred, Tail, Bogus);
    Uncond->eraseFromParent();
    ++Count;
  }
  return Count;
}

//===----------------------------------------------------------------------===//
// (a) Control-flow flattening.
//
// Collapse the CFG into a dispatcher loop:
//
//     entry:  state = C(first);  br dispatch
//     dispatch:  s = load state;  switch s [ Ci -> Bi ... ] default dflt
//     Bi:  <body>;  state = C(succ);                br backedge  (br)
//          <body>;  state = select(c, Ct, Cf);      br backedge  (cond br)
//          <body>;  switch v [k -> Ek ...]                         (switch)
//              Ek:  state = C(succ_k);              br backedge
//          <body>;  ret / unreachable                              (exit)
//     backedge:  br dispatch
//     dflt:      br backedge        (unreachable at runtime)
//
// Case constants are per-build random, so no two builds share a dispatcher.
//
// The subtle correctness point: flattening destroys the natural dominance
// between blocks (every Bi is now reached only via the dispatcher), so every
// SSA value used outside its defining block -- and every PHI -- is demoted to a
// stack slot afterwards (fixStack, via LLVM's Demote{Reg,PHI}ToStack).
//===----------------------------------------------------------------------===//

// Returns the reason flattening must leave F alone, or nullptr if it is safe.
const char *flattenBlocker(Function &F) {
  if (F.callsFunctionThatReturnsTwice())
    return "returns_twice"; // setjmp-style: register/memory placement matters
  if (F.isPresplitCoroutine())
    return "coroutine";
  for (BasicBlock &BB : F) {
    if (BB.isEHPad())
      return "eh-pad"; // landingpad / catchswitch / catchpad / cleanuppad
    if (BB.hasAddressTaken())
      return "blockaddress";
    const Instruction *T = BB.getTerminator();
    if (!T)
      return "malformed";
    if (isa<InvokeInst>(T))
      return "invoke";
    if (isa<IndirectBrInst>(T))
      return "indirectbr";
    if (isa<CallBrInst>(T))
      return "callbr";
    if (!isa<BranchInst>(T) && !isa<SwitchInst>(T) && !isa<ReturnInst>(T) &&
        !isa<UnreachableInst>(T))
      return "eh-terminator"; // resume / catchret / cleanupret / catchswitch
    for (const Instruction &I : BB) {
      // token values cannot be stored to memory, so they cannot be demoted.
      if (I.getType()->isTokenTy())
        return "token";
      if (I.getType()->isX86_AMXTy())
        return "x86_amx";
      if (const auto *CB = dyn_cast<CallBase>(&I)) {
        if (const auto *CI = dyn_cast<CallInst>(CB); CI && CI->isMustTailCall())
          return "musttail";
        if (CB->isConvergent())
          return "convergent";
      }
    }
  }
  return nullptr;
}

// Demote cross-block SSA values and all PHIs to stack slots so the flattened
// CFG is valid SSA and preserves semantics. Values defined in the entry block
// still dominate every block after flattening, so they are left in registers.
// Iterates to a fixed point (the second round finds nothing in practice).
void fixStack(Function &F) {
  BasicBlock *Entry = &F.getEntryBlock();
  for (;;) {
    SmallVector<PHINode *, 16> Phis;
    for (BasicBlock &BB : F)
      for (PHINode &P : BB.phis())
        Phis.push_back(&P);
    // PHIs first: a PHI's loads go where the PHI was and its stores go at the
    // end of each (original) incoming block, which is exactly the edge the
    // dispatcher replaced.
    for (PHINode *P : Phis)
      DemotePHIToStack(P);

    SmallVector<Instruction *, 32> Regs;
    for (BasicBlock &BB : F) {
      if (&BB == Entry)
        continue;
      for (Instruction &I : BB)
        if (I.isUsedOutsideOfBlock(&BB))
          Regs.push_back(&I); // includes non-entry (dynamic) allocas
    }
    for (Instruction *I : Regs)
      DemoteRegToStack(*I);

    if (Phis.empty() && Regs.empty())
      return;
  }
}

bool flattenFunction(Function &F, std::mt19937_64 &RNG, const char *&Reason,
                     bool &Modified) {
  Reason = flattenBlocker(F);
  if (Reason)
    return false;

  // Dead blocks would become live-looking dispatcher cases (and may hold
  // self-referential instructions that only unreachable code can contain).
  Modified |= removeUnreachableBlocks(F);
  if (F.size() <= 1) {
    Reason = "single-block";
    return false;
  }

  LLVMContext &Ctx = F.getContext();
  IntegerType *I32 = Type::getInt32Ty(Ctx);
  BasicBlock *Entry = &F.getEntryBlock();

  // The entry must end in a single unconditional edge into the dispatcher. If
  // it ends in a conditional branch or a switch, peel the terminator off into
  // its own (dispatched) block. Values the terminator uses stay in the entry,
  // which dominates everything, so they need no demotion.
  {
    Instruction *ET = Entry->getTerminator();
    auto *EBr = dyn_cast<BranchInst>(ET);
    if (!EBr || EBr->isConditional())
      Entry->splitBasicBlock(ET->getIterator(), "lethe.first");
  }
  BasicBlock *FirstReal = Entry->getTerminator()->getSuccessor(0);

  // Every block except the entry becomes a dispatcher case.
  std::vector<BasicBlock *> Cases;
  for (BasicBlock &BB : F)
    if (&BB != Entry)
      Cases.push_back(&BB);

  // Assign each case a unique, per-build-random 32-bit constant.
  DenseMap<BasicBlock *, ConstantInt *> CaseOf;
  std::unordered_set<uint32_t> Used;
  for (BasicBlock *BB : Cases) {
    uint32_t V;
    do {
      V = static_cast<uint32_t>(RNG());
    } while (V == 0 || Used.count(V));
    Used.insert(V);
    CaseOf[BB] = ConstantInt::get(I32, V);
  }

  // Entry: allocate the state variable (static alloca, at the top of the
  // entry block) and enter the dispatcher at FirstReal.
  Entry->getTerminator()->eraseFromParent();
  IRBuilder<> AB(Entry, Entry->getFirstInsertionPt());
  AllocaInst *State = AB.CreateAlloca(I32, nullptr, "lethe.state");
  IRBuilder<> EB(Entry);
  EB.CreateStore(CaseOf[FirstReal], State);

  BasicBlock *Dispatch = BasicBlock::Create(Ctx, "lethe.dispatch", &F);
  BasicBlock *Backedge = BasicBlock::Create(Ctx, "lethe.backedge", &F);
  BasicBlock *Default = BasicBlock::Create(Ctx, "lethe.default", &F);
  EB.CreateBr(Dispatch);

  IRBuilder<> DB(Dispatch);
  LoadInst *S = DB.CreateLoad(I32, State, "lethe.s");
  SwitchInst *Sw = DB.CreateSwitch(S, Default, Cases.size());
  for (BasicBlock *BB : Cases)
    Sw->addCase(CaseOf[BB], BB);
  BranchInst::Create(Dispatch, Backedge); // back edge
  BranchInst::Create(Backedge, Default);  // never taken: state is always valid

  // Rewire each original block's exit to update `state` and loop back. PHIs in
  // the successors still name the ORIGINAL predecessor as their incoming block;
  // fixStack() relies on that to put each PHI store at the end of the block
  // that actually took the edge.
  for (BasicBlock *BB : Cases) {
    Instruction *T = BB->getTerminator();
    if (auto *Br = dyn_cast<BranchInst>(T)) {
      IRBuilder<> B(T);
      Value *Next =
          Br->isUnconditional()
              ? static_cast<Value *>(CaseOf.lookup(Br->getSuccessor(0)))
              : B.CreateSelect(Br->getCondition(),
                               CaseOf.lookup(Br->getSuccessor(0)),
                               CaseOf.lookup(Br->getSuccessor(1)));
      B.CreateStore(Next, State);
      B.CreateBr(Backedge);
      T->eraseFromParent();
    } else if (auto *SI = dyn_cast<SwitchInst>(T)) {
      // Keep the switch (and its condition) but point every distinct
      // successor at a tiny setter block that records the next state.
      DenseMap<BasicBlock *, BasicBlock *> Setter;
      for (unsigned I = 0, E = SI->getNumSuccessors(); I != E; ++I) {
        BasicBlock *Succ = SI->getSuccessor(I);
        BasicBlock *&St = Setter[Succ];
        if (!St) {
          St = BasicBlock::Create(Ctx, "lethe.edge", &F);
          IRBuilder<> B(St);
          B.CreateStore(CaseOf.lookup(Succ), State);
          B.CreateBr(Backedge);
        }
        SI->setSuccessor(I, St);
      }
    }
    // ret / unreachable: leave as is -- it exits the function.
  }

  fixStack(F);
  return true;
}

void countIR(const Function &F, unsigned &Blocks, unsigned &Insts) {
  Blocks = 0;
  Insts = 0;
  for (const BasicBlock &BB : F) {
    ++Blocks;
    Insts += static_cast<unsigned>(BB.size());
  }
}

} // namespace

//===----------------------------------------------------------------------===//
// The pass itself. One function pass drives all four transforms in the order
// that composes correctly: tangle arithmetic first, then multiply/guard the
// CFG, then flatten LAST so it swallows every block the earlier steps produced.
//===----------------------------------------------------------------------===//

PreservedAnalyses lethe::LetheObfuscationPass::run(Function &F,
                                                   FunctionAnalysisManager &) {
  if (F.isDeclaration())
    return PreservedAnalyses::all();

  const LetheConfig &Cfg = LetheConfig::get();
  if (Cfg.Level == 0)
    return PreservedAnalyses::all();

  const char *SkipAll = nullptr;
  unsigned Ann = annotationsFor(F);
  if (F.hasFnAttribute(Attribute::OptimizeNone))
    SkipAll = "optnone";
  else if (F.hasFnAttribute(Attribute::Naked))
    SkipAll = "naked"; // no frame: allocas / extra code would break it
  else if (Ann & AnnSkip)
    SkipAll = "lethe_skip";
  if (SkipAll) {
    if (Cfg.Stats)
      errs() << "[lethe-obf] fn=" << F.getName() << " skipped=" << SkipAll
             << "\n";
    return PreservedAnalyses::all();
  }

  unsigned B0, I0;
  countIR(F, B0, I0);

  // Per-function PRNG: same global seed, but spread by the function name so
  // each function is obfuscated differently yet the whole build is
  // reproducible from LETHE_OBF_SEED alone.
  std::mt19937_64 RNG(Cfg.Seed ^ fnv1a64(F.getName()));

  GlobalVariable *G = (Cfg.Opaque || Cfg.BCF)
                          ? getOpaqueGlobal(*F.getParent(), RNG)
                          : nullptr;
  ScaffoldSet Scaffold;
  // musttail requires the call to be immediately followed by its ret; keep
  // every block of such a function intact (MBA/opaque never touch that pair).
  const bool MustTail = hasMustTailCall(F);

  unsigned NMBA = 0, NOpaque = 0, NBCF = 0;
  if (Cfg.MBA)
    NMBA = substituteMBA(F, RNG, Cfg.Level);
  if (Cfg.Opaque)
    NOpaque = insertOpaquePredicates(F, G, RNG, Cfg.Level, Scaffold);
  if (Cfg.BCF && !MustTail)
    NBCF = bogusControlFlow(F, G, RNG, Cfg.Level, Scaffold);

  bool Flattened = false;
  bool Modified = false;
  const char *FlatReason = "off";
  if (Cfg.Flatten) {
    if (Ann & AnnNoFlatten)
      FlatReason = "lethe_noflatten";
    else
      Flattened = flattenFunction(F, RNG, FlatReason, Modified);
  }

  bool Changed = Flattened || Modified || NMBA || NOpaque || NBCF;
  if (Cfg.Stats) {
    unsigned B1, I1;
    countIR(F, B1, I1);
    errs() << "[lethe-obf] fn=" << F.getName() << " blocks=" << B0 << "->"
           << B1 << " insts=" << I0 << "->" << I1 << " mba=" << NMBA
           << " opaque=" << NOpaque << " bcf=" << NBCF << " flatten="
           << (Flattened ? "yes" : "no") << (Flattened ? "" : ":")
           << (Flattened ? "" : FlatReason) << "\n";
  }

  // We rewrote the CFG and SSA form wholesale; invalidate everything.
  return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
}
