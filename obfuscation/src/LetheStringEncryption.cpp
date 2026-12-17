//===- LetheStringEncryption.cpp - build-time string constant encryption --===//
//
// Module pass: string constants stop being readable in the compiled file.
//
// For each eligible string constant @s (narrow "..." or wide L"..."):
//
//   * a new private, WRITABLE global @s.enc holds the bytes XORed with a
//     per-string keystream (splitmix64 of a per-string key from the build seed);
//   * a private per-string i32 state word @s.state starts at 0;
//   * every function that uses @s gets, at its entry, one call
//       sx.d(@s.enc, size, key, @s.state)     (private decrypt helper)
//     and every use of @s is redirected to @s.enc;
//   * @s itself is deleted once it has no users, so the plaintext does not
//     reach the object file.
//
// sx.d decrypts in place exactly once, even under races: the first
// caller moves the state 0 -> 1 with a compare-exchange, decrypts, and
// publishes 2 with a release store; later callers see 2 (acquire) and return;
// a caller that loses the race waits until 2. The call sits at function entry,
// which dominates every use in the function, so no use can observe ciphertext,
// and a pointer to @s.enc can only escape a function after decryption.
//
// Correctness rules (same house rules as LetheObfuscation.cpp): a string is
// only encrypted when EVERY use can be guarded. It is left untouched when:
//   * a use is not an instruction (a global initializer, llvm.used, an alias),
//     after constant expressions used by instructions have been expanded;
//   * a use is inside a naked function (no frame for the call), a function
//     marked annotate("lethe_skip"), or the helper itself;
//   * the global is externally visible (another object file may name it),
//     thread-local, in an explicit section, or not a NUL-terminated i8/i16
//     array of at least two characters.
// linkonce_odr string literals (what clang-cl emits for MSVC's merged string
// pool) are handled: this object's uses get a private encrypted copy, so
// string-literal identity across object files is not preserved (C and C++
// never guaranteed it).
//
// Strength, stated plainly: this keeps strings out of the FILE (static
// scanning, `strings`, signature matching). Each string is plaintext in memory
// from its first use on, and the key is an immediate operand at the call site.
//
//===----------------------------------------------------------------------===//

#include "LetheObfuscation.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/MapVector.h"
#include "llvm/ADT/SetVector.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/IntrinsicsX86.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/ReplaceConstant.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"

#include <cstdint>
#include <random>
#include <vector>

using namespace llvm;

namespace {

// Private linkage and neutral names: nothing here reaches the symbol table.
constexpr const char *kHelperName = "sx.d";
constexpr uint64_t kMaxBytes = 64 * 1024;

uint64_t fnv1a(StringRef S, uint64_t H = 1469598103934665603ULL) {
  for (unsigned char C : S) {
    H ^= C;
    H *= 1099511628211ULL;
  }
  return H;
}

// The keystream, mirrored exactly by the IR emitted in buildHelper():
//   z = key + i + 0x9E3779B97F4A7C15
//   z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
//   z = (z ^ (z >> 27)) * 0x94D049BB133111EB
//   z =  z ^ (z >> 31)
//   byte i ^= (uint8_t)(z >> 24)
uint8_t keyByte(uint64_t Key, uint64_t I) {
  uint64_t Z = Key + I + 0x9E3779B97F4A7C15ULL;
  Z = (Z ^ (Z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  Z = (Z ^ (Z >> 27)) * 0x94D049BB133111EBULL;
  Z ^= Z >> 31;
  return static_cast<uint8_t>(Z >> 24);
}

bool isLetheSkip(const Function &F) {
  const GlobalVariable *GA =
      F.getParent()->getNamedGlobal("llvm.global.annotations");
  if (!GA || !GA->hasInitializer())
    return false;
  const auto *CA = dyn_cast<ConstantArray>(GA->getInitializer());
  if (!CA)
    return false;
  for (const Use &U : CA->operands()) {
    const auto *CS = dyn_cast<ConstantStruct>(U.get());
    if (!CS || CS->getNumOperands() < 2 ||
        CS->getOperand(0)->stripPointerCasts() != &F)
      continue;
    const auto *Str =
        dyn_cast<GlobalVariable>(CS->getOperand(1)->stripPointerCasts());
    if (!Str || !Str->hasInitializer())
      continue;
    const auto *D = dyn_cast<ConstantDataSequential>(Str->getInitializer());
    if (D && D->isCString() && D->getAsCString() == "lethe_skip")
      return true;
  }
  return false;
}

// Globals the module names for its own bookkeeping (annotations, llvm.used).
// Strings they reference are metadata for the toolchain, not program data.
bool isToolchainGlobal(const GlobalVariable &G) {
  return G.getName().starts_with("llvm.");
}

bool isStringShape(const GlobalVariable &G) {
  if (!G.isConstant() || !G.hasInitializer() || G.isThreadLocal() ||
      G.hasSection() || G.isExternallyInitialized())
    return false;
  if (!(G.hasPrivateLinkage() || G.hasInternalLinkage() ||
        G.hasLinkOnceODRLinkage()))
    return false;
  const auto *D = dyn_cast<ConstantDataArray>(G.getInitializer());
  if (!D)
    return false;
  Type *E = D->getElementType();
  if (!(E->isIntegerTy(8) || E->isIntegerTy(16)))
    return false;
  uint64_t N = D->getNumElements();
  if (N < 3 || D->getElementAsInteger(N - 1) != 0)
    return false; // at least two characters plus the terminator
  return D->getRawDataValues().size() <= kMaxBytes;
}

// Every remaining user is an instruction in a function we may add a call to.
bool usesAreGuardable(GlobalVariable &G) {
  for (User *U : G.users()) {
    auto *I = dyn_cast<Instruction>(U);
    if (!I)
      return false;
    Function *F = I->getFunction();
    if (!F || F->hasFnAttribute(Attribute::Naked) ||
        F->getName() == kHelperName || isLetheSkip(*F))
      return false;
  }
  return !G.users().empty();
}

Function *buildHelper(Module &M) {
  LLVMContext &Ctx = M.getContext();
  Type *I8 = Type::getInt8Ty(Ctx), *I32 = Type::getInt32Ty(Ctx),
       *I64 = Type::getInt64Ty(Ctx);
  PointerType *Ptr = PointerType::getUnqual(Ctx);
  FunctionType *FT =
      FunctionType::get(Type::getVoidTy(Ctx), {Ptr, I64, I64, Ptr}, false);
  Function *F =
      Function::Create(FT, GlobalValue::PrivateLinkage, kHelperName, M);
  F->addFnAttr(Attribute::NoInline);
  F->addFnAttr(Attribute::NoUnwind);
  F->addFnAttr(Attribute::NoRecurse);
  Argument *P = F->getArg(0), *N = F->getArg(1), *Key = F->getArg(2),
           *State = F->getArg(3);

  BasicBlock *Entry = BasicBlock::Create(Ctx, "entry", F);
  BasicBlock *Try = BasicBlock::Create(Ctx, "try", F);
  BasicBlock *Wait = BasicBlock::Create(Ctx, "wait", F);
  BasicBlock *Spin = BasicBlock::Create(Ctx, "spin", F);
  BasicBlock *Head = BasicBlock::Create(Ctx, "dec.head", F);
  BasicBlock *Body = BasicBlock::Create(Ctx, "dec.body", F);
  BasicBlock *Done = BasicBlock::Create(Ctx, "dec.done", F);
  BasicBlock *Ret = BasicBlock::Create(Ctx, "ret", F);

  IRBuilder<> B(Entry);
  LoadInst *V = B.CreateAlignedLoad(I32, State, Align(4), "state");
  V->setAtomic(AtomicOrdering::Acquire);
  B.CreateCondBr(B.CreateICmpEQ(V, B.getInt32(2)), Ret, Try);

  B.SetInsertPoint(Try);
  AtomicCmpXchgInst *X = B.CreateAtomicCmpXchg(
      State, B.getInt32(0), B.getInt32(1), MaybeAlign(4),
      AtomicOrdering::AcquireRelease, AtomicOrdering::Acquire);
  B.CreateCondBr(B.CreateExtractValue(X, 1), Head, Wait);

  B.SetInsertPoint(Wait);
  LoadInst *W = B.CreateAlignedLoad(I32, State, Align(4), "seen");
  W->setAtomic(AtomicOrdering::Acquire);
  B.CreateCondBr(B.CreateICmpEQ(W, B.getInt32(2)), Ret, Spin);

  B.SetInsertPoint(Spin);
  Triple T(M.getTargetTriple());
  if (T.getArch() == Triple::x86_64 || T.getArch() == Triple::x86)
    B.CreateCall(Intrinsic::getDeclaration(&M, Intrinsic::x86_sse2_pause));
  B.CreateBr(Wait);

  B.SetInsertPoint(Head);
  PHINode *Idx = B.CreatePHI(I64, 2, "i");
  Idx->addIncoming(B.getInt64(0), Try);
  B.CreateCondBr(B.CreateICmpULT(Idx, N), Body, Done);

  B.SetInsertPoint(Body);
  Value *Z = B.CreateAdd(B.CreateAdd(Key, Idx),
                         B.getInt64(0x9E3779B97F4A7C15ULL));
  Z = B.CreateMul(B.CreateXor(Z, B.CreateLShr(Z, 30)),
                  B.getInt64(0xBF58476D1CE4E5B9ULL));
  Z = B.CreateMul(B.CreateXor(Z, B.CreateLShr(Z, 27)),
                  B.getInt64(0x94D049BB133111EBULL));
  Z = B.CreateXor(Z, B.CreateLShr(Z, 31));
  Value *KB = B.CreateTrunc(B.CreateLShr(Z, 24), I8);
  Value *Addr = B.CreateInBoundsGEP(I8, P, Idx);
  Value *C = B.CreateAlignedLoad(I8, Addr, Align(1));
  B.CreateAlignedStore(B.CreateXor(C, KB), Addr, Align(1));
  Value *Next = B.CreateAdd(Idx, B.getInt64(1));
  Idx->addIncoming(Next, Body);
  B.CreateBr(Head);

  B.SetInsertPoint(Done);
  StoreInst *S = B.CreateAlignedStore(B.getInt32(2), State, Align(4));
  S->setAtomic(AtomicOrdering::Release);
  B.CreateBr(Ret);

  B.SetInsertPoint(Ret);
  B.CreateRetVoid();
  return F;
}

struct Encrypted {
  GlobalVariable *Enc;
  GlobalVariable *State;
  uint64_t Size;
  uint64_t Key;
};

} // namespace

PreservedAnalyses
lethe::LetheStringEncryptionPass::run(Module &M, ModuleAnalysisManager &) {
  const LetheConfig &Cfg = LetheConfig::get();
  if (Cfg.Level == 0 || !Cfg.StrEnc)
    return PreservedAnalyses::all();
  if (M.getFunction(kHelperName))
    return PreservedAnalyses::all(); // already processed

  // Candidates first; expand constant expressions that instructions use so a
  // `getelementptr (@s, 0, k)` operand becomes an instruction we can guard.
  std::vector<GlobalVariable *> Candidates;
  for (GlobalVariable &G : M.globals())
    if (!isToolchainGlobal(G) && isStringShape(G))
      Candidates.push_back(&G);
  if (Candidates.empty())
    return PreservedAnalyses::all();
  SmallVector<Constant *, 16> AsConstants(Candidates.begin(), Candidates.end());
  convertUsersOfConstantsToInstructions(AsConstants);

  std::mt19937_64 RNG(Cfg.Seed ^ fnv1a(M.getSourceFileName()) ^
                      0x5354524E45434E31ULL); // "STRNENC1"
  const DataLayout &DL = M.getDataLayout();
  Function *Helper = nullptr;
  MapVector<GlobalVariable *, Encrypted> Done;
  unsigned Skipped = 0;
  uint64_t Bytes = 0;

  for (GlobalVariable *G : Candidates) {
    if (!usesAreGuardable(*G)) {
      ++Skipped;
      continue;
    }
    if (!Helper)
      Helper = buildHelper(M);
    auto *D = cast<ConstantDataArray>(G->getInitializer());
    StringRef Raw = D->getRawDataValues();
    uint64_t Key = RNG();
    std::vector<uint8_t> Cipher(Raw.size());
    for (uint64_t I = 0; I < Raw.size(); ++I)
      Cipher[I] = static_cast<uint8_t>(Raw[I]) ^ keyByte(Key, I);

    // Same element type and count, so every GEP on the old global stays valid.
    Constant *Init;
    if (D->getElementType()->isIntegerTy(8)) {
      Init = ConstantDataArray::get(M.getContext(), ArrayRef<uint8_t>(Cipher));
    } else {
      std::vector<uint16_t> Wide(Cipher.size() / 2);
      for (size_t I = 0; I < Wide.size(); ++I)
        Wide[I] = static_cast<uint16_t>(Cipher[2 * I] |
                                        (Cipher[2 * I + 1] << 8));
      if (!DL.isLittleEndian())
        for (auto &W : Wide)
          W = static_cast<uint16_t>((W >> 8) | (W << 8));
      Init = ConstantDataArray::get(M.getContext(), ArrayRef<uint16_t>(Wide));
    }
    auto *Enc = new GlobalVariable(M, G->getValueType(), /*isConstant=*/false,
                                   GlobalValue::PrivateLinkage, Init,
                                   "sx.b");
    Enc->setAlignment(G->getAlign());
    auto *State = new GlobalVariable(
        M, Type::getInt32Ty(M.getContext()), /*isConstant=*/false,
        GlobalValue::PrivateLinkage,
        ConstantInt::get(Type::getInt32Ty(M.getContext()), 0), "sx.s");
    State->setAlignment(Align(4));
    Done[G] = {Enc, State, Raw.size(), Key};
    Bytes += Raw.size();
  }
  if (Done.empty()) {
    if (Cfg.Stats)
      errs() << "[lethe-obf] strenc strings=0 bytes=0 skipped=" << Skipped
             << "\n";
    return PreservedAnalyses::all();
  }

  // One guard call per (function, string), at the function's entry.
  MapVector<Function *, SetVector<GlobalVariable *>> PerFunction;
  for (auto &KV : Done)
    for (User *U : KV.first->users())
      PerFunction[cast<Instruction>(U)->getFunction()].insert(KV.first);

  Type *I64 = Type::getInt64Ty(M.getContext());
  for (auto &KV : PerFunction) {
    Function *F = KV.first;
    BasicBlock &Entry = F->getEntryBlock();
    BasicBlock::iterator IP = Entry.getFirstInsertionPt();
    while (IP != Entry.end() && isa<AllocaInst>(*IP))
      ++IP; // after the static allocas, so they stay in the entry prefix
    IRBuilder<> B(&Entry, IP);
    for (GlobalVariable *G : KV.second) {
      const Encrypted &E = Done[G];
      CallInst *Call = B.CreateCall(
          Helper, {E.Enc, ConstantInt::get(I64, E.Size),
                   ConstantInt::get(I64, E.Key), E.State});
      Call->setDoesNotThrow();
    }
  }

  for (auto &KV : Done) {
    GlobalVariable *G = KV.first;
    G->replaceAllUsesWith(KV.second.Enc);
    Comdat *C = G->getComdat();
    G->eraseFromParent();
    if (C) {
      bool Used = false;
      for (GlobalObject &GO : M.global_objects())
        if (GO.getComdat() == C) {
          Used = true;
          break;
        }
      if (!Used) {
        std::string Name = C->getName().str(); // the key the entry owns
        M.getComdatSymbolTable().erase(Name);
      }
    }
  }

  if (Cfg.Stats)
    errs() << "[lethe-obf] strenc strings=" << Done.size() << " bytes=" << Bytes
           << " skipped=" << Skipped << "\n";
  return PreservedAnalyses::none();
}
