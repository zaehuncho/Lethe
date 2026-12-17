//===- LetheObfuscation.h - Lethe compile-time obfuscator (shared core) ---===//
//
// The transform code lives in LetheObfuscation.cpp and is compiled into one
// static library that two front ends share:
//
//   * lethe-obf(.exe)        -- standalone IR -> IR driver (LetheObfDriver.cpp).
//                               This is the flow that works on Windows with the
//                               prebuilt LLVM release (see obfuscation/BUILD.md).
//   * LetheObfuscation.dll/.so -- new-PassManager pass plugin (LethePlugin.cpp),
//                               for hosts whose clang/opt export LLVM's symbols
//                               to plugins (typically a shared-libLLVM Linux or
//                               macOS build).
//
// Both run exactly the same LetheObfuscationPass with the same seed/level
// knobs, so a given (input IR, seed, level, toggles) produces the same output
// whichever front end runs it.
//
//===----------------------------------------------------------------------===//

#ifndef LETHE_OBFUSCATION_H
#define LETHE_OBFUSCATION_H

#include "llvm/IR/PassManager.h"

#include <cstdint>

namespace lethe {

// Resolved configuration. Precedence for every knob:
//   explicit -lethe-* option  >  LETHE_OBF_* environment variable  >  default.
struct LetheConfig {
  uint64_t Seed = 0;
  bool SeedIsFallback = false; // no seed was supplied; fixed fallback in use
  unsigned Level = 1;          // 0 = off, 1..3 = intensity
  bool Flatten = true;
  bool Opaque = true;
  bool MBA = true;
  bool BCF = true;
  bool StrEnc = false; // string-constant encryption (module pass)
  bool Stats = false; // one report line per function on stderr

  // Resolved once per process (after command-line parsing) and cached.
  static const LetheConfig &get();
};

// Fold a seed string to 64 bits: decimal, 0x-hex, or FNV-1a of any other text.
uint64_t parseLetheSeed(llvm::StringRef S);

struct LetheObfuscationPass : llvm::PassInfoMixin<LetheObfuscationPass> {
  llvm::PreservedAnalyses run(llvm::Function &F,
                              llvm::FunctionAnalysisManager &AM);
  // Run even when the pipeline would skip optional passes; per-function
  // opt-out (optnone, naked, lethe_skip) is handled inside run().
  static bool isRequired() { return true; }
};

// Module pass, LetheStringEncryption.cpp: encrypts eligible string constants
// and decrypts each one in place on first use. Runs BEFORE the function pass so
// the guard calls and the decrypt helper are themselves obfuscated.
struct LetheStringEncryptionPass
    : llvm::PassInfoMixin<LetheStringEncryptionPass> {
  llvm::PreservedAnalyses run(llvm::Module &M,
                              llvm::ModuleAnalysisManager &AM);
  static bool isRequired() { return true; }
};

} // namespace lethe

#endif // LETHE_OBFUSCATION_H
