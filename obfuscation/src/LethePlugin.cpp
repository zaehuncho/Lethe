//===- LethePlugin.cpp - new-PassManager plugin front end for Lethe -------===//
//
// Registers LetheObfuscationPass with a host clang/opt that loads plugins:
//
//   opt   -load-pass-plugin=LetheObfuscation.so -passes='function(lethe-obf)'
//   clang -O2 -fpass-plugin=LetheObfuscation.so ...      (OptimizerLast EP)
//
// WINDOWS: the prebuilt LLVM 18 release's clang.exe / opt.exe are statically
// linked and do not export LLVM's symbols, so this DLL has to carry its own
// copy of LLVM. Two copies of LLVM's global state (analysis keys, cl::opt
// registry) inside one process is not a supported configuration; see
// obfuscation/BUILD.md for what was observed and use the lethe-obf driver
// (LetheObfDriver.cpp) there instead. The plugin is kept for hosts built with
// plugin support (shared libLLVM / LLVM_EXPORT_SYMBOLS_FOR_PLUGINS).
//
//===----------------------------------------------------------------------===//

#include "LetheObfuscation.h"

#include "llvm/Config/llvm-config.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/OptimizationLevel.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"

using namespace llvm;

static PassPluginLibraryInfo getLethePluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "LetheObfuscation", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            // 1) Invoke explicitly by name:
            //    opt -load-pass-plugin=... -passes='function(lethe-obf)'
            PB.registerPipelineParsingCallback(
                [](StringRef Name, FunctionPassManager &FPM,
                   ArrayRef<PassBuilder::PipelineElement>) -> bool {
                  if (Name == "lethe-obf") {
                    FPM.addPass(lethe::LetheObfuscationPass());
                    return true;
                  }
                  return false;
                });
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) -> bool {
                  if (Name == "lethe-strenc") {
                    MPM.addPass(lethe::LetheStringEncryptionPass());
                    return true;
                  }
                  return false;
                });

            // 2) Run automatically at the very end of the optimization
            //    pipeline (clang -fpass-plugin). Late is the right place: the
            //    optimizer has already run, so nothing at IR level gets a
            //    chance to fold the predicates / MBA back out.
            //
            // API NOTE: in LLVM 17/18/19 the OptimizerLast callback is
            //   void(ModulePassManager&, OptimizationLevel).
            // In LLVM >= 20 it gained a 3rd arg (ThinOrFullLTOPhase).
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel Level) {
                  if (Level.getSpeedupLevel() == 0)
                    return; // don't silently transform unoptimized debug builds
                  MPM.addPass(lethe::LetheStringEncryptionPass());
                  MPM.addPass(createModuleToFunctionPassAdaptor(
                      lethe::LetheObfuscationPass()));
                });
          }};
}

// The entry point LLVM's plugin loader resolves with GetProcAddress/dlsym.
// On Windows it is exported by the linker (/EXPORT in CMakeLists.txt) rather
// than __declspec(dllexport), because PassPlugin.h already declares it without
// the attribute and MSVC/clang-cl reject adding dllexport on a redeclaration.
extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
  return getLethePluginInfo();
}
