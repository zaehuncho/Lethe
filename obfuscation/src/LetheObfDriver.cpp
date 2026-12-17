//===- LetheObfDriver.cpp - standalone lethe-obf tool (IR -> IR) ----------===//
//
// Reads LLVM bitcode or textual IR, runs LetheObfuscationPass on every
// function definition, verifies the result, and writes bitcode (or text with
// -S). This is the supported Windows flow:
//
//   clang-cl /O2 /c foo.c /clang:-emit-llvm /Fo foo.bc       (optimize first)
//   lethe-obf foo.bc -o foo.obf.bc -lethe-obf-level=2 -lethe-seed=<build id>
//   clang-cl /O2 /c foo.obf.bc /Fo foo.obj -Xclang -disable-llvm-passes
//
// The last step must NOT re-run the IR optimizer (-disable-llvm-passes): the
// O2 pipeline would fold the MBA expressions back and jump-thread the
// flattened dispatcher. Codegen still runs at the -O level given.
//
// It links its own static copy of LLVM, so there is exactly one copy of LLVM's
// global state in the process -- the configuration LLVM actually supports.
// Every output is run through the IR verifier; a module that fails
// verification is never written.
//
//===----------------------------------------------------------------------===//

#include "LetheObfuscation.h"

#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassInstrumentation.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/ToolOutputFile.h"
#include "llvm/Support/raw_ostream.h"

#include <memory>
#include <string>
#include <system_error>

using namespace llvm;

static cl::opt<std::string> InputFilename(cl::Positional,
                                          cl::desc("<input .bc or .ll>"),
                                          cl::Required);
static cl::opt<std::string> OutputFilename("o", cl::desc("Output file"),
                                           cl::value_desc("file"),
                                           cl::Required);
static cl::opt<bool> EmitText("S",
                              cl::desc("Write textual IR instead of bitcode"));

int main(int argc, char **argv) {
  InitLLVM X(argc, argv);
  cl::ParseCommandLineOptions(
      argc, argv,
      "lethe-obf: Lethe compile-time obfuscator (LLVM IR -> LLVM IR)\n\n"
      "  Knobs: -lethe-seed=<s> -lethe-obf-level=<0..3> -lethe-flatten=<bool>\n"
      "         -lethe-opaque=<bool> -lethe-mba=<bool> -lethe-bcf=<bool>\n"
      "         -lethe-strenc=<bool> -lethe-stats   (or env LETHE_OBF_SEED /\n"
      "         LETHE_OBF_LEVEL / LETHE_OBF_FLATTEN / _OPAQUE / _MBA / _BCF /\n"
      "         _STRENC / _STATS)\n");

  LLVMContext Ctx;
  SMDiagnostic Err;
  std::unique_ptr<Module> M = parseIRFile(InputFilename, Err, Ctx);
  if (!M) {
    Err.print("lethe-obf", errs());
    return 1;
  }
  if (verifyModule(*M, &errs())) {
    errs() << "lethe-obf: error: input module '" << InputFilename
           << "' is malformed\n";
    return 1;
  }

  // The pass uses no analyses, so the minimal new-PM plumbing is enough.
  FunctionAnalysisManager FAM;
  ModuleAnalysisManager MAM;
  FAM.registerPass([] { return PassInstrumentationAnalysis(); });
  MAM.registerPass([] { return PassInstrumentationAnalysis(); });
  MAM.registerPass([&] { return FunctionAnalysisManagerModuleProxy(FAM); });
  FAM.registerPass([&] { return ModuleAnalysisManagerFunctionProxy(MAM); });

  ModulePassManager MPM;
  MPM.addPass(lethe::LetheStringEncryptionPass());
  MPM.addPass(createModuleToFunctionPassAdaptor(lethe::LetheObfuscationPass()));
  MPM.run(*M, MAM);

  if (verifyModule(*M, &errs())) {
    errs() << "lethe-obf: internal error: the obfuscated module failed IR "
              "verification; no output written. Please report this input.\n";
    return 2;
  }

  std::error_code EC;
  ToolOutputFile Out(OutputFilename, EC,
                     EmitText ? sys::fs::OF_Text : sys::fs::OF_None);
  if (EC) {
    errs() << "lethe-obf: error: cannot open '" << OutputFilename
           << "': " << EC.message() << "\n";
    return 1;
  }
  if (EmitText)
    M->print(Out.os(), nullptr);
  else
    WriteBitcodeToFile(*M, Out.os());
  Out.os().flush();
  if (Out.os().has_error()) {
    errs() << "lethe-obf: error: write to '" << OutputFilename << "' failed\n";
    Out.os().clear_error();
    return 1;
  }
  Out.keep();
  return 0;
}
