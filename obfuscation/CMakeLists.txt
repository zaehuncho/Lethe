# ===========================================================================
# Lethe LLVM obfuscation -- build configuration.
#
# Targets (all share ONE copy of the pass code, src/LetheObfuscation.cpp):
#
#   LetheObfuscationCore  static library with the transforms.
#   lethe-obf             standalone IR -> IR driver. Statically linked against
#                         LLVM; the supported flow on Windows.
#   LetheObfuscation      pass plugin (.dll/.so/.dylib) for hosts that export
#                         LLVM's symbols to plugins. OFF by default on Windows,
#                         where the prebuilt clang.exe/opt.exe export nothing
#                         (LLVM_ENABLE_PLUGINS=OFF in the release package) --
#                         see BUILD.md "Why not -fpass-plugin on Windows".
#
# Built and validated against the LLVM 18.1.8 release package
# (clang+llvm-18.1.8-x86_64-pc-windows-msvc), compiled with that package's own
# clang-cl. Use build_windows.ps1 for the exact Windows invocation.
# ===========================================================================

cmake_minimum_required(VERSION 3.20)
project(LetheObfuscation LANGUAGES CXX)

find_package(LLVM REQUIRED CONFIG)

message(STATUS "Lethe: found LLVM ${LLVM_PACKAGE_VERSION}")
message(STATUS "Lethe: using LLVMConfig.cmake from ${LLVM_DIR}")
message(STATUS "Lethe: LLVM tools dir ${LLVM_TOOLS_BINARY_DIR}")

if (LLVM_PACKAGE_VERSION VERSION_LESS "18.0"
    OR LLVM_PACKAGE_VERSION VERSION_GREATER_EQUAL "19.0")
  message(WARNING
    "Lethe is built and validated against LLVM 18. You have "
    "${LLVM_PACKAGE_VERSION}. It may still build, but check the 'API NOTE' "
    "comments in src/ and re-run obfuscation/tests/test_oracle.py.")
endif()

# The 18.1.8 Windows package's LLVMExports.cmake hard-codes the release
# builder's DIA SDK path (".../2019/Professional/DIA SDK/lib/amd64/diaguids.lib")
# on LLVMDebugInfoPDB, which TransformUtils -> Analysis -> ProfileData ->
# Symbolize pulls in transitively. Point it at this machine's DIA SDK (ships
# with Visual Studio), or drop it: none of the objects we link reference DIA.
if (WIN32 AND TARGET LLVMDebugInfoPDB)
  get_target_property(_lethe_pdb_libs LLVMDebugInfoPDB INTERFACE_LINK_LIBRARIES)
  set(_lethe_dia "")
  foreach(_vs "$ENV{VSINSTALLDIR}"
              "C:/Program Files/Microsoft Visual Studio/2022/Community"
              "C:/Program Files/Microsoft Visual Studio/2022/Professional"
              "C:/Program Files/Microsoft Visual Studio/2022/Enterprise"
              "C:/Program Files/Microsoft Visual Studio/2022/BuildTools")
    if (_vs AND EXISTS "${_vs}/DIA SDK/lib/amd64/diaguids.lib")
      file(TO_CMAKE_PATH "${_vs}/DIA SDK/lib/amd64/diaguids.lib" _lethe_dia)
      break()
    endif()
  endforeach()
  set(_lethe_fixed "")
  foreach(_l IN LISTS _lethe_pdb_libs)
    if (_l MATCHES "diaguids\\.lib$" AND NOT EXISTS "${_l}")
      if (_lethe_dia)
        list(APPEND _lethe_fixed "${_lethe_dia}")
      endif()
    else()
      list(APPEND _lethe_fixed "${_l}")
    endif()
  endforeach()
  set_target_properties(LLVMDebugInfoPDB PROPERTIES
    INTERFACE_LINK_LIBRARIES "${_lethe_fixed}")
  message(STATUS "Lethe: DIA SDK for LLVMDebugInfoPDB: ${_lethe_dia}")
endif()

if (WIN32)
  set(_lethe_plugin_default OFF)
else()
  set(_lethe_plugin_default ON)
endif()
option(LETHE_BUILD_PLUGIN
  "Build the LetheObfuscation pass plugin (needs a plugin-capable host)"
  ${_lethe_plugin_default})

set(CMAKE_CXX_STANDARD 17)          # LLVM 18 headers require C++17
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Match the CRT the LLVM libraries were built with. The 18.1.8 Windows release
# objects carry /FAILIFMISMATCH:RuntimeLibrary=MD_DynamicRelease, i.e. /MD.
if (MSVC AND NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
endif()

separate_arguments(LLVM_DEFINITIONS_LIST NATIVE_COMMAND "${LLVM_DEFINITIONS}")

# --- shared transform code ----------------------------------------------------
add_library(LetheObfuscationCore STATIC src/LetheObfuscation.cpp
            src/LetheStringEncryption.cpp)
target_include_directories(LetheObfuscationCore
  PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}/src
  SYSTEM PUBLIC ${LLVM_INCLUDE_DIRS})
target_compile_definitions(LetheObfuscationCore PUBLIC ${LLVM_DEFINITIONS_LIST})
set_target_properties(LetheObfuscationCore PROPERTIES
  POSITION_INDEPENDENT_CODE ON)

# LLVM is built without RTTI/EH; the code that shares its classes must match.
if (MSVC)
  target_compile_options(LetheObfuscationCore PUBLIC /GR- /EHs-c- /W3
    /wd4141 /wd4146 /wd4244 /wd4267 /wd4291 /wd4624)
  target_compile_definitions(LetheObfuscationCore PUBLIC
    _HAS_EXCEPTIONS=0 _CRT_SECURE_NO_WARNINGS)
  # VS 2022 17.14's STL (MSVC 14.44) static_asserts Clang >= 19 (STL1000).
  # clang-cl 18 compiles it fine with the STL's documented opt-out.
  if (CMAKE_CXX_COMPILER_ID STREQUAL "Clang"
      AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS "19.0")
    target_compile_definitions(LetheObfuscationCore PUBLIC
      _ALLOW_COMPILER_AND_STL_VERSION_MISMATCH)
  endif()
else()
  if (NOT LLVM_ENABLE_RTTI)
    target_compile_options(LetheObfuscationCore PUBLIC -fno-rtti)
  endif()
  target_compile_options(LetheObfuscationCore PUBLIC -fno-exceptions)
endif()

# The core does NOT link LLVM itself: each front end decides whether LLVM comes
# from static archives (driver, Windows plugin) or from the host process
# (plugin on a plugin-capable Unix host).
# Core + Support + TransformUtils (DemoteRegToStack, removeUnreachableBlocks).
# A distro LLVM that only ships the shared libLLVM (LLVM_LINK_LLVM_DYLIB) has
# no per-component archives: link that instead (Unix only; not run here).
if (LLVM_LINK_LLVM_DYLIB)
  set(LETHE_CORE_LIBS LLVM)
  set(LETHE_DRIVER_LIBS "")
else()
  llvm_map_components_to_libnames(LETHE_CORE_LIBS core support transformutils)
  llvm_map_components_to_libnames(LETHE_DRIVER_LIBS
    irreader bitreader bitwriter asmparser)
endif()

# --- standalone driver ----------------------------------------------------------
add_executable(lethe-obf src/LetheObfDriver.cpp)
target_link_libraries(lethe-obf PRIVATE
  LetheObfuscationCore ${LETHE_DRIVER_LIBS} ${LETHE_CORE_LIBS})

# Record which LLVM this was built against so the oracle and lethe.py can use
# the matching clang-cl for the before/after steps without guessing.
file(TO_CMAKE_PATH "${LLVM_TOOLS_BINARY_DIR}" _lethe_llvm_bin)
file(WRITE "${CMAKE_BINARY_DIR}/lethe-obf-toolchain.json"
  "{\n"
  "  \"llvm_version\": \"${LLVM_PACKAGE_VERSION}\",\n"
  "  \"llvm_bin\": \"${_lethe_llvm_bin}\",\n"
  "  \"llvm_dir\": \"${LLVM_DIR}\"\n"
  "}\n")

# --- optional pass plugin -------------------------------------------------------
if (LETHE_BUILD_PLUGIN)
  # MODULE => a loadable plugin (not linked into anything at build time).
  add_library(LetheObfuscation MODULE src/LethePlugin.cpp)
  if (WIN32)
    # The DLL cannot import LLVM from a host that exports nothing, so it links
    # its own static copy (see BUILD.md for why that is not a supported
    # configuration). Export the loader entry point by name.
    target_link_libraries(LetheObfuscation PRIVATE
      LetheObfuscationCore ${LETHE_CORE_LIBS})
    target_link_options(LetheObfuscation PRIVATE "/EXPORT:llvmGetPassPluginInfo")
  else()
    # Resolve LLVM symbols from the loading clang/opt at load time (the
    # host must be built with plugin support / a shared libLLVM).
    target_link_libraries(LetheObfuscation PRIVATE LetheObfuscationCore)
    if (APPLE)
      target_link_options(LetheObfuscation PRIVATE -undefined dynamic_lookup)
    endif()
  endif()
  set_target_properties(LetheObfuscation PROPERTIES
    PREFIX ""
    OUTPUT_NAME "LetheObfuscation")
endif()
