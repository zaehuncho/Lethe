cmake_minimum_required(VERSION 3.20)
project(lethe_stub C ASM_MASM)

include(CTest)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_library(lethe_stub_x64 SHARED
    src/stub_main.c
    src/markers.c
    src/pe_loader.c
    src/load_config_binding.c
    src/crypto.c
    src/bytecode_pages.c
    src/bytecode_blocks.c
    src/metadata_aad.c
    src/key_scatter.c
    src/tls_anchor.c
    src/stubrt.c
    src/antidebug.c
    src/antidump.c
    src/memguard.c
    src/tamperguard.c
    src/failclosed.c
    src/daedalus_vm.c
    src/daedalus_trampoline.asm
    src/daedalus_x64_thunk.asm
    src/daedalus_x64_callout.asm
    src/daedalus_store128.asm
    src/daedalus_fp64.asm
    src/entry_thunks.asm
    src/cet_wrappers.asm
    src/miniz.c
    src/chkstk.asm
    src/launch_release.c
    src/broker_frames.c
    # Launch-bound shard: the same KR2 code the bootstrap tests against the
    # Python reference vectors (CRT-free: windows.h + CNG bound at run time
    # from System32, bootstrap/system_bcrypt.h).
    ../bootstrap/key_release_protocol.c
    ../bootstrap/key_release_crypto.c
)

# The stub's import table becomes the packed EXE's import table, so it may name
# only KnownDLLs: kernel32 and bcryptprimitives (ProcessPrng). bcrypt.dll is
# NOT a KnownDLL; a static import of it would load a bcrypt.dll planted next to
# the packed EXE before the stub runs (red-team RR-3), so CNG is bound at run
# time from System32 instead. The SDK has no bcryptprimitives import library;
# build one from the checked-in .def.
set(_lethe_prng_def "${CMAKE_CURRENT_SOURCE_DIR}/src/bcryptprimitives.def")
set(_lethe_prng_lib "${CMAKE_CURRENT_BINARY_DIR}/lethe_bcryptprimitives.lib")
add_custom_command(
    OUTPUT "${_lethe_prng_lib}"
    COMMAND "${CMAKE_AR}" /nologo "/def:${_lethe_prng_def}" /machine:x64
            "/out:${_lethe_prng_lib}"
    DEPENDS "${_lethe_prng_def}"
    VERBATIM)
add_custom_target(lethe_bcryptprimitives_implib DEPENDS "${_lethe_prng_lib}")
add_dependencies(lethe_stub_x64 lethe_bcryptprimitives_implib)

target_include_directories(lethe_stub_x64 PRIVATE src ../bootstrap)
target_link_libraries(lethe_stub_x64 PRIVATE kernel32 "${_lethe_prng_lib}")
target_compile_definitions(lethe_stub_x64 PRIVATE DVM_PAGED_RUNTIME DVM_BLOCK_RUNTIME LETHE_KR2_MARKERS
    LETHE_CSPRNG_STATIC_PROCESS_PRNG
    # The VM's lifted-function entry checks the tamper monitor's heartbeat
    # (tamperguard_vm_gate). Stub-only: the unit harnesses that link
    # daedalus_vm.c alone have no monitor.
    LETHE_TAMPER_VM_GATE)

# Vendored libdeflate decompressor sources (used by the stub below and a test).
set(_lethe_libdeflate_sources
    src/libdeflate/lib/deflate_decompress.c
    src/libdeflate/lib/zlib_decompress.c
    src/libdeflate/lib/adler32.c
    src/libdeflate/lib/x86/cpu_features.c)

if(BUILD_TESTING)
    add_executable(LetheMetadataAADTest
        tests/metadata_aad_test.c
        src/metadata_aad.c
        src/markers.c
    )
    target_include_directories(LetheMetadataAADTest PRIVATE src)
    if(MSVC)
        target_compile_options(LetheMetadataAADTest PRIVATE /W4 /WX /O2)
    endif()
    add_test(NAME LetheMetadataAADVector COMMAND LetheMetadataAADTest)

    # The other native harnesses in tests/ (also built by pytest) run under
    # CTest too, so `ctest` -- and with it tools/promote_stub.py -- exercises
    # them against exactly this tree's sources. Each passes only when it prints
    # its success line. Vector-driven harnesses read inputs written by a Python
    # setup fixture from the same generators the pytest tests use.
    set(_lethe_test_defs WIN32_LEAN_AND_MEAN NOMINMAX)

    add_executable(LetheAntidumpFaultTest tests/antidump_fault_test.c src/antidump.c)
    target_include_directories(LetheAntidumpFaultTest PRIVATE src)
    target_compile_definitions(LetheAntidumpFaultTest PRIVATE
        ${_lethe_test_defs} LETHE_ANTIDUMP_TEST_HOOKS)
    add_test(NAME LetheAntidumpFault COMMAND LetheAntidumpFaultTest)
    set_tests_properties(LetheAntidumpFault PROPERTIES TIMEOUT 120
        PASS_REGULAR_EXPRESSION "anti-dump fault injection: PASS")

    add_executable(LetheKeyScatterStressTest
        tests/key_scatter_stress_test.c src/key_scatter.c)
    target_include_directories(LetheKeyScatterStressTest PRIVATE src)
    target_compile_definitions(LetheKeyScatterStressTest PRIVATE ${_lethe_test_defs})
    target_link_libraries(LetheKeyScatterStressTest PRIVATE bcrypt)
    add_test(NAME LetheKeyScatterStress COMMAND LetheKeyScatterStressTest)
    set_tests_properties(LetheKeyScatterStress PROPERTIES TIMEOUT 120
        PASS_REGULAR_EXPRESSION "key scatter concurrency: PASS")

    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        set(_lethe_vectors "${CMAKE_CURRENT_BINARY_DIR}/ctest-vectors")
        set(_lethe_vector_seed_args "")
        if(DVM_SHUFFLE_SEED)
            list(APPEND _lethe_vector_seed_args
                --layout-seed "${DVM_SHUFFLE_SEED}")
        endif()
        add_test(NAME LetheNativeVectors
            COMMAND ${Python3_EXECUTABLE}
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/gen_ctest_vectors.py"
                    --out "${_lethe_vectors}" ${_lethe_vector_seed_args})
        set_tests_properties(LetheNativeVectors PROPERTIES
            FIXTURES_SETUP LetheVectors TIMEOUT 300)
        set(_lethe_key "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

        add_executable(LetheBytecodePagesTest tests/bytecode_pages_test.c
            src/bytecode_pages.c src/crypto.c src/daedalus_vm.c src/markers.c)
        target_include_directories(LetheBytecodePagesTest PRIVATE src)
        target_compile_definitions(LetheBytecodePagesTest PRIVATE ${_lethe_test_defs})
        target_link_libraries(LetheBytecodePagesTest PRIVATE bcrypt)
        add_test(NAME LetheBytecodePages COMMAND LetheBytecodePagesTest
            "${_lethe_vectors}/program.dvpg" "${_lethe_vectors}/program.bin" ${_lethe_key})
        set_tests_properties(LetheBytecodePages PROPERTIES TIMEOUT 120
            FIXTURES_REQUIRED LetheVectors
            PASS_REGULAR_EXPRESSION "authenticated bytecode page vectors: PASS")

        add_executable(LetheBytecodeBlocksTest tests/bytecode_blocks_test.c
            src/bytecode_blocks.c src/crypto.c src/daedalus_vm.c src/markers.c)
        target_include_directories(LetheBytecodeBlocksTest PRIVATE src)
        target_compile_definitions(LetheBytecodeBlocksTest PRIVATE ${_lethe_test_defs})
        target_link_libraries(LetheBytecodeBlocksTest PRIVATE bcrypt)
        add_test(NAME LetheBytecodeBlocks COMMAND LetheBytecodeBlocksTest)
        set_tests_properties(LetheBytecodeBlocks PROPERTIES TIMEOUT 120
            PASS_REGULAR_EXPRESSION "authenticated bytecode block vectors: PASS")

        add_executable(LethePagedVmTest tests/daedalus_paged_vm_test.c
            src/bytecode_pages.c src/crypto.c src/daedalus_vm.c src/key_scatter.c
            src/markers.c)
        target_include_directories(LethePagedVmTest PRIVATE src)
        target_compile_definitions(LethePagedVmTest PRIVATE
            ${_lethe_test_defs} DVM_PAGED_RUNTIME)
        target_link_libraries(LethePagedVmTest PRIVATE bcrypt)
        add_test(NAME LethePagedVm COMMAND LethePagedVmTest
            "${_lethe_vectors}/paged-vm.dvpg" ${_lethe_key}
            fedcba98765432100123456789abcdef 8877665544332211)
        set_tests_properties(LethePagedVm PROPERTIES TIMEOUT 120
            FIXTURES_REQUIRED LetheVectors
            PASS_REGULAR_EXPRESSION "paged VM cross-page execution and tamper vectors: PASS")

        # Canonical-map dispatch spine for the native VM harnesses: the same
        # generator the production stub uses (--canonical emits an identity
        # unmap and faults decoy canonical IDs, matching a non-DVM_SHUFFLED
        # interpreter), so a daedalus_vm.c compiled with DVM_SPINE dispatches
        # flat programs and block envelopes through the threaded fragments
        # on the canonical test vectors.
        set(_dvm_fraggen
            "${CMAKE_CURRENT_SOURCE_DIR}/../daedalus/generate_fragments.py")
        set(_dvm_test_fragments
            "${CMAKE_CURRENT_BINARY_DIR}/daedalus_fragments_test.asm")
        set(_dvm_test_opmasks
            "${CMAKE_CURRENT_BINARY_DIR}/daedalus_opmasks.h")
        set(_dvm_test_layout_dir
            "${CMAKE_CURRENT_BINARY_DIR}/canonical_vm_layout")
        set(_dvm_test_layout
            "${_dvm_test_layout_dir}/daedalus_vm_layout.h")
        set(_dvm_layout_seed_args "")
        if(DVM_SHUFFLE_SEED)
            list(APPEND _dvm_layout_seed_args
                --layout-seed "${DVM_SHUFFLE_SEED}")
        endif()
        # The canonical spine also carries deterministic nonzero operand wire
        # masks (docs/VM_REDESIGN.md Decision 4): derived from the same master
        # seed the fragment layout uses, emitted as daedalus_opmasks.h, which
        # daedalus_vm.c picks up under DVM_SPINE && !DVM_SHUFFLED.
        add_custom_command(
            OUTPUT "${_dvm_test_fragments}" "${_dvm_test_opmasks}"
                   "${_dvm_test_layout}"
            COMMAND ${Python3_EXECUTABLE} "${_dvm_fraggen}"
                    --canonical ${_dvm_layout_seed_args}
                    --output "${_dvm_test_fragments}"
                    --opmasks-header "${_dvm_test_opmasks}"
                    --layout-header "${_dvm_test_layout}"
            COMMENT "Generating canonical-map dispatch spine and VM layout for VM tests"
            DEPENDS "${_dvm_fraggen}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/../daedalus/metamorph_seed.py"
                    "${CMAKE_CURRENT_SOURCE_DIR}/../daedalus/shuffle_opcodes.py"
                    "${CMAKE_CURRENT_SOURCE_DIR}/../daedalus/daedalus_asm.py"
                    "${CMAKE_CURRENT_SOURCE_DIR}/../daedalus/operand_masks.py"
                    "${CMAKE_CURRENT_SOURCE_DIR}/../daedalus/value_masks.py"
                    "${CMAKE_CURRENT_SOURCE_DIR}/../daedalus/vm_layout.py"
            VERBATIM
        )

        add_executable(LetheBlockVmTest tests/daedalus_block_vm_test.c
            src/bytecode_blocks.c src/crypto.c src/key_scatter.c
            src/markers.c "${_dvm_test_fragments}")
        target_include_directories(LetheBlockVmTest PRIVATE src
            "${_dvm_test_layout_dir}" "${CMAKE_CURRENT_BINARY_DIR}")
        target_compile_definitions(LetheBlockVmTest PRIVATE
            ${_lethe_test_defs} DVM_BLOCK_RUNTIME DVM_SPINE
            DVM_GENERATED_VM_LAYOUT)
        target_link_libraries(LetheBlockVmTest PRIVATE bcrypt)
        add_test(NAME LetheBlockVm COMMAND LetheBlockVmTest
            "${_lethe_vectors}/block-vm.dvsb" ${_lethe_key}
            fedcba98765432100123456789abcdef 8877665544332211)
        set_tests_properties(LetheBlockVm PROPERTIES TIMEOUT 120
            FIXTURES_REQUIRED LetheVectors
            PASS_REGULAR_EXPRESSION "block VM cross-block execution and tamper vectors: PASS")

        # Decision 5 behavioral proof: the same VM, but linked against the
        # REAL antidebug.c measurement instead of the zero-returning unit-test
        # fallback. The parent proves the clean control in-process and then
        # spawns a child that dirties its own PEB.BeingDebugged byte before
        # touching the VM: the genuine measurement is nonzero, every block
        # key is wrong, and the execution must fault closed. (tamperguard.c
        # comes along because the environment word reads its heartbeat and
        # suspicion channels.)
        add_executable(LetheEnvKeyTest tests/daedalus_env_key_test.c
            src/antidebug.c src/tamperguard.c src/failclosed.c
            src/bytecode_blocks.c src/crypto.c src/key_scatter.c
            src/markers.c "${_dvm_test_fragments}")
        target_include_directories(LetheEnvKeyTest PRIVATE src
            "${_dvm_test_layout_dir}" "${CMAKE_CURRENT_BINARY_DIR}")
        target_compile_definitions(LetheEnvKeyTest PRIVATE
            ${_lethe_test_defs} DVM_BLOCK_RUNTIME DVM_SPINE
            DVM_GENERATED_VM_LAYOUT)
        target_link_libraries(LetheEnvKeyTest PRIVATE bcrypt)
        add_test(NAME LetheEnvKey COMMAND LetheEnvKeyTest
            "${_lethe_vectors}/block-vm.dvsb" ${_lethe_key}
            fedcba98765432100123456789abcdef 8877665544332211)
        set_tests_properties(LetheEnvKey PROPERTIES TIMEOUT 120
            FIXTURES_REQUIRED LetheVectors
            PASS_REGULAR_EXPRESSION "environment key folding behavioral: PASS")

        foreach(_engine auto portable)
            add_executable(LetheCryptoKat_${_engine} tests/crypto_kat_test.c
                src/crypto.c src/markers.c src/daedalus_vm.c src/bytecode_pages.c)
            target_include_directories(LetheCryptoKat_${_engine} PRIVATE src)
            target_compile_definitions(LetheCryptoKat_${_engine} PRIVATE
                ${_lethe_test_defs} LETHE_CRYPTO_TEST_HOOKS)
            target_link_libraries(LetheCryptoKat_${_engine} PRIVATE bcrypt)
            add_test(NAME LetheCryptoKat_${_engine} COMMAND LetheCryptoKat_${_engine}
                "${_lethe_vectors}/crypto.kat")
            set_tests_properties(LetheCryptoKat_${_engine} PROPERTIES TIMEOUT 300
                FIXTURES_REQUIRED LetheVectors
                PASS_REGULAR_EXPRESSION "crypto KAT: PASS")
        endforeach()
        target_compile_definitions(LetheCryptoKat_portable PRIVATE
            LETHE_CRYPTO_FORCE_PORTABLE)

        # Loader inflate (libdeflate) vs miniz, differential (tests/test_stub_inflate_native.py).
        add_executable(LetheInflateDiffTest tests/inflate_diff_test.c src/lethe_inflate.c
            src/miniz.c ${_lethe_libdeflate_sources})
        target_include_directories(LetheInflateDiffTest PRIVATE src)
        target_compile_definitions(LetheInflateDiffTest PRIVATE ${_lethe_test_defs}
            _CRT_SECURE_NO_WARNINGS MINIZ_NO_STDIO MINIZ_NO_TIME MINIZ_NO_DEFLATE_APIS
            MINIZ_NO_ARCHIVE_APIS MINIZ_NO_ZLIB_COMPATIBLE_NAMES)
        add_test(NAME LetheInflateDiff COMMAND LetheInflateDiffTest
            "${_lethe_vectors}/inflate.vec")
        set_tests_properties(LetheInflateDiff PROPERTIES TIMEOUT 300
            FIXTURES_REQUIRED LetheVectors
            PASS_REGULAR_EXPRESSION "inflate differential: PASS")
    else()
        message(STATUS "Python 3 not found: vector-driven native stub tests are not registered")
    endif()
endif()

# Freestanding: no CRT, no default libs, no DLL entry point.
#
# /CETCOMPAT declares the stub module compatible with the hardware shadow
# stack (CET return-edge protection). The stub's hand-written ASM keeps strict
# CALL/RET pairing (daedalus_trampoline.asm, daedalus_x64_thunk.asm), so the
# resident stub code is shadow-stack-safe. Unlike /guard:cf this adds no
# .text relocations and does not alter .text content -- it only emits the
# IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS (type 20) debug entry with the CET
# Shadow Stack bit -- so the .text key-binding hash and reloc-free invariant
# are preserved.
#
# Forward-edge CFI (CET-IBT, extended bit 0x40) is NOT declared. The public
# ASM entry points and the two address-taken C callbacks carry hand-written
# endbr64 landing pads, but the MSVC linker has no option that emits the
# FORWARD_CFI_COMPAT bit (a "/CETIBT" switch is rejected as LNK4044 and
# ignored), and MSVC does not emit endbr64 for ordinary C code. The packer's
# capability gate therefore refuses sources that declare CET-IBT bits rather
# than re-declaring a mitigation the stub cannot back. See
# docs/MITIGATION_PRESERVATION.md §1.
target_link_options(lethe_stub_x64 PRIVATE
    /NODEFAULTLIB
    /NOENTRY
    /DYNAMICBASE
    /NXCOMPAT
    /HIGHENTROPYVA
    /CETCOMPAT
    /EXPORT:daedalus_x64_enter_common
    /EXPORT:daedalus_x64_enter_common_large
    /EXPORT:StubExeEntry
    /EXPORT:StubDllMain
)

# Vendored miniz: strip to inflate-only (no stdio/time/archive/zip writer),
# lower warning level (we don't own this code).
set_source_files_properties(src/miniz.c PROPERTIES
    COMPILE_OPTIONS "/W3;/WX-"
    COMPILE_DEFINITIONS "LETHE_FREESTANDING_ALLOC;MINIZ_NO_STDIO;MINIZ_NO_TIME;MINIZ_NO_DEFLATE_APIS;MINIZ_NO_ARCHIVE_APIS;MINIZ_NO_ZLIB_COMPATIBLE_NAMES"
)
# Inflate speed: x64 permits unaligned loads, and MSVC does not exploit the
# cast's alignment assumption, so let tinfl copy long matches 8 bytes at a time
# (upstream default on x86/x64 is the memcpy variant, which the freestanding
# stub cannot use). Clang builds keep the portable byte-copy path.
if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set_property(SOURCE src/miniz.c APPEND PROPERTY
        COMPILE_DEFINITIONS "MINIZ_USE_UNALIGNED_LOADS_AND_STORES=1")
endif()

# Vendored libdeflate, decompressor only (src/libdeflate/VENDORED.md): the
# loader's per-section zlib inflate, ~2x miniz on real sections. Unmodified
# upstream code: lower warning level, never /WX, no /GS (no CRT cookie).
# miniz stays for memguard's streaming inflate and CRC-32.
target_sources(lethe_stub_x64 PRIVATE src/lethe_inflate.c ${_lethe_libdeflate_sources})
if(CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set_source_files_properties(${_lethe_libdeflate_sources} PROPERTIES
        COMPILE_OPTIONS "/W3;/GS-;/Oi;/O2")
else()
    set_source_files_properties(${_lethe_libdeflate_sources} PROPERTIES
        COMPILE_OPTIONS "/W3;/WX-;/GS-;/Oi;/O2")
endif()

# Key-binding integrity: the builder hashes .text to derive the AES key.
# /guard:cf inserts extra call-site checks that change .text content and
# require relocations inside .text, breaking both the hash and the
# reloc-free .text assertion. Deliberately disabled.
# Apply C compiler options to .c files only (not MASM .asm files).
file(GLOB _C_SOURCES src/*.c)
list(APPEND _C_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../bootstrap/key_release_protocol.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../bootstrap/key_release_crypto.c)
if(CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set_source_files_properties(${_C_SOURCES} PROPERTIES
        COMPILE_OPTIONS "/W4;/GS-;/Oi;/O2;-fno-builtin;-Wno-missing-field-initializers;-Wno-missing-braces;-Wno-unused-but-set-variable;-Wno-unknown-pragmas;-Wno-ignored-pragma-intrinsic;-Wno-inconsistent-dllimport"
    )
else()
    set_source_files_properties(${_C_SOURCES} PROPERTIES
        COMPILE_OPTIONS "/W4;/WX;/GS-;/Oi;/O2"
    )
endif()

# Strip /guard:cf that CMake may inject via CMAKE_C_FLAGS or toolchain files.
foreach(_flag CMAKE_C_FLAGS CMAKE_C_FLAGS_RELEASE CMAKE_C_FLAGS_RELWITHDEBINFO)
    string(REPLACE "/guard:cf" "" ${_flag} "${${_flag}}")
endforeach()
foreach(_flag CMAKE_SHARED_LINKER_FLAGS CMAKE_SHARED_LINKER_FLAGS_RELEASE CMAKE_SHARED_LINKER_FLAGS_RELWITHDEBINFO)
    string(REPLACE "/guard:cf" "" ${_flag} "${${_flag}}")
endforeach()

# History-keyed self-decrypting Daedalus bytecode (daedalus_rolling.c). OFF by
# default and in every shipped stub (build_stub.ps1 and promote_stub.py leave it
# off); ON compiles the runtime rolling decoder AND makes generate_programs emit
# 'VR' containers (pack-time encoder + differential proof:
# daedalus/daedalus_rolling.py + tests/test_rolling_bytecode.py). The container
# stores its seed in clear next to the ciphertext, so rolling is obfuscation
# against a static reader, not confidentiality (see daedalus_rolling.py).
# Declared before the shuffle block because that block reads it.
option(DVM_ROLLING "Compile+emit history-keyed rolling-bytecode virtualization" OFF)
# v2 whole-program integrity chaining (rolling 'VS' containers). Additive and OFF
# by default. ON compiles the v2 chained decoder and makes generate_programs emit
# 'VS' containers. (The dispatch step watchdog is no longer v2-only: the stub's
# own programs have DVM_MAX_STEPS in every build, see daedalus_vm.h.) The v2
# codec is built on the rolling decoder/encoder, so ON forces DVM_ROLLING
# (which in turn requires DVM_SHUFFLE_OPCODES via the existing gate below).
# Declared before the shuffle
# block because that block reads it to choose the generate_programs flag.
option(DVM_ROLLING_V2 "Compile+emit v2 whole-program-chained rolling bytecode" OFF)
if(DVM_ROLLING_V2 AND NOT DVM_ROLLING)
    message(STATUS "DVM_ROLLING_V2=ON forces DVM_ROLLING=ON")
    set(DVM_ROLLING ON CACHE BOOL
        "Compile+emit history-keyed rolling-bytecode virtualization" FORCE)
endif()
# Observation-poison: fold an anti-instrumentation signal into the rolling
# accumulator so a debugger silently mis-keys (zero-FP on clean runs). Kill-
# switch; default ON when rolling is on.
# NOTE: keep DVM_ROLLING/DVM_ROLL_POISON OFF for any build you intend to attach a
# debugger to yourself -- the poison's failure mode is an opaque decrypt failure,
# not a clean exit, so a self-debug session would look like corruption.
option(DVM_ROLL_POISON "Fold anti-instrumentation poison into rolling decode" ON)
if(DVM_ROLLING)
    target_sources(lethe_stub_x64 PRIVATE src/daedalus_rolling.c)
    target_compile_definitions(lethe_stub_x64 PRIVATE DVM_ROLLING)
    if(DVM_ROLLING_V2)
        target_compile_definitions(lethe_stub_x64 PRIVATE DVM_ROLLING_V2)
    endif()
    if(DVM_ROLL_POISON)
        target_compile_definitions(lethe_stub_x64 PRIVATE DVM_ROLL_POISON)
    endif()
endif()

# Kalypso (cipher/kalypso.c) -- ChaCha with optional per-build constants; the
# memguard per-page hot-path cipher (ChaCha12, standard constants), replacing the
# old repeating-XOR pad. An obfuscation layer over memory the process has
# already decrypted; AES-256-GCM provides the security. Referenced from its single
# tested source (KAT: tests/test_kalypso.py + the C KALYPSO_KAT_MAIN) with the
# same hardening flags as the stub .c files.
set(_kalypso_dir "${CMAKE_CURRENT_SOURCE_DIR}/../cipher")
target_sources(lethe_stub_x64 PRIVATE "${_kalypso_dir}/kalypso.c")
target_include_directories(lethe_stub_x64 PRIVATE "${_kalypso_dir}")
if(CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set_source_files_properties("${_kalypso_dir}/kalypso.c" PROPERTIES
        COMPILE_OPTIONS "/W4;/GS-;/Oi;/O2;-fno-builtin")
else()
    set_source_files_properties("${_kalypso_dir}/kalypso.c" PROPERTIES
        COMPILE_OPTIONS "/W4;/WX;/GS-;/Oi;/O2")
endif()
option(MEMGUARD_KALYPSO "Use Kalypso (not repeating-XOR) for the memguard hot-path" ON)
if(MEMGUARD_KALYPSO)
    target_compile_definitions(lethe_stub_x64 PRIVATE MEMGUARD_KALYPSO)
endif()

option(DVM_SHUFFLE_OPCODES "Enable per-build opcode shuffling for Daedalus VM" ON)
set(DVM_SHUFFLE_SEED "" CACHE STRING
    "Optional hex seed for a reproducible opcode permutation (empty = random)")

# Tamper-monitor cadence seed (tamperguard.c). Derived from DVM_SHUFFLE_SEED so a
# reproducible build reproduces the monitor's jitter schedule; independently
# overridable via -DTAMPER_SEED=0x.... Empty + no shuffle seed => the C default.
# The value only jitters the sampling cadence (mixed with runtime CSPRNG entropy
# at install), so it is not security-sensitive; it exists for reproducibility.
set(TAMPER_SEED "" CACHE STRING
    "Optional 32-bit hex seed for the tamper-monitor cadence (empty => derived from DVM_SHUFFLE_SEED)")
set(_tamper_seed_value "${TAMPER_SEED}")
if(NOT _tamper_seed_value AND DVM_SHUFFLE_SEED)
    # Collapse the (possibly long) hex shuffle seed to a uint32 literal: keep the
    # trailing 8 hex digits so any-length seed maps deterministically to 32 bits.
    string(REGEX REPLACE "^0[xX]" "" _ts_hex "${DVM_SHUFFLE_SEED}")
    string(REGEX REPLACE "[^0-9A-Fa-f]" "" _ts_hex "${_ts_hex}")
    string(LENGTH "${_ts_hex}" _ts_len)
    if(_ts_len GREATER 8)
        math(EXPR _ts_start "${_ts_len} - 8")
        string(SUBSTRING "${_ts_hex}" ${_ts_start} 8 _ts_hex)
    endif()
    if(_ts_hex)
        set(_tamper_seed_value "0x${_ts_hex}")
    endif()
endif()
if(_tamper_seed_value)
    target_compile_definitions(lethe_stub_x64 PRIVATE
        "LETHE_TAMPER_SEED=${_tamper_seed_value}u")
endif()

# Guard against a silent security DOWNGRADE: the rolling ('VR') containers are
# emitted by generate_programs, which runs only inside the shuffle block below.
# So DVM_ROLLING without DVM_SHUFFLE_OPCODES would compile the rolling decoder +
# poison but ship un-rolled canonical plaintext bytecode (no 'VR' magic), and the
# runtime would silently route to the plaintext path -- protection the operator
# thinks is on would be off. Fail loudly instead.
if(DVM_ROLLING AND NOT DVM_SHUFFLE_OPCODES)
    message(FATAL_ERROR
        "DVM_ROLLING requires DVM_SHUFFLE_OPCODES=ON (the rolling 'VR' encoder "
        "runs inside the shuffle step). Enable DVM_SHUFFLE_OPCODES or disable "
        "DVM_ROLLING -- otherwise the stub would ship un-rolled bytecode.")
endif()

# v2 is built on the rolling decoder/encoder: DVM_ROLLING_V2 implies DVM_ROLLING.
# Normally the option block above already forced DVM_ROLLING ON; this is the
# defensive invariant (e.g. a stale cache that left DVM_ROLLING OFF) so a v2 build
# can never ship the v2 gate without the rolling runtime it depends on.
if(DVM_ROLLING_V2 AND NOT DVM_ROLLING)
    message(FATAL_ERROR
        "DVM_ROLLING_V2 requires DVM_ROLLING=ON (the v2 'VS' codec builds on the "
        "rolling decoder). Enable DVM_ROLLING (it is forced automatically) or "
        "disable DVM_ROLLING_V2.")
endif()

if(DVM_SHUFFLE_OPCODES)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    set(_dvm_daedalus_dir  "${CMAKE_CURRENT_SOURCE_DIR}/../daedalus")
    set(_dvm_shuffler    "${_dvm_daedalus_dir}/shuffle_opcodes.py")
    set(_dvm_progen      "${_dvm_daedalus_dir}/generate_programs.py")
    set(_dvm_asm         "${_dvm_daedalus_dir}/daedalus_asm.py")
    set(_dvm_programs_dir "${_dvm_daedalus_dir}/programs")
    set(_dvm_shuffled_h  "${CMAKE_CURRENT_BINARY_DIR}/daedalus_opcodes_shuffled.h")
    set(_dvm_shuffled_py "${CMAKE_CURRENT_BINARY_DIR}/daedalus_opcodes_shuffled.py")
    set(_dvm_programs_h  "${CMAKE_CURRENT_BINARY_DIR}/daedalus_programs_shuffled.h")
    set(_dvm_seed_args "")
    if(DVM_SHUFFLE_SEED)
        list(APPEND _dvm_seed_args --seed "${DVM_SHUFFLE_SEED}")
    endif()

    # Step 1: mint a fresh per-build opcode permutation.
    add_custom_command(
        OUTPUT "${_dvm_shuffled_h}" "${_dvm_shuffled_py}"
        COMMAND ${Python3_EXECUTABLE} "${_dvm_shuffler}" generate
                ${_dvm_seed_args}
                --c-header "${_dvm_shuffled_h}"
                --py-dict "${_dvm_shuffled_py}"
        COMMENT "Shuffling Daedalus VM opcodes (per-build randomization)"
        DEPENDS "${_dvm_shuffler}"
                "${_dvm_daedalus_dir}/operand_masks.py"
                "${_dvm_daedalus_dir}/value_masks.py"
        VERBATIM
    )

    # Step 2: re-assemble the .vasm sources against the shuffled map so the
    # bytecode blobs in daedalus_programs.h match the interpreter's decode.
    # Without this the interpreter would misdispatch canonical bytecode and
    # every packed binary would fail crypto_derive_key. All .vasm files are
    # DEPENDS so a source edit forces a rebuild.
    file(GLOB _dvm_vasm_sources "${_dvm_programs_dir}/*.vasm")
    # When DVM_ROLLING is ON, emit history-keyed rolling ('VR') containers so
    # the crypto-critical programs ship as self-decrypting ciphertext. MBA
    # arithmetic rewrite is always on (proven semantics-preserving).
    if(DVM_ROLLING_V2)
        set(_dvm_rolling_flag "--rolling-v2")
    elseif(DVM_ROLLING)
        set(_dvm_rolling_flag "--rolling")
    else()
        set(_dvm_rolling_flag "")
    endif()
    add_custom_command(
        OUTPUT "${_dvm_programs_h}"
        COMMAND ${Python3_EXECUTABLE} "${_dvm_progen}"
                --shuffled-map "${_dvm_shuffled_py}"
                --programs-dir "${_dvm_programs_dir}"
                --output       "${_dvm_programs_h}"
                ${_dvm_rolling_flag}
        COMMENT "Assembling Daedalus VM programs (shuffled + MBA${_dvm_rolling_flag})"
        DEPENDS "${_dvm_progen}" "${_dvm_asm}" "${_dvm_shuffled_py}"
                "${_dvm_daedalus_dir}/daedalus_mba.py"
                "${_dvm_daedalus_dir}/daedalus_rolling.py"
                "${_dvm_daedalus_dir}/daedalus_ref.py"
                "${_dvm_daedalus_dir}/daedalus_fp.py"
                ${_dvm_vasm_sources}
        VERBATIM
    )

    # Step 3: emit the threaded-dispatch spine (docs/VM_REDESIGN.md,
    # Decision 3): one MASM fragment per canonical opcode per context
    # family, the per-build unmap + fetch-length tables, and the two
    # per-context fragment tables that ARE the opcode allowlists. The
    # generated .asm is self-contained (no C preprocessor); it links into
    # the stub like the hand-written MASM sources.
    set(_dvm_fraggen      "${_dvm_daedalus_dir}/generate_fragments.py")
    set(_dvm_fragments_asm "${CMAKE_CURRENT_BINARY_DIR}/daedalus_fragments.asm")
    set(_dvm_vm_layout_h "${CMAKE_CURRENT_BINARY_DIR}/daedalus_vm_layout.h")
    add_custom_command(
        OUTPUT "${_dvm_fragments_asm}" "${_dvm_vm_layout_h}"
        COMMAND ${Python3_EXECUTABLE} "${_dvm_fraggen}"
                --shuffled-map "${_dvm_shuffled_py}"
                --output "${_dvm_fragments_asm}"
                --layout-header "${_dvm_vm_layout_h}"
        COMMENT "Generating Daedalus VM dispatch spine and state layout"
        DEPENDS "${_dvm_fraggen}" "${_dvm_shuffled_py}" "${_dvm_shuffler}"
                "${_dvm_daedalus_dir}/metamorph_seed.py" "${_dvm_asm}"
                "${_dvm_daedalus_dir}/value_masks.py"
                "${_dvm_daedalus_dir}/vm_layout.py"
        VERBATIM
    )

    add_custom_target(daedalus_shuffle
        DEPENDS "${_dvm_shuffled_h}" "${_dvm_programs_h}"
                "${_dvm_fragments_asm}" "${_dvm_vm_layout_h}")
    add_dependencies(lethe_stub_x64 daedalus_shuffle)
    target_sources(lethe_stub_x64 PRIVATE "${_dvm_fragments_asm}")
    target_include_directories(lethe_stub_x64 PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_compile_definitions(lethe_stub_x64 PRIVATE
        DVM_SHUFFLED DVM_SPINE DVM_GENERATED_VM_LAYOUT)
endif()

# History-keyed self-decrypting Daedalus bytecode (daedalus_rolling.c). OFF by
# default so the shipped stub is byte-identical to today; turn ON to compile the
# runtime rolling decoder (pack-time encoder + differential proof live in
# daedalus/daedalus_rolling.py + tests/test_rolling_bytecode.py).
# Diagnostic tracing (writes lethe_diag.txt with per-step markers). Enable with
# -DLETHE_ENABLE_DIAG=ON when hunting a stub-loader regression; OFF by default
# so shipped builds don't leak side-channel telemetry to disk or announce a
# packer stub to an analyst who spots the file appearing.
option(LETHE_ENABLE_DIAG "Emit lethe_diag.txt trace from pe_loader (debug only)" OFF)
if(LETHE_ENABLE_DIAG)
    target_compile_definitions(lethe_stub_x64 PRIVATE LETHE_DIAG)
endif()

# Startup phase timing for tools/bench (src/bench_timing.h). OFF by default:
# ON writes one "LETHE_STUB_TIMING" line to stderr on every successful start,
# so a timing build is a measurement instrument only and must never be
# promoted. tools/promote_stub.py configures fresh with the default (OFF).
option(LETHE_BENCH_TIMING "Emit stub startup phase timing to stderr (benchmark builds only)" OFF)
if(LETHE_BENCH_TIMING)
    message(WARNING "LETHE_BENCH_TIMING=ON: benchmark-only stub; never promote or ship this build")
    target_compile_definitions(lethe_stub_x64 PRIVATE LETHE_BENCH_TIMING)
endif()

# Ordinary builds stay hermetic. Release promotion is owned by build_stub.ps1,
# which verifies Git/CMake provenance and stages the DLL with its manifest. CMake
# intentionally has no direct path that can update the tracked prebuilt alone.
