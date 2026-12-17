cmake_minimum_required(VERSION 3.20)
project(LetheNativeFuzz C)

# Native fuzzing of the broker-pipe parsers the stub runs on a customer's
# machine (fuzz/README.md). Two variants of one harness:
#
#   lethe_broker_frames_fuzz      deterministic seeded mutation driver, ASan;
#                                 registered with CTest (>= 200k cases).
#   lethe_broker_frames_libfuzzer libFuzzer target (-DLETHE_LIBFUZZER=ON),
#                                 MSVC /fsanitize=fuzzer,address.

include(CTest)
set(CMAKE_C_STANDARD 11)

option(LETHE_FUZZ_ASAN "Build the fuzz harnesses with AddressSanitizer" ON)
option(LETHE_LIBFUZZER "Also build the libFuzzer target" OFF)
set(LETHE_FUZZ_ITERATIONS "200000" CACHE STRING
    "Mutated cases the CTest run of the deterministic driver executes")

get_filename_component(_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(_vectors "${_root}/tests/vectors")
set(_sources
    "${CMAKE_CURRENT_SOURCE_DIR}/broker_frames_fuzz.c"
    "${_root}/stub/src/broker_frames.c"
    "${_root}/bootstrap/key_release_protocol.c"
    "${_root}/bootstrap/key_release_crypto.c")
set(_includes "${_root}/stub/src" "${_root}/bootstrap")

# The MSVC ASan runtime DLL sits next to cl.exe; copy it beside each harness
# so CTest and pytest can run them without a developer prompt.
get_filename_component(_cl_dir "${CMAKE_C_COMPILER}" DIRECTORY)
set(_asan_dll "${_cl_dir}/clang_rt.asan_dynamic-x86_64.dll")

function(lethe_fuzz_target name)
    add_executable(${name} ${_sources})
    target_include_directories(${name} PRIVATE ${_includes})
    target_compile_definitions(${name} PRIVATE NOMINMAX ${ARGN})
    target_link_libraries(${name} PRIVATE bcrypt)
    if(MSVC)
        target_compile_options(${name} PRIVATE /W4 /WX /Zi /O1)
        target_link_options(${name} PRIVATE /DEBUG /INCREMENTAL:NO)
        if(LETHE_FUZZ_ASAN)
            target_compile_options(${name} PRIVATE /fsanitize=address)
            if(EXISTS "${_asan_dll}")
                add_custom_command(TARGET ${name} POST_BUILD
                    COMMAND ${CMAKE_COMMAND} -E copy_if_different
                            "${_asan_dll}" "$<TARGET_FILE_DIR:${name}>")
            endif()
        endif()
    endif()
endfunction()

lethe_fuzz_target(lethe_broker_frames_fuzz)
add_test(NAME LetheBrokerFrameFuzz
    COMMAND lethe_broker_frames_fuzz "${_vectors}" ${LETHE_FUZZ_ITERATIONS})
set_tests_properties(LetheBrokerFrameFuzz PROPERTIES TIMEOUT 1800
    PASS_REGULAR_EXPRESSION "broker frame fuzz: PASS")

# Uninstrumented DLL for the C/Python differential test (loaded through ctypes,
# so it must not need the ASan runtime in the Python process).
add_library(lethe_kr2_parse_shim SHARED
    "${CMAKE_CURRENT_SOURCE_DIR}/kr2_parse_shim.c"
    "${_root}/stub/src/broker_frames.c"
    "${_root}/bootstrap/key_release_protocol.c")
target_include_directories(lethe_kr2_parse_shim PRIVATE ${_includes})
if(MSVC)
    target_compile_options(lethe_kr2_parse_shim PRIVATE /W4 /WX /O2)
endif()

if(LETHE_LIBFUZZER)
    if(NOT MSVC)
        message(FATAL_ERROR "LETHE_LIBFUZZER needs MSVC /fsanitize=fuzzer")
    endif()
    lethe_fuzz_target(lethe_broker_frames_libfuzzer LETHE_LIBFUZZER
        "LETHE_FUZZ_VECTOR_DIR=\"${_vectors}\"")
    target_compile_options(lethe_broker_frames_libfuzzer PRIVATE
        /fsanitize=fuzzer /fsanitize=address)
endif()
