cmake_minimum_required(VERSION 3.20)
project(lethe_broker C)

if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "The native broker builds with MSVC for x64 only")
endif()

# Static CRT: the broker depends on no VC++ redistributable.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

add_compile_definitions(
    WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE
    _WIN32_WINNT=0x0A00 WINVER=0x0A00 NTDDI_VERSION=0x0A00000B)
add_compile_options(/W4 /WX /sdl /GS /guard:cf /Qspectre- /utf-8 /permissive-)
add_link_options(/guard:cf /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /CETCOMPAT)

set(BROKER_CORE
    src/c25519.c
    src/aead.c
    src/hash.c
    src/codec.c)

set(BROKER_PLATFORM
    src/hwid.c
    src/http.c
    src/keystore.c
    src/state.c
    src/api.c
    src/launch.c
    src/util.c)

set(BROKER_LIBS bcrypt ncrypt crypt32 winhttp wbemuuid ole32 oleaut32 advapi32 shell32)

add_library(broker_core STATIC ${BROKER_CORE} ${BROKER_PLATFORM})
target_include_directories(broker_core PUBLIC src)
target_link_libraries(broker_core PUBLIC ${BROKER_LIBS})

add_executable(lethe_broker src/main.c)
target_link_libraries(lethe_broker PRIVATE broker_core)

enable_testing()
add_executable(broker_tests tests/test_broker.c)
target_include_directories(broker_tests PRIVATE tests)
target_link_libraries(broker_tests PRIVATE broker_core)
add_test(NAME ed25519_rfc8032 COMMAND broker_tests ed25519)
add_test(NAME x25519_rfc7748 COMMAND broker_tests x25519)
add_test(NAME chacha20poly1305 COMMAND broker_tests aead)
add_test(NAME hpke_open COMMAND broker_tests hpke)
add_test(NAME codecs COMMAND broker_tests codec)
add_test(NAME frames_kr2 COMMAND broker_tests frames)
add_test(NAME transcripts COMMAND broker_tests transcripts)
add_test(NAME build_identity COMMAND broker_tests build)
add_test(NAME hwid_hashing COMMAND broker_tests hwid)
add_test(NAME state_codec COMMAND broker_tests state)
add_test(NAME launch_config COMMAND broker_tests sidecar)
add_test(NAME launch COMMAND broker_tests launch)
