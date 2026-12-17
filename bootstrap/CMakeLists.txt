cmake_minimum_required(VERSION 3.20)
project(LetheShardBootstrap C)

set(CMAKE_C_STANDARD 11)

include(CTest)

# --- Release naming --------------------------------------------------------
# The product a bootstrap ships with is a build-time choice. The defaults are
# neutral; a release sets its own names, for example:
#   -DLETHE_PRODUCT_DISPLAY_NAME="My Product"
#   -DLETHE_BROKER_EXE_NAME=MyProductActivate.exe
#   -DLETHE_PACKED_EXE_NAME=MyProduct.packed.exe
# Names are compiled into C string literals, so they are restricted to a safe
# character set (no quotes, backslashes, path separators or format characters).
set(LETHE_PRODUCT_DISPLAY_NAME "Application" CACHE STRING
    "Product name shown in the bootstrap's error dialogs")
set(LETHE_BROKER_EXE_NAME "LetheBroker.exe" CACHE STRING
    "File name of the signed broker the bootstrap may delegate to (same directory)")
set(LETHE_PACKED_EXE_NAME "Application.packed.exe" CACHE STRING
    "File name of the packed payload the bootstrap launches (same directory)")
set(LETHE_BROKER_BINDING_MARKER_PREFIX "LETHE_BROKER_SHA256:" CACHE STRING
    "Prefix of the public broker-digest marker embedded in the bootstrap")

string(LENGTH "${LETHE_PRODUCT_DISPLAY_NAME}" LETHE_PRODUCT_DISPLAY_NAME_LENGTH)
if(LETHE_PRODUCT_DISPLAY_NAME_LENGTH GREATER 64
   OR NOT LETHE_PRODUCT_DISPLAY_NAME MATCHES "^[A-Za-z0-9][A-Za-z0-9 ._()-]*$")
    message(FATAL_ERROR
        "LETHE_PRODUCT_DISPLAY_NAME must be 1-64 characters of letters, digits, "
        "space and ._()- and start with a letter or digit")
endif()
foreach(name_variable LETHE_BROKER_EXE_NAME LETHE_PACKED_EXE_NAME)
    string(LENGTH "${${name_variable}}" name_length)
    if(name_length GREATER 64
       OR NOT "${${name_variable}}" MATCHES "^[A-Za-z0-9][A-Za-z0-9._-]*\\.[Ee][Xx][Ee]$")
        message(FATAL_ERROR
            "${name_variable} must be a bare file name of at most 64 characters "
            "(letters, digits, ._-) ending in .exe")
    endif()
endforeach()
string(TOLOWER "${LETHE_BROKER_EXE_NAME}" LETHE_BROKER_EXE_NAME_LOWER)
string(TOLOWER "${LETHE_PACKED_EXE_NAME}" LETHE_PACKED_EXE_NAME_LOWER)
if(LETHE_BROKER_EXE_NAME_LOWER STREQUAL LETHE_PACKED_EXE_NAME_LOWER)
    message(FATAL_ERROR "LETHE_BROKER_EXE_NAME and LETHE_PACKED_EXE_NAME must differ")
endif()
if(NOT LETHE_BROKER_BINDING_MARKER_PREFIX MATCHES "^[A-Z][A-Z0-9_]*:$")
    message(FATAL_ERROR
        "LETHE_BROKER_BINDING_MARKER_PREFIX must be upper-case letters, digits and _ "
        "followed by one ':'")
endif()

# --- Broker binding ----------------------------------------------------------
# A production V3 bootstrap may be built only for one exact broker executable.
# The broker digest is public release-integrity metadata, not a shared secret.
# LETHE_ORION_ACTIVATE_SHA256 is the deprecated name of LETHE_BROKER_SHA256 and
# is still accepted; if both are given they must agree.
set(LETHE_BROKER_SHA256 "" CACHE STRING
    "Lowercase SHA-256 of the broker executable paired with this bootstrap")
set(LETHE_ORION_ACTIVATE_SHA256 "" CACHE STRING
    "Deprecated alias of LETHE_BROKER_SHA256")
string(TOLOWER "${LETHE_BROKER_SHA256}" LETHE_BROKER_SHA256_REQUESTED)
string(TOLOWER "${LETHE_ORION_ACTIVATE_SHA256}" LETHE_BROKER_SHA256_LEGACY)
if(LETHE_BROKER_SHA256_LEGACY STREQUAL "")
    set(LETHE_BROKER_SHA256_NORMALIZED "${LETHE_BROKER_SHA256_REQUESTED}")
elseif(LETHE_BROKER_SHA256_REQUESTED STREQUAL "")
    message(DEPRECATION
        "LETHE_ORION_ACTIVATE_SHA256 is deprecated; use LETHE_BROKER_SHA256")
    set(LETHE_BROKER_SHA256_NORMALIZED "${LETHE_BROKER_SHA256_LEGACY}")
elseif(LETHE_BROKER_SHA256_REQUESTED STREQUAL LETHE_BROKER_SHA256_LEGACY)
    set(LETHE_BROKER_SHA256_NORMALIZED "${LETHE_BROKER_SHA256_REQUESTED}")
else()
    message(FATAL_ERROR
        "LETHE_BROKER_SHA256 and the deprecated LETHE_ORION_ACTIVATE_SHA256 disagree")
endif()
string(LENGTH "${LETHE_BROKER_SHA256_NORMALIZED}" LETHE_BROKER_SHA256_LENGTH)
if(NOT LETHE_BROKER_SHA256_LENGTH EQUAL 64
   OR NOT LETHE_BROKER_SHA256_NORMALIZED MATCHES "^[0-9a-f]+$")
    message(FATAL_ERROR
        "LETHE_BROKER_SHA256 must be exactly 64 hexadecimal characters (lowercase)")
endif()
message(STATUS "Bootstrap: ${LETHE_PRODUCT_DISPLAY_NAME}; broker ${LETHE_BROKER_EXE_NAME}; "
               "packed ${LETHE_PACKED_EXE_NAME}; marker ${LETHE_BROKER_BINDING_MARKER_PREFIX}")
configure_file(broker_binding.h.in broker_binding.h @ONLY)

add_library(LetheKR2Protocol STATIC
    key_release_protocol.c
)
target_include_directories(LetheKR2Protocol PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)

add_library(LetheKR2Crypto STATIC
    key_release_crypto.c
)
target_include_directories(LetheKR2Crypto PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_link_libraries(LetheKR2Crypto PUBLIC
    LetheKR2Protocol
    bcrypt
)

add_executable(LetheShardBootstrap WIN32
    shard_bootstrap.c
    broker_handoff.c
)
target_include_directories(LetheShardBootstrap PRIVATE ${CMAKE_CURRENT_BINARY_DIR})

target_link_libraries(LetheShardBootstrap PRIVATE
    kernel32
    bcrypt
    advapi32
    shlwapi
)

target_compile_definitions(LetheShardBootstrap PRIVATE
    _CRT_SECURE_NO_WARNINGS
    WIN32_LEAN_AND_MEAN
    UNICODE
    _UNICODE
)

target_compile_options(LetheShardBootstrap PRIVATE
    /W4
    /GS      # buffer security check
    /sdl     # additional security checks
    /O2
)

target_link_options(LetheShardBootstrap PRIVATE
    /DYNAMICBASE
    /NXCOMPAT
    /guard:cf
)

if(BUILD_TESTING)
    add_executable(LetheKR2ProtocolTest
        tests/key_release_protocol_test.c
    )
    target_link_libraries(LetheKR2ProtocolTest PRIVATE LetheKR2Protocol)
    add_executable(LetheKR2CryptoTest
        tests/key_release_crypto_test.c
    )
    target_link_libraries(LetheKR2CryptoTest PRIVATE LetheKR2Crypto)
    add_executable(LetheBrokerHandoffTest
        tests/broker_handoff_test.c
        broker_handoff.c
    )
    target_include_directories(LetheBrokerHandoffTest PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    target_link_libraries(LetheBrokerHandoffTest PRIVATE bcrypt advapi32)
    if(MSVC)
        target_compile_options(LetheKR2Protocol PRIVATE /W4 /WX /O2)
        target_compile_options(LetheKR2Crypto PRIVATE /W4 /WX /O2)
        target_compile_options(LetheKR2ProtocolTest PRIVATE /W4 /WX /O2)
        target_compile_options(LetheKR2CryptoTest PRIVATE /W4 /WX /O2)
        target_compile_options(LetheBrokerHandoffTest PRIVATE /W4 /WX /O2)
    endif()
    add_test(
        NAME LetheKR2ProtocolVectors
        COMMAND LetheKR2ProtocolTest
            "${CMAKE_CURRENT_SOURCE_DIR}/../tests/vectors/key_release_v2.txt"
    )
    add_test(
        NAME LetheKR2CryptoVectors
        COMMAND LetheKR2CryptoTest
            "${CMAKE_CURRENT_SOURCE_DIR}/../tests/vectors/key_release_crypto_v2.txt"
    )
    add_test(NAME LetheBrokerHandoff COMMAND LetheBrokerHandoffTest)
endif()
