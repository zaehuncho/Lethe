"""Source-level containment contracts for the V3 pipe-only bootstrap."""
from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "bootstrap" / "shard_bootstrap.c").read_text(encoding="utf-8")


def test_packed_file_stays_locked_through_child_lifetime():
    assert "CreateFileA(packedPath, GENERIC_READ, FILE_SHARE_READ" in SOURCE
    assert "FILE_FLAG_OPEN_REPARSE_POINT" in SOURCE
    assert "WaitForSingleObject(process.hProcess, INFINITE)" in SOURCE
    assert SOURCE.index("CreateFileA(packedPath") < SOURCE.index(
        "CreateProcessA(packedPath") < SOURCE.index("CloseHandle(packedFile)")


def test_bootstrap_has_no_secret_or_network_role():
    for forbidden in (
        "WinHttp", "CryptUnprotectData", "NV_RT_GATE", "shard_session.dat",
        "/api/shard/retrieve", "SetEnvironmentVariable", "Authorization:",
    ):
        assert forbidden not in SOURCE
    assert "#define PACKED_EXE_NAME LETHE_PACKED_EXE_NAME" in SOURCE


def test_only_a_closed_anonymous_pipe_can_reach_the_packed_child():
    assert "GetFileType(stdinPipe) != FILE_TYPE_PIPE" in SOURCE
    assert "PROC_THREAD_ATTRIBUTE_HANDLE_LIST" in SOURCE
    assert "HANDLE allowed[3] = {stdinPipe, nullOutput, stdoutPipe}" in SOURCE
    assert "STARTF_USESTDHANDLES" in SOURCE
    assert "startup.StartupInfo.hStdInput = stdinPipe" in SOURCE
    assert "startup.StartupInfo.hStdError = nullOutput" in SOURCE


def test_child_stdout_is_the_brokers_pipe_or_nul_and_nothing_else():
    """A launch-bound stub writes its VSH4 hello (public key + challenge) to stdout.

    The only stdout the child may inherit is a pipe the broker itself handed
    this bootstrap; a console, file, or anything else falls back to NUL, and the
    handle list stays the exhaustive set of inheritable handles.
    """
    assert "GetFileType(stdoutPipe) != FILE_TYPE_PIPE" in SOURCE
    assert "stdoutPipe = NULL;" in SOURCE
    assert ("startup.StartupInfo.hStdOutput = stdoutPipe != NULL ? stdoutPipe : nullOutput"
            in SOURCE)
    assert "(stdoutPipe != NULL ? 3u : 2u) * sizeof(HANDLE)" in SOURCE


def test_direct_startup_delegates_only_to_the_hash_bound_verified_broker():
    assert 'LETHE_PRODUCT_DISPLAY_NAME " must be started by its verified launcher."' in SOURCE
    assert "lethe_launch_sibling_broker(exeDir)" in SOURCE
    assert "LETHE_BROKER_SHA256_MARKER" in SOURCE
    assert "s_broker_binding_marker" in SOURCE
    assert "static const volatile char" in SOURCE
    assert "broker_binding_marker_is_present" in SOURCE
    assert "SetHandleInformation(stdinPipe, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)" in SOURCE


BOOTSTRAP = ROOT / "bootstrap"
NAMED_SOURCES = (
    "shard_bootstrap.c", "broker_handoff.c", "broker_handoff.h",
    "broker_binding.h.in", "tests/broker_handoff_test.c",
)


def test_product_and_executable_names_are_build_settings_not_source():
    """No customer product name is compiled in; CMake supplies all of them."""
    for relative in NAMED_SOURCES:
        text = (BOOTSTRAP / relative).read_text(encoding="utf-8")
        for name in ("Venice", "OrionActivate", "OrionNative", "ORION_ACTIVATE"):
            assert name not in text, f"{relative} hard-codes {name}"
    handoff = (BOOTSTRAP / "broker_handoff.c").read_text(encoding="utf-8")
    assert "#define BROKER_EXE_NAME LETHE_BROKER_EXE_NAME" in handoff
    assert "LETHE_BROKER_SHA256_HEX" in handoff
    binding = (BOOTSTRAP / "broker_binding.h.in").read_text(encoding="utf-8")
    for setting in ("LETHE_PRODUCT_DISPLAY_NAME", "LETHE_BROKER_EXE_NAME",
                    "LETHE_PACKED_EXE_NAME", "LETHE_BROKER_BINDING_MARKER_PREFIX"):
        assert f'#define {setting} "@{setting}@"' in binding


def test_cmake_names_have_neutral_defaults_validation_and_a_legacy_digest_alias():
    cmake = (BOOTSTRAP / "CMakeLists.txt").read_text(encoding="utf-8")
    assert 'set(LETHE_PRODUCT_DISPLAY_NAME "Application" CACHE STRING' in cmake
    assert 'set(LETHE_BROKER_EXE_NAME "LetheBroker.exe" CACHE STRING' in cmake
    assert 'set(LETHE_PACKED_EXE_NAME "Application.packed.exe" CACHE STRING' in cmake
    assert 'set(LETHE_BROKER_BINDING_MARKER_PREFIX "LETHE_BROKER_SHA256:" CACHE STRING' in cmake
    # The old digest variable is still honoured, and a disagreement fails closed.
    assert 'set(LETHE_ORION_ACTIVATE_SHA256 "" CACHE STRING' in cmake
    assert "disagree" in cmake
    assert "must be exactly 64 hexadecimal characters" in cmake
    # Names become C string literals: only a safe character set is accepted.
    assert '"^[A-Za-z0-9][A-Za-z0-9 ._()-]*$"' in cmake
    assert '"^[A-Za-z0-9][A-Za-z0-9._-]*\\\\.[Ee][Xx][Ee]$"' in cmake
    assert "must differ" in cmake


def test_marker_length_follows_the_configured_prefix():
    assert "BROKER_BINDING_MARKER_LENGTH (sizeof(LETHE_BROKER_SHA256_MARKER) - 1u)" in SOURCE
    assert "_Static_assert(" in SOURCE
    assert "86" not in SOURCE
