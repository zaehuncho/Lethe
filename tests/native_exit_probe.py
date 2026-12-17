"""Run a native EXE under a minimal Win32 debug loop and read its image at exit.

Used by the loader failure-path tests: at EXIT_PROCESS_DEBUG_EVENT the
process's address space is still intact, so ReadProcessMemory shows exactly
what a dumper attached at that point would see. First-chance exceptions go
back to the program unhandled; a second-chance exception ends the run.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

_DEBUG_ONLY_THIS_PROCESS = 0x2
_CREATE_NO_WINDOW = 0x08000000
_DBG_CONTINUE = 0x00010002
_DBG_EXCEPTION_NOT_HANDLED = 0x80010001


class _StartupInfo(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR),
                ("lpTitle", wt.LPWSTR), ("dwX", wt.DWORD), ("dwY", wt.DWORD),
                ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
                ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD),
                ("dwFillAttribute", wt.DWORD), ("dwFlags", wt.DWORD),
                ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", wt.HANDLE),
                ("hStdOutput", wt.HANDLE), ("hStdError", wt.HANDLE)]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE),
                ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]


class _DebugEvent(ctypes.Structure):
    _fields_ = [("code", wt.DWORD), ("pid", wt.DWORD), ("tid", wt.DWORD),
                ("_pad", wt.DWORD), ("u", ctypes.c_ubyte * 160)]


@dataclass
class ExitProbe:
    kind: str = "timeout"            # exit | exception | timeout
    code: int = 0                    # exit code or exception code
    image_base: int = 0
    reads: dict[int, bytes | None] = field(default_factory=dict)


def _kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateProcessW.argtypes = [
        wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL,
        wt.DWORD, ctypes.c_void_p, wt.LPCWSTR,
        ctypes.POINTER(_StartupInfo), ctypes.POINTER(_ProcessInformation)]
    k32.WaitForDebugEvent.argtypes = [ctypes.POINTER(_DebugEvent), wt.DWORD]
    k32.ContinueDebugEvent.argtypes = [wt.DWORD, wt.DWORD, wt.DWORD]
    k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
    k32.ReadProcessMemory.argtypes = [
        wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t)]
    return k32


def _read(k32, process, address: int, size: int) -> bytes | None:
    buffer = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(process, ctypes.c_void_p(address), buffer, size,
                                 ctypes.byref(got)) or got.value != size:
        return None
    return buffer.raw


def run_and_read_at_exit(exe: Path, ranges: list[tuple[int, int]],
                         timeout: float = 60.0) -> ExitProbe:
    """Run ``exe`` (cwd = its folder, stdio = NUL) and read each image-relative
    ``(rva, size)`` range when the process exits or faults for good."""
    k32 = _kernel32()
    startup = _StartupInfo()
    startup.cb = ctypes.sizeof(startup)
    info = _ProcessInformation()
    command = ctypes.create_unicode_buffer(f'"{exe}"')
    if not k32.CreateProcessW(None, command, None, None, False,
                              _CREATE_NO_WINDOW | _DEBUG_ONLY_THIS_PROCESS,
                              None, str(exe.parent), ctypes.byref(startup),
                              ctypes.byref(info)):
        raise OSError(ctypes.get_last_error(), f"CreateProcessW failed for {exe}")
    result = ExitProbe()
    event = _DebugEvent()
    deadline = time.monotonic() + timeout
    initial_breakpoint = True

    def collect() -> None:
        for rva, size in ranges:
            result.reads[rva] = _read(k32, info.hProcess, result.image_base + rva, size)

    try:
        while time.monotonic() < deadline:
            if not k32.WaitForDebugEvent(ctypes.byref(event), 100):
                continue
            status = _DBG_CONTINUE
            union = bytes(event.u)
            if event.code == 3:                       # CREATE_PROCESS
                file_handle = struct.unpack_from("<Q", union, 0)[0]
                result.image_base = struct.unpack_from("<Q", union, 24)[0]
                if file_handle:
                    k32.CloseHandle(file_handle)
            elif event.code == 6:                     # LOAD_DLL
                file_handle = struct.unpack_from("<Q", union, 0)[0]
                if file_handle:
                    k32.CloseHandle(file_handle)
            elif event.code == 1:                     # EXCEPTION
                code = struct.unpack_from("<I", union, 0)[0]
                first_chance = struct.unpack_from("<I", union, 152)[0]
                if first_chance:
                    if code == 0x80000003 and initial_breakpoint:
                        initial_breakpoint = False
                    else:
                        status = _DBG_EXCEPTION_NOT_HANDLED
                else:
                    result.kind, result.code = "exception", code
                    collect()
                    k32.TerminateProcess(info.hProcess, code)
            elif event.code == 5:                     # EXIT_PROCESS
                if result.kind != "exception":
                    result.kind = "exit"
                    result.code = struct.unpack_from("<I", union, 0)[0]
                    collect()
                k32.ContinueDebugEvent(event.pid, event.tid, _DBG_CONTINUE)
                return result
            k32.ContinueDebugEvent(event.pid, event.tid, status)
        k32.TerminateProcess(info.hProcess, 0xDEAD)
        return result
    finally:
        k32.TerminateProcess(info.hProcess, 0xDEAD)
        k32.WaitForSingleObject(info.hProcess, 5000)
        k32.CloseHandle(info.hThread)
        k32.CloseHandle(info.hProcess)


def run_exit_code(exe: Path, *args: str, timeout: float = 60.0) -> int:
    completed = subprocess.run([str(exe), *args], cwd=str(exe.parent),
                               capture_output=True, timeout=timeout,
                               stdin=subprocess.DEVNULL,
                               creationflags=_CREATE_NO_WINDOW if os.name == "nt" else 0)
    return completed.returncode & 0xFFFFFFFF
