"""Memory guard: the process's own restricted threads no longer stop it.

A thread whose DACL denies this process suspension used to count as
unsuspendable, and any such thread outside the guard made every freeze fail
closed (exit 13 after 5 s), even when it was idle. When the process owns the
thread, the guard now grants itself suspend rights for a moment, takes a
handle, and puts the thread's DACL back (stub/src/memguard.c,
mg_grant_suspend). Threads the process does not own still fail closed.

The host below sits a thread with a restrictive DACL idle, reads that DACL,
calls into a cold guarded section (forcing a freeze), and reads the DACL
again. Exit 42 means the call ran and the DACL is unchanged.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STUB = os.environ.get("LETHE_NATIVE_STUB_PATH")

HOST_C = r"""/* Does the memory guard put a restricted thread's DACL back exactly?
 * A thread whose DACL denies suspension sits idle; main reads that DACL,
 * calls into a cold guarded section (which forces a freeze), reads it again.
 * Exit 42: DACL unchanged; 43: changed; other: setup failure. */
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib, "advapi32.lib")
static DWORD WINAPI idle_thread(LPVOID p) { (void)p; Sleep(INFINITE); return 0; }
__declspec(noinline) int far_fn(int x);
static char *dacl_of(HANDLE t)
{
    PSECURITY_DESCRIPTOR sd = NULL; char *s = NULL;
    if (GetSecurityInfo(t, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd)) return NULL;
    ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, NULL);
    LocalFree(sd);
    return s;
}
int main(int argc, char **argv)
{
    const char *sddl = argc > 1 ? argv[1] : "D:(A;;0x101800;;;WD)";
    SECURITY_ATTRIBUTES sa; PSECURITY_DESCRIPTOR sd = NULL; HANDLE t; char *before, *after;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL)) return 2;
    sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
    t = CreateThread(&sa, 0, idle_thread, NULL, 0, NULL);
    if (!t) return 3;
    Sleep(200);
    before = dacl_of(t);
    printf("far=%d\n", far_fn(3));
    after = dacl_of(t);
    printf("before=%s\nafter=%s\n", before ? before : "(none)", after ? after : "(none)");
    fflush(stdout);
    if (!before || !after) return 4;
    return strcmp(before, after) == 0 ? 42 : 43;
}
#pragma code_seg(".far")
__declspec(noinline) int far_fn(int x) { return x * 7 + 1; }
#pragma code_seg()
"""


@pytest.fixture(scope="module")
def host(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if os.name != "nt" or not STUB or not Path(STUB).is_file():
        pytest.skip("needs LETHE_NATIVE_STUB_PATH on Windows")
    if not shutil.which("cmake"):
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("mg_grant_host")
    (work / "host.c").write_text(HOST_C, encoding="ascii")
    (work / "CMakeLists.txt").write_text(r"""
cmake_minimum_required(VERSION 3.20)
project(mg_grant C)
add_executable(host host.c)
set_property(TARGET host PROPERTY MSVC_RUNTIME_LIBRARY MultiThreaded)
target_compile_options(host PRIVATE /guard:cf-)
target_link_libraries(host PRIVATE advapi32)
""".lstrip(), encoding="ascii")
    for cmd in (["cmake", "-S", str(work), "-B", str(work / "build"), "-G",
                 "Visual Studio 17 2022", "-A", "x64"],
                ["cmake", "--build", str(work / "build"), "--config", "Release"]):
        done = subprocess.run(cmd, cwd=str(work), capture_output=True, text=True,
                              timeout=600, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
    return work / "build" / "Release" / "host.exe"


def _pack(host: Path, out: Path, *flags: str) -> Path:
    done = subprocess.run([sys.executable, str(ROOT / "lethe.py"), str(host), str(out),
                           "--stub-path", STUB, *flags],
                          capture_output=True, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    return out


SDDLS = [
    "D:(A;;0x101800;;;WD)",                 # everyone: synchronize and query only
    "D:",                                   # empty DACL: the walk cannot even read the id
    "D:P(D;;0x0002;;;WD)(A;;0x101800;;;WD)",  # protected, with a deny ACE
]


@pytest.mark.parametrize("flags", [("--memory-guard",),
                                   ("--memory-guard", "--memory-guard-evict"),
                                   ("--memory-guard", "--memory-guard-bind")],
                         ids=["mg", "evict", "bind"])
def test_own_restricted_thread_is_frozen_and_its_dacl_restored(host: Path, tmp_path: Path,
                                                              flags) -> None:
    packed = _pack(host, tmp_path / "packed.exe", *flags)
    for sddl in SDDLS:
        original = subprocess.run([str(host), sddl], capture_output=True, text=True,
                                  timeout=60)
        assert original.returncode == 42, original.stdout
        start = time.monotonic()
        run = subprocess.run([str(packed), sddl], capture_output=True, text=True, timeout=60)
        elapsed = time.monotonic() - start
        assert run.returncode == 42, (sddl, run.returncode, run.stdout)
        lines = dict(line.split("=", 1) for line in run.stdout.splitlines() if "=" in line)
        assert lines["before"] == lines["after"], (sddl, run.stdout)
        # Not the fail-closed path, which waits out the 5 s freeze deadline.
        assert elapsed < 4.0, (sddl, elapsed)


def test_grant_is_owner_only_and_restores_the_dacl() -> None:
    """Source contract: the grant adds one allow ACE for the token user with
    the freeze rights only, and always writes the original DACL back."""
    src = (ROOT / "stub" / "src" / "memguard.c").read_text(encoding="utf-8")
    body = src[src.index("static int mg_grant_suspend"):src.index("static int mg_freeze_one")]
    assert "= MG_THREAD_FREEZE_ACCESS;" in body
    assert "g_mg_user_sid" in body
    assert body.count("set_sec(e->h, DACL_SECURITY_INFORMATION, old)") == 2
    assert "MG_STATUS_ACCESS_DENIED" in src[src.index("static int mg_freeze_one"):]
