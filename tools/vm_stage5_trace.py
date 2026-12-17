"""Stage-5 red-team tracer for the block-envelope Daedalus VM.

This is deliberately derived from redteam/antidebug/poc/devirt_scripts/vmtrace.py,
but the old capture points no longer exist.  The adaptation below uses the
strongest remaining local-debugger path:

* hide the creation-time PEB flags;
* spoof all three NtQueryInformationProcess debug channels through an execute
  breakpoint (no INT3, so the ntdll-stub shape channel stays clean);
* locate the threaded spine's only shared per-block helper at runtime by its
  ``mov rcx,rbx; call`` fan-in, not by a fixed layout offset;
* break on block fault-in return, where exactly one basic block is resident;
* break on the AES-GCM call to record the one derived key/nonce offered to it.

It does not patch the image and it does not attempt pc redirection.  Use:

    python tools/vm_stage5_trace.py packed.exe outdir [--visible]

``--visible`` leaves the debugger channels dirty so the env-folded keys fail.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import struct
import sys
import time
from pathlib import Path

import lief
from iced_x86 import Decoder, Mnemonic, OpKind

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
nt = ctypes.WinDLL("ntdll", use_last_error=True)

DEBUG_ONLY_THIS_PROCESS = 0x2
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
EXCEPTION_SINGLE_STEP = 0x80000004
EXCEPTION_BREAKPOINT = 0x80000003
INFINITE = 0xFFFFFFFF
CTX_FLAGS = 0x00100000 | 0x1 | 0x2 | 0x10
CTX_SIZE = 0x4D0
OFF = {
    "ContextFlags": 0x30, "EFlags": 0x44, "Dr0": 0x48, "Dr1": 0x50,
    "Dr2": 0x58, "Dr3": 0x60, "Dr6": 0x68, "Dr7": 0x70,
    "Rax": 0x78, "Rcx": 0x80, "Rdx": 0x88, "Rbx": 0x90,
    "Rsp": 0x98, "Rbp": 0xA0, "Rsi": 0xA8, "Rdi": 0xB0,
    "R8": 0xB8, "R9": 0xC0, "R10": 0xC8, "R11": 0xD0,
    "R12": 0xD8, "R13": 0xE0, "R14": 0xE8, "R15": 0xF0,
    "Rip": 0xF8,
}
DR_ENABLE = (0x1, 0x4, 0x10, 0x40)
CACHE_WINDOW_OFF = 0x68
CACHE_CURRENT_INDEX = 0x18078
CACHE_CURRENT_CODE_OFFSET = 0x1807C
CACHE_CURRENT_SIZE = 0x18080
VM_READ_SIZE = 0x1A000
BLOCK_AAD_SIZE = 104


class STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR), ("dwX", wt.DWORD), ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD), ("wShowWindow", wt.WORD),
        ("cbReserved2", wt.WORD), ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE),
                ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]


class MEMORY_BASIC_INFORMATION64(ctypes.Structure):
    _fields_ = [("BaseAddress", wt.ULARGE_INTEGER),
                ("AllocationBase", wt.ULARGE_INTEGER),
                ("AllocationProtect", wt.DWORD), ("__alignment1", wt.DWORD),
                ("RegionSize", wt.ULARGE_INTEGER), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD),
                ("__alignment2", wt.DWORD)]


k32.WaitForDebugEvent.argtypes = [ctypes.c_void_p, wt.DWORD]
k32.ContinueDebugEvent.argtypes = [wt.DWORD, wt.DWORD, wt.DWORD]
k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.SetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
k32.DebugBreakProcess.argtypes = [wt.HANDLE]
k32.SuspendThread.argtypes = [wt.HANDLE]
k32.ResumeThread.argtypes = [wt.HANDLE]
k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.GetModuleHandleW.restype = wt.HANDLE
k32.GetProcAddress.restype = wt.HANDLE
k32.GetProcAddress.argtypes = [wt.HANDLE, ctypes.c_char_p]
nt.NtQueryInformationProcess.argtypes = [wt.HANDLE, wt.ULONG, ctypes.c_void_p,
                                         wt.ULONG, ctypes.POINTER(wt.ULONG)]


class Ctx:
    def __init__(self) -> None:
        self.raw = ctypes.create_string_buffer(CTX_SIZE + 16)
        self.addr = (ctypes.addressof(self.raw) + 15) & ~15
        self.mem = (ctypes.c_char * CTX_SIZE).from_address(self.addr)

    def get(self, handle: int) -> None:
        ctypes.memset(self.addr, 0, CTX_SIZE)
        struct.pack_into("<I", self.mem, OFF["ContextFlags"], CTX_FLAGS)
        if not k32.GetThreadContext(handle, self.addr):
            raise OSError(ctypes.get_last_error())

    def set(self, handle: int) -> None:
        if not k32.SetThreadContext(handle, self.addr):
            raise OSError(ctypes.get_last_error())

    def __getitem__(self, key: str) -> int:
        fmt = "<I" if key in ("EFlags", "ContextFlags") else "<Q"
        return struct.unpack_from(fmt, self.mem, OFF[key])[0]

    def __setitem__(self, key: str, value: int) -> None:
        fmt = "<I" if key in ("EFlags", "ContextFlags") else "<Q"
        struct.pack_into(fmt, self.mem, OFF[key], value)


def _read_u64(buf: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", buf, offset)[0]


def image_metadata(path: str) -> tuple[int, int]:
    pe = lief.parse(path)
    return pe.optional_header.addressof_entrypoint, pe.optional_header.sizeof_image


def _near_calls(code: bytes, ip: int, limit: int) -> list[tuple[int, int]]:
    out = []
    for ins in Decoder(64, code[:limit], ip=ip):
        if ins.mnemonic == Mnemonic.CALL and ins.op0_kind == OpKind.NEAR_BRANCH64:
            out.append((ins.ip, ins.near_branch_target))
    return out


class Tracer:
    def __init__(self, exe: str, outdir: Path, *, visible: bool,
                 max_blocks: int) -> None:
        self.exe = os.path.abspath(exe)
        self.outdir = outdir
        self.visible = visible
        self.max_blocks = max_blocks
        self.entry_rva, self.image_size = image_metadata(exe)
        self.threads: dict[int, int] = {}
        self.ctx = Ctx()
        self.base = 0
        self.hproc = None
        self.step_va = None
        self.open_va = None
        self.aes_va = None
        self.return_bp: dict[int, int] = {}
        self.pending_keys: list[dict] = []
        self.events: list[dict] = []
        self.blocks: list[dict] = []
        self.steps = 0

        ntdll = k32.GetModuleHandleW("ntdll.dll")
        self.nqip = k32.GetProcAddress(ntdll, b"NtQueryInformationProcess")
        # Current ntdll stubs contain a KUSER_SHARED_DATA feature check at +8:
        #   mov r10,rcx; mov eax,id; test byte ptr [7ffe0308],1; jne int2e
        # Break after the check rather than replaying the first two instructions.
        self.nqip_bp = self.nqip + 8
        self.nqip_ret = self.nqip + 20
        self.sample_needed = False
        self.sample_thread = None

    def rpm(self, addr: int, size: int) -> bytes | None:
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t()
        if not k32.ReadProcessMemory(self.hproc, ctypes.c_void_p(addr), buf,
                                   size, ctypes.byref(got)):
            return None
        return buf.raw[:got.value]

    def wpm(self, addr: int, data: bytes) -> bool:
        got = ctypes.c_size_t()
        return bool(k32.WriteProcessMemory(self.hproc, ctypes.c_void_p(addr),
                                           data, len(data), ctypes.byref(got)))

    def hide_peb(self) -> None:
        pbi = (ctypes.c_ulonglong * 6)()
        nt.NtQueryInformationProcess(wt.HANDLE(self.hproc), 0, pbi, 48, None)
        peb = pbi[1]
        self.wpm(peb + 2, b"\x00")
        old = self.rpm(peb + 0xBC, 4) or b"\x00" * 4
        flags = struct.unpack("<I", old)[0] & ~0x70
        self.wpm(peb + 0xBC, struct.pack("<I", flags))
        self.events.append({"event": "peb_hidden", "peb": hex(peb)})

    def sample_until_located(self) -> None:
        """Let the unpacker advance, then pause the worker and scan it."""
        if self.step_va is not None or self.sample_thread is None:
            return
        for _attempt in range(100):
            if k32.WaitForSingleObject(self.hproc, 0) == 0:
                return
            time.sleep(0.001)
            if k32.SuspendThread(self.sample_thread) == 0xFFFFFFFF:
                return
            try:
                self.scan_spine()
            except RuntimeError:
                k32.ResumeThread(self.sample_thread)
                continue
            for thread_id, thread_handle in list(self.threads.items()):
                self.arm(thread_handle, thread_id)
            k32.ResumeThread(self.sample_thread)
            self.events.append({"event": "sample_located"})
            return

    def arm(self, handle: int, tid: int) -> None:
        self.ctx.get(handle)
        if not self.visible:
            self.ctx["Dr0"] = self.nqip_bp
        if tid in self.return_bp:
            self.ctx["Dr1"] = self.return_bp[tid]
        else:
            self.ctx["Dr1"] = 0
        self.ctx["Dr2"] = self.step_va or 0
        self.ctx["Dr3"] = self.aes_va or 0
        dr7 = self.ctx["Dr7"]
        for index, value in enumerate((self.ctx["Dr0"], self.ctx["Dr1"],
                                       self.ctx["Dr2"], self.ctx["Dr3"])):
            dr7 = (dr7 | DR_ENABLE[index]) if value else (dr7 & ~DR_ENABLE[index])
            # RW=00, LEN=00 for execute breakpoints in the four 4-bit lanes.
            dr7 &= ~(0xF << (16 + index * 4))
        self.ctx["Dr7"] = dr7
        self.ctx.set(handle)

    def scan_spine(self) -> None:
        """Find step_in, block_cache_open, and AES-GCM by call-graph shape."""
        counts = {}
        mbi = MEMORY_BASIC_INFORMATION64()
        addr = 0
        while addr < 0x7FFFFFFFF000:
            got = k32.VirtualQueryEx(self.hproc, ctypes.c_void_p(addr),
                                     ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not got:
                addr += 0x1000
                continue
            base = int(mbi.BaseAddress)
            size = int(mbi.RegionSize)
            if (mbi.State == 0x1000 and size <= 0x4000000
                    and mbi.Protect & 0xF0):
                pos = 0
                while pos < size:
                    want = min(size - pos, 0x40000)
                    chunk = self.rpm(base + pos, want) or b""
                    for i in range(len(chunk) - 8):
                        if chunk[i:i + 4] != b"\x48\x8b\xcb\xe8":
                            continue
                        site = base + pos + i
                        rel = struct.unpack_from("<i", chunk, i + 4)[0]
                        target = site + 8 + rel
                        counts[target] = counts.get(target, 0) + 1
                    pos += want
            addr = base + max(size, 0x1000)
        if not counts:
            raise RuntimeError("no spine step-in call fan-in found")
        step_va = max(counts.items(), key=lambda item: item[1])[0]
        code = self.rpm(step_va, 0x100) or b""
        calls = _near_calls(code, step_va, len(code))
        if not calls:
            raise RuntimeError("step-in candidate has no block-fetch call")
        fetch_ip = calls[0][1]
        code = self.rpm(fetch_ip, 0x180) or b""
        calls = _near_calls(code, fetch_ip, len(code))
        if len(calls) < 2:
            raise RuntimeError("block-fetch candidate lacks cache-open call")
        open_va = calls[1][1]
        code = self.rpm(open_va, 0x700) or b""
        calls = _near_calls(code, open_va, len(code))
        if len(calls) < 5:
            raise RuntimeError("block-cache-open lacks the AES call site")
        # evict, find_block, evict, derive_material, AES-GCM, wipe...
        # Break on the call site rather than the callee entry: all eight
        # arguments are fully materialized there and the site is unambiguous.
        aes_va = calls[4][0]
        self.step_va, self.open_va, self.aes_va = step_va, open_va, aes_va
        self.events.append({
            "event": "locator", "step_in_va": hex(self.step_va),
            "block_open_va": hex(self.open_va), "aes_gcm_va": hex(self.aes_va),
            "step_in_fanin": counts[self.step_va],
        })

    def locator_ready(self, current_handle: int) -> bool:
        if self.step_va is None:
            try:
                self.scan_spine()
            except RuntimeError:
                return False
            for thread_id, thread_handle in list(self.threads.items()):
                self.arm(thread_handle, thread_id)
        self.ctx.get(current_handle)
        return True

    def _cache(self, vm: int) -> tuple[int, dict] | None:
        vm_bytes = self.rpm(vm, VM_READ_SIZE) or b""
        candidates = []
        for off in range(0, len(vm_bytes) - 8, 8):
            ptr = _read_u64(vm_bytes, off)
            if vm < ptr < vm + len(vm_bytes):
                candidates.append((off, ptr))
        if not candidates:
            return None
        # The generated VM layout permutes the field, but the cache ABI itself
        # is fixed and spine_window is the only qword pointing back into vm.
        _off, window = candidates[0]
        cache = window - CACHE_WINDOW_OFF
        raw = self.rpm(cache + CACHE_CURRENT_INDEX, 16)
        if not raw:
            return None
        index, code_off, size, _valid = struct.unpack("<IIII", raw)
        return window, {"index": index, "code_offset": code_off, "size": size}

    def capture_block(self, tid: int, vm: int, when: str) -> None:
        found = self._cache(vm)
        if not found:
            self.events.append({"event": "capture_miss", "tid": tid, "when": when})
            return
        window, meta = found
        if meta["index"] == 0xFFFFFFFF or not meta["size"]:
            return
        plain = self.rpm(window, meta["size"]) or b""
        name = f"block_{len(self.blocks):03d}_idx{meta['index']:04d}.bin"
        (self.outdir / name).write_bytes(plain)
        rec = {"tid": tid, "when": when, "file": name,
               "bytes": len(plain), "sha256": __import__("hashlib").sha256(plain).hexdigest(),
               **meta}
        if self.pending_keys:
            rec["derived_key"] = self.pending_keys.pop(0)
        self.blocks.append(rec)
        self.events.append({"event": "block", **rec})

    def on_nqip(self, handle: int) -> None:
        c = self.ctx
        cls = c["Rdx"] & 0xFFFFFFFF
        if cls == 7:
            self.wpm(c["R8"], b"\x00" * 8)
            c["Rax"] = 0
            c["Rip"] = self.nqip_ret
        elif cls == 0x1E:
            self.wpm(c["R8"], b"\x00" * 8)
            c["Rax"] = 0xC0000353
            c["Rip"] = self.nqip_ret
        elif cls == 0x1F:
            self.wpm(c["R8"], struct.pack("<I", 1))
            c["Rax"] = 0
            c["Rip"] = self.nqip_ret
        # Other classes continue at the checked instruction and execute the
        # real syscall/int2e path unchanged.

    def on_step_in(self, tid: int, handle: int) -> None:
        self.steps += 1
        self.capture_block(tid, self.ctx["Rcx"], "before")
        ret = self.rpm(self.ctx["Rsp"], 8)
        if ret:
            self.return_bp[tid] = struct.unpack("<Q", ret)[0]
            self.ctx["Dr1"] = self.return_bp[tid]
            self.ctx["Dr7"] |= DR_ENABLE[1]

    def on_aes(self) -> None:
        self.events.append({"event": "aes_site", "rip": hex(self.ctx["Rip"])})
        stack = self.rpm(self.ctx["Rsp"], 72) or b""
        # At the call site the caller's four home slots are still register
        # shadows; stack args begin at +0x20: tag, out_pt, aad, aad_size.
        aad_size = _read_u64(stack, 0x38) if len(stack) >= 0x40 else 0
        if aad_size != BLOCK_AAD_SIZE:
            return
        key = self.rpm(self.ctx["Rcx"], 32) or b""
        nonce = self.rpm(self.ctx["Rdx"], 12) or b""
        self.pending_keys.append({
            "key_hex": key.hex(), "nonce_hex": nonce.hex(),
            "ciphertext_va": hex(self.ctx["R8"]),
            "ciphertext_size": self.ctx["R9"],
        })
        self.events.append({"event": "key", "key_sha256": __import__("hashlib").sha256(key).hexdigest(),
                            "nonce_hex": nonce.hex(), "ct_size": self.ctx["R9"]})

    def run(self) -> dict:
        self.outdir.mkdir(parents=True, exist_ok=True)
        si = STARTUPINFO(); si.cb = ctypes.sizeof(si)
        pi = PROCESS_INFORMATION()
        if not k32.CreateProcessW(self.exe, None, None, None, False,
                                DEBUG_ONLY_THIS_PROCESS, None,
                                os.path.dirname(self.exe), ctypes.byref(si),
                                ctypes.byref(pi)):
            raise OSError(ctypes.get_last_error())
        self.hproc = pi.hProcess
        ev = ctypes.create_string_buffer(256)
        exit_code = None
        started = time.time()
        while True:
            if not k32.WaitForDebugEvent(ev, INFINITE):
                raise OSError(ctypes.get_last_error())
            code, pid, tid = struct.unpack_from("<III", ev.raw, 0)
            status = DBG_CONTINUE
            if code == 3:
                hfile, _hp, ht, base = struct.unpack_from("<QQQQ", ev.raw, 16)
                self.base = base
                self.threads[tid] = ht
                if hfile:
                    k32.CloseHandle(hfile)
                if not self.visible:
                    self.hide_peb()
                self.arm(ht, tid)
                self.sample_needed = True
                self.sample_thread = ht
            elif code == 2:
                ht = struct.unpack_from("<Q", ev.raw, 16)[0]
                self.threads[tid] = ht
                self.arm(ht, tid)
            elif code == 6:
                hfile = struct.unpack_from("<Q", ev.raw, 16)[0]
                if hfile:
                    k32.CloseHandle(hfile)
            elif code == 4:
                self.threads.pop(tid, None)
            elif code == 5:
                exit_code = struct.unpack_from("<I", ev.raw, 16)[0]
                k32.ContinueDebugEvent(pid, tid, DBG_CONTINUE)
                break
            elif code == 1:
                exc_code = struct.unpack_from("<I", ev.raw, 16)[0]
                exc_addr = struct.unpack_from("<Q", ev.raw, 32)[0]
                handle = self.threads.get(tid)
                if exc_code == EXCEPTION_SINGLE_STEP and handle:
                    self.ctx.get(handle)
                    if exc_addr == self.nqip_bp and not self.visible:
                        cls = self.ctx["Rdx"] & 0xFFFFFFFF
                        self.events.append({"event": "nqip", "class": hex(cls)})
                        if cls in (7, 0x1E, 0x1F):
                            self.locator_ready(handle)
                        self.on_nqip(handle)
                    elif self.step_va and exc_addr == self.step_va:
                        self.on_step_in(tid, handle)
                    elif tid in self.return_bp and exc_addr == self.return_bp[tid]:
                        self.return_bp.pop(tid)
                        self.ctx["Dr1"] = 0
                        self.ctx["Dr7"] &= ~DR_ENABLE[1]
                        self.capture_block(tid, self.ctx["Rbx"], "after")
                    elif self.aes_va and exc_addr == self.aes_va:
                        self.on_aes()
                    self.ctx["EFlags"] |= 0x10000
                    self.ctx["EFlags"] &= ~0x100
                    self.ctx["Dr6"] = 0
                    self.ctx.set(handle)
                    if len(self.blocks) >= self.max_blocks:
                        k32.TerminateProcess(self.hproc, 0xDEAD)
                elif exc_code == EXCEPTION_BREAKPOINT:
                    status = DBG_CONTINUE
                else:
                    status = DBG_EXCEPTION_NOT_HANDLED
                    self.events.append({"event": "exception", "code": hex(exc_code),
                                        "address": hex(exc_addr), "tid": tid})
            k32.ContinueDebugEvent(pid, tid, status)
            if self.sample_needed and self.step_va is None:
                self.sample_needed = False
                self.sample_until_located()
        result = {
            "exe": self.exe, "exit_code": exit_code,
            "elapsed_sec": round(time.time() - started, 3),
            "entry_rva": hex(self.entry_rva),
            "step_in_va": None if self.step_va is None else hex(self.step_va),
            "block_open_va": None if self.open_va is None else hex(self.open_va),
            "aes_gcm_va": None if self.aes_va is None else hex(self.aes_va),
            "block_faultins": self.steps,
            "captured_blocks": self.blocks,
            "events": self.events,
        }
        (self.outdir / "stage5_trace.json").write_text(json.dumps(result, indent=1),
                                                      encoding="utf-8")
        k32.CloseHandle(pi.hThread)
        k32.CloseHandle(pi.hProcess)
        return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("packed_exe")
    ap.add_argument("outdir", type=Path)
    ap.add_argument("--visible", action="store_true",
                    help="do not hide or spoof debugger channels")
    ap.add_argument("--max-blocks", type=int, default=256)
    args = ap.parse_args()
    result = Tracer(args.packed_exe, args.outdir, visible=args.visible,
                    max_blocks=args.max_blocks).run()
    print(json.dumps({k: result[k] for k in (
        "exit_code", "elapsed_sec", "entry_rva", "step_in_va",
        "block_open_va", "aes_gcm_va", "block_faultins")}, indent=1))
    print(f"captured_blocks={len(result['captured_blocks'])} "
          f"max_block_bytes={max((b['bytes'] for b in result['captured_blocks']), default=0)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
