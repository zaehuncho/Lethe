"""Run scalar-double instructions on the live CPU. Not a test.

`run(op, cases)` executes one real instruction per case under the case's MXCSR
and returns the case stream of tests/fp64_corpus.py. The loop is a few dozen
bytes of machine code assembled once per instruction and called through
ctypes, so a million cases take milliseconds and no compiler is needed.

Only masked modes may be run: an unmasked SSE exception here would be raised
inside the Python process.
"""
from __future__ import annotations

import ctypes
import os
import platform
from array import array

import fp64_corpus as corpus

_INSTRUCTION = {
    # xmm0 = a, xmm1 = b; the value captured is rax.
    "addsd": "addsd xmm0, xmm1; movq rax, xmm0",
    "subsd": "subsd xmm0, xmm1; movq rax, xmm0",
    "mulsd": "mulsd xmm0, xmm1; movq rax, xmm0",
    "divsd": "divsd xmm0, xmm1; movq rax, xmm0",
    "maxsd": "maxsd xmm0, xmm1; movq rax, xmm0",
    "minsd": "minsd xmm0, xmm1; movq rax, xmm0",
    "sqrtsd": "sqrtsd xmm0, xmm1; movq rax, xmm0",
    "comisd": "comisd xmm0, xmm1; mov eax, 0",
    "ucomisd": "ucomisd xmm0, xmm1; mov eax, 0",
    "cvtsi2sd64": "cvtsi2sd xmm0, r10; movq rax, xmm0",
    "cvtsi2sd32": "cvtsi2sd xmm0, r10d; movq rax, xmm0",
    "cvttsd2si32": "cvttsd2si eax, xmm1",
    "cvttsd2si64": "cvttsd2si rax, xmm1",
    "cvtss2sd": "cvtss2sd xmm0, xmm1; movq rax, xmm0",
    "cvtsd2ss": "cvtsd2ss xmm0, xmm1; movd eax, xmm0",
}

# rcx = cases (u64 a, b, mxcsr), rdx = out (u64 value, mxcsr | eflags << 32),
# r8 = count. All six arithmetic flags are set before the instruction.
_LOOP = """
    sub rsp, 0x18
    stmxcsr dword ptr [rsp]
next:
    test r8, r8
    jz done
    movq xmm0, qword ptr [rcx]
    movq xmm1, qword ptr [rcx + 8]
    mov r10, qword ptr [rcx + 8]
    push {flags}
    popfq
    ldmxcsr dword ptr [rcx + 16]
    {instruction}
    pushfq
    pop r9
    stmxcsr dword ptr [rsp + 8]
    mov qword ptr [rdx], rax
    and r9d, {flags}
    shl r9, 32
    mov r11d, dword ptr [rsp + 8]
    or r9, r11
    mov qword ptr [rdx + 8], r9
    add rcx, 24
    add rdx, 16
    dec r8
    jmp next
done:
    ldmxcsr dword ptr [rsp]
    add rsp, 0x18
    ret
"""

_routines: dict[str, object] = {}


def available() -> bool:
    return os.name == "nt" and platform.machine().upper() in ("AMD64", "X86_64")


def cpu_name() -> str:
    return platform.processor() or "unknown"


def _assemble(op: str) -> bytes:
    from iced_x86 import Decoder, Mnemonic
    from keystone import KS_ARCH_X86, KS_MODE_64, Ks

    if op.startswith("raw:"):
        # Exact instruction bytes operating on xmm0 (a) and xmm1 (b), e.g. an
        # encoding with redundant prefixes no assembler would emit.
        emitted = ".byte " + ", ".join(f"0x{b:02x}" for b in bytes.fromhex(op[4:]))
        text = _LOOP.format(instruction=emitted + "; movq rax, xmm0",
                            flags=corpus.EFLAGS_MASK)
        encoded, _count = Ks(KS_ARCH_X86, KS_MODE_64).asm(text)
        return bytes(encoded)
    text = _LOOP.format(instruction=_INSTRUCTION[op], flags=corpus.EFLAGS_MASK)
    encoded, _count = Ks(KS_ARCH_X86, KS_MODE_64).asm(text)
    code = bytes(encoded)
    # The assembler is not trusted to have picked the instruction under test.
    wanted = {
        "cvtsi2sd64": Mnemonic.CVTSI2SD, "cvtsi2sd32": Mnemonic.CVTSI2SD,
        "cvttsd2si32": Mnemonic.CVTTSD2SI, "cvttsd2si64": Mnemonic.CVTTSD2SI,
    }.get(op, getattr(Mnemonic, op.upper(), None))
    found = [ins for ins in Decoder(64, code) if ins.mnemonic == wanted]
    assert len(found) == 1, f"{op}: expected exactly one {op} in the runner"
    return code


def _routine(op: str):
    if op in _routines:
        return _routines[op]
    code = _assemble(op)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.VirtualAlloc.restype = ctypes.c_void_p
    kernel32.VirtualAlloc.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
    kernel32.VirtualProtect.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32)]
    memory = kernel32.VirtualAlloc(None, 4096, 0x3000, 0x04)      # RW
    if not memory:
        raise OSError(ctypes.get_last_error(), "VirtualAlloc failed")
    ctypes.memmove(memory, code, len(code))
    old = ctypes.c_uint32()
    if not kernel32.VirtualProtect(memory, 4096, 0x20, ctypes.byref(old)):  # RX
        raise OSError(ctypes.get_last_error(), "VirtualProtect failed")
    function = ctypes.CFUNCTYPE(
        None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64)(memory)
    _routines[op] = function
    return function


def run_array(op: str, inputs: array) -> array:
    """`inputs` holds u64 triples (a, b, mxcsr); returns the case stream."""
    if not available():
        raise RuntimeError("the hardware runner needs Windows on x64")
    count, remainder = divmod(len(inputs), 3)
    assert remainder == 0
    for index in range(2, len(inputs), 3):
        mxcsr = inputs[index]
        if mxcsr & ~0xFFFF or (mxcsr & 0x1F80) != 0x1F80:
            raise ValueError(f"refusing unmasked or reserved MXCSR 0x{mxcsr:X}")
    out = array("Q", bytes(16 * count))
    if count:
        in_address, _ = inputs.buffer_info()
        out_address, _ = out.buffer_info()
        _routine(op)(in_address, out_address, count)
    return out


def run(op: str, cases) -> array:
    inputs = array("Q")
    for a, b, mxcsr in cases:
        inputs.extend((a & corpus.MASK64, b & corpus.MASK64, mxcsr))
    return run_array(op, inputs)


def run_one(op: str, a: int, b: int, mxcsr: int) -> tuple[int, int, int]:
    """-> (value, mxcsr_out, eflags) of one instruction on this CPU."""
    stream = run(op, [(a, b, mxcsr)])
    return stream[0], stream[1] & 0xFFFFFFFF, stream[1] >> 32
