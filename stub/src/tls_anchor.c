/* Minimal freestanding TLS directory for the grafted stub.
 *
 * This mirrors the small portion of the MSVC CRT's tlssup.c that a /NODEFAULTLIB
 * image needs. The callback is always safe before unpack: its loader-side
 * dispatcher observes inactive zero-initialized state and returns. Once the
 * protected TLS recipe is committed, the same callback supplies the original
 * image's full process/thread lifecycle.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>

#include "tls_anchor.h"
#include "pe_loader.h"
#include "stub_hooks.h"   /* memguard_thread_gate / memguard_owns_current_thread */

#pragma section(".tls$AAA", long, read, write)
#pragma section(".tls$ZZZ", long, read, write)
#pragma section(".rdata$T", long, read)

/*
 * CET-IBT landing-pad contract.
 *
 * Windows reaches this callback through the TLS directory's callback array
 * via an indirect call -- CET-IBT demands an endbr64 landing pad (F3 0F 1E FA)
 * before the first real instruction. MSVC x64 has no user-visible _endbr64()
 * intrinsic in its public headers (and no inline asm on x64), so the landing
 * pad lives in a sibling ASM shim: cet_wrappers.asm::lethe_stub_tls_callback.
 * That shim emits `endbr64; jmp lethe_stub_tls_callback_impl`. The TLS
 * callback array below points at the shim, which is the only address that
 * ever escapes to the Windows loader. See docs/MITIGATION_PRESERVATION.md §1.
 */
extern void NTAPI lethe_stub_tls_callback(PVOID module, DWORD reason,
                                          PVOID reserved);  /* ASM shim */

void NTAPI lethe_stub_tls_callback_impl(PVOID module, DWORD reason,
                                        PVOID reserved)
{
    if (reason == DLL_THREAD_ATTACH || reason == DLL_THREAD_DETACH) {
        /* memguard's sweep worker is the stub's thread, not the program's. */
        if (memguard_owns_current_thread())
            return;
        /* Hold a new thread here, before any protected code, while a memguard
         * sweep has the rest of the process frozen. No-op otherwise. */
        if (reason == DLL_THREAD_ATTACH)
            memguard_thread_gate();
    }
    pe_loader_tls_anchor_dispatch(module, reason, reserved);
}

__declspec(allocate(".tls$AAA"))
static uint8_t s_orion_tls_reserve[ORION_STUB_TLS_ALLOCATION_SIZE] = {0};
__declspec(allocate(".tls$ZZZ"))
static uint8_t s_orion_tls_end = 0;

__declspec(allocate(".rdata$T"))
static PIMAGE_TLS_CALLBACK const s_orion_tls_callbacks[2] = {
    lethe_stub_tls_callback,
    NULL
};

DWORD _tls_index = 0;

__declspec(allocate(".rdata$T"))
const IMAGE_TLS_DIRECTORY64 _tls_used = {
    (ULONGLONG)(ULONG_PTR)&s_orion_tls_reserve[0],
    (ULONGLONG)(ULONG_PTR)&s_orion_tls_end,
    (ULONGLONG)(ULONG_PTR)&_tls_index,
    (ULONGLONG)(ULONG_PTR)&s_orion_tls_callbacks[0],
    0,
    0
};

#pragma comment(linker, "/INCLUDE:_tls_used")

DWORD lethe_stub_tls_index(void)
{
    return _tls_index;
}
