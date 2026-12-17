#pragma once
/*
 * Clang 13 (heroims/obfuscator) declares __movsb in <intrin.h> as static
 * inline but OLLVM obfuscation passes can prevent the definition from being
 * emitted, causing an undefined symbol at link time.
 *
 * Fix: redirect __movsb calls to memcpy (stubrt.c provides the real symbol;
 * built with -fno-builtin so the byte loop won't recurse). __stosb is a Clang
 * builtin and links correctly — no override needed.
 *
 * Include AFTER <windows.h>/<intrin.h>.
 */
#ifdef __clang__
void *__cdecl memcpy(void *, const void *, size_t);
void *__cdecl memset(void *, int, size_t);
#define __movsb(d, s, n) memcpy((d), (s), (n))
#define __stosb(d, v, n) memset((d), (v), (n))
#else
#pragma intrinsic(__movsb, __stosb)
#endif

/*
 * ENDBR64 landing-pad helper.
 *
 * CET-IBT (forward-edge CFI) requires every indirect-call target start with
 * the F3 0F 1E FA (endbr64) 4-byte opcode; without it a CET-IBT-strict process
 * takes #CP and dies. The instruction is a NOP on pre-Tiger-Lake / pre-Zen-3
 * silicon, so the pad costs nothing on older hardware.
 *
 * The stub uses this at the entry of every C function whose address escapes
 * to the Windows loader or exception machinery (TLS callbacks, VEH handlers),
 * complementing the hand-written endbr64 pads in the public ASM entry points
 * (entry_thunks.asm, daedalus_x64_thunk.asm, daedalus_trampoline.asm).
 *
 * The stub is also compiled with /CETIBT under MSVC so any additional
 * address-taken C function emits a landing pad automatically; this macro is
 * belt-and-suspenders for the specific callbacks whose contract is "the OS
 * will reach you by indirect call".
 */
#ifdef __clang__
#  if __has_builtin(__builtin_ia32_endbr64)
#    define LETHE_ENDBR64() __builtin_ia32_endbr64()
#  else
#    define LETHE_ENDBR64() __asm__ __volatile__("endbr64")
#  endif
#else
#  include <immintrin.h>  /* _endbr64 declaration; part of the CET intrinsics */
#  define LETHE_ENDBR64() _endbr64()
#endif
