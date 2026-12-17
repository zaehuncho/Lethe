/*
 * system_bcrypt.h -- CNG (bcrypt.dll) bound at run time from System32 only.
 *
 * bcrypt.dll is not a KnownDLL, so a static import of it is resolved through
 * the ordinary DLL search order and a bcrypt.dll planted in the application
 * folder wins (red-team RR-3). The packed EXE must not import any DLL the
 * loader would take from the application folder, and KR2 key-release secrets
 * must not pass through a module the search order can substitute.
 *
 * Including this header (after nothing else that calls BCrypt*) therefore
 * redirects every BCrypt* call in the translation unit to a function table
 * filled from %SystemRoot%\System32\bcrypt.dll, loaded by full path with
 * LOAD_LIBRARY_SEARCH_SYSTEM32 (so its own dependencies also come from
 * System32). Call sites keep their CNG names and NTSTATUS checks; when the
 * table cannot be filled every call returns STATUS_DLL_NOT_FOUND, which each
 * caller already treats as a failure.
 *
 * Header-only (one table per translation unit, filled on first use) so the
 * stub, the bootstrap and the fuzz harness that
 * compile key_release_crypto.c need no extra source file. Never call these
 * from a packed DLL's StubDllMain: the KR2 path is EXE-only.
 */
#ifndef LETHE_SYSTEM_BCRYPT_H
#define LETHE_SYSTEM_BCRYPT_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u
#endif
#define LETHE_SYSTEM_BCRYPT_NOT_FOUND ((NTSTATUS)0xC0000135L) /* STATUS_DLL_NOT_FOUND */

typedef struct LetheSystemBcrypt {
    NTSTATUS (WINAPI *OpenAlgorithmProvider)(BCRYPT_ALG_HANDLE *, LPCWSTR,
                                             LPCWSTR, ULONG);
    NTSTATUS (WINAPI *CloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
    NTSTATUS (WINAPI *CreateHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *,
                                  PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    NTSTATUS (WINAPI *HashData)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
    NTSTATUS (WINAPI *FinishHash)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
    NTSTATUS (WINAPI *DestroyHash)(BCRYPT_HASH_HANDLE);
    NTSTATUS (WINAPI *GenerateKeyPair)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *,
                                       ULONG, ULONG);
    NTSTATUS (WINAPI *FinalizeKeyPair)(BCRYPT_KEY_HANDLE, ULONG);
    NTSTATUS (WINAPI *ImportKeyPair)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE,
                                     LPCWSTR, BCRYPT_KEY_HANDLE *, PUCHAR,
                                     ULONG, ULONG);
    NTSTATUS (WINAPI *ExportKey)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR,
                                 PUCHAR, ULONG, ULONG *, ULONG);
    NTSTATUS (WINAPI *DestroyKey)(BCRYPT_KEY_HANDLE);
    NTSTATUS (WINAPI *SetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG,
                                   ULONG);
    NTSTATUS (WINAPI *SecretAgreement)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE,
                                       BCRYPT_SECRET_HANDLE *, ULONG);
    NTSTATUS (WINAPI *DeriveKey)(BCRYPT_SECRET_HANDLE, LPCWSTR,
                                 BCryptBufferDesc *, PUCHAR, ULONG, ULONG *,
                                 ULONG);
    NTSTATUS (WINAPI *DestroySecret)(BCRYPT_SECRET_HANDLE);
    NTSTATUS (WINAPI *GenerateSymmetricKey)(BCRYPT_ALG_HANDLE,
                                            BCRYPT_KEY_HANDLE *, PUCHAR, ULONG,
                                            PUCHAR, ULONG, ULONG);
    NTSTATUS (WINAPI *KeyDerivation)(BCRYPT_KEY_HANDLE, BCryptBufferDesc *,
                                     PUCHAR, ULONG, ULONG *, ULONG);
    NTSTATUS (WINAPI *VerifySignature)(BCRYPT_KEY_HANDLE, VOID *, PUCHAR,
                                       ULONG, PUCHAR, ULONG, ULONG);
    NTSTATUS (WINAPI *Decrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID *,
                               PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
} LetheSystemBcrypt;

static LetheSystemBcrypt lethe_system_bcrypt_table;
static volatile LONG lethe_system_bcrypt_ready;

static FARPROC lethe_system_bcrypt_proc(HMODULE module, const char *name)
{
    return module ? GetProcAddress(module, name) : NULL;
}

/* Fill *t from System32's bcrypt.dll. Returns nonzero on success. No
   InitOnce callback: the stub is grafted into hosts that may enforce CFG, and
   a stub function called back through ntdll is not a registered call target. */
static int lethe_system_bcrypt_fill(LetheSystemBcrypt *t)
{
    static const WCHAR leaf[] = L"\\bcrypt.dll";
    WCHAR path[MAX_PATH + 16];
    HMODULE module;
    UINT n, i;
    void **slot;

    /* Full System32 path: a module already loaded under the base name
       "bcrypt.dll" from some other folder is never reused. */
    n = GetSystemDirectoryW(path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return 0;
    for (i = 0; i < sizeof(leaf) / sizeof(leaf[0]); ++i)
        path[n + i] = leaf[i];
    module = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
        return 0;

#define LETHE_SB_BIND(field, name) \
    *(FARPROC *)&t->field = lethe_system_bcrypt_proc(module, name)
    LETHE_SB_BIND(OpenAlgorithmProvider, "BCryptOpenAlgorithmProvider");
    LETHE_SB_BIND(CloseAlgorithmProvider, "BCryptCloseAlgorithmProvider");
    LETHE_SB_BIND(CreateHash, "BCryptCreateHash");
    LETHE_SB_BIND(HashData, "BCryptHashData");
    LETHE_SB_BIND(FinishHash, "BCryptFinishHash");
    LETHE_SB_BIND(DestroyHash, "BCryptDestroyHash");
    LETHE_SB_BIND(GenerateKeyPair, "BCryptGenerateKeyPair");
    LETHE_SB_BIND(FinalizeKeyPair, "BCryptFinalizeKeyPair");
    LETHE_SB_BIND(ImportKeyPair, "BCryptImportKeyPair");
    LETHE_SB_BIND(ExportKey, "BCryptExportKey");
    LETHE_SB_BIND(DestroyKey, "BCryptDestroyKey");
    LETHE_SB_BIND(SetProperty, "BCryptSetProperty");
    LETHE_SB_BIND(SecretAgreement, "BCryptSecretAgreement");
    LETHE_SB_BIND(DeriveKey, "BCryptDeriveKey");
    LETHE_SB_BIND(DestroySecret, "BCryptDestroySecret");
    LETHE_SB_BIND(GenerateSymmetricKey, "BCryptGenerateSymmetricKey");
    LETHE_SB_BIND(KeyDerivation, "BCryptKeyDerivation");
    LETHE_SB_BIND(VerifySignature, "BCryptVerifySignature");
    LETHE_SB_BIND(Decrypt, "BCryptDecrypt");
#undef LETHE_SB_BIND

    /* Every entry is required; a partial table is never published. */
    slot = (void **)t;
    for (i = 0; i < sizeof(*t) / sizeof(void *); ++i) {
        if (!slot[i]) {
            FreeLibrary(module);
            return 0;
        }
    }
    return 1;   /* the module stays loaded for the life of the process */
}

/* The filled table, or NULL when System32's bcrypt.dll cannot be bound (a
   later call retries). Racing first calls fill identical tables. */
static const LetheSystemBcrypt *lethe_system_bcrypt(void)
{
    LetheSystemBcrypt t;
    if (InterlockedCompareExchange(&lethe_system_bcrypt_ready, 0, 0) == 1)
        return &lethe_system_bcrypt_table;
    if (!lethe_system_bcrypt_fill(&t))
        return NULL;
    lethe_system_bcrypt_table = t;
    InterlockedExchange(&lethe_system_bcrypt_ready, 1);
    return &lethe_system_bcrypt_table;
}

#define LETHE_SB_CALL(field, ...)                                   \
    (lethe_system_bcrypt()                                          \
         ? lethe_system_bcrypt()->field(__VA_ARGS__)                \
         : LETHE_SYSTEM_BCRYPT_NOT_FOUND)

#define BCryptOpenAlgorithmProvider(...) LETHE_SB_CALL(OpenAlgorithmProvider, __VA_ARGS__)
#define BCryptCloseAlgorithmProvider(...) LETHE_SB_CALL(CloseAlgorithmProvider, __VA_ARGS__)
#define BCryptCreateHash(...) LETHE_SB_CALL(CreateHash, __VA_ARGS__)
#define BCryptHashData(...) LETHE_SB_CALL(HashData, __VA_ARGS__)
#define BCryptFinishHash(...) LETHE_SB_CALL(FinishHash, __VA_ARGS__)
#define BCryptDestroyHash(...) LETHE_SB_CALL(DestroyHash, __VA_ARGS__)
#define BCryptGenerateKeyPair(...) LETHE_SB_CALL(GenerateKeyPair, __VA_ARGS__)
#define BCryptFinalizeKeyPair(...) LETHE_SB_CALL(FinalizeKeyPair, __VA_ARGS__)
#define BCryptImportKeyPair(...) LETHE_SB_CALL(ImportKeyPair, __VA_ARGS__)
#define BCryptExportKey(...) LETHE_SB_CALL(ExportKey, __VA_ARGS__)
#define BCryptDestroyKey(...) LETHE_SB_CALL(DestroyKey, __VA_ARGS__)
#define BCryptSetProperty(...) LETHE_SB_CALL(SetProperty, __VA_ARGS__)
#define BCryptSecretAgreement(...) LETHE_SB_CALL(SecretAgreement, __VA_ARGS__)
#define BCryptDeriveKey(...) LETHE_SB_CALL(DeriveKey, __VA_ARGS__)
#define BCryptDestroySecret(...) LETHE_SB_CALL(DestroySecret, __VA_ARGS__)
#define BCryptGenerateSymmetricKey(...) LETHE_SB_CALL(GenerateSymmetricKey, __VA_ARGS__)
#define BCryptKeyDerivation(...) LETHE_SB_CALL(KeyDerivation, __VA_ARGS__)
#define BCryptVerifySignature(...) LETHE_SB_CALL(VerifySignature, __VA_ARGS__)
#define BCryptDecrypt(...) LETHE_SB_CALL(Decrypt, __VA_ARGS__)

#endif /* LETHE_SYSTEM_BCRYPT_H */
