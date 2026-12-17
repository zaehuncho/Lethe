#include "keystore.h"

#include "codec.h"
#include "hash.h"
#include "util.h"

#include <windows.h>
#include <ncrypt.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

const wchar_t *ks_provider(const keystore *ks)
{
    return ks->tpm ? MS_PLATFORM_CRYPTO_PROVIDER : MS_KEY_STORAGE_PROVIDER;
}

static int open_key(const keystore *ks, const wchar_t *name, NCRYPT_PROV_HANDLE *prov,
                    NCRYPT_KEY_HANDLE *key)
{
    SECURITY_STATUS st = NCryptOpenStorageProvider(prov, ks_provider(ks), 0);
    if (st != ERROR_SUCCESS) {
        err_set_win("opening the key storage provider", (unsigned long)st);
        return -1;
    }
    st = NCryptOpenKey(*prov, key, name, 0, NCRYPT_SILENT_FLAG);
    if (st != ERROR_SUCCESS) {
        NCryptFreeObject(*prov);
        err_set_win("opening a device key (was it deleted?)", (unsigned long)st);
        return -1;
    }
    return 0;
}

/* ERROR_SUCCESS when the key is gone (deleted now, or never there). */
static SECURITY_STATUS delete_named(NCRYPT_PROV_HANDLE prov, const wchar_t *name)
{
    NCRYPT_KEY_HANDLE key = 0;
    SECURITY_STATUS st = NCryptOpenKey(prov, &key, name, 0, NCRYPT_SILENT_FLAG);
    if (st == NTE_BAD_KEYSET) return ERROR_SUCCESS;
    if (st != ERROR_SUCCESS) return st;
    st = NCryptDeleteKey(key, 0);            /* frees the handle on success */
    if (st != ERROR_SUCCESS) NCryptFreeObject(key);
    return st;
}

static SECURITY_STATUS set_dword(NCRYPT_KEY_HANDLE key, const wchar_t *property, DWORD value,
                                 DWORD flags)
{
    return NCryptSetProperty(key, property, (PBYTE)&value, sizeof(value), flags);
}

static SECURITY_STATUS create_one(NCRYPT_PROV_HANDLE prov, int tpm, const wchar_t *alg,
                                  const wchar_t *name, DWORD usage, DWORD bits)
{
    NCRYPT_KEY_HANDLE key = 0;
    SECURITY_STATUS st = NCryptCreatePersistedKey(prov, &key, alg, name, 0, 0);
    if (st != ERROR_SUCCESS) return st;
    if (bits) st = set_dword(key, NCRYPT_LENGTH_PROPERTY, bits, 0);
    if (st == ERROR_SUCCESS) st = set_dword(key, NCRYPT_KEY_USAGE_PROPERTY, usage, 0);
    /* TPM keys can never be exported; make the software key match. */
    if (st == ERROR_SUCCESS && !tpm)
        st = set_dword(key, NCRYPT_EXPORT_POLICY_PROPERTY, 0, NCRYPT_PERSIST_FLAG);
    if (st == ERROR_SUCCESS) st = NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG);
    if (st != ERROR_SUCCESS) {
        NCryptFreeObject(key);
        delete_named(prov, name);
        return st;
    }
    NCryptFreeObject(key);
    return ERROR_SUCCESS;
}

static int try_provider(keystore *ks, int tpm)
{
    NCRYPT_PROV_HANDLE prov = 0;
    SECURITY_STATUS st;
    uint8_t suffix[8], probe[32], sealed[512], back[32];
    size_t sealed_len = 0;
    sbuf hex;
    int padding;

    ks->tpm = tpm;
    st = NCryptOpenStorageProvider(&prov, ks_provider(ks), 0);
    if (st != ERROR_SUCCESS) {
        err_set_win(tpm ? "opening the TPM key storage provider" : "opening the software KSP",
                    (unsigned long)st);
        return -1;
    }
    random_bytes(suffix, sizeof(suffix));
    sb_init(&hex);
    sb_hex(&hex, suffix, sizeof(suffix));
    swprintf(ks->seal_name, 64, L"LetheShardBroker-%hs-seal", sb_cstr(&hex));
    swprintf(ks->tls_name, 64, L"LetheShardBroker-%hs-tls", sb_cstr(&hex));
    sb_free(&hex);

    st = create_one(prov, tpm, BCRYPT_RSA_ALGORITHM, ks->seal_name, NCRYPT_ALLOW_DECRYPT_FLAG,
                    2048);
    if (st != ERROR_SUCCESS) {
        err_set_win("creating the device sealing key", (unsigned long)st);
        NCryptFreeObject(prov);
        return -1;
    }
    st = create_one(prov, tpm, BCRYPT_ECDSA_P256_ALGORITHM, ks->tls_name,
                    NCRYPT_ALLOW_SIGNING_FLAG, 0);
    if (st != ERROR_SUCCESS) {
        err_set_win("creating the TLS client key", (unsigned long)st);
        delete_named(prov, ks->seal_name);
        NCryptFreeObject(prov);
        return -1;
    }
    NCryptFreeObject(prov);

    /* Pick the OAEP hash this provider supports by sealing and opening a probe. */
    random_bytes(probe, sizeof(probe));
    for (padding = 0; padding < 2; padding++) {
        ks->sha1_padding = padding;
        if (ks_seal_seed(ks, probe, sealed, sizeof(sealed), &sealed_len) == 0
            && ks_unseal_seed(ks, sealed, sealed_len, back) == 0
            && memcmp(back, probe, sizeof(probe)) == 0) {
            secure_zero(back, sizeof(back));
            secure_zero(probe, sizeof(probe));
            return 0;
        }
    }
    ks_delete(ks);
    err_set("the %s cannot seal with RSA-OAEP", tpm ? "TPM" : "software KSP");
    return -1;
}

int ks_create(keystore *ks, int force_software)
{
    memset(ks, 0, sizeof(*ks));
    if (!force_software) {
        if (try_provider(ks, 1) == 0) return 0;
        eprintf("broker: WARNING: no usable TPM (%s).\n"
                "broker: WARNING: the device keys are held by the Microsoft Software Key "
                "Storage Provider instead: non-exportable, but not hardware-bound.\n",
                err_get());
    } else {
        eprintf("broker: WARNING: --software-keys: the device keys are held by the Microsoft "
                "Software Key Storage Provider: non-exportable, but not hardware-bound.\n");
    }
    return try_provider(ks, 0);
}

static void oaep(const keystore *ks, BCRYPT_OAEP_PADDING_INFO *info)
{
    info->pszAlgId = ks->sha1_padding ? BCRYPT_SHA1_ALGORITHM : BCRYPT_SHA256_ALGORITHM;
    info->pbLabel = NULL;
    info->cbLabel = 0;
}

int ks_seal_seed(const keystore *ks, const uint8_t seed[32], uint8_t *out, size_t cap,
                 size_t *out_len)
{
    NCRYPT_PROV_HANDLE prov;
    NCRYPT_KEY_HANDLE key;
    BCRYPT_OAEP_PADDING_INFO info;
    DWORD n = 0;
    SECURITY_STATUS st;
    if (open_key(ks, ks->seal_name, &prov, &key)) return -1;
    oaep(ks, &info);
    st = NCryptEncrypt(key, (PBYTE)seed, 32, &info, out, (DWORD)cap, &n,
                       NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    if (st != ERROR_SUCCESS) {
        err_set_win("sealing the device key", (unsigned long)st);
        return -1;
    }
    *out_len = n;
    return 0;
}

int ks_unseal_seed(const keystore *ks, const uint8_t *in, size_t length, uint8_t seed[32])
{
    NCRYPT_PROV_HANDLE prov;
    NCRYPT_KEY_HANDLE key;
    BCRYPT_OAEP_PADDING_INFO info;
    uint8_t out[512];
    DWORD n = 0;
    SECURITY_STATUS st;
    if (open_key(ks, ks->seal_name, &prov, &key)) return -1;
    oaep(ks, &info);
    st = NCryptDecrypt(key, (PBYTE)in, (DWORD)length, &info, out, sizeof(out), &n,
                       NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    if (st != ERROR_SUCCESS || n != 32) {
        secure_zero(out, sizeof(out));
        err_set_win("unsealing the device key", (unsigned long)(st ? st : NTE_BAD_DATA));
        return -1;
    }
    memcpy(seed, out, 32);
    secure_zero(out, sizeof(out));
    return 0;
}

int ks_tls_public(const keystore *ks, uint8_t sec1[65])
{
    NCRYPT_PROV_HANDLE prov;
    NCRYPT_KEY_HANDLE key;
    uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    DWORD n = 0;
    SECURITY_STATUS st;
    if (open_key(ks, ks->tls_name, &prov, &key)) return -1;
    st = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, NULL, blob, sizeof(blob), &n, 0);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    if (st != ERROR_SUCCESS || n != sizeof(blob)
        || ((BCRYPT_ECCKEY_BLOB *)blob)->dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC
        || ((BCRYPT_ECCKEY_BLOB *)blob)->cbKey != 32) {
        err_set_win("reading the TLS public key", (unsigned long)(st ? st : NTE_BAD_KEY));
        return -1;
    }
    sec1[0] = 0x04;
    memcpy(sec1 + 1, blob + sizeof(BCRYPT_ECCKEY_BLOB), 64);
    return 0;
}

const void *ks_client_cert(const keystore *ks, const uint8_t *der, size_t length)
{
    PCCERT_CONTEXT parsed, stored = NULL;
    HCERTSTORE store;
    CRYPT_KEY_PROV_INFO info;
    parsed = CertCreateCertificateContext(X509_ASN_ENCODING, der, (DWORD)length);
    if (!parsed) {
        err_set_win("parsing the device certificate", GetLastError());
        return NULL;
    }
    store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!store || !CertAddCertificateContextToStore(store, parsed, CERT_STORE_ADD_ALWAYS,
                                                    &stored)) {
        err_set_win("staging the device certificate", GetLastError());
        CertFreeCertificateContext(parsed);
        if (store) CertCloseStore(store, 0);
        return NULL;
    }
    CertFreeCertificateContext(parsed);
    memset(&info, 0, sizeof(info));
    info.pwszContainerName = (LPWSTR)ks->tls_name;
    info.pwszProvName = (LPWSTR)ks_provider(ks);
    info.dwProvType = 0;                          /* CNG */
    info.dwKeySpec = 0;     /* CNG key (CERT_NCRYPT_KEY_SPEC is for CERT_KEY_CONTEXT only) */
    info.dwFlags = 0;                             /* per-user key */
    if (!CertSetCertificateContextProperty(stored, CERT_KEY_PROV_INFO_PROP_ID, 0, &info)) {
        err_set_win("binding the TLS key to the certificate", GetLastError());
        CertFreeCertificateContext(stored);
        CertCloseStore(store, 0);
        return NULL;
    }
    CertCloseStore(store, 0);                     /* the context keeps the store alive */
    return stored;
}

void ks_free_cert(const void *cert)
{
    if (cert) CertFreeCertificateContext((PCCERT_CONTEXT)cert);
}

int ks_delete(const keystore *ks)
{
    NCRYPT_PROV_HANDLE prov = 0;
    SECURITY_STATUS st = NCryptOpenStorageProvider(&prov, ks_provider(ks), 0), st2 = 0;
    if (st != ERROR_SUCCESS) {
        err_set_win("opening the key storage provider", (unsigned long)st);
        return -1;
    }
    if (ks->seal_name[0]) st = delete_named(prov, ks->seal_name);
    if (ks->tls_name[0]) st2 = delete_named(prov, ks->tls_name);
    NCryptFreeObject(prov);
    if (st != ERROR_SUCCESS || st2 != ERROR_SUCCESS) {
        err_set_win("deleting the device keys", (unsigned long)(st ? st : st2));
        return -1;
    }
    return 0;
}
