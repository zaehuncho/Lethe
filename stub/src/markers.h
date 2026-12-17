/*
 * Lethe per-pack marker block -- canonical C mirror of packer/variance.py.
 *
 * Every two-sided constant that used to be a fixed literal (domain strings,
 * magics, section-name checks, the env knob, the tamperguard self-test vector)
 * lives in g_lethe_markers. At pack time the builder scans the stub image for
 * LETHE_MARKERS_SENTINEL and overwrites the whole struct with per-pack values
 * (HKDF-derived from the pack's variance seed), so no fixed identifying bytes
 * ship in two different packed outputs. The sentinel placeholder itself is
 * also overwritten -- it exists only in the prebuilt stub, never in output.
 *
 * Both files MUST stay byte-for-byte identical. Little-endian, x64.
 * Do NOT edit this struct layout without editing packer/variance.py in
 * lockstep; the ABI tests assert the two agree.
 */
#ifndef LETHE_MARKERS_H
#define LETHE_MARKERS_H

#include <stdint.h>

/* Compile-time placeholder filling g_lethe_markers.sentinel: the builder scans
 * the stub's writable sections for these 16 bytes to locate the block, then
 * overwrites the entire struct (including the sentinel) with per-pack bytes. */
#define LETHE_MARKERS_SENTINEL {                                        \
    'L','M','A','R','K','-','S','E','N','T','I','N','E','L','!','\x01' }
#define LETHE_MARKERS_SENTINEL_LEN 16u
#define LETHE_MARKERS_ABI         2u

/* Fixed field widths -- the builder and the stub must agree byte-for-byte.
 * String fields are raw bytes (no NUL semantics unless noted); env_name is
 * NUL-terminated with env_name[0]==0 disabling the override entirely. */
#define LETHE_MARKER_PI_MAGIC_LEN      8u
#define LETHE_MARKER_HKDF_CODEHASH_LEN 12u
#define LETHE_MARKER_HKDF_SECTION_LEN  14u
#define LETHE_MARKER_HKDF_META_LEN     14u
#define LETHE_MARKER_HKDF_SHARD_LEN    14u
#define LETHE_MARKER_AAD_DOMAIN_LEN    16u
#define LETHE_MARKER_DVM_INFO_LEN      22u  /* sizeof("LetheDvm*NonceV1")-1 */
#define LETHE_MARKER_DVPG_MAGIC_LEN    4u
#define LETHE_MARKER_VSG3_MAGIC_LEN    4u
#define LETHE_MARKER_RECIPE_MAGIC_LEN  8u
#define LETHE_MARKER_SECTION_NAME_LEN  8u
#define LETHE_MARKER_ENV_NAME_LEN      32u
#define LETHE_MARKER_TG_INPUT_LEN      35u
/* Launch-bound (KR2) shard path: NUL-terminated domain strings and wire
 * frame magics. The anchor tag replaces the g_kr2_anchor scan sentinel in
 * output -- nothing reads it at runtime. */
#define LETHE_MARKER_KR2_ANCHOR_DOMAIN_LEN 18u  /* "lethe-kr2-anchor\n" + NUL */
#define LETHE_MARKER_KR2_SALT_DOMAIN_LEN   20u  /* HKDF salt domain + NUL */
#define LETHE_MARKER_KR2_INFO_DOMAIN_LEN   34u  /* HKDF info domain + NUL */
#define LETHE_MARKER_KR2_HELLO_MAGIC_LEN   4u
#define LETHE_MARKER_KR2_GRANT_MAGIC_LEN   4u

#pragma pack(push, 1)

typedef struct LetheMarkers {
    uint8_t  sentinel[16];          /* compile-time placeholder; random at pack */
    uint32_t abi;                   /* = LETHE_MARKERS_ABI */
    uint8_t  pi_magic[8];           /* must equal PackInfo.magic after patching */
    /* HKDF domain/info bytes (crypto.c + derive_key VM program) */
    uint8_t  hkdf_codehash[12];     /* -> derive_key.vasm info via arg */
    uint8_t  hkdf_section[14];      /* lethe_derive_section_key info prefix */
    uint8_t  hkdf_meta[14];         /* lethe_derive_meta_key info */
    uint8_t  hkdf_shard[14];        /* reserved: server-shard key info */
    /* metadata-envelope AAD domain (metadata_aad.c) */
    uint8_t  meta_aad[16];
    /* paged-VM envelope domains (bytecode_pages.c) */
    uint8_t  dvm_meta_info[22];     /* HKDF info for the meta key */
    uint8_t  dvm_page_info[22];     /* HKDF info for per-page keys */
    uint8_t  dvm_meta_aad[16];      /* page-table GCM AAD domain */
    uint8_t  dvm_page_aad[16];      /* page-envelope AAD domain */
    uint8_t  dvpg_magic[4];         /* paged-VM envelope header magic */
    /* server-shard broker frame magic (pe_loader.c VSG3) */
    uint8_t  vsg3_magic[4];
    /* load-config preservation (load_config_binding.c) */
    uint8_t  lcfg_recipe_magic[8];  /* recipe header magic */
    uint8_t  lcfg_section_name[8];  /* live .lcfg section's output name */
    /* stub_main.c unwind registration */
    uint8_t  unwind_section_name[8];/* grafted .pdata's output name */
    /* memguard idle-cadence env knob; [0]==0 disables the lookup */
    uint8_t  env_name[32];
    /* tamperguard integrity-MAC KAT vector (tamperguard.c). NOT an integrity
     * check: a boot-time sanity proof that the SHA256/MAC pipeline computes
     * the construction the builder pinned. tg_input[0:16] is the KAT key and
     * tg_input[16:35] the message; tg_kat is the 32-bit-truncated
     * crypto_integrity_mac (digest[0:4] little-endian). */
    uint8_t  tg_input[35];
    uint32_t tg_kat;                /* MAC(tg_input[0:16], tg_input[16:35])[0:4]le */
    /* launch-bound shard path (launch_release.c + bootstrap/key_release_crypto.c) */
    uint8_t  kr2_anchor_domain[18]; /* SHA-256(domain || pubkey) anchor mask */
    uint8_t  kr2_salt_domain[20];   /* KR2 HKDF salt domain + NUL */
    uint8_t  kr2_info_domain[34];   /* KR2 HKDF info domain + NUL */
    uint8_t  kr2_hello_magic[4];    /* outbound hello frame magic */
    uint8_t  kr2_grant_magic[4];    /* inbound grant frame magic */
    uint8_t  reserved[27];          /* future fields; random at pack */
} LetheMarkers;

#pragma pack(pop)

typedef char _lethe_assert_markers[(sizeof(LetheMarkers) == 384) ? 1 : -1];

extern volatile LetheMarkers g_lethe_markers;

#endif /* LETHE_MARKERS_H */
