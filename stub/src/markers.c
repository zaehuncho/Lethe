/*
 * g_lethe_markers -- the per-pack marker block the builder patches in place.
 *
 * The initializer fills sentinel[] with LETHE_MARKERS_SENTINEL so the builder
 * can find the block in the prebuilt image; every other field carries the
 * historical placeholder value so an unpatched (directly-launched) stub still
 * behaves exactly like the pre-variance build. The builder overwrites the
 * entire struct -- sentinel included -- so none of these bytes survive into
 * packed output. volatile keeps the compiler from eliding or reordering.
 */
#include "markers.h"
#include "pack_info.h"

volatile LetheMarkers g_lethe_markers = {
    /* sentinel */ LETHE_MARKERS_SENTINEL,
    /* abi */ LETHE_MARKERS_ABI,
    /* pi_magic */ { 'L','E','T','H','E','0','1','\0' },
    /* hkdf_codehash */
    { 0x8a,0x3c,0x01,0xf7,0x92,0xb5,0x6d,0xe4,0x11,0x0a,0x7f,0x53 },
    /* hkdf_section */
    { 0x8a,0x3c,0x01,0xf7,0x92,0xb5,0x6d,0xe4,0x11,0x0a,0x7f,0x53,0x2e,0x73 },
    /* hkdf_meta */
    { 0x8a,0x3c,0x01,0xf7,0x92,0xb5,0x6d,0xe4,0x11,0x0a,0x7f,0x53,0x2e,0x6d },
    /* hkdf_shard */
    { 0x8a,0x3c,0x01,0xf7,0x92,0xb5,0x6d,0xe4,0x11,0x0a,0x7f,0x53,0x2e,0x67 },
    /* meta_aad */
    { 'L','E','T','H','E','-','M','E','T','A','-','A','A','D','2','\0' },
    /* dvm_meta_info */
    { 'L','e','t','h','e','D','v','m','M','e','t','a','K','e','y',
      'N','o','n','c','e','V','1' },
    /* dvm_page_info */
    { 'L','e','t','h','e','D','v','m','P','a','g','e','K','e','y',
      'N','o','n','c','e','V','1' },
    /* dvm_meta_aad */
    { 'L','e','t','h','e','D','v','m','M','e','t','a','A','A','D','1' },
    /* dvm_page_aad */
    { 'L','e','t','h','e','D','v','m','P','a','g','e','A','A','D','1' },
    /* dvpg_magic */ { 'D','V','P','G' },
    /* vsg3_magic */ { 'V','S','G','3' },
    /* lcfg_recipe_magic */ { 'L','C','F','G','R','T','1','\0' },
    /* lcfg_section_name */ { '.','l','c','f','g','\0','\0','\0' },
    /* unwind_section_name */ { '.','l','p','d','a','t','a','\0' },
    /* env_name */ "LETHE_MEMGUARD_IDLE_MS",
    /* tg_input */
    { 'L','E','T','H','E','-','T','A','M','P','E','R','G','U','A','R','D','-',
      'M','A','C','-','K','A','T','-','V','E','C','T','O','R','-','V','1' },
    /* tg_kat */ 0x7A635BFCu,
    /* kr2_anchor_domain */ "lethe-kr2-anchor\n",
    /* kr2_salt_domain */ "LETHE-KR2-HKDF-SALT",
    /* kr2_info_domain */ "LETHE-KR2-RELEASE-SHARE-AES256GCM",
    /* kr2_hello_magic */ { 'V','S','H','4' },
    /* kr2_grant_magic */ { 'V','S','G','4' },
    /* reserved */ { 0 },
};
