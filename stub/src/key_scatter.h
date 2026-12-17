/*
 * Lethe stub -- key_scatter.h
 *
 * Dynamic key-fragment scattering. After the runtime AES key is derived it is
 * split into 8 fragments that are scattered across independent, randomly-offset
 * VirtualAlloc'd pages (each fragment XOR-masked with its own pad, buried in a
 * page of random noise). Fragment-bearing hardware pages are VirtualLock'd so
 * they cannot enter the pagefile, and the descriptor table is XOR-encrypted at
 * rest. The intent: no single contiguous memory dump captures the whole key,
 * and the fragments relocate between section decrypts.
 *
 * Freestanding / no-CRT: implemented with Win32 (VirtualAlloc/VirtualFree),
 * crypto_csprng (ProcessPrng) and MSVC intrinsics (__stosb/__movsb) only.
 */
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Initialize key scattering: splits the 32-byte key into 8 fragments,
   scatters them across random VirtualAlloc'd pages with XOR encryption.
   ZEROS the input key buffer after scattering. Returns 0 on success. */
int key_scatter_init(uint8_t key[32]);

/* Reassemble the key from scattered fragments into out_key.
   Caller MUST zero out_key after use. Returns 0 on success. */
int key_scatter_get(uint8_t out_key[32]);

/* XOR a 32-byte value into the scattered key in place, fragment by fragment,
   without reassembling it. Used to add the server shard after scattering, so
   the complete key never exists in one buffer. Returns 0 on success. */
int key_scatter_fold(const uint8_t delta[32]);

/* Migrate all fragments to new random locations with new XOR pads.
   Call between section decrypts to keep fragments moving. */
void key_scatter_migrate(void);

/* Destroy all fragments: zero pages, free memory, wipe state. */
void key_scatter_destroy(void);

/* Permanently revoke this process instance's scattered key and release all
   backing pages. Subsequent get/init calls fail; repeated calls are safe. */
void key_scatter_invalidate(void);

#ifdef __cplusplus
}
#endif
