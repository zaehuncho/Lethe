#ifndef LETHE_LAUNCH_RELEASE_H
#define LETHE_LAUNCH_RELEASE_H

#include <stdint.h>

/* Launch-bound server shard (PackInfo flag LETHE_FLAG_SERVER_SHARD_KR2).
 *
 * The stub makes a fresh P-256 key and challenge for this launch and writes
 *     "VSH4" | u16le 4 | u16le 97 | client_ephemeral_key[65] | challenge[32]
 * to stdout (a pipe). The broker gets the server to seal the shard to that key
 * and returns, then closes, on stdin:
 *     "VSG4" | u16le 4 | u16le req_len | u16le resp_len | KR2 request | KR2 response
 * The stub requires the request to carry its own key and challenge, the
 * response to be signed by the release key baked into g_kr2_anchor, and the
 * grant to be inside its <=300 s lifetime by the system clock, then opens the
 * 32-byte shard. The broker relays sealed bytes only and never holds the shard.
 *
 * Returns 0 on success with ``fold`` = HKDF-SHA256(ikm = shard, salt = the
 * per-pack anchor domain, info = the baked release key) (crypto.h
 * lethe_kr2_anchor_fold); nonzero and a zeroed ``fold`` on any failure. The
 * shard itself never leaves this function. The packer folded the same value
 * into the unpack key, so swapping only the release key fails closed: a shard
 * that folds to the original value under another key would be an HKDF
 * preimage. Someone who knows the shard can still rewrite aes_key_enc as well
 * and run the build from releases they sign (red-team RT-1/RT-2, open).
 */
int lethe_launch_release(uint8_t fold[32]);

#endif
