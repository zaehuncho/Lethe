/* Canonical format-v2 metadata AES-GCM AAD serializer. */
#ifndef LETHE_METADATA_AAD_H
#define LETHE_METADATA_AAD_H

#include <stdint.h>
#include "pack_info.h"

#define LETHE_METADATA_AAD_SIZE 156u

/* Writes exactly LETHE_METADATA_AAD_SIZE canonical little-endian bytes: the
 * marker domain, the critical PackInfo fields, then the 32-byte image
 * measurement (pe_loader_measure). Binding the measurement here means a file
 * whose headers or stub code were edited fails the metadata tag even when
 * aes_key_enc was re-derived for the new measurement, so retargeting a build
 * to edited code needs the metadata re-sealed (decrypt and re-pack), not a
 * 32-byte fix-up. Mirrors packer/container.py build_metadata_aad. */
int lethe_metadata_aad_build(
    const PackInfo *pi,
    const uint8_t measurement[32],
    uint8_t out[LETHE_METADATA_AAD_SIZE]);

#endif /* LETHE_METADATA_AAD_H */
