#ifndef LETHE_PE_LOADER_H
#define LETHE_PE_LOADER_H

#include "pack_info.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Measure the mapped image for the code-hash key binding: the whole mapped
 * stub .text (page-rounded) plus the headers, TLS directory, import
 * descriptors and relocation table the Windows loader acted on (the exact
 * recipe is packer/container.py image_measurement). Call it FIRST, before any
 * call through the IAT; pe_loader_run refuses to run without it and derives
 * the key from this measurement, not a later one. Returns 0 on success. */
int pe_loader_measure(void *image_base, const volatile PackInfo *pi);

int pe_loader_run(void *image_base, volatile PackInfo *pi, void **out_oep);

/* After pe_loader_run failed: the NTSTATUS the Windows loader would report
 * for the same cause (STATUS_DLL_NOT_FOUND, STATUS_ENTRYPOINT_NOT_FOUND, ...)
 * when an import could not be bound, else 0. */
uint32_t pe_loader_failure_status(void);

void pe_loader_tls_anchor_dispatch(void *image_base, DWORD reason,
                                   void *reserved);
void pe_loader_tls_dll_detach(DWORD reason, void *reserved);

/* The protected entry point lives in the loader's read-only state page
 * (pe_loader.c). seal: NULL clears; nonzero on failure. sealed: NULL when
 * none is recorded; fast-fails on a target outside the protected image. */
int pe_loader_seal_entry(void *entry, void *image_base, uint32_t image_size);
void *pe_loader_sealed_entry(void);

#ifdef __cplusplus
}
#endif

#endif /* LETHE_PE_LOADER_H */
