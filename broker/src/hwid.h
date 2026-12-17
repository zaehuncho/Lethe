/* Native HWID reading, the same five readings as tools/shard_broker.py:
 *   cpu    Win32_Processor (first): "Name|Manufacturer|Description"
 *   mb     Win32_ComputerSystemProduct.UUID
 *   os     HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
 *   drive  Win32_DiskDrive with the lowest Index: SerialNumber, .NET-Trim()med
 *   mac    Win32_NetworkAdapter, PhysicalAdapter=True with a MAC, lowest DeviceID
 *          (PowerShell's culture-aware, case-insensitive string order)
 * then hashed by hwid_from_strings (codec.c). */
#ifndef LETHE_BROKER_HWID_H
#define LETHE_BROKER_HWID_H

#include "codec.h"

typedef struct {
    char *cpu, *mb, *os, *drive, *mac;   /* UTF-8, malloc'd, never NULL on success */
} hwid_strings;

int hwid_read_strings(hwid_strings *out);
void hwid_strings_free(hwid_strings *s);
int hwid_read(hwid_vector *out);

#endif
