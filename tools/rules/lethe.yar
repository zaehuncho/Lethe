/*
 * Lethe identity record (docs/IDENTIFYING_LETHE_OUTPUT.md, packer/identity_record.py).
 *
 * Every Lethe pack written with identity record version 1 or later carries a
 * 64-byte record at file offset 0x80, between the DOS stub and the PE
 * signature, which starts at 0xC0. This rule matches that record.
 *
 * A match says a file was packed by Lethe. It does not say the file is safe or
 * who packed it: judge that by its Authenticode signature. The record is a
 * label, not proof, and can be copied into any file; tools/identify_lethe.py
 * also checks the CRC and the pack's layout. Packs from before record version 1
 * have no record; identify_lethe.py still recognises them from the marker
 * block and layout.
 */

rule Lethe_Packed_PE
{
    meta:
        description = "PE file packed by Lethe (identity record v1)"
        reference = "docs/IDENTIFYING_LETHE_OUTPUT.md"
        record_offset = "0x80"

    strings:
        $id = "LETHE-ID"

    condition:
        uint16(0) == 0x5A4D and
        uint32(0x3C) == 0xC0 and
        uint32(0xC0) == 0x00004550 and
        $id at 0x80 and
        uint16(0x88) == 1 and           // record_version
        uint16(0x8A) == 0x40 and        // record_size
        (uint16(0x8E) == 1 or uint16(0x8E) == 2)   // kind: EXE or DLL pack
}

rule Lethe_Packed_DLL
{
    meta:
        description = "DLL packed by Lethe (identity record v1, kind 2)"
        reference = "docs/IDENTIFYING_LETHE_OUTPUT.md"

    condition:
        Lethe_Packed_PE and uint16(0x8E) == 2
}
