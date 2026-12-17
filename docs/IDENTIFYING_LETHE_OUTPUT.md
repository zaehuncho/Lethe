# Identifying Lethe output, and auditing what a pack reveals

Two tools, with opposite jobs:

| Tool | Question it answers | Who it is for |
|---|---|---|
| `tools/identify_lethe.py` | Was this file packed by Lethe, and by which stub build? | Analysts, incident responders, security vendors, and anyone who receives a packed file |
| `tools/payload_leak_audit.py` | Does this pack give away the program it protects? | Whoever packs a program, before shipping it |

Lethe output is meant to be recognisable. Marker variance
(`docs/MARKER_VARIANCE.md`) removes fixed literals from a pack; it does not
make a pack hard to recognise, and nothing in the project should claim that
it does. A program protected with Lethe should be judged by who signed it, so
sign what you ship (Authenticode). Identification says how a file was built.
It says nothing about whether the file is safe.

## 1. `tools/identify_lethe.py`

```
python tools/identify_lethe.py file.exe [more.exe ...]
python tools/identify_lethe.py --json file.exe
```

It reads the file only. Nothing is executed, and no key is needed. Exit status
is 0 if every file given is Lethe output, 1 if at least one is not, and 2 if
any file could not be read (the others are still reported).

### Verdicts

| Verdict | `artifact` | Meaning |
|---|---|---|
| `lethe` | `pack` | A valid identity record (section 1a), and at least 2 of the 4 layout checks |
| `lethe` | `pack` | No identity record (a pack from before record version 1, or one whose header was rewritten), but a marker block that passes its self-check and at least 2 of the 4 layout checks |
| `lethe` | `stub-image` | A marker block that still holds the packer's sentinel: the stub DLL before packing, or a program built from the stub's sources (the project's own unit-test programs are reported this way) |
| `likely-lethe` | `pack` | No identity record and no marker block, but at least 3 of the 4 layout checks. Expect this for a pack that has been damaged or altered |
| `not-lethe` | none | Neither. This includes a file that carries a valid marker block but fewer than 2 layout checks, such as an ordinary program a block has been copied into; the reason line says so |

### 1a. The identity record

Every pack carries a documented 64-byte record at file offset `0x80`, between
the DOS stub and the PE signature (`e_lfanew` is `0xC0`). Windows never reads
that area. `packer/identity_record.py` writes it; the tool carries its own
reader so that it runs without the packer, and `tests/test_identity_record.py`
keeps the two in step.

| Offset | Size | Field | Value |
|---|---|---|---|
| `0x00` | 8 | magic | `LETHE-ID` |
| `0x08` | 2 | record version | 1 |
| `0x0A` | 2 | record size | 64 |
| `0x0C` | 2 | container format | `packer.container.FORMAT_VERSION` |
| `0x0E` | 2 | kind | 1 = EXE pack, 2 = DLL pack |
| `0x10` | 16 | packer version | ASCII, NUL-padded |
| `0x20` | 28 | reserved | zero |
| `0x3C` | 4 | CRC-32 | of bytes `0x00`-`0x3B` |

The record is a label, not proof. Anyone can copy it into another file, and its
CRC only catches accidental damage, so the tool still asks for at least 2 of
the 4 layout checks before it says `lethe`. A record in a file without that
layout is reported as copied. The record says how a file was built; it does
not say the file is safe or who built it. Judge that by its signature.

It deliberately holds nothing about the protected program, the pack's options
or the customer (red-team RR-23 and RR-26 are about what headers must not
reveal).

**YARA.** `tools/rules/lethe.yar` matches the record: rule `Lethe_Packed_PE`
for any pack, and `Lethe_Packed_DLL` for DLL packs. It checks the MZ and PE
signatures, `e_lfanew == 0xC0`, the magic at `0x80`, the record version and
size, and the kind. It does not check the CRC or the layout; use
`identify_lethe.py` for a verdict. Packs from before record version 1 have no
record, and the rule does not match them.

### The marker block check

Every pack carries one 384-byte `LetheMarkers` block (`stub/src/markers.h`,
`packer/variance.py`) in a writable section of the grafted stub. Its values are
drawn fresh for each pack, but two things are the same in every pack:

- the ABI word at offset 16 (currently 2);
- a CRC-32 at offset 273 over the 35 bytes before it. The stub's tamper
  monitor, when it is enabled, checks those 35 bytes against that CRC.

The tool accepts a block only when both hold. A candidate that is not a marker
block passes by chance about once in 2^32 tries.

`tests/test_identify_and_leak_audit.py::test_marker_fields_are_where_the_packer_puts_them`
generates a block with the packer and reads each field the tool uses back out
of it, so a layout change that moves one fails that test. A new ABI value must
be added to `MARKERS_ABIS`.

### The layout checks

Most packs pass all four. Each can be absent from a real pack, which is why the
verdict asks for three.

| Check | What it looks for | When a real pack lacks it |
|---|---|---|
| `placeholder_sections` | Before the section the entry point is in, an empty, writable, uninitialised section: one of the original program's sections, kept at its address for the stub to fill in | Not seen |
| `drawn_section_names` | At least three section names of the form `.` plus seven characters of `a-z0-9` | Not seen |
| `entry_in_drawn_code_section` | The entry point is in an executable section with such a name: the grafted stub | Not seen |
| `ciphertext_section` | After that section, a read-only initialised-data section of at least 256 bytes with entropy above 7.5 bits per byte: the encrypted payload | When the payload is small: its section is then mostly padding, and the entropy falls below the threshold. Packs of `return_entry_exe.exe` and `noentry_dll.dll` are examples |

### The stub build id

For a pack and for a stub image, the tool also prints a stub build id: the
SHA-256 of the section holding the stub's code, after zeroing the one value in
it that differs from pack to pack (the HKDF info the packer writes into the
derive-key program, which is `hkdf_codehash` from the marker block XORed with
`0xA5`). Every pack made with one stub has the same id, and the stub DLL gives
the same id, so a pack can be matched to the stub that made it and with it to
a Lethe release.

Only the code section is hashed. Two stubs that differ only in their data
would share an id. No id is given when there is no marker block, because the
per-pack value cannot then be located.

### How it was measured

On 2026-12-14, against the corpus the runtime red team built
(`redteam/identity/` in the `redteam-runtime` worktree): 920 packs and 1,617
ordinary 64-bit PE files from Windows, MSVC, the Windows SDK, Python and Git.
The 920 packs are 30 inputs under 12 option sets, three packs of each with the
shipped stub and one with a rebuilt stub, less the combinations the packer
refuses.

| Input | Result |
|---|---|
| 920 packs | 920 `lethe`, `pack`. 840 pass all four layout checks and 80 pass three; the check that fails is `ciphertext_section` every time |
| The same 920 packs with the marker block overwritten with zeros | 920 `likely-lethe` |
| 1,617 ordinary files | 1,617 `not-lethe`. 1,609 pass no layout check and 8 pass one |
| Stub build id | one id for all 685 packs made with the shipped stub, a different one for all 235 made with a rebuilt stub |

Those packs were made from an earlier commit of this branch. On the current
tree, 20 fresh packs were checked: every EXE and DLL in `tests/build`, plus
the sample with anti-debug, tamper monitor and hardening, and
`return_entry_exe.exe` with the memory guard. All 20 are `lethe`, `pack`, and
all share one stub build id, which is also the id the stub DLL gives.

An independent reviewer separately ran the identifier over 19,055 ordinary
PE32+ files and found none reported as Lethe.

### Limits

- The verdict rests on the format. A file edited until neither rule holds is
  reported `not-lethe`. Whether such a file still runs was not tested.
- A pack with a small payload has only three layout checks. If its marker
  block is also damaged and one more check fails, it is reported `not-lethe`.
- Only PE32+ (64-bit) files are examined, since Lethe packs nothing else.
- The YARA rule (`tools/rules/lethe.yar`) matches the identity record only, so
  a pack whose record was overwritten is found by this tool's layout checks
  but not by the rule.
- The file is read into memory whole.

## 2. `tools/payload_leak_audit.py`

```
python tools/payload_leak_audit.py original.exe packed.exe --stub lethe_stub_x64.dll
python tools/payload_leak_audit.py original.exe packed.exe --stub lethe_stub_x64.dll --strict
```

It reads the packed file as someone without the key would, and looks for the
original program in it.

| Class | What is looked for | Effect on exit status |
|---|---|---|
| Content | Bytes of the original's sections in the clear; the original's ASCII and UTF-16 strings in the clear; an overlay (for example a COFF symbol table) appended unchanged | 1 |
| Public by design | Data Windows has to read before the stub runs, which the packer keeps readable: the Control Flow Guard tables, the volatile metadata tables and the dynamic value relocation table named by the load config; a DLL's export directory; import names that the packed file's own import table carries (a packed DLL keeps the original's static imports so the loader can resolve them) | none; reported |
| Metadata | The original's link timestamp, section names and linker version copied into the packed file's headers | 3, with `--strict` only |

Exit status 0 means clean, and 2 means a file could not be read or is not a PE
file.

Pass `--stub`. A program and the stub are usually built with the same compiler,
so they share runtime code and strings; without the stub to compare against,
those shared bytes are reported as content leaks. Anything also present in the
stub is not counted. A string is also not counted when it is exactly the name
of one of the packed file's own imports. A longer string that merely contains
an import name is counted.

Not counted, on purpose: the resource section (stored readable so that
Explorer and the loader can use icons, version information and the manifest),
and the header values the loader needs unchanged (subsystem, stack and heap
reserves, DllCharacteristics, image size, section addresses).

### What it finds today

On the same 20 fresh packs, with `--stub`: no content leak in any. What they
report as public by design:

| Packs | Public by design |
|---|---|
| 7 of the 12 EXE hosts | the GuardCF function table; two of them also the volatile metadata tables |
| 5 of the 6 DLLs | the export directory |
| 5 of the 6 DLLs | import names in the packed file's own import table |
| 2 of the 6 DLLs | the volatile metadata tables |

All 20 report the three metadata items, so all 20 fail `--strict`. Those items
are the header half of red-team findings RR-23 and RR-26. When they are fixed,
`--strict` should pass, and can then be made the default.

A MinGW input packed with `--keep-overlay` fails on content: its 45 KB symbol
table is appended unchanged (red-team finding RR-9). That was checked before
the last revision of the tool and not repeated after it.

### Limits

- **Sampled.** Up to 4,096 evenly spaced 24-byte windows per section, skipping
  windows with fewer than 12 distinct byte values, and strings of 10 or more
  characters, longest first. A leak that falls between two sampled windows and
  contains no string is missed. Short tables of small numbers often have fewer
  than 12 distinct byte values and are then not sampled at all.
- **A search budget.** At most 20,000 searches per run, of which at most
  12,000 are windows. When the budget runs out the remaining, shorter strings
  are not checked, and the output says how many.
- **Run time** grows with the number of searches times the size of the packed
  file: about 0.05 s for the sample hosts, tens of seconds for a 5 MB DLL with
  thousands of strings, and minutes if the packed file is hundreds of
  megabytes.
- **Strings match as whole runs.** A string is found only if the whole run of
  printable characters it sits in appears in the packed file. An ASCII string
  directly followed by a UTF-16 one is read as a single longer string.
- **PackInfo and lengths are not examined.** The original entry point, image
  size and options are readable in PackInfo (RR-23), and ciphertext lengths
  track the original's compressed section sizes (RR-26). Neither is checked.
- **One pack at a time.** It does not test whether two packs of the same input
  can be linked.
- **Public by design is taken from the original's headers.** Data that the
  load config or the export directory of the original names is treated as
  public wherever it appears in the pack.

## 3. `tools/fingerprint_audit.py`

Unchanged, except that `LKR2ANCH` is no longer in its list of literals. That
sentinel is how the packer finds the launch-bound anchor in the stub. Only
launch-bound packs overwrite it, so every plain and static-shard pack failed
the gate on it. The gate now passes those packs while they still contain the
literal, and no longer checks that a launch-bound pack has covered it.

`docs/MARKER_VARIANCE.md` still says the packer overwrites the sentinel. That
is true only of launch-bound packs, and the sentence needs the same
correction.
