# The `lethe.py` command line

`lethe.py` is the only front end the packer needs. Everything a person does
with it, a script or an AI agent can do the same way:

- every command takes `--json` and then prints JSON, and nothing else, on stdout;
- exit codes are documented below, and 2 always means the arguments were wrong;
- errors carry a stable `code` as well as a message;
- nothing prompts or waits for input.

```
python lethe.py [pack] INPUT [OUTPUT] [options]     protect an EXE (the default command)
python lethe.py identify FILE... [--json]           is this Lethe output, and from which stub?
python lethe.py audit ORIGINAL PACKED --stub DLL [--strict] [--json]
python lethe.py select INPUT [options] [--json]     choose functions to virtualize
python lethe.py report INPUT [--map MAP] [--json]   lift coverage, without packing
python lethe.py doctor [--json]                     can this checkout pack?
python lethe.py commands [--json]                   this list, as data
```

`pack` is the default: if the first argument does not name a command, it is
the input file, so `lethe.py {input} {output}` keeps working for build
pipelines. To pack a file whose name is a command word, write
`lethe.py pack identify` or `lethe.py .\identify`.

`--help` always prints text, with or without `--json`.

Until the stub is promoted (`docs/RELEASE_ENGINEERING_V2.md` §3.4), the packer
refuses the bundled stub. Pack with
`--stub-path stub\build\Release\lethe_stub_x64.dll`; `doctor` says when this
applies.

## `pack --json`: schema `lethe.pack/1`

One document on stdout. With `--verbose`, progress lines go to stderr.

```json
{
  "schema": "lethe.pack/1",
  "ok": true,
  "exit_code": 0,
  "input": "app.exe",
  "output": "app.lethe.exe",
  "original_size": 12800,
  "packed_size": 262144,
  "percent_of_original": 2048.0,
  "elapsed_ms": 346.7,
  "build_id": "ca4299ef...",
  "error": null,
  "lift_verification": null,
  "notes": [],
  "warnings": []
}
```

On failure `ok` is false, `output` is null, and `error` is
`{"code": ..., "message": ...}`. A message from the packing core can be
followed by a traceback; the first line is then `message` and the whole text
is `detail`. The size fields appear only when packing ran. `warnings` lists
what the packed program does differently from the input even though the pack
succeeded: an EXE whose exports are dropped, an input whose Authenticode
signature is not carried over (text mode prints each as `warning: ...` on
stderr).

`lift_verification` is null unless the pack virtualizes functions. Then it is
the pack-time lift-verification report (schema `lethe.lift-verification/1`,
`lifter/lift_verify.py`): whether verification ran (`ran`, `reason`), the x64
reference engine, and per function what was lifted, how the generated states
ended, the instructions and basic blocks they covered, the instruction forms
the lifter accepted that no state exercised, and the first divergence if
there is one. It is present on success, when verification refused the pack,
and when it did not run (`ran` false, `reason` says why): skipped with
`--skip-lift-verification`, or no x64 reference engine is installed. The
engine is Unicorn, a GPL-2.0 development dependency Lethe never ships;
without it a pack with selected functions warns and packs them UNVERIFIED,
unless `--require-lift-verification` asks for a refusal instead
(`lift_verification_unavailable`). Text mode
prints the same report under the summary; `--lift-verification-report FILE`
writes it as JSON to FILE and as text to FILE with a `.txt` suffix.

| Exit | Meaning |
|---|---|
| 0 | packed |
| 1 | packing ran and failed (`pack_failed`, `unsupported_extended_dll_characteristics`, `tls_template_too_large`, `virtualization_coverage_gap`, `virtualization_cfg_preservation_blocked`, `lift_verification_failed`, `lift_verification_inconclusive`, `lift_verification_unavailable`) |
| 2 | the arguments were refused before packing (every other code) |

### Error codes

| Code | Meaning |
|---|---|
| `bad_arguments` | the arguments did not parse (unknown flag, missing input, bad value) |
| `input_not_found` | the input file does not exist |
| `core_import_failed` | `packer.orchestrator` could not be imported (run `doctor`) |
| `pack_failed` | the packer ran and refused or failed; `message` says why |
| `unsupported_extended_dll_characteristics` | the input sets an extended DLL characteristic Lethe cannot carry over, such as `IMAGE_DLLCHARACTERISTICS_EX_HOTPATCH_COMPATIBLE` (relink without `/HOTPATCHCOMPATIBLE`) |
| `tls_template_too_large` | the input's static TLS template is larger than the 4096 bytes the stub holds |
| `virtualization_coverage_gap` | a selected function's section has code with no unwind records; `message` lists the `--virtualization-gap` flags to add |
| `virtualization_cfg_preservation_blocked` | Guard CF/XFG metadata cannot be kept for the selection; `message` names the functions to leave native |
| `lift_verification_failed` | a selected function's lifted program diverged from its original x64 on a generated state; `message` names the function, the state and the first difference, and `lift_verification` holds the full report |
| `lift_verification_inconclusive` | no generated state of a selected function could be compared (every one exceeded the x64 instruction budget or touched the reference VM's own address windows), so nothing about its lift was verified; `message` names the function; leave it native |
| `lift_verification_unavailable` | pack-time lift verification has no x64 reference engine (Unicorn, a development dependency) or cannot model the image; raised without an engine only under `--require-lift-verification`; install the development dependencies, or drop that flag to pack unverified |
| `v1_release_excludes_experimental` | `--v1-release` was combined with an experimental option (the server shard, `--enable-experimental-virtualization`) |
| `v1_release_requires_lift_verification` | `--v1-release` was combined with `--skip-lift-verification` |
| `llvm_obf_driver_missing` | an `--llvm-obf-*` option needs the `lethe-obf` driver, which was not found |
| `server_shard_not_acknowledged` | `--server-shard` without `--enable-experimental-server-shard` |
| `server_shard_acknowledgement_unused` | `--enable-experimental-server-shard` without `--server-shard` |
| `static_shard_flag_misused` | `--allow-static-server-shard` without a static server-shard build |
| `static_shard_not_acknowledged` | a static server-shard build without `--allow-static-server-shard` |
| `selection_args_invalid` | the `--selection-args` file is unreadable, malformed or for another build |
| `selection_map_without_args` | `--selection-map` without `--selection-args` |
| `output_overwrites_selection_args` | the output path is the `--selection-args` file |
| `output_overwrites_selection_map` | the output path is the `--selection-map` file |
| `virtualize_all_conflict` | `--virtualize-all` with another selection source |
| `virtualize_all_missing_acknowledgements` | `--virtualize-all` without the flags it requires; `message` names them |
| `virtualize_all_failed` | `--virtualize-all` could not select (for example, nothing can be virtualized) |
| `whole_binary_filter_without_virtualize_all` | `--virtualize-exclude`, `--virtualize-hot-list` or `--acknowledge-padding-gaps` without `--virtualize-all` |
| `paged_without_selection` | `--virtualize-paged` without a selection |
| `virtualization_not_acknowledged` | `--virtualize-function` without `--enable-experimental-virtualization` or `--v1-release` |
| `virtualization_acknowledgement_unused` | `--enable-experimental-virtualization` without `--virtualize-function` |
| `virtualization_needs_stub_path` | virtualization without an explicit `--stub-path` outside `--v1-release` |
| `proof_acknowledgement_without_selection` | `--virtualization-gap`, `--virtualization-tail-exit` or `--acknowledge-unproven-indirect-targets` without a selection |
| `indirect_targets_not_acknowledged` | `--virtualize-function` without `--acknowledge-unproven-indirect-targets` |
| `virtualization_spec_invalid` | `--virtualize-function` values overlap, repeat or are malformed |
| `strict_dll_search_without_process_hardening` | `--strict-dll-search` without `--process-hardening` |
| `lift_verification_without_selection` | `--skip-lift-verification`, `--require-lift-verification`, `--lift-verification-states` or `--lift-verification-report` without a selection |
| `lift_verification_conflict` | `--skip-lift-verification` with `--require-lift-verification`, `--lift-verification-states` or `--lift-verification-report` |

`tests/test_cli_commands.py` checks that this table names every code
`lethe.py` can raise.

## The other commands

| Command | `--json` prints | Exit codes |
|---|---|---|
| `identify` | one object per file, one per line (JSON Lines). Fields: `docs/IDENTIFYING_LETHE_OUTPUT.md` | 0 every file is Lethe output; 1 at least one is not; 2 a file could not be read |
| `audit` | one document: `content`, `public_by_design`, `metadata` findings | 0 clean; 1 content leak; 2 unreadable or not a PE; 3 metadata leak (with `--strict` only) |
| `select` | the selection document, the same one `--output` writes | 0 selected; 1 failed or `--require-target` missed |
| `report` | the coverage report (`--json` is `--format json`) | 0 reported; 1 failed |
| `doctor` | `lethe.doctor/1`: `ok` and a list of checks, each `ok`, `warn` or `fail` | 0 no check failed; 1 a check failed |
| `commands` | `lethe.commands/1`: each command's summary, JSON output and exit codes | 0 |

When one of these commands fails before producing its own JSON, it prints an
error document instead:

```json
{
  "schema": "lethe.error/1",
  "ok": false,
  "command": "report",
  "exit_code": 2,
  "error": {"code": "bad_arguments", "message": "the following arguments are required: input"}
}
```

Its `code` is `bad_arguments` for exit status 2 from the argument parser, and
`command_failed` otherwise.

## Driving Lethe from an agent

1. Run `lethe.py doctor --json` once, and stop if `ok` is false.
2. Run `lethe.py commands --json` to discover what exists.
3. Pass `--json` to every call, read stdout as JSON, and branch on the exit
   status and `error.code`, not on message text, which may change.

The acknowledgement flags (`--enable-experimental-*`, `--acknowledge-*`) are
decisions about the program being packed. An agent should pass one only when
its user has made that decision, not to get past an error.

## MCP server

`cli/mcp_server.py` offers the same commands as MCP tools for MCP-capable
clients. It needs the optional `mcp` group
(`uv sync --group mcp`, or `pip install "mcp>=2.3,<3"`).

| Tool | Runs | Changes files |
|---|---|---|
| `lethe_doctor` | `doctor` | no |
| `lethe_commands` | `commands` | no |
| `lethe_pack` | `pack` (`input_path`, `output_path`, `stub_path`, `v1_release`, `extra_args`) | writes the output, replacing a file already there |
| `lethe_identify` | `identify` | no |
| `lethe_audit` | `audit` | no |
| `lethe_report` | `report` | no |
| `lethe_select` | `select`; refuses `--output` and `--emit-args` | no |

Each tool runs one `lethe.py <command> --json` in a child process and returns
`{"exit_code": N, "result": <the command's JSON>}`, plus `stderr` when the
command wrote any. So a tool can do only what the command line does, with the
same checks; the server tells the client to leave acknowledgement flags to
the user's decision.

Register the server with your MCP client, pointing it at:

```powershell
python C:\path\to\Lethe\cli\mcp_server.py
```

## Terminal front end

`python cli/tui.py` opens a terminal UI over the same commands (it needs the
optional `tui` group: `uv sync --group tui`, or `pip install "textual>=8.2,<9"`).
Fill in the program, output, stub and options on the left; results appear on
the right in words. It runs `doctor` at start and, until the stub is promoted,
fills in the built stub for you.

| Key | Does |
|---|---|
| F5 | pack |
| F2 | doctor |
| F3 | identify the output (or the program, if there is no output) |
| F4 | audit the output against the original |
| F6 | report lift coverage for the program |
| F9 | also show each command's full JSON |
| Ctrl+L | clear the log |
| Ctrl+Q | quit |

Like the MCP server, it runs each command through `cli/runner.py`, so it can
do only what the command line does.
