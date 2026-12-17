# Contributing to Lethe

Thank you for helping improve Lethe. Contributions should remain focused on
protecting and validating software that contributors own or are authorized to
test.

## Development setup

Use Python 3.12 and install the locked development environment:

```powershell
uv sync --frozen --group dev
```

Run the Python suites before opening a pull request:

```powershell
uv run pytest -q -p no:cacheprovider --ignore=tests/test_lifter.py
uv run pytest tests/test_lifter.py -q -p no:cacheprovider -p no:faulthandler
```

A change to a parser that reads hostile input (the broker pipe frames, KR2,
the shard server's endpoints, PE parsing) should also get a long fuzz run;
see [`fuzz/README.md`](fuzz/README.md).

Native changes must also follow the clean-build and round-trip validation in
[`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md). Do not replace tracked
prebuilt binaries or generated opcode files unless the pull request explains
the provenance, exact build command, toolchain, and reproducibility checks.

## Pull requests

- Keep each change focused and include tests for behavior changes.
- Describe security, compatibility, and release implications.
- Update documentation when commands or user-visible behavior change.
- Do not commit build outputs, credentials, private keys, certificates, or
  user-specific paths and data.
- Run the relevant checks and report any validation that could not be run.

Report security issues privately as described in [`SECURITY.md`](SECURITY.md),
not through a public pull request.

## Out of scope

Lethe protects programs from being copied, tampered with and reverse
engineered. Pull requests whose main use is helping a program avoid security
products or analysis are closed, including:

- detecting sandboxes, virtual machines or analysis environments in order to
  behave differently there;
- delays or timers meant to outlast automated analysis;
- checks or behaviour aimed at a particular security product;
- injecting code into other processes, or downloading or loading code that is
  not part of the packed program;
- removing, disguising or making optional the identity record, or otherwise
  making packs harder for `tools/identify_lethe.py` or the YARA rule to
  recognise;
- tuning the stub or the output layout so that a security product stops
  flagging it. False positives go to the vendor (README, "AV / Authenticode").

Unless explicitly stated otherwise, contributions intentionally submitted for
inclusion are licensed under the Apache License 2.0 in accordance with the
repository's [`LICENSE`](LICENSE).
