# Fuzzing

Fuzz coverage for every parser that reads attacker-controlled input. Each
target has a short default run inside the normal test suite and a knob to run
it long.

| Target | Hostile source | Harness | Default run |
|---|---|---|---|
| `lethe_vsg3_parse`, `lethe_vsg3_read` (`stub/src/broker_frames.c`) | broker pipe on the customer's machine | `fuzz/native`, ASan + libFuzzer | 200k cases |
| `lethe_vsg4_parse`, `lethe_pipe_read_to_eof` (`stub/src/broker_frames.c`) | broker pipe | `fuzz/native` | 200k cases |
| `kr2_parse_request/response/grant/transcript` (`bootstrap/key_release_protocol.c`) | broker pipe | `fuzz/native`, plus a C/Python differential | 200k + 20k cases |
| `kr2_cng_open_release_share`, `kr2_crypto_build_transcript` (`bootstrap/key_release_crypto.c`) | broker pipe | `fuzz/native` | 200k cases |
| Every shard-server endpoint through the WSGI app | network | `tests/test_fuzz_shard_server.py` | 400 requests |
| `envelope.parse`, `HwidVector.from_json`, `protocol.b64d`, `validate_metrics`, KR2 `decode_*` (`packer/key_release_protocol.py`) | network | `tests/test_fuzz_shard_server.py` | 4,000 each |
| `pe_analyze.analyze_pe`, `extract_overlay`, `payload.build_payload` | the file being packed | `tests/test_fuzz_pe_parsing.py` | 300 files |

## Properties

- **Native frames.** No memory error (AddressSanitizer), no slice outside the
  input, every accepted frame re-checked against its own invariants,
  `kr2_cng_open_release_share` never opens a share other than the authentic
  vector's and leaves its output zeroed on failure, and the pipe readers agree
  with the pure parsers on bytes written to a real anonymous pipe (including
  oversize and trailing-byte input). The C and Python KR2 parsers must accept
  exactly the same frames.
- **Shard server.** Every response is a valid 200 or a well-formed JSON error
  with a 4xx status (503 only from `/health`); never a 500 or an exception out
  of the app. Seeds are real requests captured from the reference client, and
  mutated store, grant, release and telemetry bodies are re-signed so the
  checks behind authentication are reached too.
- **PE parsing.** A mutated input either parses or raises `ValueError`; no
  other exception, no crash of the worker process (LIEF is native), no hang,
  no `MemoryError`.

## Running

Python targets (part of the normal suite):

```powershell
.venv\Scripts\python.exe -m pytest tests/test_fuzz_shard_server.py tests/test_fuzz_pe_parsing.py tests/test_fuzz_native_frames.py -q -p no:cacheprovider
# long run, another seed
$env:LETHE_FUZZ_ITERATIONS = "200000"; $env:LETHE_FUZZ_SEED = "7"
```

`LETHE_FUZZ_ITERATIONS` sets the case count of every target (the native
harness included). Failures print the seed and case index. The PE target needs
`tests/build/sample_exe.exe` (`tests/build_samples.ps1`) or
`LETHE_NATIVE_SAMPLE_EXE`; the native targets need CMake and Visual Studio 2022.

Native harness by hand, through CTest:

```powershell
cmake -S fuzz/native -B fuzz/native/build -G "Visual Studio 17 2022" -A x64
cmake --build fuzz/native/build --config Release
ctest --test-dir fuzz/native/build -C Release --output-on-failure
fuzz\native\build\Release\lethe_broker_frames_fuzz.exe tests\vectors 5000000 1
```

libFuzzer (MSVC `/fsanitize=fuzzer,address`):

```powershell
cmake -S fuzz/native -B fuzz/native/build -G "Visual Studio 17 2022" -A x64 -DLETHE_LIBFUZZER=ON
cmake --build fuzz/native/build --config Release
fuzz\native\build\Release\lethe_broker_frames_fuzz.exe tests\vectors --write-corpus fuzz\native\build\corpus
fuzz\native\build\Release\lethe_broker_frames_libfuzzer.exe fuzz\native\build\corpus -max_total_time=600 -max_len=8192
```

The vector directory is compiled in; set `LETHE_FUZZ_VECTORS` to override it.

## Findings

Found by these harnesses and fixed, each with a regression test in
`tests/test_fuzz_shard_server.py`:

| Input | Before | Fix |
|---|---|---|
| A request body nested thousands of levels deep (`[[[[…`), which fits in the 16 KiB limit | `json.loads` raised `RecursionError`, a 500 | `shard_server/app.py` maps it to 400 `malformed_request` |
| A telemetry metric whose enum value is a list or object (`{"launch_outcome": ["ok"]}`) | `value not in frozenset` raised `TypeError`, a 500, before any authentication | `shard_server/protocol.py` requires a string |
| A publisher-signed store whose `reason` or `publish_nonce` holds a lone surrogate (`"\udfff"`) | SQLite could not encode it (`UnicodeEncodeError`), a 500 | `shard_server/service.py` refuses text that is not valid UTF-8 |

The native harnesses found no crash, memory error or property violation:
6 million deterministic cases (three seeds) and 10.8 million libFuzzer
executions (10 minutes) over the broker-pipe parsers, and one million C/Python
differential cases. The PE target found no uncontrolled failure in 110,000
mutated files built from six sample binaries.
