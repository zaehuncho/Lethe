# libdeflate (vendored, decompressor only)

- Upstream: https://github.com/ebiggers/libdeflate, release **v1.26**.
- Source: `libdeflate-1.26.tar.gz` from the GitHub release. Its SHA-256,
  `125856d4656e0feab660f94842f835923410c9281fedbcee64598c918da42b5a`,
  matches the digest GitHub publishes for that release asset.
- Licence: MIT (`COPYING`), recorded in `THIRD_PARTY_NOTICES.md`.
- Every file here is byte-identical to the tarball; nothing is modified.
  `tests/test_stub_inflate_native.py` pins each file's SHA-256 so an
  accidental edit fails the suite.
- Only the zlib-format decompressor is used: `lib/deflate_decompress.c`,
  `lib/zlib_decompress.c`, `lib/adler32.c` and `lib/x86/cpu_features.c`, plus
  the headers they include. `lib/utils.c` is not used:
  `stub/src/lethe_inflate.c` supplies the two default allocator hooks it
  defines, backed by the process heap, and wipes each block before freeing it.

Why: the native loader inflates every protected section at startup, and with
hardware AES-GCM that inflate became most of the remaining startup cost. On
node.exe's and gh.exe's real sections at deflate level 6, libdeflate
decompresses 2.05–2.17x faster than miniz in a standalone build, with
byte-identical output. Inside the stub, the measured section-inflate phase
fell from 218.9 to 120.2 ms for node and from 96.7 to 52.4 ms for gh
(`tools/bench/bench_startup.py`, round 2). miniz stays in the stub for memguard's streaming
inflate, the small packed-metadata inflate, and the CRC-32 that memguard and
tamperguard use.

Update procedure: replace these files from a new upstream release whose
tarball hash you have verified, update the version and hash above and in the
test, then run the native inflate test, the production corpus and the round
trip.
