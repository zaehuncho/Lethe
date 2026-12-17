# Third-Party Notices

Lethe source written for this repository is copyright 2026 zaehuncho and
is licensed under the Apache License 2.0. The repository also includes or uses
the third-party software below. Those components remain governed by their own
licenses; the Apache License 2.0 does not replace them.

## Included source

### miniz 3.0.0

Lethe compiles miniz source in `stub/src/miniz.c` and `stub/src/miniz.h` into
the native stub. Upstream: <https://github.com/richgel999/miniz>. License notice:

> Copyright 2013-2014 RAD Game Tools and Valve Software  
> Copyright 2010-2014 Rich Geldreich and Tenacious Software LLC  
> All Rights Reserved.
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in
> all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
> THE SOFTWARE.

### libdeflate 1.26 (decompressor only)

Lethe compiles the zlib/DEFLATE decompressor from libdeflate, vendored
unmodified in `stub/src/libdeflate/` (see `VENDORED.md` there), into the
native stub. Upstream: <https://github.com/ebiggers/libdeflate>. License
notice (`stub/src/libdeflate/COPYING`):

> Copyright 2016 Eric Biggers  
> Copyright 2024 Google LLC
>
> Permission is hereby granted, free of charge, to any person
> obtaining a copy of this software and associated documentation files
> (the "Software"), to deal in the Software without restriction,
> including without limitation the rights to use, copy, modify, merge,
> publish, distribute, sublicense, and/or sell copies of the Software,
> and to permit persons to whom the Software is furnished to do so,
> subject to the following conditions:
>
> The above copyright notice and this permission notice shall be
> included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
> EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
> MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
> NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
> BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
> ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
> CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

### TweetNaCl (Curve25519 / Ed25519 arithmetic)

The native broker's Ed25519 signing and X25519 (`broker/src/c25519.c`) are
derived from TweetNaCl 20140427 by Daniel J. Bernstein, Bernard van Gastel,
Wesley Janssen, Tanja Lange, Peter Schwabe and Sjaak Smetsers
(<https://tweetnacl.cr.yp.to/>). TweetNaCl is **public domain**; its authors
state that it is in the public domain and impose no license terms. Lethe's
changes (CNG SHA-512, a detached-signature API, i64-typed scalar reduction,
explicit wiping of secrets) are under Lethe's license. The result is checked
against the RFC 8032 Ed25519 and RFC 7748 X25519 test vectors
(`broker/tests`, CTest `ed25519_rfc8032`, `x25519_rfc7748`).

### poly1305-donna (Poly1305 structure)

The Poly1305 in `broker/src/aead.c` follows the 32-bit, 26-bit-limb structure
of poly1305-donna by Andrew Moon (<https://github.com/floodyberry/poly1305-donna>),
which its author releases under the **MIT license or into the public domain**,
at the user's choice; Lethe uses it as public domain. Checked against the
RFC 8439 vectors and the `cryptography` package (CTest `chacha20poly1305`).

## Python dependencies

Python packages are downloaded into the development environment from the
versions fixed in `uv.lock`; their source is not copied into this repository.
The following is a convenience inventory, not a substitute for the license
files shipped by each package:

| Package | Use | License summary |
| --- | --- | --- |
| argon2-cffi | Development/test | MIT |
| certifi | Runtime/build | MPL-2.0 |
| cryptography | Runtime/build | Apache-2.0 OR BSD-3-Clause |
| iced-x86 | Development/test | MIT |
| LIEF | Runtime/build | Apache-2.0 |
| pytest | Development/test | MIT |
| keystone-engine | Development/test | GPL-2.0 for the Keystone engine; BSD-3-Clause for its Python binding |
| Unicorn | Development/test | GPL-2.0 for the Unicorn engine; bindings may carry separate terms |

Project and license references:

- Keystone Engine: <https://github.com/keystone-engine/keystone>
- Unicorn Engine: <https://github.com/unicorn-engine/unicorn>
- Remaining package metadata and license files are available through their
  linked project pages on <https://pypi.org/>.

Anyone distributing a binary bundle must include the
license texts and notices shipped with the exact wheels and native libraries in
that bundle and satisfy the applicable source/relinking requirements. The
repository notice alone is not sufficient for binary redistribution.
