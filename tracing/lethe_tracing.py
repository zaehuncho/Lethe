"""Tracing prototype for Lethe: NOT IMPLEMENTED in this release.

Status: nothing in the packer, the stub or the CLI calls this module, so no
packed output carries a per-customer identifier and a leaked build cannot be
traced back to the customer it was issued to. Every pack uses Kalypso's
canonical sigma, and no tool extracts a (sigma, word-perm) morph from a
binary. Do not rely on this module for leak attribution. Tracing is planned
work.

What the module does, tested in isolation only: derive_build_seed() derives a
16-byte per-customer seed with HMAC under a server-held master secret;
morph_for_seed() and fingerprint_morph() compute the Kalypso (sigma,
word-perm) that seed would select and a fingerprint of it; Registry maps such
fingerprints to customers.

What a real tracing design needs:

  * a mark inside the protected payload (the decrypted image), not in the
    stub, so it survives a memory dump and cannot be removed by editing or
    swapping the stub;
  * a keyed, collusion-resistant code, so that comparing several customers'
    builds neither locates nor removes the mark, and mixing builds cannot frame
    an innocent customer;
  * authentication under a key the customer never holds, so that no customer
    can forge another customer's mark.

Stub-level variance (for example per-customer stubs built from
DVM_SHUFFLE_SEED) is not evidence of origin: it can be located by diffing two
customers' builds, stripped with only the leaker's own build, and forged from
any one of the victim's builds.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# derive_params (sigma + word-perm) is the single source of the morph.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "cipher"))
from kalypso import derive_params  # noqa: E402

SCHEME = "lethe-trace-v1"


def derive_build_seed(master_secret: bytes, customer_id: str,
                      license_key: str, product: str = "lethe") -> bytes:
    """HMAC-SHA256(master_secret, scheme|product|customer|license) -> 16-byte seed.

    Deterministic given the identity, but unpredictable without master_secret, so
    a customer cannot compute (or forge) another customer's morph."""
    if not master_secret:
        raise ValueError("master_secret required")
    msg = b"|".join([SCHEME.encode(), product.encode(),
                     customer_id.encode(), license_key.encode()])
    return hmac.new(master_secret, msg, hashlib.sha256).digest()[:16]


def morph_for_seed(build_seed: bytes) -> Tuple[bytes, List[int]]:
    """The observable morph (sigma, word_perm) a build seed produces."""
    sigma, perm = derive_params(build_seed)
    return sigma, perm


def fingerprint_morph(sigma: bytes, perm: List[int]) -> str:
    """A stable public fingerprint of a (sigma, word-perm) morph.

    It could identify a build only if the build carried this morph and a tool
    extracted it; no packed output does today (see the module docstring)."""
    blob = bytes(sigma) + bytes(perm)
    return hashlib.sha256(b"lethe-fp|" + blob).hexdigest()[:16]


def fingerprint_for_seed(build_seed: bytes) -> str:
    """Convenience: the fingerprint a seed will produce (issuance side)."""
    sigma, perm = morph_for_seed(build_seed)
    return fingerprint_morph(sigma, perm)


@dataclass
class Registry:
    """Maps morph fingerprints to the customers they were derived for."""
    by_fingerprint: Dict[str, str] = field(default_factory=dict)  # fp -> customer

    def register(self, customer_id: str, fingerprint: str) -> None:
        self.by_fingerprint[fingerprint] = customer_id

    def trace(self, suspect_fingerprint: str) -> Optional[str]:
        """Return the customer registered for a fingerprint, or None if unknown."""
        return self.by_fingerprint.get(suspect_fingerprint)


def build_registry(master_secret: bytes,
                   issuances: List[Tuple[str, str, str]]) -> Registry:
    """Build a fingerprint->customer registry from issuances (customer, license,
    product). Prototype only: no packed build carries these fingerprints."""
    reg = Registry()
    for customer_id, license_key, product in issuances:
        seed = derive_build_seed(master_secret, customer_id, license_key, product)
        reg.register(customer_id, fingerprint_for_seed(seed))
    return reg
