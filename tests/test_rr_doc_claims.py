"""Runtime red-team documentation findings (RR-6, RR-7, RR-12, RR-21, RR-32,
RR-34, RR-45, RR-48): the docs must state what the code does.

Each test pins the corrected wording and checks that the withdrawn claim is
gone. The two "not wired" tests guard the other direction: if tracing or bind
is ever wired into packing, they fail so the docs get updated with it.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tracing"))
sys.path.insert(0, str(ROOT / "bind"))
import lethe_bind  # noqa: E402
import lethe_tracing  # noqa: E402


def _flat(text: str) -> str:
    """Collapse whitespace so wrapped lines compare as one sentence."""
    return " ".join(text.split())


def _read(*parts: str) -> str:
    return _flat(ROOT.joinpath(*parts).read_text(encoding="utf-8"))


README = _read("README.md")
STATUS = _read("docs", "STATUS.md")


def _readme_row(component: str) -> str:
    match = re.search(r"\| \*\*" + component + r"\*\* \([^|]*\) \|([^|]*)\|", README)
    assert match, f"README component row for {component} is missing"
    return match.group(1)


def _product_sources() -> list:
    """Code that builds or runs a packed EXE (not tests, not the modules)."""
    files = [ROOT / "lethe.py"]
    for sub, pattern in (("packer", "*.py"), ("stub", "*.c"), ("stub", "*.h"),
                         ("gui", "*.py"), ("bootstrap", "*.c"), ("broker", "*.c")):
        files.extend(sorted((ROOT / sub).rglob(pattern)))
    return [f for f in files if "build" not in f.parts]


# ------------------------------------------------------------------ RR-6
def test_rr6_tracing_docstring_withdraws_the_tracing_claim() -> None:
    doc = _flat(lethe_tracing.__doc__)
    assert "NOT IMPLEMENTED" in doc
    assert "matched back to the exact customer" not in doc
    assert "observable in the binary" not in doc
    # what a real design needs
    assert "inside the protected payload" in doc
    assert "collusion-resistant" in doc
    assert "key the customer never holds" in doc
    assert "Stub-level variance" in doc and "not evidence" in doc
    assert "Recoverable from a leaked" not in _flat(lethe_tracing.fingerprint_morph.__doc__)
    assert "leaked build" not in _flat(lethe_tracing.Registry.trace.__doc__)


def test_rr6_readme_status_and_design_doc_say_tracing_is_not_implemented() -> None:
    row = _readme_row("tracing")
    assert "Not implemented" in row
    assert "investigating leaked builds" not in row
    assert "traitor tracing" not in README
    assert "Treat this as traceability" not in README
    assert "Tracing (`tracing/`) | Not implemented" in STATUS
    design = _read("docs", "SHARD_V3_COMPLETE_DESIGN.md")
    assert "a leaked build can be traced via `tracing/`" not in design
    assert "`tracing/` module** — not implemented" in design


def test_rr6_tracing_is_not_wired_into_packing() -> None:
    for path in _product_sources():
        text = path.read_text(encoding="utf-8", errors="replace")
        assert "lethe_tracing" not in text, path
        assert "lethe-trace-v1" not in text, path


# ----------------------------------------------------------- RR-7, RR-12
def test_rr7_bind_docstring_says_not_enforced() -> None:
    doc = _flat(lethe_bind.__doc__)
    assert "Not enforced: a reference manifest tool only" in doc
    assert "C verifier mirrors" not in doc
    assert "refuses to run on any mismatch" not in doc
    assert "embedded in the packed EXE" not in doc
    assert "the stub normally relies" not in _flat(lethe_bind.verify_manifest.__doc__)


def test_rr12_bind_docstring_records_the_verifier_design() -> None:
    doc = _flat(lethe_bind.__doc__)
    assert "denies write and delete sharing" in doc
    assert "hash the bytes read through that handle" in doc
    assert "load the DLL by full path while that handle is still held" in doc
    assert "pin the import closure" in doc
    assert "signature verification a mandatory part of verification" in doc
    assert "hashed code" in doc


def test_rr7_readme_and_status_say_bind_is_not_enforced() -> None:
    row = _readme_row("bind")
    assert "Not enforced: a reference manifest tool only" in row
    assert "can't be swapped" not in row
    assert "dependency hash-pinning" not in README
    assert "Bind (`bind/`) | Not enforced: a reference manifest tool only" in STATUS


def test_rr7_bind_is_not_wired_into_packing() -> None:
    for path in _product_sources():
        text = path.read_text(encoding="utf-8", errors="replace")
        assert "lethe_bind" not in text, path
        assert "lethe-bind-v1" not in text, path


# ----------------------------------------------------------------- RR-21
def test_rr21_marker_variance_claims_only_literals() -> None:
    assert "every fingerprint constant is drawn fresh" not in README
    assert "removes fixed literals, not recognisability" in README
    marker = _read("docs", "MARKER_VARIANCE.md")
    assert "removes fixed literals, not recognisability" in marker
    assert "constants are the fingerprint surface" not in marker
    assert "It checks literals and byte divergence between two packs" in marker
    assert "Marker variance removes fixed literals, not recognisability" in STATUS


# ----------------------------------------------- RR-32, RR-34, RR-45, RR-48
def test_rr32_string_encryption_is_light_obfuscation() -> None:
    assert "Stub string encryption is light obfuscation." in README
    assert "Stub string encryption is light obfuscation" in STATUS


def test_rr34_anti_dump_is_rated_cosmetic() -> None:
    assert "compatibility-preserving **anti-dump**" not in README
    assert "cosmetic anti-dump header clearing" in README
    assert "Anti-dump is cosmetic." in README
    assert "rebuilds a runnable EXE in under a second" in README
    assert "Anti-dump is cosmetic" in STATUS
    readiness = _read("docs", "PE_UNIVERSAL_READINESS.md")
    assert "removed as part of anti-dump" not in readiness


def test_rr45_non_shard_binding_is_integrity_only() -> None:
    assert "Non-shard packs are not confidential at rest." in README
    assert "the code-hash key binding is an integrity mechanism only" in README
    assert "integrity mechanism only" in STATUS


def test_rr48_readme_says_the_stub_never_writes_its_own_code() -> None:
    assert "self-modifying `.text`" not in README
    assert "the stub never writes its own code" in README
    assert "API-name hashing" in README
