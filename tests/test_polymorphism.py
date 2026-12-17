"""Per-pack marker-variance contracts.

Lethe draws every cross-build-identifying constant fresh at pack time from a
per-pack variance seed: PackInfo magic, HKDF/AAD domains, section names, the
memguard env knob, the tamperguard self-test vector, and the dormant-stub
export residue. The goal is that no two packed outputs share identifying
bytes, so a fingerprint written against one build matches no other.

This is variance, not deception: every byte written is the genuine constant
of *that* build. Lethe still adds no fake application strings, decoy
metadata, or fabricated content.
"""
from __future__ import annotations

import inspect

import pytest

from packer import assemble
from packer import variance


@pytest.mark.parametrize(
    "original, expected",
    [
        (".text", ".ltext"),
        (".rdata", ".lrdata"),
        (".data", ".ldata"),
        (".pdata", ".lpdata"),
        (".reloc", ".lreloc"),
        (".rsrc", ".lrsrc"),
        (".unknown", ".lstub"),
    ],
)
def test_stub_section_names_fallback_is_deterministic(original, expected):
    """No variance set => legacy placeholder naming (synthetic/test builds)."""
    assert assemble._stub_section_name(original, set()) == expected


def test_stub_section_names_remain_unique_without_randomization():
    used: set[str] = set()
    names = []
    for original in (".text", ".rdata", ".data", ".rdata", ".data", ".unknown"):
        name = assemble._stub_section_name(original, used)
        assert name not in used
        assert len(name.encode("ascii")) <= 8
        used.add(name)
        names.append(name)

    assert names == [".ltext", ".lrdata", ".ldata", ".lrdata0", ".ldata0", ".lstub"]


def test_variance_draws_unique_legal_section_names():
    markers = variance.Variance.generate()
    used: set[str] = set()
    for original in (".text", ".rdata", ".data", ".reloc", ".rsrc"):
        name = assemble._stub_section_name(original, used, markers=markers)
        assert name.startswith(".")
        assert len(name.encode("ascii")) <= 8
        assert name not in used
        used.add(name)
    # The grafted unwind section must carry the marker name the stub checks.
    assert (assemble._stub_section_name(".pdata", used, markers=markers)
            == markers.unwind_section_name.decode("ascii"))


def test_two_variances_share_no_marker_bytes():
    a, b = variance.Variance.generate(), variance.Variance.generate()
    assert a.seed != b.seed
    assert a.pack() != b.pack()
    for field in ("pi_magic", "hkdf_codehash", "hkdf_section", "hkdf_meta",
                  "meta_aad", "dvm_meta_info", "dvm_page_info", "dvm_meta_aad",
                  "dvm_page_aad", "dvpg_magic", "vsg3_magic",
                  "lcfg_recipe_magic", "lcfg_section_name",
                  "unwind_section_name", "env_name", "tg_input",
                  "kr2_anchor_domain", "kr2_salt_domain", "kr2_info_domain",
                  "kr2_hello_magic", "kr2_grant_magic", "kr2_anchor_tag"):
        assert getattr(a, field) != getattr(b, field), field


def test_variance_is_seed_reproducible():
    seed = b"\x42" * 32
    assert variance.Variance.generate(seed).pack() == \
        variance.Variance.generate(seed).pack()


def test_marker_block_packs_to_exact_abi_size():
    blob = variance.Variance.generate().pack()
    assert len(blob) == variance.MARKERS_SIZE == 384
    # The compile-time sentinel must NOT survive into the patch image.
    assert variance.MARKERS_SENTINEL not in blob


def test_evasion_only_chaff_helpers_are_not_part_of_the_assembler():
    for removed_name in (
        "_build_decoy_packinfo",
        "_build_decoy_strings_blob",
        "_rand_padding",
        "_FINGERPRINT_STRINGS",
        "_STUB_ALT_NAME_POOL",
    ):
        assert not hasattr(assemble, removed_name)


def test_payload_assembly_contains_no_fake_metadata_or_strings():
    source = inspect.getsource(assemble.build_output_pe)
    assert "_build_decoy" not in source
    assert "_rand_padding" not in source
    assert "_FINGERPRINT_STRINGS" not in source
    assert "meta_rva = _emit(meta_ct)" in source
