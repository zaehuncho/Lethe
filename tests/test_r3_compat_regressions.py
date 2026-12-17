"""Regressions for the compatibility red-team findings R3-C-2, R3-C-9 and
R3-C-12 (R3-C-3 is R3-FUZZ-11, covered in test_r3_fuzz_regressions.py).

Inputs are generated from ``tests/build/sample_exe.exe`` by
``tests/r3_fuzz_inputs.py``. Packing and running is opt-in through
``LETHE_NATIVE_STUB_PATH`` + ``LETHE_NATIVE_SAMPLE_EXE``.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest

import lethe
from packer import orchestrator, pe_analyze
from tests import r3_fuzz_inputs as gen

SAMPLE = gen.sample_path()
needs_sample = pytest.mark.skipif(SAMPLE is None, reason="tests/build/sample_exe.exe is not built")

EXPORT_WARNING = ("this EXE exports 2 symbols; the packed program does not export them, "
                  "so plugins or drivers that look them up (e.g. NvOptimusEnablement) "
                  "will not find them")


def _write(tmp_path: Path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def _seed() -> bytes:
    assert SAMPLE is not None
    return SAMPLE.read_bytes()


# --- R3-C-2: an EXE's exports are dropped; say so ------------------------------


@needs_sample
def test_export_counts_come_from_the_input_export_directory(tmp_path):
    path = _write(tmp_path, "exp.exe",
                  gen.add_exports(_seed(), ("NvOptimusEnablement", "host_api")))
    parsed = pe_analyze.analyze_pe(path)
    assert (parsed.export_name_count, parsed.export_function_count) == (2, 2)
    plain = pe_analyze.analyze_pe(_write(tmp_path, "plain.exe", _seed()))
    assert (plain.export_name_count, plain.export_function_count) == (0, 0)


@pytest.mark.parametrize("names,functions,expected", [
    (2, 2, "exports 2 symbols;"),
    (1, 1, "exports 1 symbol;"),
    (0, 3, "exports 3 symbols by ordinal;"),
    (-1, -1, "exports symbols;"),
    (0, 0, None),
])
def test_dropped_export_warning_text(names, functions, expected):
    warnings = []
    orchestrator._warn_dropped_exports(
        SimpleNamespace(export_name_count=names, export_function_count=functions),
        warnings.append)
    if expected is None:
        assert warnings == []
    else:
        (text,) = warnings
        assert expected in text and "NvOptimusEnablement" in text


# --- R3-C-12: a signed input loses its signature; say so -----------------------


@needs_sample
def test_certificate_table_is_recorded_for_the_signature_note(tmp_path):
    parsed = pe_analyze.analyze_pe(_write(tmp_path, "signed.exe", gen.add_certificate(_seed())))
    assert parsed.certificate_table_size == 72


# --- warnings and refusal codes reach the CLI ---------------------------------


def _render(json_mode: bool, result) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = lethe._Outcome(json_mode).pack_result(result, verbose=False)
    return code, out.getvalue(), err.getvalue()


def _result(**fields):
    base = dict(input_path="in.exe", output_path="out.exe", ok=True, error=None,
                original_size=100, packed_size=200, ratio=2.0, elapsed_ms=1.0)
    base.update(fields)
    return orchestrator.PackResult(**base)


def test_pack_warnings_are_printed_and_in_the_json_document():
    result = _result(warnings=(EXPORT_WARNING,))
    code, out, err = _render(False, result)
    assert code == 0 and f"warning: {EXPORT_WARNING}" in err and "Lethe: OK" in out
    code, out, _ = _render(True, result)
    assert code == 0 and json.loads(out)["warnings"] == [EXPORT_WARNING]


def test_known_refusals_keep_their_code_in_json():
    result = _result(ok=False, output_path=None, error="TlsTemplateTooLargeError: TLS template is 9056 bytes",
                     error_code="tls_template_too_large")
    code, out, _ = _render(True, result)
    error = json.loads(out)["error"]
    assert code == 1 and error["code"] == "tls_template_too_large"
    assert "detail" not in error                                # one line, no traceback
    code, out, _ = _render(True, _result(ok=False, output_path=None, error="boom"))
    assert json.loads(out)["error"]["code"] == "pack_failed"


def test_pack_exception_uses_the_exception_code():
    out = io.StringIO()
    exc = pe_analyze.UnsupportedExtendedDllCharacteristicsError("x")
    with redirect_stdout(out):
        lethe._Outcome(True).pack_exception("in.exe", exc)
    assert json.loads(out.getvalue())["error"]["code"] == "unsupported_extended_dll_characteristics"


# --- R3-C-9: refusals are one clear line with a code --------------------------


@needs_sample
def test_hotpatch_bit_is_named_with_the_remedy(tmp_path):
    path = _write(tmp_path, "hotpatch.exe", gen.add_extended_dll_characteristics(_seed(), 0x80))
    with pytest.raises(pe_analyze.UnsupportedExtendedDllCharacteristicsError) as caught:
        pe_analyze.analyze_pe(path)
    message = str(caught.value)
    assert "0x80 (IMAGE_DLLCHARACTERISTICS_EX_HOTPATCH_COMPATIBLE)" in message
    assert "Relink without /HOTPATCHCOMPATIBLE" in message
    # A supported bit (CET_COMPAT) still packs.
    cet = pe_analyze.analyze_pe(_write(tmp_path, "cet.exe",
                                       gen.add_extended_dll_characteristics(_seed(), 0x1)))
    assert cet.extended_dll_characteristics == 0x1


def test_unknown_extended_bit_is_called_unknown():
    message = pe_analyze._describe_extended_dll_characteristics(0x80000000)
    assert "0x80000000 (unknown)" in message and "HOTPATCH" not in message


@needs_sample
def test_hotpatch_refusal_through_pack_file_has_a_code_and_no_traceback(tmp_path):
    source = _write(tmp_path, "hotpatch.exe", gen.add_extended_dll_characteristics(_seed(), 0x80))
    output = tmp_path / "out" / "hotpatch.packed.exe"
    result = orchestrator.pack_file(source, orchestrator.PackOptions(output_path=str(output)))
    assert not result.ok
    assert result.error_code == "unsupported_extended_dll_characteristics"
    assert "\n" not in result.error and "Traceback" not in result.error
    assert not output.parent.exists()


def test_tls_template_refusal_has_a_code_and_a_remedy():
    from packer import payload

    parsed = SimpleNamespace(
        sections=[], imports=[],
        tls=SimpleNamespace(index_rva=0x100, raw_start_rva=0x200,
                            raw_end_rva=0x200 + 9056, zero_fill=0, callback_rvas=[]),
        reloc_blob=b"", pdata_count=0, oep_rva=0, is_dll=False,
        image_base=0x140000000, size_of_image=0x1000, pdata_rva=0,
        rsrc_rva=0, rsrc_bytes=b"")
    with pytest.raises(payload.TlsTemplateTooLargeError) as caught:
        payload.build_payload(parsed, SimpleNamespace())
    assert caught.value.lethe_error_code == "tls_template_too_large"
    assert "TLS template is 9056 bytes" in str(caught.value)
    assert "on the heap" in str(caught.value)


def test_tail_exit_in_a_later_function_fragment_is_accepted():
    # --virtualize-all emits the tail call of a split function (hot/cold
    # fragments) against the function's entry; the exit itself lies in a
    # later fragment. Before, this failed the whole pack.
    spec = orchestrator.VirtualizationSpec(
        "sub_2830", 0x2830, 0x10, ((0x2830, 0x10), (0x2840, 0x47), (0x2887, 0x42)))
    approval = orchestrator.VirtualizationTailExitApproval(
        0x2830, 0x28A4, 0x3998, "selection tool: proven top-level tail call")
    options = SimpleNamespace(virtualization_gap_acknowledgements=(),
                              virtualization_tail_exit_approvals=(approval,),
                              acknowledge_unproven_indirect_targets=True)
    _, tails = orchestrator._validate_virtualization_controls(options, (spec,))
    assert tails == (approval,)

    outside = orchestrator.VirtualizationTailExitApproval(
        0x2830, 0x28C9, 0x3998, "past the last fragment")
    options.virtualization_tail_exit_approvals = (outside,)
    with pytest.raises(ValueError, match="inside one of its selected function's ranges"):
        orchestrator._validate_virtualization_controls(options, (spec,))


# --- native, opt-in ------------------------------------------------------------


def _native_stub() -> Path:
    raw = os.environ.get("LETHE_NATIVE_STUB_PATH")
    if not raw or not Path(raw).is_file():
        pytest.skip("LETHE_NATIVE_STUB_PATH is required for native runs")
    if not os.environ.get("LETHE_NATIVE_SAMPLE_EXE") or SAMPLE is None:
        pytest.skip("LETHE_NATIVE_SAMPLE_EXE is required for native runs")
    return Path(raw).resolve()


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
@pytest.mark.parametrize("name,build,expected", [
    ("exports", lambda seed: gen.add_exports(seed, ("NvOptimusEnablement", "host_api")),
     [EXPORT_WARNING]),
    ("signed", gen.add_certificate, ["the input is Authenticode-signed"]),
    ("plain", lambda seed: seed, []),
])
def test_native_pack_reports_what_the_packed_program_loses(tmp_path, name, build, expected):
    stub = _native_stub()
    source = _write(tmp_path, f"{name}.exe", build(_seed()))
    output = str(tmp_path / f"{name}.packed.exe")
    result = orchestrator.pack_file(source, orchestrator.PackOptions(
        output_path=output, stub_path=str(stub)))
    assert result.ok, result.error
    assert len(result.warnings) == len(expected)
    for warning, prefix in zip(result.warnings, expected):
        assert warning.startswith(prefix)
    original = subprocess.run([source], capture_output=True, timeout=30)
    packed = subprocess.run([output], capture_output=True, timeout=30)
    assert (packed.returncode, packed.stdout) == (original.returncode, original.stdout)
