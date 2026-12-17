"""CLI parsing, environment handoff, and human-readable output regressions."""
from __future__ import annotations

import hashlib
import json
import os
from types import SimpleNamespace

import pytest

import lethe
from packer import orchestrator


def _result(**overrides):
    fields = {
        "input_path": "input.exe",
        "output_path": "output.exe",
        "ok": True,
        "error": None,
        "original_size": 100,
        "packed_size": 125,
        "ratio": 1.25,
        "elapsed_ms": 2.0,
        "build_id": "a" * 64,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def test_summary_reports_growth_and_build_id(capsys):
    lethe._print_summary(_result(), verbose=False)
    output = capsys.readouterr().out
    assert "grew 25.0%" in output
    assert "saved -" not in output
    assert "a" * 64 in output


@pytest.mark.parametrize("flag", ["--shard-max-activations", "--shard-ttl-hours"])
def test_shard_limits_reject_negative_values(flag):
    with pytest.raises(SystemExit):
        lethe.build_parser().parse_args(["input.exe", flag, "-1"])


def test_cli_defaults_are_release_safe():
    args = lethe.build_parser().parse_args(["input.exe"])
    assert args.anti_debug == "off"
    assert orchestrator.PackOptions().anti_debug is False
    assert args.memory_guard is False
    assert args.process_hardening is False
    assert orchestrator.PackOptions().process_hardening is False
    assert args.enable_experimental_dll is False   # a no-op alias kept for one release
    assert args.enable_experimental_server_shard is False
    assert args.enable_experimental_virtualization is False
    assert args.virtualize_format is None
    assert args.virtualize_function == []
    assert args.virtualization_gap == []
    assert args.virtualization_tail_exit == []
    assert args.acknowledge_unproven_indirect_targets is False
    assert orchestrator.PackOptions().virtualization_specs == ()
    assert orchestrator.PackOptions().use_block_vm is True
    assert orchestrator.PackOptions().virtualization_gap_acknowledgements == ()
    assert orchestrator.PackOptions().virtualization_tail_exit_approvals == ()
    assert orchestrator.PackOptions().acknowledge_unproven_indirect_targets is False


def test_virtualization_specs_accept_decimal_and_hex():
    args = lethe.build_parser().parse_args([
        "input.exe",
        "--virtualize-function", "Init:0x1200:64",
        "--virtualize-function", "Tick:8192:0x20",
    ])
    assert args.virtualize_function == [
        ("Init", 0x1200, 64),
        ("Tick", 8192, 0x20),
    ]


def test_virtualization_spec_accepts_canonical_multi_range_encoding():
    parsed = lethe._virtualization_spec(
        "Chain:0x1200:0x40:0x1200+0x40,0x2000+0x18"
    )
    assert parsed == (
        "Chain", 0x1200, 0x40,
        ((0x1200, 0x40), (0x2000, 0x18)),
    )


@pytest.mark.parametrize(
    "value",
    [
        "Chain:0x1200:0x40:0x2000+0x18",
        "Chain:0x1200:0x40:0x1200+0x40,0x1210+0x10",
        "Chain:0x1200:0x40:0x1200+0x40,0x1200+0x40",
        "Chain:0x1200:0x40:not-a-range",
    ],
)
def test_virtualization_spec_rejects_invalid_multi_range_encoding(value):
    with pytest.raises(SystemExit):
        lethe.build_parser().parse_args([
            "input.exe", "--virtualize-function", value,
        ])


def test_virtualization_cli_validation_detects_cross_function_fragment_overlap():
    with pytest.raises(ValueError, match="overlapping --virtualize-function"):
        lethe._validate_cli_virtualization_specs([
            ("First", 0x1000, 0x20, ((0x1000, 0x20), (0x2000, 0x20))),
            ("Second", 0x3000, 0x20, ((0x2010, 0x10), (0x3000, 0x20))),
        ])


def test_orchestrator_virtualization_spec_range_plumbing_is_canonical():
    single = orchestrator.VirtualizationSpec("leaf", 0x1000, 0x20)
    assert single.ranges == ((0x1000, 0x20),)
    multi = orchestrator.VirtualizationSpec(
        "chain", 0x1200, 0x30,
        ranges=((0x2000, 0x18), (0x1200, 0x30)),
    )
    assert multi.ranges == ((0x1200, 0x30), (0x2000, 0x18))
    assert orchestrator._validate_virtualization_specs((multi,)) == (multi,)


@pytest.mark.parametrize(
    "spec",
    [
        orchestrator.VirtualizationSpec(
            "overlap", 0x1200, 0x30,
            ranges=((0x1200, 0x30), (0x1208, 0x10)),
        ),
        orchestrator.VirtualizationSpec(
            "missing", 0x1200, 0x30,
            ranges=((0x2000, 0x18),),
        ),
    ],
)
def test_orchestrator_virtualization_spec_rejects_invalid_ranges(spec):
    with pytest.raises(ValueError, match="virtualization"):
        orchestrator._validate_virtualization_specs((spec,))


def test_virtualization_proof_options_accept_decimal_hex_and_colon_rationales():
    args = lethe.build_parser().parse_args([
        "input.exe",
        "--virtualization-gap", "0x1200:64:linker:padding",
        "--virtualization-tail-exit", "4096:0x1004:8192:tail:dispatch",
        "--acknowledge-unproven-indirect-targets",
    ])
    assert args.virtualization_gap == [(0x1200, 64, "linker:padding")]
    assert args.virtualization_tail_exit == [
        (4096, 0x1004, 8192, "tail:dispatch")
    ]
    assert args.acknowledge_unproven_indirect_targets is True


@pytest.mark.parametrize(
    "value",
    ["missing", ":0x1000:20", "name:nope:20", "name:0x1000:4"],
)
def test_virtualization_specs_reject_malformed_values(value):
    with pytest.raises(SystemExit):
        lethe.build_parser().parse_args([
            "input.exe", "--virtualize-function", value,
        ])


@pytest.mark.parametrize(
    "flag, value",
    [
        ("--virtualization-gap", "0x1000:0:"),
        ("--virtualization-gap", "nope:16:padding"),
        ("--virtualization-tail-exit", "0x1000:0x1004:tail"),
        ("--virtualization-tail-exit", "0:0x1004:0x2000:tail"),
    ],
)
def test_virtualization_proof_options_reject_malformed_values(flag, value):
    with pytest.raises(SystemExit):
        lethe.build_parser().parse_args(["input.exe", flag, value])


@pytest.mark.parametrize(
    "feature_args, expected",
    [
        (["--server-shard"], "--enable-experimental-server-shard"),
        (["--enable-experimental-server-shard"], "requires --server-shard"),
        (["--virtualize-function", "Init:0x1000:16"],
         "--enable-experimental-virtualization"),
        (["--enable-experimental-virtualization"],
         "requires at least one --virtualize-function"),
        (["--virtualize-function", "Init:0x1000:16",
          "--enable-experimental-virtualization"],
         "requires an explicit fresh --stub-path"),
    ],
)
def test_experimental_paths_require_named_acknowledgment(
        feature_args, expected, tmp_path, capsys):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")

    assert lethe.main([str(input_path), *feature_args]) == lethe.EXIT_USAGE
    assert expected in capsys.readouterr().err


def test_virtualize_paged_requires_a_selection(tmp_path, capsys):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")

    for extra in ([], ["--v1-release"]):
        assert lethe.main([str(input_path), *extra, "--virtualize-paged"]) == lethe.EXIT_USAGE
        assert "--virtualize-paged requires a virtualization selection" in (
            capsys.readouterr().err
        )


@pytest.mark.parametrize(
    "format_args, expected",
    [
        ([], True),                    # block is the default
        (["--virtualize-blocks"], True),  # compatibility alias
        (["--virtualize-paged"], False),
    ],
)
def test_cli_passes_vm_format_inside_the_virtualization_gate(
        format_args, expected, monkeypatch, tmp_path):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")
    captured = {}

    def fake_pack(_path, options, progress=None):
        captured["use_block_vm"] = options.use_block_vm
        captured["virtualization_env"] = os.environ.get(
            "LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION")
        return _result()

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    rc = lethe.main([
        str(input_path), "--enable-experimental-virtualization",
        "--stub-path", "fresh.dll",
        "--virtualize-function", "Init:0x1000:16",
        "--acknowledge-unproven-indirect-targets",
        *format_args,
    ])

    assert rc == lethe.EXIT_OK
    assert captured == {"use_block_vm": expected, "virtualization_env": "1"}


def test_experimental_acknowledgments_are_scoped_to_pack_call(monkeypatch, tmp_path):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")
    observed = {}

    def fake_pack(_path, _options, progress=None):
        observed["shard"] = os.environ.get(
            "LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD")
        observed["virtualization"] = os.environ.get(
            "LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION")
        return _result()

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    monkeypatch.delenv("LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD", raising=False)
    monkeypatch.setenv("LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION", "previous")

    rc = lethe.main([
        str(input_path), "--dll",
        "--server-shard", "--enable-experimental-server-shard",
        "--allow-static-server-shard",
        "--virtualize-function", "Init:0x1000:16",
        "--enable-experimental-virtualization", "--stub-path", "fresh.dll",
        "--acknowledge-unproven-indirect-targets",
    ])

    assert rc == lethe.EXIT_OK
    assert observed == {"shard": "1", "virtualization": "1"}
    assert "LETHE_ENABLE_EXPERIMENTAL_SERVER_SHARD" not in os.environ
    assert os.environ["LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION"] == "previous"


def test_static_server_shard_is_refused_without_the_deprecation_opt_in(
        monkeypatch, tmp_path, capsys):
    """RT-4: a static (VSG3) shard replays from one captured frame, so the CLI
    builds one only on explicit request, and says why it is deprecated."""
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")
    packed = []
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda _path, options, progress=None: packed.append(options)
                        or _result())
    static = [str(input_path), "--server-shard", "--enable-experimental-server-shard"]

    assert lethe.main(static) == lethe.EXIT_USAGE
    err = capsys.readouterr().err
    assert "deprecated" in err and "--allow-static-server-shard" in err
    assert packed == []

    assert lethe.main([*static, "--allow-static-server-shard"]) == lethe.EXIT_OK
    err = capsys.readouterr().err
    assert "deprecated" in err and "captures one frame" in err
    assert len(packed) == 1 and packed[0].server_shard
    assert packed[0].shard_release_pubkey_pem is None

    # Launch-bound needs no opt-in and prints no deprecation warning.
    assert lethe.main([*static, "--shard-release-pubkey", "release.pem"]) == lethe.EXIT_OK
    assert "deprecated" not in capsys.readouterr().err
    assert packed[1].shard_release_pubkey_pem == "release.pem"

    # The opt-in only means something for a static server-shard build.
    for extra in (["--shard-release-pubkey", "release.pem"], []):
        argv = ([*static, *extra] if extra else [str(input_path)])
        assert lethe.main([*argv, "--allow-static-server-shard"]) == lethe.EXIT_USAGE
        assert "--allow-static-server-shard applies only" in capsys.readouterr().err
    assert len(packed) == 2


@pytest.mark.parametrize(
    "specs, expected",
    [
        (["One:0x1000:16", "One:0x2000:16"], "duplicate"),
        (["One:0x1000:32", "Two:0x1010:16"], "overlapping"),
    ],
)
def test_cli_rejects_duplicate_or_overlapping_virtualization_specs(
        specs, expected, tmp_path, capsys):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")
    argv = [str(input_path), "--enable-experimental-virtualization",
            "--stub-path", "fresh.dll",
            "--acknowledge-unproven-indirect-targets"]
    for spec in specs:
        argv.extend(["--virtualize-function", spec])

    assert lethe.main(argv) == lethe.EXIT_USAGE
    assert expected in capsys.readouterr().err


def test_cli_passes_immutable_virtualization_specs(monkeypatch, tmp_path):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")
    captured = {}

    def fake_pack(_path, options, progress=None):
        captured["specs"] = options.virtualization_specs
        captured["gaps"] = options.virtualization_gap_acknowledgements
        captured["tails"] = options.virtualization_tail_exit_approvals
        captured["indirect"] = options.acknowledge_unproven_indirect_targets
        return _result()

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    rc = lethe.main([
        str(input_path), "--enable-experimental-virtualization",
        "--stub-path", "fresh.dll",
        "--virtualize-function", "Init:0x1200:64",
        "--virtualization-gap", "0x1000:0x20:linker padding",
        "--virtualization-tail-exit", "0x1200:0x1204:0x2000:known tail",
        "--acknowledge-unproven-indirect-targets",
    ])

    assert rc == lethe.EXIT_OK
    assert captured["specs"] == (
        orchestrator.VirtualizationSpec("Init", 0x1200, 64),
    )
    assert captured["gaps"] == (
        orchestrator.VirtualizationGapAcknowledgement(
            0x1000, 0x20, "linker padding"),
    )
    assert captured["tails"] == (
        orchestrator.VirtualizationTailExitApproval(
            0x1200, 0x1204, 0x2000, "known tail"),
    )
    assert captured["indirect"] is True


def test_cli_accepts_selection_file_larger_than_a_windows_command_line(monkeypatch, tmp_path):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    args_path = tmp_path / "selection.txt"
    source_sha256 = hashlib.sha256(source.read_bytes()).hexdigest()
    content = "".join(
        f"--virtualize-function\nfn_{index:04d}_{'x' * 40}:0x{0x1000 + 16 * index:X}:16\n"
        for index in range(1000)
    )
    args_path.write_text(f"# lethe-selection-v1 {source_sha256}\n{content}", encoding="utf-8")
    assert args_path.stat().st_size > 32767
    seen = []
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda path, options, progress=None: seen.append(options) or _result())

    assert lethe.main([
        str(source), "--selection-args", str(args_path),
        "--enable-experimental-virtualization", "--acknowledge-unproven-indirect-targets",
        "--stub-path", "fresh.dll", "--max-output-bytes", "500000",
    ]) == lethe.EXIT_OK
    assert len(seen[0].virtualization_specs) == 1000
    assert seen[0].max_output_bytes == 500000
    assert seen[0].virtualization_source_sha256 == source_sha256


def test_selection_file_accepts_only_selection_flags(tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    args_path = tmp_path / "selection.txt"
    args_path.write_text(f"# lethe-selection-v1 {'0' * 64}\n--stub-path\nother.dll\n", encoding="utf-8")

    assert lethe.main([str(source), "--selection-args", str(args_path)]) == lethe.EXIT_USAGE
    assert "unsupported flag in selection arguments" in capsys.readouterr().err


def test_selection_file_requires_build_hash_header(tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    args_path = tmp_path / "selection.txt"
    args_path.write_text("--virtualize-function\nInit:0x1000:16\n", encoding="utf-8")

    assert lethe.main([str(source), "--selection-args", str(args_path)]) == lethe.EXIT_USAGE
    assert "regenerate with --emit-args" in capsys.readouterr().err


def test_selection_file_requires_the_exact_map(tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    map_path = tmp_path / "input.map"
    map_path.write_bytes(b"changed map")
    args_path = tmp_path / "selection.txt"
    args_path.write_text(
        f"# lethe-selection-v1 {'0' * 64} {'1' * 64}\n--virtualize-function\nInit:0x1000:16\n",
        encoding="utf-8",
    )
    cli_args = [str(source), "--selection-args", str(args_path)]

    assert lethe.main(cli_args) == lethe.EXIT_USAGE
    assert "supply the original linker MAP" in capsys.readouterr().err
    assert lethe.main([*cli_args, "--selection-map", str(map_path)]) == lethe.EXIT_USAGE
    assert "linker MAP SHA-256 mismatch" in capsys.readouterr().err


_VIRTUALIZE_ALL_ACKS = [
    "--enable-experimental-virtualization",
    "--acknowledge-unproven-indirect-targets",
    "--stub-path", "fresh.dll",
]


def _fake_whole_binary_selection(monkeypatch, seen, *, selected=True, gaps=(),
                                 sections=()):
    from lifter import selection
    from packer import pe_analyze

    def fake_select(parsed, *, options, image_path):
        seen["options"] = options
        seen["snapshot_bytes"] = open(parsed.path, "rb").read()
        result = selection.SelectionResult(
            image_path=image_path, page_size=1024, candidate_count=5, liftable_count=3,
            coverage_gaps=tuple(
                SimpleNamespace(rva=rva, size=size, section_name=".text")
                for rva, size in gaps))
        if selected:
            for name, rva in (("Work", 0x1000), ("Check", 0x2000)):
                result.selected.append(selection.SelectedFunction(
                    name, name, rva, 0x80, 40, 10, 2, 0, 1, "", 300, 420))
            result.tail_approvals.append(selection.TailApproval(
                0x1000, 0x107B, 0x3000, "selection tool: proven top-level tail call"))
        result.excluded.append(selection.Exclusion("Tiny", 0x4000, 8, "unsupported"))
        result.generated_text_bytes = 64
        result.generated_data_bytes = 1024
        return result

    monkeypatch.setattr(
        pe_analyze, "analyze_pe",
        lambda path: SimpleNamespace(path=path, sections=tuple(sections)))
    monkeypatch.setattr(selection, "select_functions", fake_select)


def test_padding_gaps_are_acknowledged_only_when_every_byte_is_filler(
        monkeypatch, tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    # 0x1000: int3 x4 | 0x1004: 9-byte nop | 0x100D: ret + int3 (real code)
    # 0x100F: jmp rax + int3 | 0x1012: truncated multi-byte nop
    text = (b"\xCC" * 4 + bytes.fromhex("660f1f840000000000") + b"\xC3\xCC"
            + b"\xFF\xE0\xCC" + bytes.fromhex("0f1f84"))
    gaps = ((0x1000, 4), (0x1004, 9), (0x100D, 2), (0x100F, 3), (0x1012, 3),
            (0x9000, 8))
    packed = []
    _fake_whole_binary_selection(
        monkeypatch, {}, gaps=gaps,
        sections=(SimpleNamespace(rva=0x1000, raw=text),))
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda path, options, progress=None: packed.append(options) or _result())
    cli = [str(source), "--virtualize-all", *_VIRTUALIZE_ALL_ACKS,
           "--acknowledge-padding-gaps"]

    assert lethe.main(cli) == lethe.EXIT_USAGE
    captured = capsys.readouterr()
    assert "2 padding-only gap(s) verified" in captured.out
    assert "4 executable region(s)" in captured.err
    for rva, size in ((0x100D, 2), (0x100F, 3), (0x1012, 3), (0x9000, 8)):
        assert f"--virtualization-gap 0x{rva:X}:0x{size:X}:REASON" in captured.err
    assert "0x1000:" not in captured.err and "0x1004:" not in captured.err
    assert not packed

    assert lethe.main([
        *cli,
        "--virtualization-gap", "0x100D:2:leaf return",
        "--virtualization-gap", "0x100F:3:CFG dispatch stub",
        "--virtualization-gap", "0x1012:3:reviewed",
        "--virtualization-gap", "0x9000:8:reviewed",
    ]) == lethe.EXIT_OK
    acknowledged = {(gap.rva, gap.size): gap.rationale
                    for gap in packed[0].virtualization_gap_acknowledgements}
    assert acknowledged[(0x1000, 4)] == acknowledged[(0x1004, 9)] == (
        lethe._PADDING_GAP_RATIONALE)
    assert acknowledged[(0x100D, 2)] == "leaf return"
    assert len(acknowledged) == 6
    capsys.readouterr()

    # --json keeps stdout to one JSON document: the summaries become notes
    # (scripts/vm_matrix_capture_all.ps1 parses that output).
    assert lethe.main([
        *cli, "--json",
        "--virtualization-gap", "0x100D:2:leaf return",
        "--virtualization-gap", "0x100F:3:CFG dispatch stub",
        "--virtualization-gap", "0x1012:3:reviewed",
        "--virtualization-gap", "0x9000:8:reviewed",
    ]) == lethe.EXIT_OK
    document = json.loads(capsys.readouterr().out)
    assert any("2 padding-only gap(s) verified" in n for n in document["notes"])
    assert any("functions selected" in n for n in document["notes"])


def test_padding_gaps_are_not_acknowledged_without_the_flag(
        monkeypatch, tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    _fake_whole_binary_selection(
        monkeypatch, {}, gaps=((0x1000, 4),),
        sections=(SimpleNamespace(rva=0x1000, raw=b"\xCC" * 4),))

    assert lethe.main([
        str(source), "--virtualize-all", *_VIRTUALIZE_ALL_ACKS]) == lethe.EXIT_USAGE
    assert "--virtualization-gap 0x1000:0x4:REASON" in capsys.readouterr().err


def test_virtualize_all_selects_every_accepted_function_and_binds_the_build(
        monkeypatch, tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"whole binary fixture")
    hot = tmp_path / "hot.txt"
    hot.write_text("# frame loop\nFrameTick\n0x5000  # by RVA\n", encoding="utf-8")
    seen = {}
    packed = []
    _fake_whole_binary_selection(monkeypatch, seen)
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda path, options, progress=None: packed.append(options) or _result())

    assert lethe.main([
        str(source), "--virtualize-all", *_VIRTUALIZE_ALL_ACKS,
        "--virtualize-exclude", "Debug*", "--virtualize-exclude", "0x6000",
        "--virtualize-hot-list", str(hot),
    ]) == lethe.EXIT_OK

    options = seen["options"]
    assert options.all_eligible is True
    assert options.exclude == ("Debug*", "0x6000")
    assert options.hot == ("FrameTick", "0x5000")
    assert seen["snapshot_bytes"] == b"whole binary fixture"
    assert packed[0].virtualization_specs == (
        orchestrator.VirtualizationSpec("Work", 0x1000, 0x80),
        orchestrator.VirtualizationSpec("Check", 0x2000, 0x80),
    )
    assert packed[0].virtualization_tail_exit_approvals == (
        orchestrator.VirtualizationTailExitApproval(
            0x1000, 0x107B, 0x3000, "selection tool: proven top-level tail call"),
    )
    assert packed[0].virtualization_source_sha256 == hashlib.sha256(
        source.read_bytes()).hexdigest()
    assert packed[0].acknowledge_unproven_indirect_targets is True
    assert "virtualize-all: 2 of 5 functions selected (3 liftable, 1 left native)" in (
        capsys.readouterr().out)


@pytest.mark.parametrize("dropped", [0, 1, 2])
def test_virtualize_all_checks_acknowledgements_before_selecting(
        dropped, monkeypatch, tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    groups = [_VIRTUALIZE_ALL_ACKS[0:1], _VIRTUALIZE_ALL_ACKS[1:2], _VIRTUALIZE_ALL_ACKS[2:4]]
    missing = groups.pop(dropped)[0]
    seen = {}
    _fake_whole_binary_selection(monkeypatch, seen)

    assert lethe.main([
        str(source), "--virtualize-all", *(flag for group in groups for flag in group),
    ]) == lethe.EXIT_USAGE
    assert f"--virtualize-all requires {missing}" in capsys.readouterr().err
    assert "options" not in seen


@pytest.mark.parametrize(
    "extra", [["--virtualize-function", "Init:0x1000:16"], ["--selection-args", "{args}"]])
def test_virtualize_all_refuses_a_second_selection_source(
        extra, monkeypatch, tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    args_path = tmp_path / "selection.txt"
    args_path.write_text(
        f"# lethe-selection-v1 {hashlib.sha256(b'fixture').hexdigest()}\n"
        "--virtualize-function\nInit:0x1000:16\n", encoding="utf-8")
    seen = {}
    _fake_whole_binary_selection(monkeypatch, seen)

    assert lethe.main([
        str(source), "--virtualize-all", *_VIRTUALIZE_ALL_ACKS,
        *(token.format(args=args_path) for token in extra),
    ]) == lethe.EXIT_USAGE
    assert "cannot be combined" in capsys.readouterr().err
    assert "options" not in seen


def test_virtualize_all_fails_when_nothing_can_be_virtualized(
        monkeypatch, tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    packed = []
    _fake_whole_binary_selection(monkeypatch, {}, selected=False)
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda path, options, progress=None: packed.append(options) or _result())

    assert lethe.main([
        str(source), "--virtualize-all", *_VIRTUALIZE_ALL_ACKS]) == lethe.EXIT_USAGE
    assert "no function in this image can be virtualized" in capsys.readouterr().err
    assert not packed


def test_virtualize_all_names_the_gap_acknowledgements_it_will_not_generate(
        monkeypatch, tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")
    packed = []
    _fake_whole_binary_selection(
        monkeypatch, {}, gaps=((0x1000, 0x110), (0x9000, 0x20)))
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda path, options, progress=None: packed.append(options) or _result())
    cli = [str(source), "--virtualize-all", *_VIRTUALIZE_ALL_ACKS]

    assert lethe.main([*cli, "--virtualization-gap", "0x9000:0x20:linker padding"]) == (
        lethe.EXIT_USAGE)
    error = capsys.readouterr().err
    assert "1 executable region(s)" in error
    assert "--virtualization-gap 0x1000:0x110:REASON" in error
    assert "0x9000" not in error
    assert not packed

    assert lethe.main([
        *cli, "--virtualization-gap", "0x9000:0x20:linker padding",
        "--virtualization-gap", "0x1000:0x110:CRT startup stubs",
    ]) == lethe.EXIT_OK
    assert packed[0].virtualization_gap_acknowledgements == (
        orchestrator.VirtualizationGapAcknowledgement(0x9000, 0x20, "linker padding"),
        orchestrator.VirtualizationGapAcknowledgement(0x1000, 0x110, "CRT startup stubs"),
    )


@pytest.mark.parametrize(
    "scope_args", [["--virtualize-exclude", "Debug*"], ["--virtualize-hot-list", "hot.txt"],
                   ["--acknowledge-padding-gaps"]])
def test_whole_binary_filters_require_virtualize_all(scope_args, tmp_path, capsys):
    source = tmp_path / "input.exe"
    source.write_bytes(b"fixture")

    assert lethe.main([str(source), *scope_args]) == lethe.EXIT_USAGE
    assert "require --virtualize-all" in capsys.readouterr().err


@pytest.mark.parametrize(
    "proof_args",
    [
        ["--virtualization-gap", "0x1000:16:padding"],
        ["--virtualization-tail-exit", "0x1000:0x1004:0x2000:tail"],
        ["--acknowledge-unproven-indirect-targets"],
    ],
)
def test_cli_rejects_virtualization_proof_options_without_selection(
        proof_args, tmp_path, capsys):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")

    assert lethe.main([str(input_path), *proof_args]) == lethe.EXIT_USAGE
    assert "require at least one --virtualize-function" in capsys.readouterr().err


def test_cli_requires_explicit_indirect_target_acknowledgement(tmp_path, capsys):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")

    assert lethe.main([
        str(input_path),
        "--virtualize-function", "Init:0x1000:16",
        "--enable-experimental-virtualization",
        "--stub-path", "fresh.dll",
    ]) == lethe.EXIT_USAGE
    assert "--acknowledge-unproven-indirect-targets" in capsys.readouterr().err


def test_v3_publisher_key_path_is_passed_to_core(monkeypatch, tmp_path):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")
    captured = {}

    def fake_pack(path, options, progress=None):
        captured["path"] = path
        captured["options"] = options
        captured["progress"] = progress
        return _result(input_path=path)

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    monkeypatch.setenv("LETHE_SHARD_PUBLISH_SIGNING_KEY_PEM", "publisher.pem")
    monkeypatch.setenv("LETHE_SHARD_PIN_PEM", "pin.pem")

    rc = lethe.main([str(input_path), "output.exe"])

    assert rc == lethe.EXIT_OK
    assert captured["options"].shard_publish_signing_key_pem == "publisher.pem"
    assert captured["options"].shard_pin_pem == "pin.pem"


def test_cli_rejects_retired_shared_secret_flag(monkeypatch, tmp_path):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"test fixture")
    with pytest.raises(SystemExit) as exc:
        lethe.main([
            str(input_path), "output.exe", "--shard-auth", "retired-token",
            "--stub-path", "fresh-stub.dll",
        ])
    assert exc.value.code == 2


def test_dll_packing_needs_no_acknowledgment_and_the_old_flag_is_a_no_op(monkeypatch, tmp_path):
    input_path = tmp_path / "input.dll"
    input_path.write_bytes(b"test fixture")
    seen = []

    def fake_pack(_path, options, progress=None):
        seen.append((options.is_dll, options.v1_release,
                     os.environ.get("LETHE_ENABLE_EXPERIMENTAL_DLL")))
        return _result()

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    monkeypatch.delenv("LETHE_ENABLE_EXPERIMENTAL_DLL", raising=False)
    assert lethe.main([str(input_path), "--dll", "--v1-release"]) == lethe.EXIT_OK
    assert lethe.main([str(input_path), "--dll", "--enable-experimental-dll",
                       "--v1-release"]) == lethe.EXIT_OK
    assert seen == [(True, True, None), (True, True, None)]
