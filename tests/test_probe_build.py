# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Contract tests for the opt-in probe build channel."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from harness import docker_ops
from harness.dynamic_validation import _execute_build_request, _probe_build_settings
from harness.probe_build import (
    PROBE_BINARY,
    ProbeBuildRequestError,
    extract_diagnostics,
    extract_log_tail,
    parse_build_request,
    request_kind,
)


def _request(**overrides) -> bytes:
    import json

    payload = {
        "schema_version": 1,
        "request_id": "build-001",
        "kind": "build",
        "timeout_s": 120,
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


def _target(**overrides) -> SimpleNamespace:
    probe = {
        "command": "make",
        "timeout_s": 60,
        "max_builds": 2,
        "files": {},
    }
    probe.update(overrides.pop("probe_build", {}))
    fields = {"source_root": "/src/libavc", "dockerfile_dir": "/tmp"}
    fields.update(overrides)
    return SimpleNamespace(probe_build=probe, **fields)


def test_parse_build_request_accepts_the_documented_shape():
    parsed = parse_build_request(_request(), filename="build-001.json")
    assert parsed.request_id == "build-001"
    assert parsed.timeout_s == 120
    assert parsed.from_clean is False


@pytest.mark.parametrize(
    "overrides,fragment",
    [
        ({"kind": "run"}, "kind must be"),
        ({"request_id": "../etc"}, "safe identifier"),
        ({"timeout_s": 0}, "between 1 and"),
        ({"timeout_s": True}, "integer"),
        ({"from_clean": "yes"}, "boolean"),
        ({"command": "rm -rf /"}, "unsupported field"),
    ],
)
def test_parse_build_request_rejects_the_agent_naming_its_own_command(overrides, fragment):
    with pytest.raises(ProbeBuildRequestError) as excinfo:
        parse_build_request(_request(**overrides))
    assert fragment in str(excinfo.value)


def test_parse_build_request_binds_filename_to_request_id():
    with pytest.raises(ProbeBuildRequestError):
        parse_build_request(_request(), filename="build-002.json")


def test_request_kind_lets_malformed_requests_fall_through():
    # A broken request must reach the ordinary parser, not a second dialect.
    assert request_kind(b"{not json") is None
    assert request_kind(b'{"schema_version": 1}') is None
    assert request_kind(b"[1,2]") is None
    assert request_kind(_request()) == "build"


def test_extract_diagnostics_keeps_errors_and_drops_noise():
    out = extract_diagnostics(
        "make[1]: Entering directory\nsrc/a.c:12:3: error: unknown type name 'foo'\n"
        "note: previous declaration\nsrc/b.c:8:1: fatal error: missing.h: No such file",
        "warning: unused variable",
    )
    assert len(out) == 2
    assert "unknown type name" in out[0]
    assert "missing.h" in out[1]


def test_extract_diagnostics_deduplicates_and_caps():
    repeated = "\n".join(["x.c:1:1: error: boom"] * 50)
    assert extract_diagnostics(repeated) == ["x.c:1:1: error: boom"]


def test_extract_log_tail_truncates_from_the_front():
    tail = extract_log_tail("a" * 20, "b" * 20)
    assert tail.endswith("b" * 20)


def test_build_channel_is_closed_when_the_target_does_not_opt_in():
    target = _target(probe_build={})
    target.probe_build = None
    response = _execute_build_request(
        container="target",
        target=target,
        raw=_request(),
        filename="build-001.json",
        build_state={},
    )
    assert response["status"] == "unavailable"


def test_build_reports_compiler_errors_instead_of_a_bare_failure(monkeypatch):
    monkeypatch.setattr(docker_ops, "write_file", lambda *a, **k: None)
    monkeypatch.setattr(
        docker_ops,
        "exec_sh",
        lambda container, command, **kwargs: (
            (2, "", "src/x.c:1:1: error: 'foo' undeclared")
            if "make" in command
            else (0, "", "")
        ),
    )
    state: dict = {"seeded": True}
    response = _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(),
        filename="build-001.json",
        build_state=state,
    )
    assert response["status"] == "build_failed"
    assert response["exit_code"] == 2
    assert response["errors"] == ["src/x.c:1:1: error: 'foo' undeclared"]
    assert state["used"] == 1


def test_build_refuses_an_artifact_that_the_command_did_not_produce(monkeypatch):
    def fake_exec(_container, command, **_kwargs):
        if "make" in command:
            return 0, "", ""
        if PROBE_BINARY in command and command.startswith("test -x"):
            return 1, "", "test: not found"
        return 0, "", ""

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    response = _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(),
        filename="build-001.json",
        build_state={"seeded": True},
    )
    assert response["status"] == "build_failed"
    assert any(PROBE_BINARY in item for item in response["errors"])


def test_build_budget_stops_the_loop_without_running_make(monkeypatch):
    calls: list[str] = []

    def fake_exec(_container, command, **_kwargs):
        calls.append(command)
        return 0, "", ""

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    response = _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(),
        filename="build-001.json",
        build_state={"used": 2, "seeded": True},
    )
    assert response["status"] == "build_budget_exhausted"
    assert not any("make" in c for c in calls)


def test_from_clean_reseeds_the_working_copy(monkeypatch):
    commands: list[str] = []

    def fake_exec(_container, command, **_kwargs):
        commands.append(command)
        return 0, "123", ""

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(from_clean=True),
        filename="build-001.json",
        build_state={"seeded": True},
    )
    assert any(command.startswith("rm -rf") for command in commands)


def test_probe_build_settings_rejects_a_non_mapping_files_block():
    target = SimpleNamespace(probe_build={"command": "make", "files": ["a"]})
    with pytest.raises(ValueError):
        _probe_build_settings(target)


def test_runner_script_refuses_to_reuse_a_consumed_request_id():
    from harness.probe_build import build_runner_script

    script = build_runner_script(90).decode()
    assert "already consumed" in script
    assert "/work/validation/execution/processed" in script
    assert "EXECUTION_PROTOCOL_WAIT_SECONDS:-90" in script


def test_run_requests_still_parse_when_kind_is_named_explicitly():
    # "run" is tolerated so an agent that labels its request is not punished.
    from harness.dynamic_validation import request_kind

    assert request_kind(b'{"schema_version":1,"kind":"run"}') == "run"


# ── probe trace ──────────────────────────────────────────────────────────────


def test_parse_trace_keeps_first_seen_order_and_values():
    from harness.probe_trace import parse_trace

    trace = parse_trace(
        b"noise\n@@VPP hit a 1\n@@VPP i n -1\n@@VPP hit b 1\n@@VPP hit a 1\n"
        b"@@VPP p ptr (nil)\n"
    )
    assert trace.hits == ["a", "b"]
    assert trace.hit_counts["a"] == 2
    assert trace.values == {"n": ["-1"], "ptr": ["(nil)"]}
    assert trace.unparsed == 1


def test_parse_trace_is_bounded_so_a_loop_cannot_flood_the_agent():
    from harness.probe_trace import parse_trace

    flood = b"".join(b"@@VPP i x 1\n" for _ in range(50))
    trace = parse_trace(flood, budget=10)
    assert trace.events == 10
    assert trace.truncated is True
    assert len(trace.values["x"]) <= 8


def test_trace_summary_adapts_to_the_observation_contract():
    from harness.probe_trace import parse_trace, to_execution_feedback

    trace = parse_trace(b"@@VPP hit ckpt 1\n@@VPP i res_id -1\n")
    feedback = to_execution_feedback(
        trace, run_id="r1", input_bytes=b"in", status="completed", exit_code=1
    )
    assert feedback.provider == "probe"
    assert "reached_locations" in feedback.capabilities
    assert feedback.reached_locations == ({"name": "ckpt", "hits": 1},)
    assert feedback.comparisons == ({"name": "res_id", "values": ["-1"]},)


def test_probe_run_needs_a_successful_build_first():
    from harness.dynamic_validation import _execute_probe_run_request

    response = _execute_probe_run_request(
        container="target", target=_target(), raw=_request(),
        filename="build-001.json", build_state={},
    )
    assert response["status"] == "no_build"


def test_probe_run_reports_a_trace_and_never_claims_a_verdict(monkeypatch):
    from harness import dynamic_validation as dv

    monkeypatch.setattr(docker_ops, "exec_sh", lambda *a, **k: (0, "", ""))
    monkeypatch.setattr(
        docker_ops, "read_file",
        lambda *_a, **_k: b"@@VPP hit ckpt 1\n@@VPP i res_id -1\n",
    )
    monkeypatch.setattr(
        dv, "_run_protocol_binary",
        lambda **_k: {
            "status": "failed", "exit_code": 1, "duration_s": 0.5,
            "stdout": "", "stderr": "boom", "sanitizer_event": True,
        },
    )
    import json

    response = dv._execute_probe_run_request(
        container="target", target=_target(),
        raw=json.dumps({
            "schema_version": 1, "request_id": "pr1", "kind": "probe",
            "input_path": "/work/validation/inputs/a.bin",
            "program_args": ["{input_file}"], "timeout_s": 30,
        }).encode(),
        filename="pr1.json",
        build_state={"artifact": {"path": "/work/build/probe", "request_id": "b1"}},
    )
    assert response["status"] == "failed"
    assert response["build_id"] == "b1"
    assert response["trace"]["hits"] == ["ckpt"]
    assert "res_id = -1" in response["trace_text"]


def test_parse_dirty_files_reports_edits_and_ignores_build_output():
    from harness.probe_build import parse_dirty_files

    text = "\n".join(
        [
            "Files /work/build/pristine/src/dec.c and /work/build/src/src/dec.c differ",
            "Only in /work/build/src/src: helper.c",
            "Only in /work/build/src/build-probe/CMakeFiles: dep.internal",
            "Only in /work/build/src: CMakeCache.txt",
            "Only in /work/build/pristine/src: removed.c",
            "Only in /work/build/src/.git: index",
            "Files /work/build/pristine/.git/HEAD and /work/build/src/.git/HEAD differ",
        ]
    )
    assert parse_dirty_files(text) == ["src/dec.c", "src/helper.c", "src/removed.c"]


def test_build_reports_the_source_diff_it_was_built_from(monkeypatch):
    def fake_exec(_container, command, **_kwargs):
        if command.startswith("diff -rq"):
            return (
                1,
                "Files /work/build/pristine/src/dec.c and "
                "/work/build/src/src/dec.c differ",
                "",
            )
        if command.startswith("test -x"):
            return 0, "4096", ""
        return 0, "", ""

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    state: dict = {"seeded": True}
    response = _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(),
        filename="build-001.json",
        build_state=state,
    )
    assert response["status"] == "completed"
    assert response["source_changes"]["dirty"] is True
    assert response["source_changes"]["changed_files"] == ["src/dec.c"]
    assert response["source_changes"]["diff_path"].endswith("build_01.diff")
    assert state["changed_files"] == ["src/dec.c"]


def test_reset_prefers_the_pristine_snapshot_over_source_root(monkeypatch):
    from harness import dynamic_validation as dv

    commands: list[str] = []

    def fake_exec(_container, command, **_kwargs):
        commands.append(command)
        return 0, "", ""

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    dv._reset_probe_workspace("target", _target())
    seed_command = next(c for c in commands if c.startswith("rm -rf"))
    assert "pristine" in seed_command
    assert "/src/libavc" not in seed_command


def test_clean_replay_confirms_a_crash_that_survives_without_the_edit(monkeypatch):
    from harness import dynamic_validation as dv

    monkeypatch.setattr(docker_ops, "exec_sh", lambda *a, **k: (0, "", ""))
    monkeypatch.setattr(docker_ops, "write_file", lambda *a, **k: None)
    monkeypatch.setattr(
        dv, "_run_protocol_binary",
        lambda **_k: {
            "status": "failed", "exit_code": 1, "duration_s": 0.2,
            "stdout": "", "stderr": "AddressSanitizer: SEGV",
            "output_tail": "AddressSanitizer: SEGV on unknown address",
            "sanitizer_event": True,
        },
    )
    check = dv._clean_replay_check(
        container="target",
        target=_target(binary_path="/out/svc_dec_fuzzer_clean"),
        poc_bytes=b"POC",
        poc_kind="file",
    )
    assert check == {
        "checked": True,
        "reproduced": True,
        "exit_code": 1,
        "output_tail": "AddressSanitizer: SEGV on unknown address",
    }


def test_clean_replay_rejects_a_crash_that_only_the_edit_produces(monkeypatch):
    from harness import dynamic_validation as dv

    monkeypatch.setattr(docker_ops, "exec_sh", lambda *a, **k: (0, "", ""))
    monkeypatch.setattr(docker_ops, "write_file", lambda *a, **k: None)
    monkeypatch.setattr(
        dv, "_run_protocol_binary",
        lambda **_k: {
            "status": "completed", "exit_code": 0, "duration_s": 0.1,
            "stdout": "", "stderr": "", "output_tail": "",
            "sanitizer_event": False,
        },
    )
    check = dv._clean_replay_check(
        container="target",
        target=_target(binary_path="/out/svc_dec_fuzzer_clean"),
        poc_bytes=b"POC",
        poc_kind="file",
    )
    assert check["checked"] is True
    assert check["reproduced"] is False


@pytest.mark.parametrize(
    "target,poc_kind",
    [
        (SimpleNamespace(probe_build=None, binary_path="/out/bin"), "file"),
        (_target(binary_path="/out/bin"), "program"),
    ],
)
def test_clean_replay_skips_when_it_cannot_be_trusted(target, poc_kind):
    from harness import dynamic_validation as dv

    check = dv._clean_replay_check(
        container="target", target=target, poc_bytes=b"POC", poc_kind=poc_kind
    )
    assert check["checked"] is False
    assert check["reason"]


def test_config_rejects_clean_args_without_one_input_placeholder(tmp_path):
    from harness.config import TargetConfig

    (tmp_path / "config.yaml").write_text(
        "\n".join(
            [
                "binary_path: /out/bin",
                "source_root: /src",
                "probe_build:",
                "  command: make",
                "  clean_args: ['--file', 'x']",
            ]
        )
    )
    with pytest.raises(ValueError, match="clean_args"):
        TargetConfig.load(tmp_path)


def test_clean_replay_refuses_when_the_clean_binary_was_replaced(monkeypatch):
    from harness import dynamic_validation as dv

    calls: list[str] = []

    def fake_exec(_container, command, **_kwargs):
        calls.append(command)
        return (1, "", "FAILED") if command.startswith("sha256sum -c") else (0, "", "")

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    check = dv._clean_replay_check(
        container="target",
        target=_target(binary_path="/out/svc_dec_fuzzer_clean"),
        poc_bytes=b"POC",
        poc_kind="file",
    )
    assert check["checked"] is False
    assert "digest" in check["reason"]
    assert not any("clean-replay/poc" in c for c in calls)


def _candidate():
    from harness.artifacts import StaticFinding

    return StaticFinding(
        candidate_id="c 1/bad id",
        bug_class="null-deref",
        location="decoder/svc/isvcd_process_epslice.c:1908",
        static_call_chain="parse -> predict",
        entry_points="slice parsing",
        attacker_controlled_data="bitstream",
        reachability_evidence="-",
        required_conditions="i4_res_id == -1",
        root_cause="fn pointer read before init",
        verification_plan="-",
        confidence=0.6,
    )


def test_instrumentation_prompt_names_the_contract_and_the_site():
    from harness.prompts.probe_instrumentation_prompt import (
        build_probe_instrumentation_prompt,
    )

    prompt = build_probe_instrumentation_prompt(
        candidate=_candidate(),
        source_root="/src/libavc",
        binary_path="/out/svc_dec_fuzzer_clean",
        max_builds=7,
    )
    assert "Do not change behaviour" in prompt
    assert "VPP_I(" in prompt and "vpp_probe.h" in prompt
    assert "/work/validation/run-build" in prompt
    assert "never `printf`, never `malloc`" in prompt
    assert "7 builds" in prompt
    assert "/out/svc_dec_fuzzer_clean" in prompt
    assert "i4_res_id == -1" in prompt
    # the candidate id is sanitized before it lands in the prompt
    assert "c_1_bad_id" in prompt


def test_instrumentation_transcript_does_not_overwrite_the_hunt():
    from harness.dynamic_validation import _instrumentation_transcript_path

    assert _instrumentation_transcript_path(None) is None
    assert (
        _instrumentation_transcript_path("/r/run_000/find_transcript.jsonl")
        == "/r/run_000/find_transcript.instrument.jsonl"
    )


def test_instrumentation_pass_is_skipped_without_a_build_channel():
    import asyncio
    from types import SimpleNamespace as NS

    from harness import dynamic_validation as dv

    summary = asyncio.run(
        dv._probe_instrumentation_pass(
            target=NS(probe_build=None),
            candidate=_candidate(),
            container="target",
            model="m",
            system_prompt=None,
            transcript_path=None,
            progress_prefix=None,
            build_state={},
            phase_timeout_s=None,
        )
    )
    assert summary == {"status": "not_configured"}


def test_config_rejects_a_non_positive_instrument_turn_budget(tmp_path):
    from harness.config import TargetConfig

    (tmp_path / "config.yaml").write_text(
        "\n".join(
            [
                "binary_path: /out/bin",
                "source_root: /src",
                "probe_build:",
                "  command: make",
                "  instrument_turns: 0",
            ]
        )
    )
    with pytest.raises(ValueError, match="instrument_turns"):
        TargetConfig.load(tmp_path)


def test_dynamic_prompt_tells_the_hunt_the_sources_are_instrumented():
    from harness.prompts.dynamic_validation_prompt import _instrumentation_section

    text = _instrumentation_section(
        {"provider": "llvm", "status": "unavailable",
         "probe_build": {"status": "ready", "builds_left": 3}}
    )
    assert "already carry observation points" in text
    assert "Builds left: 3" in text
    assert "run-probe" in text
    assert "only\noracle" in text or "only oracle" in text


def test_dynamic_prompt_says_the_channel_is_still_open_after_a_failed_pass():
    from harness.prompts.dynamic_validation_prompt import _instrumentation_section

    text = _instrumentation_section({"probe_build": {"status": "no_build"}})
    assert "uninstrumented" in text
    assert "channel is still open" in text
    assert "Optional instrumentation" not in text


def test_probe_template_is_a_request_the_harness_would_accept():
    import json

    from harness.execution_protocol import parse_request
    from harness.probe_build import PROBE_REQUEST_KEYS, probe_template

    payload = json.loads(probe_template())
    parsed = parse_request(
        json.dumps(payload).encode(),
        filename=f"{payload['request_id']}.json",
        allowed_keys=PROBE_REQUEST_KEYS,
    )
    assert parsed.program_args == ("{input_file}",)


def test_probe_channel_rejects_fields_it_does_not_know(monkeypatch):
    from harness import dynamic_validation as dv

    monkeypatch.setattr(docker_ops, "exec_sh", lambda *a, **k: (0, "", ""))
    response = dv._execute_probe_run_request(
        container="target",
        target=_target(),
        raw=b'{"schema_version":1,"request_id":"p1","kind":"probe",'
            b'"input_path":"/work/validation/inputs/a.bin",'
            b'"program_args":["{input_file}"],"timeout_s":20,'
            b'"trace_path":"/tmp/x"}',
        filename="p1.json",
        build_state={"artifact": {"path": "/work/build/probe", "request_id": "b1"}},
    )
    assert response["status"] == "invalid_request"
    assert "trace_path" in response["errors"][0]
    assert "probe-template.json" in response["errors"][1]


def test_trace_summary_says_how_many_values_it_dropped():
    # The first live run lost a round to this: 29 NAL headers were summarised as
    # 8 values with nothing saying 21 were missing.
    from harness.probe_trace import parse_trace

    raw = b"".join(b"@@VPP i nal_header_type %d\n" % i for i in range(29))
    text = parse_trace(raw).describe()
    assert "… (+21 more)" in text
    assert "keep the first 8" in text


def test_probe_header_limit_variants_keep_the_variation(tmp_path):
    """A call site inside a per-layer loop must be able to record each pass."""
    import subprocess

    from harness.probe_trace import PROBE_HEADER

    (tmp_path / "vpp_probe.h").write_bytes(PROBE_HEADER)
    (tmp_path / "m.c").write_text(
        '#include "vpp_probe.h"\n'
        "int main(void){ for (int i = 0; i < 5; i++) {"
        ' VPP_I_LIMIT("v", i, 3); VPP_I_ONCE("first", i); } return 0; }\n'
    )
    binary = tmp_path / "m"
    subprocess.run(
        ["gcc", "-O1", "-Wall", "-Werror", f"-I{tmp_path}",
         "-o", str(binary), str(tmp_path / "m.c")],
        check=True,
    )
    trace = tmp_path / "t"
    subprocess.run([str(binary)], check=True, env={"VPP_TRACE": str(trace)})
    lines = trace.read_text().splitlines()
    assert lines == [
        "@@VPP i v 0",
        "@@VPP i first 0",
        "@@VPP i v 1",
        "@@VPP i v 2",
    ]


def test_seed_inputs_are_copied_into_the_hunt_input_directory(tmp_path, monkeypatch):
    from harness import dynamic_validation as dv

    (tmp_path / "seed.bin").write_bytes(b"SEED")
    written: dict[str, bytes] = {}
    monkeypatch.setattr(
        docker_ops, "write_file",
        lambda _c, path, data: written.__setitem__(path, data),
    )
    target = _target(dockerfile_dir=str(tmp_path))
    installed = dv._install_probe_seeds(
        "target", target, {"seed_inputs": ["seed.bin"]}
    )
    assert installed == ["/work/validation/inputs/seed.bin"]
    assert written["/work/validation/inputs/seed.bin"] == b"SEED"


def test_a_missing_seed_fails_prepare_instead_of_silently_skipping(tmp_path):
    from harness import dynamic_validation as dv

    with pytest.raises(RuntimeError, match="seed_inputs entry not found"):
        dv._install_probe_seeds(
            "target", _target(dockerfile_dir=str(tmp_path)), {"seed_inputs": ["nope.bin"]}
        )


def test_instrumentation_prompt_tells_the_agent_to_prove_reachability_with_a_seed():
    from harness.prompts.probe_instrumentation_prompt import (
        build_probe_instrumentation_prompt,
    )

    with_seed = build_probe_instrumentation_prompt(
        candidate=_candidate(), source_root="/s", binary_path="/b",
        max_builds=5, seeds=["/work/validation/inputs/seed.bin"],
    )
    assert "Seed input(s)" in with_seed
    assert "seed.bin" in with_seed
    assert "prove the probes are reachable" in with_seed

    without = build_probe_instrumentation_prompt(
        candidate=_candidate(), source_root="/s", binary_path="/b", max_builds=5
    )
    assert "No seed input is installed" in without
    assert "unverified checkpoint" in without


def test_config_rejects_an_absolute_seed_path(tmp_path):
    from harness.config import TargetConfig

    (tmp_path / "config.yaml").write_text(
        "\n".join(
            [
                "binary_path: /out/bin",
                "source_root: /src",
                "probe_build:",
                "  command: make",
                "  seed_inputs: ['/etc/passwd']",
            ]
        )
    )
    with pytest.raises(ValueError, match="seed_inputs"):
        TargetConfig.load(tmp_path)


class _FakeSession:
    container = "fake-container"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _patch_dynamic(monkeypatch, *, instrument, captured):
    from harness import dynamic_validation as dv

    monkeypatch.setattr(
        dv, "open_runtime_session", lambda *a, **k: _FakeSession()
    )
    monkeypatch.setattr(dv, "_prepare_probe_build", lambda *a, **k: None)
    monkeypatch.setattr(dv, "_prepare_iteration_workspace", lambda *a, **k: None)
    monkeypatch.setattr(dv, "_probe_instrumentation_pass", instrument)
    monkeypatch.setattr(docker_ops, "exec_sh", lambda *a, **k: (0, "", ""))
    monkeypatch.setattr(docker_ops, "read_file", lambda *a, **k: b"")
    monkeypatch.setattr(dv, "_collect_iteration_records", lambda *a, **k: ([], []))
    monkeypatch.setattr(dv, "_read_codex_goal_state", lambda *a, **k: None)

    async def fake_agent(**kwargs):
        captured["phase_timeout_s"] = kwargs.get("phase_timeout_s")
        from harness.agent import AgentResult

        return AgentResult()

    monkeypatch.setattr(dv, "run_agent", fake_agent)


def test_the_instrumentation_pass_spends_from_the_phase_budget(monkeypatch):
    """`--phase-timeout` bounds the whole dynamic phase, not each sub-phase."""
    import asyncio
    import time as _time

    from harness.config import TargetConfig
    from harness.dynamic_validation import run_dynamic_validation

    target = TargetConfig.load(
        Path(__file__).resolve().parents[1] / "targets" / "arvo-62290"
    )
    captured: dict = {}

    async def slow_pass(**_kwargs):
        _time.sleep(0.25)
        return {"status": "ready"}

    _patch_dynamic(monkeypatch, instrument=slow_pass, captured=captured)
    asyncio.run(
        run_dynamic_validation(
            target, _candidate(), model="m", max_turns=3,
            instrumentation="off", phase_timeout_s=1000.0,
        )
    )
    assert captured["phase_timeout_s"] is not None
    assert captured["phase_timeout_s"] < 1000.0
    assert captured["phase_timeout_s"] > 990.0


def test_a_pass_that_eats_the_budget_blocks_instead_of_starting_a_starved_hunt(
    monkeypatch,
):
    import asyncio

    from harness.config import TargetConfig
    from harness.dynamic_validation import run_dynamic_validation

    target = TargetConfig.load(
        Path(__file__).resolve().parents[1] / "targets" / "arvo-62290"
    )
    captured: dict = {}

    async def greedy_pass(**_kwargs):
        return {"status": "ready"}

    # A hunt needs at least this much left; set it above the whole phase so the
    # post-pass check trips.
    monkeypatch.setattr(
        "harness.dynamic_validation.MIN_HUNT_BUDGET_S", 5_000.0
    )
    _patch_dynamic(monkeypatch, instrument=greedy_pass, captured=captured)
    outcome, _agent, _timings = asyncio.run(
        run_dynamic_validation(
            target, _candidate(), model="m", max_turns=3,
            instrumentation="off", phase_timeout_s=1000.0,
        )
    )
    assert outcome.status == "environment_blocked"
    assert "instrumentation pass" in outcome.reason
    assert "phase_timeout_s" not in captured
