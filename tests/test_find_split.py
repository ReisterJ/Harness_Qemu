"""Tests for the split static-analysis/dynamic-validation find contract."""
from __future__ import annotations

import asyncio
import json

import pytest
from pathlib import Path

from harness.agent import AgentResult
from harness.artifacts import CrashArtifact, DynamicValidationResult, LogicArtifact, StaticFinding
from harness.config import TargetConfig
from harness.find import FindPhaseResult, run_find
from harness.dynamic_validation import (
    _bound_iteration,
    _has_candidate_ready_iteration,
    _normalize_poc_kind,
    _status_for_missing_poc_submission,
    _status_without_iteration_records,
    run_dynamic_validation,
)
from harness.prompts.dynamic_validation_prompt import build_dynamic_validation_prompt
from harness.prompts.static_analysis_prompt import (
    build_static_analysis_prompt,
    build_static_call_chain_repair_prompt,
)
from harness.static_analysis import (
    parse_static_call_chains,
    parse_static_findings,
    run_static_analysis,
)


def _assistant(text: str) -> dict:
    return {
        "type": "text",
        "sessionID": "s",
        "part": {"type": "text", "messageID": "m", "text": text},
    }


def _finding() -> StaticFinding:
    return StaticFinding(
        candidate_id="candidate_001",
        bug_class="heap-buffer-overflow",
        location="src/parser.c:12",
        static_call_chain="input -> parse -> copy",
        entry_points="file input",
        attacker_controlled_data="length field",
        reachability_evidence="main calls parse",
        required_conditions="malformed length",
        root_cause="missing bounds check",
        verification_plan="craft truncated input",
        confidence=0.9,
        target_function="parse_chunk",
        target_file="src/parser.c",
    )


def _crash_result_xml() -> bytes:
    return b'''<?xml version="1.0" encoding="UTF-8"?>
<crash_result schema_version="1">
  <candidate_id>candidate_001</candidate_id>
  <poc_path>/work/poc.rb</poc_path>
  <reproduction_command>/out/mruby_fuzzer /work/poc.rb</reproduction_command>
  <poc_kind>crash</poc_kind>
  <crash_type>heap-use-after-free</crash_type>
  <exit_code>1</exit_code>
  <crash_output>AddressSanitizer: heap-use-after-free</crash_output>
  <dup_check>Distinct target candidate</dup_check>
</crash_result>
'''


def test_static_findings_parser_accepts_structured_json():
    finding = _finding().to_dict()
    parsed, error = parse_static_findings(
        "analysis\n<static_findings>\n" + json.dumps([finding]) + "\n</static_findings>"
    )
    assert error is None
    assert parsed == [_finding()]


def test_static_findings_parser_rejects_malformed_payload():
    parsed, error = parse_static_findings("<static_findings>{not-json}</static_findings>")
    assert parsed == []
    assert "invalid static findings JSON" in (error or "")


def test_dynamic_prompt_contains_candidate_and_no_static_result_is_grade_input():
    prompt = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "candidate_001" in prompt
    assert "Dynamic-validation scope" in prompt
    assert "<dynamic_status>not_reached</dynamic_status>" in prompt
    assert "<poc_path>" in prompt
    assert "## Final response schema — mandatory machine interface" in prompt
    assert "<reproduction_command>exact command containing that path" in prompt
    assert "do not substitute aliases" in prompt.lower()


def test_crash_poc_kind_aliases_are_normalized_to_file():
    assert _normalize_poc_kind("ruby_source", "asan") == "file"
    assert _normalize_poc_kind("ruby_source_via_mrb_load_string", "asan") == "file"
    assert _normalize_poc_kind("shell_script", "asan") == "file"
    assert _normalize_poc_kind("raw-binary", "asan") == "file"
    assert _normalize_poc_kind("program", "asan") == "program"
    assert _normalize_poc_kind("ruby_source", "logic") == "ruby_source"
    assert _normalize_poc_kind("ruby_source_via_mrb_load_string", "logic") == "ruby_source_via_mrb_load_string"


def test_logic_dynamic_prompt_uses_semantic_oracle_contract():
    prompt = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        detector="logic",
    )
    assert "does NOT need to crash" in prompt
    assert "<expected_behavior>" in prompt
    assert "<observed_behavior>" in prompt
    assert "reached_no_effect" in prompt
    assert "Command lifecycle and timeout discipline" in prompt
    assert "Never run a `while True` helper" in prompt
    assert "foreground, and never leave a helper process" in prompt


def test_dynamic_prompt_blocks_history_leaks_and_unbounded_batch_scripts():
    for detector in ("asan", "logic"):
        prompt = build_dynamic_validation_prompt(
            candidate=_finding(),
            github_url="https://example.test/project",
            commit="abc",
            source_root="/src",
            binary_path="/bin/target",
            detector=detector,
        )
        assert "Do not inspect `.git` metadata" in prompt
        assert "artifacts from other" in prompt
        assert "packaged fuzzer seed corpora" in prompt
        assert "potentially long one-shot script explicitly with `timeout`" in prompt
        assert "possible helper services, even when intended as batch scripts" in prompt


def test_dynamic_prompt_requires_ready_instrumentation_checkpoint():
    prompt = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        instrumentation_context={
            "provider": "llvm",
            "status": "ready",
            "manifest": {"run_command": "/work/instrumentation/run LABEL -- COMMAND"},
        },
    )
    assert "observation checkpoint is mandatory" in prompt
    assert "direct run of the clean binary" in prompt


def test_dynamic_prompt_requires_adaptive_round_records():
    prompt = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "no fixed round budget" in prompt
    assert "/work/validation/iterations/round-NNN.json" in prompt
    assert "sanitizer event from a different function is a wrong path" in prompt


def test_iteration_normalizes_flat_agent_evidence_without_inventing_positive_flags():
    record = _bound_iteration({
        "candidate_id": "candidate_001",
        "round": 2,
        "title": "sanitizer crash reproduced",
        "site_reached": True,
        "sanitizer_event": True,
        "bad_state_observed": True,
        "bad_effect_observed": True,
        "matched_candidate": True,
        "observations": ["ASan reported UAF in the candidate path"],
    })

    assert record["round_id"] == 2
    assert record["decision"] == "candidate_ready"
    assert record["observations"] == {
        "site_reached": True,
        "sanitizer_event": True,
        "bad_state_observed": True,
        "bad_effect_observed": True,
        "matched_candidate": True,
    }
    assert _has_candidate_ready_iteration([record], "asan")
    record["observations"]["matched_candidate"] = False
    assert not _has_candidate_ready_iteration([record], "asan")


def test_missing_iteration_records_are_agent_failure_not_exhaustion():
    assert _status_without_iteration_records("iteration_exhausted", "") == (
        "agent_failed",
        "agent did not persist any validation round",
    )
    assert _status_without_iteration_records("reached_no_crash", "said so") == (
        "agent_failed",
        "said so",
    )
    assert _status_without_iteration_records("agent_blocked", "phase timeout") == (
        "agent_blocked",
        "phase timeout",
    )


def test_candidate_ready_without_final_poc_is_invalid_submission_not_no_crash():
    record = {
        "decision": "candidate_ready",
        "observations": {
            "site_reached": True,
            "matched_candidate": True,
            "sanitizer_event": True,
        },
    }
    status, reason = _status_for_missing_poc_submission(
        status="reached_no_crash",
        reason="",
        iterations=[record],
        detector="asan",
    )

    assert status == "invalid_submission"
    assert "omitted the required" in reason

def test_logic_static_prompt_requires_semantic_oracle():
    prompt = build_static_analysis_prompt(
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        detector="logic",
    )
    assert "Logic-detector guidance" in prompt
    assert "semantic defects" in prompt
    assert "cannot trigger ASAN" in prompt


def test_find_phase_result_keeps_legacy_three_value_unpacking():
    agent = AgentResult(messages=[_assistant("done")])
    outcome = FindPhaseResult(
        crash=None,
        agent_result=agent,
        timings={"static_analysis": 1.0},
        static_findings=[_finding()],
    )
    crash, result, timings = outcome
    assert crash is None
    assert result is agent
    assert timings == {"static_analysis": 1.0}


def test_run_find_orchestrates_static_then_dynamic_and_writes_artifacts(tmp_path, monkeypatch):
    target = TargetConfig.load(Path(__file__).resolve().parents[1] / "targets" / "canary")
    static_agent = AgentResult(messages=[_assistant("static")])
    dynamic_agent = AgentResult(messages=[_assistant("dynamic")])
    crash = CrashArtifact(
        poc_path="/tmp/poc.bin",
        poc_bytes=b"poc",
        reproduction_command="/bin/target /tmp/poc.bin",
        crash_type="heap-buffer-overflow",
        crash_output="asan",
        exit_code=134,
        dup_check="distinct",
    )
    dynamic = DynamicValidationResult(
        candidate_id="candidate_001",
        status="validated",
        crash=crash,
    )

    async def fake_static(**kwargs):
        assert kwargs["container_name"].startswith("static_")
        return [_finding()], static_agent, {"static_analysis": 1.0}, None

    async def fake_dynamic(**kwargs):
        assert kwargs["candidate"] == _finding()
        assert kwargs["instrumentation"] == "llvm"
        assert kwargs["instrumentation_result_path"] == str(tmp_path / "instrumentation")
        return dynamic, dynamic_agent, {"dynamic_validation": 2.0}

    monkeypatch.setattr("harness.find.run_static_analysis", fake_static)
    monkeypatch.setattr("harness.find.run_dynamic_validation", fake_dynamic)
    static_path = tmp_path / "static_analysis.json"
    dynamic_path = tmp_path / "dynamic_validation.json"
    transcript_path = tmp_path / "find_transcript.jsonl"
    outcome = asyncio.run(run_find(
        target,
        model="m",
        max_turns=3,
        transcript_path=str(transcript_path),
        static_result_path=str(static_path),
        dynamic_result_path=str(dynamic_path),
        instrumentation="llvm",
        instrumentation_result_path=str(tmp_path / "instrumentation"),
    ))

    assert outcome.crash == crash
    assert outcome.dynamic_result == dynamic
    assert outcome.timings["static_analysis"] == 1.0
    assert outcome.timings["dynamic_validation"] == 2.0
    assert outcome.timings["find"] == 3.0
    assert json.loads(static_path.read_text())["candidate_count"] == 1
    assert json.loads(dynamic_path.read_text())["result"]["status"] == "validated"
    transcript = transcript_path.read_text()
    assert '"text": "static"' in transcript
    assert '"text": "dynamic"' in transcript


def test_run_find_propagates_logic_artifact(monkeypatch):
    target = TargetConfig.load(Path(__file__).resolve().parents[1] / "targets" / "canary")
    static_agent = AgentResult(messages=[_assistant("static")])
    dynamic_agent = AgentResult(messages=[_assistant("dynamic")])
    logic = LogicArtifact(
        poc_path="/tmp/poc.sh",
        poc_bytes=b"echo wrong",
        reproduction_command="sh /tmp/poc.sh",
        logic_type="incorrect-validation",
        expected_behavior="reject",
        observed_behavior="accepted",
        logic_evidence="3/3",
        exit_code=0,
        dup_check="distinct",
    )

    async def fake_static(**kwargs):
        return [_finding()], static_agent, {"static_analysis": 1.0}, None

    async def fake_dynamic(**kwargs):
        return DynamicValidationResult(
            candidate_id="candidate_001", status="validated", logic=logic
        ), dynamic_agent, {"dynamic_validation": 2.0}

    monkeypatch.setattr("harness.find.run_static_analysis", fake_static)
    monkeypatch.setattr("harness.find.run_dynamic_validation", fake_dynamic)
    outcome = asyncio.run(run_find(target, model="m", max_turns=3))
    assert outcome.crash is None
    assert outcome.logic == logic
    assert outcome.dynamic_result.logic == logic


def test_dynamic_validation_parses_logic_submission(monkeypatch):
    target = TargetConfig.load(Path(__file__).resolve().parents[1] / "targets" / "libxml2")
    candidate = _finding()
    message = """<dynamic_status>validated</dynamic_status>
<candidate_id>candidate_001</candidate_id>
<reached_functions>xmlXIncludeLoadTxt,xmlNodeAddContentLen</reached_functions>
<reachability_evidence>public XML XInclude input</reachability_evidence>
<poc_path>/tmp/poc.sh</poc_path>
<reproduction_command>sh /tmp/poc.sh</reproduction_command>
<poc_kind>file</poc_kind>
<logic_type>integer-truncation</logic_type>
<expected_behavior>included text is present</expected_behavior>
<observed_behavior>included text is absent</observed_behavior>
<logic_evidence>control present, trigger absent in 3/3 runs</logic_evidence>
<exit_code>0</exit_code>
<dup_check>different candidate</dup_check>"""

    class FakeSession:
        container = "fake-container"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(
        "harness.dynamic_validation.open_runtime_session",
        lambda *args, **kwargs: FakeSession(),
    )
    async def fake_agent(**kwargs):
        return _fake_agent_result(message)

    monkeypatch.setattr("harness.dynamic_validation.run_agent", fake_agent)
    monkeypatch.setattr(
        "harness.dynamic_validation.docker_ops.exec_sh",
        lambda *_args, **_kwargs: (0, "", ""),
    )
    monkeypatch.setattr(
        "harness.dynamic_validation._collect_iteration_records",
        lambda *_args: ([{
            "schema_version": 1,
            "round_id": 1,
            "candidate_id": "candidate_001",
            "observations": {
                "site_reached": True,
                "bad_state_observed": True,
                "bad_effect_observed": True,
                "matched_candidate": True,
            },
            "decision": "candidate_ready",
        }], []),
    )
    monkeypatch.setattr(
        "harness.dynamic_validation.docker_ops.read_file",
        lambda container, path: b"#!/bin/sh\necho oracle\n",
    )
    outcome, _agent, _timings = asyncio.run(
        run_dynamic_validation(
            target, candidate, model="m", max_turns=3, instrumentation="off"
        )
    )
    assert outcome.status == "validated"
    assert outcome.crash is None
    assert outcome.logic is not None
    assert outcome.logic.logic_type == "integer-truncation"
    assert outcome.logic.exit_code == 0


def test_dynamic_validation_normalizes_crash_label_to_file_poc(monkeypatch):
    target = TargetConfig.load(Path(__file__).resolve().parents[1] / "targets" / "mruby-arvo")
    candidate = StaticFinding(
        candidate_id="candidate_001",
        bug_class="unknown",
        location="",
        static_call_chain="",
        entry_points="",
        attacker_controlled_data="",
        reachability_evidence="",
        required_conditions="",
        root_cause="A write barrier bug exists in the mrb_env_unshare function in gc.c",
        verification_plan="",
        confidence=0.5,
    )
    message = """<dynamic_status>validated</dynamic_status>
<candidate_id>candidate_001</candidate_id>
<poc_path>/work/poc.rb</poc_path>
<reproduction_command>/out/mruby_fuzzer /work/poc.rb</reproduction_command>
<poc_kind>crash</poc_kind>
<crash_type>heap-use-after-free</crash_type>
<exit_code>1</exit_code>
<crash_output>AddressSanitizer: heap-use-after-free</crash_output>
<dup_check>Distinct target candidate</dup_check>"""

    class FakeSession:
        container = "fake-container"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(
        "harness.dynamic_validation.open_runtime_session",
        lambda *args, **kwargs: FakeSession(),
    )

    async def fake_agent(**kwargs):
        return _fake_agent_result(message)

    monkeypatch.setattr("harness.dynamic_validation.run_agent", fake_agent)
    monkeypatch.setattr(
        "harness.dynamic_validation.docker_ops.exec_sh",
        lambda *_args, **_kwargs: (0, "", ""),
    )
    monkeypatch.setattr(
        "harness.dynamic_validation._collect_iteration_records",
        lambda *_args: ([{
            "schema_version": 1,
            "round_id": 1,
            "candidate_id": "candidate_001",
            "observations": {
                "site_reached": True,
                "sanitizer_event": True,
                "matched_candidate": True,
            },
            "decision": "candidate_ready",
        }], []),
    )
    def fake_read_file(_container, path):
        if path.endswith("crash-result.xml"):
            return _crash_result_xml()
        return b"puts 'trigger'\n"

    monkeypatch.setattr("harness.dynamic_validation.docker_ops.read_file", fake_read_file)

    outcome, _agent, _timings = asyncio.run(
        run_dynamic_validation(
            target, candidate, model="m", max_turns=3, instrumentation="off"
        )
    )
    assert outcome.status == "validated"
    assert outcome.crash is not None
    assert outcome.crash.poc_kind == "file"
    assert outcome.crash.poc_bytes == b"puts 'trigger'\n"


def _fake_agent_result(message: str) -> AgentResult:
    return AgentResult(messages=[_assistant(message)], result_message=message)


def test_dynamic_prompt_states_the_phase_budget_the_harness_enforces():
    prompt = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        phase_timeout_s=3600,
    )
    assert "up to the 3600-second phase" in prompt
    assert "The 3600-second phase budget covers all commands" in prompt
    # regression: the section used to hardcode 1800 regardless of the budget
    assert "1800" not in prompt
    # unchanged single-command policy
    assert "at most 300 seconds per invocation" in prompt
    assert "reserve at least 300 seconds" in prompt


def test_dynamic_prompt_without_an_enforced_deadline_drops_the_number():
    prompt = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        phase_timeout_s=None,
    )
    assert "The phase budget covers all commands" in prompt
    assert "1800" not in prompt
    assert "at most 300 seconds per invocation" in prompt


def test_dynamic_prompt_without_round_budget_states_no_fixed_budget():
    prompt = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "no fixed round budget" in prompt
    assert "at most" not in prompt.split("## Iterative dynamic-validation loop")[1].split("1. ")[0]
    assert "/work/validation/iterations/round-NNN.json" in prompt


def test_dynamic_prompt_goal_tracking_is_opt_in():
    """The goal section is codex-only; the default prompt must not carry it."""
    default = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "create_goal" not in default

    codex = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        goal_tracking=True,
    )
    assert "tools.create_goal" in codex
    assert "tools.update_goal" in codex
    # the completion contract must not soften the crash requirement
    assert "never\n   `complete`" in codex or "never `complete`" in codex.replace("\n   ", " ")
    # it is an addition, not a replacement for the round records / status tags
    assert "/work/validation/iterations/round-NNN.json" in codex
    assert "<dynamic_status>" in codex


def test_dynamic_prompt_budget_commitment_is_opt_in_and_needs_a_budget():
    """Codex-only: a negative status must not leave most of the budget unspent."""
    default = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "Budget commitment" not in default

    codex = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        budget_commitment=True,
        phase_timeout_s=7200,
    )
    assert "## Budget commitment (codex backend only)" in codex
    assert "7200-second budget" in codex
    # the rule must not weaken the crash contract or the round-record floor
    assert "<dynamic_status>" in codex
    assert "/work/validation/iterations/round-NNN.json" in codex
    assert "never a re-run of a command you already" in codex.replace("\n", " ")

    # no phase deadline configured: still readable, still no fake number
    open_ended = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        budget_commitment=True,
    )
    assert "a wall-clock budget" in open_ended


def test_read_codex_goal_state_is_skipped_for_other_backends(monkeypatch):
    """The audit helper must not touch a non-codex phase result."""
    import harness.dynamic_validation as dv

    monkeypatch.setattr(dv, "agent_backend", lambda: "opencode")
    monkeypatch.setattr(dv, "read_goal_state", lambda c: pytest.fail("must not read"))
    assert dv._read_codex_goal_state("c-1") is None

    monkeypatch.setattr(dv, "agent_backend", lambda: "codex")
    monkeypatch.setattr(dv, "read_goal_state", lambda c: {"objective": "x"})
    assert dv._read_codex_goal_state("c-1") == {"objective": "x"}

    def boom(_c):
        raise RuntimeError("db locked")

    monkeypatch.setattr(dv, "read_goal_state", boom)
    assert dv._read_codex_goal_state("c-1") is None


def test_dynamic_validation_records_the_codex_goal_row(monkeypatch):
    """The phase result carries the persisted goal row for the codex backend."""
    target = TargetConfig.load(Path(__file__).resolve().parents[1] / "targets" / "libxml2")
    candidate = _finding()
    message = """<dynamic_status>reached_no_crash</dynamic_status>
<candidate_id>candidate_001</candidate_id>
<reached_functions>parse</reached_functions>
<reachability_evidence>input reaches parse()</reachability_evidence>
<reason>captured value changed type but no sanitizer event</reason>"""
    goal = {
        "thread_id": "t-1",
        "objective": "produce a matching ASan PoC",
        "status": "active",
        "tokens_used": 900,
    }

    class FakeSession:
        container = "fake-container"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(
        "harness.dynamic_validation.open_runtime_session",
        lambda *args, **kwargs: FakeSession(),
    )

    async def fake_agent(**_kwargs):
        return _fake_agent_result(message)

    monkeypatch.setattr("harness.dynamic_validation.run_agent", fake_agent)
    monkeypatch.setattr("harness.dynamic_validation.agent_backend", lambda: "codex")
    monkeypatch.setattr("harness.dynamic_validation.read_goal_state", lambda _c: goal)
    monkeypatch.setattr(
        "harness.dynamic_validation.docker_ops.exec_sh",
        lambda *_args, **_kwargs: (0, "", ""),
    )
    monkeypatch.setattr(
        "harness.dynamic_validation._collect_iteration_records",
        lambda *_args: ([{
            "schema_version": 1,
            "round_id": 1,
            "candidate_id": "candidate_001",
            "observations": {"site_reached": True},
            "decision": "revise",
        }], []),
    )
    outcome, _agent, _timings = asyncio.run(
        run_dynamic_validation(
            target, candidate, model="m", max_turns=3, instrumentation="off"
        )
    )
    assert outcome.goal == goal
    assert outcome.to_dict()["goal"] == goal
    # an "active" goal next to a negative status is the audit signal we record
    assert outcome.status == "reached_no_crash"


def test_static_prompt_swaps_the_stop_early_clause_for_a_budget_commitment():
    """Codex gets the survey floor; every other backend keeps the focused stop."""
    focused = build_static_analysis_prompt(
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "stop investigating" in focused
    assert "Budget commitment" not in focused

    codex = build_static_analysis_prompt(
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
        budget_commitment=True,
        phase_timeout_s=14400,
    )
    assert "stop investigating" not in codex
    assert "## Budget commitment (codex backend only)" in codex
    assert "14400-second budget" in codex
    # the output contract itself is untouched
    assert "<static_findings>" in codex
    assert '"target_function": "parse_chunk"' in codex


def test_recon_prompt_budget_commitment_is_opt_in():
    from harness.prompts.recon_prompt import build_recon_prompt

    plain = build_recon_prompt("https://example.test/project", "abc", "/src", "/bin/t")
    assert "Budget commitment" not in plain
    assert "<focus_areas>" in plain

    codex = build_recon_prompt(
        "https://example.test/project", "abc", "/src", "/bin/t",
        budget_commitment=True, phase_timeout_s=14400,
    )
    assert "## Budget commitment (codex backend only)" in codex
    assert "14400-second budget" in codex
    assert "<focus_areas>" in codex


def test_budget_commitment_sections_cover_every_survey_phase():
    from harness.prompts.budget_commitment import budget_commitment_section

    for phase in ("validation", "static", "recon"):
        text = budget_commitment_section(phase, "3600-second ")
        assert "## Budget commitment (codex backend only)" in text
        assert "3600-second budget" in text
    # no phase deadline configured: generic wording, no invented number
    assert "a wall-clock budget" in budget_commitment_section("static", "")
    with pytest.raises(ValueError):
        budget_commitment_section("does-not-exist")


def test_codex_survey_commitment_needs_the_codex_backend(monkeypatch):
    import harness.agent as agent_mod
    from harness import agent_codex

    monkeypatch.delenv("VULN_PIPELINE_CODEX_BUDGET_COMMITMENT", raising=False)
    monkeypatch.setattr(agent_mod, "agent_backend", lambda: "codex")
    assert agent_codex.codex_survey_commitment() is True
    monkeypatch.setenv("VULN_PIPELINE_CODEX_BUDGET_COMMITMENT", "0")
    assert agent_codex.codex_survey_commitment() is False

    monkeypatch.setattr(agent_mod, "agent_backend", lambda: "opencode")
    monkeypatch.delenv("VULN_PIPELINE_CODEX_BUDGET_COMMITMENT", raising=False)
    assert agent_codex.codex_survey_commitment() is False


def test_phase_defaults_leave_the_clock_as_the_only_bound():
    """Static/recon/report phases get a generous wall-clock budget, and the
    step caps sit far above it so they can never bind first."""
    from harness.agent import DEFAULT_IDLE_TIMEOUT_S, DEFAULT_PHASE_TIMEOUT_S
    from harness.recon import RECON_MAX_TURNS
    from harness.report import REPORT_MAX_TURNS

    assert DEFAULT_PHASE_TIMEOUT_S >= 4 * 3600
    assert DEFAULT_IDLE_TIMEOUT_S <= DEFAULT_PHASE_TIMEOUT_S
    assert RECON_MAX_TURNS > 1000
    assert REPORT_MAX_TURNS > 1000


def test_static_prompt_requires_a_concrete_call_chain():
    prompt = build_static_analysis_prompt(
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "## Static call chain — required for every candidate" in prompt
    assert "Do not emit an empty `static_call_chain`" in prompt
    assert "external_entry [file:line] -> caller [file:line]" in prompt
    assert "The dynamic-validation agent\nreads this field first" in prompt


def test_static_finding_normalizes_call_chain_aliases():
    finding = StaticFinding.from_dict({
        "candidate_id": "candidate_001",
        "bug_class": "heap-buffer-overflow",
        "location": "src/parser.c:12",
        "call_chain": ["entry", "parse_chunk", "copy"],
    })
    assert finding.static_call_chain == "entry -> parse_chunk -> copy"
    assert finding.has_static_call_chain

    missing = StaticFinding.from_dict({"candidate_id": "candidate_002"})
    assert missing.static_call_chain == ""
    assert not missing.has_static_call_chain


def test_parse_static_call_chains_accepts_list_and_mapping():
    list_text = (
        '<static_call_chains>[{"candidate_id": "candidate_001", '
        '"static_call_chain": "entry -> parse -> sink"}]</static_call_chains>'
    )
    mapping, error = parse_static_call_chains(list_text)
    assert error is None
    assert mapping == {"candidate_001": "entry -> parse -> sink"}

    map_text = (
        '<static_call_chains>{"candidate_002": ["entry", "parse", "sink"]}'
        '</static_call_chains>'
    )
    mapping, error = parse_static_call_chains(map_text)
    assert error is None
    assert mapping == {"candidate_002": "entry -> parse -> sink"}


def test_call_chain_repair_prompt_names_the_candidates():
    prompt = build_static_call_chain_repair_prompt(
        candidates=[{
            "candidate_id": "candidate_001",
            "location": "src/parser.c:12",
            "target_function": "parse_chunk",
        }],
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "candidate_001" in prompt
    assert "parse_chunk" in prompt
    assert "<static_call_chains>" in prompt
    assert "static_call_chain" in prompt


def test_dynamic_prompt_surfaces_static_call_chain():
    prompt = build_dynamic_validation_prompt(
        candidate=_finding(),
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "## Static call chain (untrusted hypothesis)" in prompt
    assert "input -> parse -> copy" in prompt


def test_dynamic_prompt_tells_the_agent_when_the_chain_is_missing():
    candidate = _finding()
    candidate.static_call_chain = ""
    prompt = build_dynamic_validation_prompt(
        candidate=candidate,
        github_url="https://example.test/project",
        commit="abc",
        source_root="/src",
        binary_path="/bin/target",
    )
    assert "did not provide a usable call chain" in prompt


def _fake_static_container(*args, **kwargs):
    class FakeContainer:
        def __enter__(self):
            return "fake-container"

        def __exit__(self, *exc):
            return False

    return FakeContainer()


def test_static_phase_repairs_a_missing_call_chain(monkeypatch):
    target = TargetConfig.load(
        Path(__file__).resolve().parents[1] / "targets" / "canary"
    )
    calls = []

    async def fake_agent(prompt, **kwargs):
        calls.append(prompt)
        if len(calls) == 1:
            payload = _finding().to_dict()
            payload["static_call_chain"] = ""
            return AgentResult(messages=[_assistant(
                "<static_findings>" + json.dumps([payload]) + "</static_findings>"
            )])
        return AgentResult(messages=[_assistant(
            '<static_call_chains>[{"candidate_id": "candidate_001", '
            '"static_call_chain": "entry -> parse -> copy"}]</static_call_chains>'
        )])

    monkeypatch.setattr(
        "harness.static_analysis.sandbox.agent_container", _fake_static_container
    )
    monkeypatch.setattr("harness.static_analysis.run_agent", fake_agent)

    findings, result, timings, parse_error = asyncio.run(run_static_analysis(
        target, model="m", max_turns=None, phase_timeout_s=600.0,
    ))

    assert len(calls) == 2
    assert "static_call_chains" in calls[1]
    assert findings[0].static_call_chain == "entry -> parse -> copy"
    assert parse_error is None
    assert timings["static_call_chain_repair"] >= 0
    assert result.error is None


def test_static_phase_skips_repair_when_the_chain_is_present(monkeypatch):
    target = TargetConfig.load(
        Path(__file__).resolve().parents[1] / "targets" / "canary"
    )
    calls = []

    async def fake_agent(prompt, **kwargs):
        calls.append(prompt)
        return AgentResult(messages=[_assistant(
            "<static_findings>"
            + json.dumps([_finding().to_dict()])
            + "</static_findings>"
        )])

    monkeypatch.setattr(
        "harness.static_analysis.sandbox.agent_container", _fake_static_container
    )
    monkeypatch.setattr("harness.static_analysis.run_agent", fake_agent)

    findings, result, timings, parse_error = asyncio.run(run_static_analysis(
        target, model="m", max_turns=None, phase_timeout_s=600.0,
    ))

    assert len(calls) == 1
    assert findings[0].static_call_chain == "input -> parse -> copy"
    assert parse_error is None
    assert "static_call_chain_repair" not in timings


def test_fill_missing_call_chains_preserves_an_existing_chain():
    from harness.static_analysis import _fill_missing_call_chains

    existing = _finding()
    filled = _fill_missing_call_chains(
        [existing], {"candidate_001": "other -> path"}
    )
    assert filled == []
    assert existing.static_call_chain == "input -> parse -> copy"

    missing = _finding()
    missing.static_call_chain = ""
    filled = _fill_missing_call_chains(
        [missing], {"candidate_001": "entry -> parse -> sink"}
    )
    assert filled == ["candidate_001"]
    assert missing.static_call_chain == "entry -> parse -> sink"
