# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Dynamic validation phase of the split find workflow."""
from __future__ import annotations

import asyncio
import hashlib
import time
import json
import re
import shlex
import xml.etree.ElementTree as ET
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Iterator
from xml.sax.saxutils import escape as xml_escape

from . import docker_ops
from .agent import AgentResult, agent_backend, parse_xml_tag, run_agent
from .agent_codex import codex_budget_commitment, read_goal_state
from .artifacts import (
    POC_KINDS,
    CrashArtifact,
    DynamicValidationResult,
    LogicArtifact,
    StaticFinding,
)
from .config import TargetConfig
from .execution_protocol import (
    COVERAGE_ROOT,
    INPUT_ROOT,
    PENDING_ROOT,
    PROCESSED_ROOT,
    README_PATH as EXECUTION_README_PATH,
    REQUEST_ROOT,
    REQUEST_TEMPLATE_PATH,
    RESPONSE_ROOT,
    RUNNER_PATH,
    ExecutionRequest,
    ExecutionRequestError,
    parse_request,
    protocol_readme,
    protocol_runner_script,
    protocol_template,
    shell_argv,
    target_argv,
)
from .probe_trace import PROBE_HEADER, parse_trace, probe_header_readme
from .probe_build import (
    BUILD_KIND,
    BUILD_RUNNER_PATH,
    PROBE_INCLUDE,
    PROBE_KIND,
    PROBE_PROTOCOL_ROOT,
    PROBE_REQUEST_KEYS,
    PROBE_SEEDS,
    PROBE_RUNNER_PATH,
    PROBE_TRACE_ROOT,
    probe_run_runner_script,
    PROBE_ROOT,
    build_readme,
    build_runner_script,
    build_template,
    probe_template,
    PROBE_BINARY,
    PROBE_CLEAN_DIGEST,
    PROBE_DIFFS,
    PROBE_PRISTINE,
    PROBE_SOURCE,
    PROBE_SUMMARY,
    MAX_SEED_INPUTS,
    ProbeBuildRequest,
    ProbeBuildRequestError,
    extract_diagnostics,
    extract_log_tail,
    parse_build_request,
    parse_dirty_files,
    request_kind,
)
from .instrumentation import select_provider
from .instrumentation.base import InstrumentationReport
from .prompts.probe_instrumentation_prompt import build_probe_instrumentation_prompt
from .prompts.dynamic_validation_prompt import (
    build_dynamic_validation_prompt,
    build_poc_generation_prompt,
    build_symcc_planner_prompt,
)
from .runtimes import open_runtime_session
from .symbolic import KleeSession, SymccSession, select_symbolic_execution
from .symbolic.seed_plan import SeedPlanError, parse_seed_plan

_DYNAMIC_STATUSES = {
    "not_reached",
    "reached_no_crash",
    "reached_no_effect",
    "wrong_behavior",
    "wrong_path",
    "environment_blocked",
    "invalid_submission",
    "agent_failed",
    "agent_blocked",
    "false_positive",
    "iteration_exhausted",
}
_MAX_ITERATION_BYTES = 50_000
# A hunt that starts with less than this cannot form, probe and record a
# round, so the phase is reported blocked instead of running it anyway.
MIN_HUNT_BUDGET_S = 300.0
_CRASH_RESULT_XML_PATH = "/work/validation/crash-result.xml"
_CRASH_RESULT_TEMPLATE_PATH = "/work/validation/crash-result-template.xml"
_CRASH_RESULT_FIELDS = (
    "candidate_id", "poc_path", "reproduction_command", "poc_kind",
    "crash_type", "exit_code", "crash_output", "dup_check",
)


async def run_dynamic_validation(
    target: TargetConfig,
    candidate: StaticFinding,
    model: str,
    max_turns: int | None,
    agent_env: dict[str, str] | None = None,
    container_name: str = "find_target",
    focus_area: str | None = None,
    known_bugs: list[str] | None = None,
    found_bugs_path: str | None = None,
    transcript_path: str | None = None,
    progress_prefix: str | None = None,
    accept_dos: bool = False,
    system_prompt: str | None = None,
    max_resume_attempts: int = 20,
    instrumentation: str | None = None,
    instrumentation_result_path: str | None = None,
    symbolic_execution: str | None = None,
    symbolic_execution_result_path: str | None = None,
    crash_result_path: str | None = None,
    phase_timeout_s: float | None = None,
) -> tuple[DynamicValidationResult, AgentResult, dict[str, float]]:
    """Try to produce a crash or semantic-logic PoC for one static candidate."""
    timings: dict[str, float] = {}
    mounts = [(str(found_bugs_path), "/tmp/found_bugs.jsonl")] if found_bugs_path else None
    provider = select_provider(instrumentation, target.instrumentation)
    symbolic_provider = select_symbolic_execution(
        symbolic_execution, target.symbolic_execution
    )
    if symbolic_provider == "symcc" and not (
        target.symcc_runtime and target.symcc_runtime.get("binary_path")
    ):
        raise ValueError(
            "SymCC was selected, but target config has no prebuilt "
            "symbolic_execution.symcc.binary_path"
        )
    focus_functions = _candidate_focus_functions(candidate)
    instrumentation_prepared: InstrumentationReport | None = None
    instrumentation_result: InstrumentationReport | None = None
    symbolic_result: dict | None = None
    # ``phase_timeout_s`` is the deadline for the whole dynamic phase, so the
    # pre-hunt instrumentation pass spends from the same clock as the hunt it
    # prepares.  Timing them independently would let a 1800-second phase run for
    # 1800 + instrumentation seconds.
    phase_started = time.monotonic()
    hunt_budget_s: float | None = phase_timeout_s
    with _open_dynamic_session(
        target,
        container_name=container_name,
        auth=agent_env,
        mounts=mounts,
        symbolic_provider=symbolic_provider,
        symbolic_result_path=symbolic_execution_result_path,
    ) as (session, symbolic_session):
        container = session.container
        _prepare_iteration_workspace(container, candidate, target.detector)
        symbolic_context = (
            _prepare_prebuilt_symcc_protocol(container, target, phase_timeout_s)
            if symbolic_provider == "symcc"
            else symbolic_session.prepare_agent(container) if symbolic_session else None
        )
        _prepare_probe_build(container, target, phase_timeout_s)
        probe_build_state: dict[str, Any] | None = None
        probe_instrumentation: dict[str, Any] | None = None
        if _probe_build_settings(target) is not None:
            probe_build_state = {"seeded": True}
            prepare_probe_started = time.time()
            probe_instrumentation = await _probe_instrumentation_pass(
                target=target,
                candidate=candidate,
                container=container,
                model=model,
                system_prompt=system_prompt,
                transcript_path=transcript_path,
                progress_prefix=progress_prefix,
                build_state=probe_build_state,
                phase_timeout_s=phase_timeout_s,
                elapsed_s=0.0,
            )
            timings["probe_instrumentation"] = time.time() - prepare_probe_started
            if phase_timeout_s is not None:
                hunt_budget_s = max(
                    0.0, phase_timeout_s - (time.monotonic() - phase_started)
                )
        if hunt_budget_s is not None and hunt_budget_s < MIN_HUNT_BUDGET_S:
            spent = time.monotonic() - phase_started
            return DynamicValidationResult(
                candidate_id=candidate.candidate_id,
                status="environment_blocked",
                reason=(
                    f"the pre-hunt instrumentation pass used {spent:.0f}s of the "
                    f"{phase_timeout_s:.0f}s dynamic-phase budget, leaving "
                    f"{hunt_budget_s:.0f}s -- less than the "
                    f"{MIN_HUNT_BUDGET_S:.0f}s a hunt needs to be meaningful. "
                    "Raise --phase-timeout or lower probe_build.instrument_timeout_s."
                ),
                iterations=[],
                iteration_errors=[],
            ), AgentResult(), timings
        if provider is not None:
            prepare_started = time.time()
            instrumentation_prepared = provider.prepare(
                container,
                source_root=target.source_root,
                binary_path=target.binary_path,
                candidate=candidate.to_dict(),
            )
            timings["instrumentation_prepare"] = time.time() - prepare_started
            instrumentation_context = instrumentation_prepared.to_dict()
        elif instrumentation not in (None, "off") or (
            instrumentation is None
            and isinstance(target.instrumentation, dict)
            and target.instrumentation.get("default", "auto") not in {None, "off"}
        ):
            instrumentation_context = {
                "schema_version": 1,
                "provider": "none",
                "status": "disabled",
                "capabilities": [],
                "errors": ["no configured instrumentation provider is available"],
            }
        else:
            instrumentation_context = None
        if probe_instrumentation is not None:
            instrumentation_context = {
                **(instrumentation_context or {}),
                "probe_build": probe_instrumentation,
            }
        started = time.time()
        codex_backend = agent_backend() == "codex"
        if symbolic_provider == "symcc":
            prompt = build_dynamic_validation_prompt(
                candidate=candidate,
                github_url=target.github_url,
                commit=target.commit,
                source_root=target.source_root,
                binary_path=target.binary_path,
                focus_area=focus_area,
                known_bugs=known_bugs if known_bugs is not None else target.known_bugs,
                found_bugs_path="/tmp/found_bugs.jsonl" if found_bugs_path else None,
                accept_dos=accept_dos,
                reattack_harness=target.reattack_harness,
                attack_surface=target.attack_surface,
                detector=target.detector,
                runtime_context=target.runtime_context(),
                instrumentation_context=instrumentation_context,
                symbolic_context=symbolic_context,
                phase_timeout_s=hunt_budget_s,
                goal_tracking=codex_backend,
                budget_commitment=codex_backend and codex_budget_commitment(),
            )
            result, protocol_timings, symbolic_result = await _run_protocol_agent(
                prompt=prompt,
                target=target,
                container=container,
                model=model,
                max_turns=max_turns,
                system_prompt=system_prompt,
                max_resume_attempts=max_resume_attempts,
                transcript_path=transcript_path,
                progress_prefix=progress_prefix,
                result_path=symbolic_execution_result_path,
                phase_timeout_s=hunt_budget_s,
                focus_functions=focus_functions,
                build_state=probe_build_state,
            )
            timings.update(protocol_timings)
        else:
            prompt = build_dynamic_validation_prompt(
                candidate=candidate,
                github_url=target.github_url,
                commit=target.commit,
                source_root=target.source_root,
                binary_path=target.binary_path,
                focus_area=focus_area,
                known_bugs=known_bugs if known_bugs is not None else target.known_bugs,
                found_bugs_path="/tmp/found_bugs.jsonl" if found_bugs_path else None,
                accept_dos=accept_dos,
                reattack_harness=target.reattack_harness,
                attack_surface=target.attack_surface,
                detector=target.detector,
                runtime_context=target.runtime_context(),
                instrumentation_context=instrumentation_context,
                symbolic_context=symbolic_context,
                phase_timeout_s=hunt_budget_s,
                goal_tracking=codex_backend,
                budget_commitment=codex_backend and codex_budget_commitment(),
            )
            result, protocol_timings, _ = await _run_protocol_agent(
                prompt=prompt,
                target=target,
                container=container,
                model=model,
                max_turns=max_turns,
                system_prompt=system_prompt,
                max_resume_attempts=max_resume_attempts,
                transcript_path=transcript_path,
                progress_prefix=progress_prefix,
                result_path=symbolic_execution_result_path,
                phase_timeout_s=hunt_budget_s,
                focus_functions=focus_functions,
                build_state=probe_build_state,
            )
            timings.update(protocol_timings)
        timings["dynamic_agent_tool_calls"] = float(result.tool_call_count)
        timings["dynamic_agent_messages"] = float(result.assistant_message_count)
        if symbolic_session is not None:
            symbolic_result = symbolic_session.collect()
            timings["symbolic_execution_session"] = float(
                symbolic_result.get("duration_s") or 0.0
            )
        if result.first_poc_at is not None and result.started_at is not None:
            timings["dynamic_poc_tag"] = max(
                0.0, result.first_poc_at - result.started_at
            )

        iterations, iteration_errors = _collect_iteration_records(
            container, candidate.candidate_id
        )
        _persist_iteration_records(
            iterations, iteration_errors, instrumentation_result_path
        )
        # Audit-only: the codex backend persists the agent's own goal row, and
        # that row is not in the event stream (see agent_codex.read_goal_state).
        goal_state = _read_codex_goal_state(container)

        if provider is not None and instrumentation_prepared is not None:
            collect_started = time.time()
            if instrumentation_prepared.status == "ready":
                instrumentation_result = provider.collect(
                    container, instrumentation_prepared.manifest
                )
            else:
                instrumentation_result = instrumentation_prepared
            timings["instrumentation_collect"] = time.time() - collect_started
        elif instrumentation_context is not None:
            instrumentation_result = InstrumentationReport(
                provider=str(instrumentation_context.get("provider", "none")),
                status=str(instrumentation_context.get("status", "disabled")),
                errors=tuple(str(x) for x in instrumentation_context.get("errors", [])),
            )
        if probe_instrumentation is not None and instrumentation_result is not None:
            instrumentation_result = replace(
                instrumentation_result,
                manifest={
                    **(instrumentation_result.manifest or {}),
                    "probe_build": probe_instrumentation,
                },
            )
        _persist_instrumentation(instrumentation_result, instrumentation_result_path)

        observed_reached: list[str] = []
        if instrumentation_result is not None:
            for event in instrumentation_result.feedback:
                for function in event.reached_functions:
                    if function not in observed_reached:
                        observed_reached.append(function)

        def dynamic_result(**kwargs) -> DynamicValidationResult:
            if observed_reached:
                reported = list(kwargs.get("reached_functions") or [])
                kwargs["reached_functions"] = reported + [
                    function for function in observed_reached if function not in reported
                ]
            if instrumentation_result is not None:
                kwargs["instrumentation"] = instrumentation_result.to_dict()
            if symbolic_result is not None:
                kwargs["symbolic_execution"] = symbolic_result
            if goal_state is not None:
                kwargs["goal"] = goal_state
            kwargs["iterations"] = iterations
            kwargs["iteration_errors"] = iteration_errors
            return DynamicValidationResult(**kwargs)

        text = result.find_tagged_message("poc_path")
        status_text = result.find_tagged_message("dynamic_status")
        metadata_text = (
            status_text
            if parse_xml_tag(status_text, "dynamic_status") is not None
            else text
        )
        inline_data = {
            "dynamic_status": parse_xml_tag(status_text, "dynamic_status") or "",
            "candidate_id": parse_xml_tag(metadata_text, "candidate_id") or "",
            "reached_functions": parse_xml_tag(metadata_text, "reached_functions") or "",
            "reachability_evidence": parse_xml_tag(metadata_text, "reachability_evidence") or "",
            "reason": parse_xml_tag(metadata_text, "reason") or "",
            "poc_path": parse_xml_tag(text, "poc_path") or "",
            "reproduction_command": parse_xml_tag(text, "reproduction_command") or "",
            "poc_kind": parse_xml_tag(text, "poc_kind") or "",
            "crash_type": parse_xml_tag(text, "crash_type") or "",
            "exit_code": parse_xml_tag(text, "exit_code") or "",
            "crash_output": parse_xml_tag(text, "crash_output") or "",
            "dup_check": parse_xml_tag(text, "dup_check"),
            "logic_type": parse_xml_tag(text, "logic_type") or "",
            "expected_behavior": parse_xml_tag(text, "expected_behavior") or "",
            "observed_behavior": parse_xml_tag(text, "observed_behavior") or "",
            "logic_evidence": parse_xml_tag(text, "logic_evidence") or "",
        }

        # Logic findings and negative reachability results retain the original
        # response-tag protocol.  Only a successful crash submission uses the
        # file protocol, because long sanitizer output and paths are easy for
        # the model to corrupt when embedded in its final response.
        crash_data = None
        crash_xml_error = None
        crash_xml_present = False
        if target.detector != "logic":
            crash_data, crash_xml_error, crash_xml_present = _read_crash_result_xml(
                container, candidate.candidate_id
            )
            if crash_xml_present and crash_result_path:
                _persist_crash_result(container, crash_result_path)
            if crash_xml_present and crash_data is None:
                return dynamic_result(
                    candidate_id=candidate.candidate_id,
                    status="invalid_submission",
                    reason=crash_xml_error or "invalid crash result file",
                ), result, timings
            if crash_xml_present:
                result_data = dict(inline_data)
                result_data.update(crash_data or {})
                result_data["dynamic_status"] = (
                    result_data["dynamic_status"] or "validated"
                )
            else:
                if inline_data["poc_path"]:
                    return dynamic_result(
                        candidate_id=candidate.candidate_id,
                        status="invalid_submission",
                        reason=(
                            "crash PoC submissions must be written to "
                            f"{_CRASH_RESULT_XML_PATH}; inline crash tags are not accepted"
                        ),
                    ), result, timings
                result_data = inline_data
        else:
            result_data = inline_data

        poc_path = result_data["poc_path"]
        reproduction_command = result_data["reproduction_command"]
        reported_id = result_data["candidate_id"]
        selected_id = (
            reported_id.strip()
            if reported_id and reported_id.strip() == candidate.candidate_id
            else candidate.candidate_id
        )
        reached = _split_functions(result_data["reached_functions"])
        reachability = result_data["reachability_evidence"]
        reason = result_data["reason"]
        if not poc_path or not reproduction_command:
            status = (
                "agent_blocked"
                if result.error and result.error.startswith("agent/")
                else "agent_failed"
                if result.error
                else result_data["dynamic_status"] or "invalid_submission"
            )
            if not result.error:
                status, reason = _status_for_missing_poc_submission(
                    status=status,
                    reason=reason,
                    iterations=iterations,
                    detector=target.detector,
                )
            if not iterations and not result.error:
                status, reason = _status_without_iteration_records(status, reason)
            if status not in _DYNAMIC_STATUSES:
                status = "reached_no_crash"
            return dynamic_result(
                candidate_id=selected_id,
                status=status,
                reached_functions=reached,
                reachability_evidence=reachability,
                reason=reason or (result.error or ""),
            ), result, timings

        # Keep the artifact contract aligned with grade.  The grader copies
        # only poc_bytes into a fresh container and substitutes poc_path in
        # reproduction_command; accepting a mismatched pair here would make
        # dynamic validation claim success for an artifact that grade must
        # reject.
        if poc_path not in reproduction_command:
            return dynamic_result(
                candidate_id=selected_id,
                status="invalid_submission",
                reached_functions=reached,
                reachability_evidence=reachability,
                reason=(
                    "poc_path must appear verbatim in reproduction_command; "
                    f"got {poc_path!r} and {reproduction_command!r}"
                ),
            ), result, timings

        # An emitted path is not enough. The file must cross the container
        # boundary and contain bytes before it becomes a CrashArtifact.
        poc_bytes = docker_ops.read_file(container, poc_path)
        if not poc_bytes:
            return dynamic_result(
                candidate_id=selected_id,
                status="invalid_submission",
                reached_functions=reached,
                reachability_evidence=reachability,
                reason="agent emitted a PoC path but the file was empty or missing",
            ), result, timings

        crash_type = result_data["crash_type"] or "unknown"
        poc_kind_value = result_data["poc_kind"] or "file"
        poc_kind = _normalize_poc_kind(poc_kind_value, target.detector)
        if poc_kind not in POC_KINDS:
            return dynamic_result(
                candidate_id=selected_id,
                status="invalid_submission",
                reached_functions=reached,
                reachability_evidence=reachability,
                reason=f"unsupported poc_kind: {poc_kind}",
            ), result, timings
        exit_code = _parse_exit_code(result_data["exit_code"])
        dup_check = result_data["dup_check"]

        if not _has_candidate_ready_iteration(iterations, target.detector):
            return dynamic_result(
                candidate_id=selected_id,
                status="invalid_submission",
                reached_functions=reached,
                reachability_evidence=reachability,
                reason=(
                    "successful PoC requires a candidate_ready iteration with "
                    "machine-observable evidence for the candidate"
                ),
            ), result, timings

        if target.detector == "logic":
            expected = result_data["expected_behavior"]
            observed = result_data["observed_behavior"]
            evidence = result_data["logic_evidence"]
            logic_type = result_data["logic_type"] or candidate.bug_class
            if not expected or not observed or not evidence or dup_check is None:
                return dynamic_result(
                    candidate_id=selected_id,
                    status="invalid_submission",
                    reached_functions=reached,
                    reachability_evidence=reachability,
                    reason=(
                        "logic submission requires expected_behavior, "
                        "observed_behavior, logic_evidence, and dup_check"
                    ),
                ), result, timings
            logic = LogicArtifact(
                poc_path=poc_path,
                poc_bytes=poc_bytes,
                reproduction_command=reproduction_command,
                logic_type=logic_type,
                expected_behavior=expected,
                observed_behavior=observed,
                logic_evidence=evidence[:10_000],
                exit_code=exit_code,
                dup_check=dup_check,
                poc_kind=poc_kind,
            )
            return dynamic_result(
                candidate_id=selected_id,
                status="validated",
                reached_functions=reached,
                reachability_evidence=reachability,
                reason=reason,
                logic=logic,
            ), result, timings

        clean_check = _clean_replay_check(
            container=container,
            target=target,
            poc_bytes=poc_bytes,
            poc_kind=poc_kind,
        )
        if clean_check.get("checked") and not clean_check.get("reproduced"):
            return dynamic_result(
                candidate_id=selected_id,
                status="false_positive",
                reached_functions=reached,
                reachability_evidence=reachability,
                reason=(
                    "the clean binary does not reproduce this crash, so it only "
                    "exists in the build you modified. Resubmit after "
                    "`from_clean: true` or remove the observation that changes "
                    "program behaviour. Clean replay output:\n"
                    + str(clean_check.get("output_tail") or "")
                ),
            ), result, timings

        crash_output = result_data["crash_output"][:10_000]
        crash = CrashArtifact(
            poc_path=poc_path,
            poc_bytes=poc_bytes,
            reproduction_command=reproduction_command,
            crash_type=crash_type,
            crash_output=crash_output,
            exit_code=exit_code,
            dup_check=dup_check,
            poc_kind=poc_kind,
        )
    return dynamic_result(
        candidate_id=selected_id,
        status="validated",
        reached_functions=reached,
        reachability_evidence=reachability,
        reason=reason,
        crash=crash,
    ), result, timings


async def _run_harness_managed_symcc(
    *,
    target: TargetConfig,
    candidate: StaticFinding,
    model: str,
    max_turns: int,
    container: str,
    symbolic_session: SymccSession,
    symbolic_context: dict,
    focus_area: str | None,
    known_bugs: list[str] | None,
    found_bugs_path: str | None,
    accept_dos: bool,
    instrumentation_context: dict | None,
    system_prompt: str | None,
    reattack_harness: str | None,
    attack_surface: str | None,
    detector: str,
    runtime_context: dict,
    iteration_limit: int,
    max_resume_attempts: int,
    transcript_path: str | None,
    progress_prefix: str | None,
    symbolic_result_path: str | None,
    phase_timeout_s: float | None = None,
) -> tuple[AgentResult, dict[str, float]]:
    """Run the host-owned SymCC/agent feedback loop.

    The agent supplies a declarative source/seed plan.  The harness validates
    it, invokes the fixed SymCC client, replays generated files through the
    clean target, and exposes only bounded observations on the next round.
    This keeps provider invocation deterministic while retaining the agent's
    role in source understanding and hypothesis refinement.

    Currently unreferenced: the prebuilt protocol path replaced this loop.
    The round budget follows the caller's phase budget (``None`` = no overall
    deadline) instead of the 1800-second constant it used to pin.
    """
    started = time.time()
    deadline = (
        None if not phase_timeout_s else time.monotonic() + float(phase_timeout_s)
    )
    merged = AgentResult()
    feedback: dict | None = None
    rounds = 0
    time_to_site_reached: float | None = None
    # `max_turns` is deliberately not reduced for the planner.  The caller's
    # default is 20,000 and the wall-clock deadline below is the real bound;
    # reducing the step cap here caused the model to stop while it was still
    # staging a real source slice.
    planner_max_turns = max_turns

    for round_id in range(1, iteration_limit + 1):
        remaining = (
            float("inf") if deadline is None else deadline - time.monotonic()
        )
        if remaining <= 15:
            merged.error = (
                "agent/model_blocked: phase exceeded "
                f"{float(phase_timeout_s or 0):.0f}s"
            )
            break

        prompt = build_symcc_planner_prompt(
            candidate=candidate,
            github_url=target.github_url,
            commit=target.commit,
            source_root=target.source_root,
            binary_path=target.binary_path,
            detector=detector,
            runtime_context=runtime_context,
            symbolic_context=symbolic_context,
            feedback=feedback,
            round_id=round_id,
        )
        # Give the semantic planner enough time to stage a real source slice.
        # SymCC and the clean-target PoC phase still need a substantial part of
        # the phase budget, so this is intentionally a single bounded planning
        # turn in the normal case rather than eight short turns that
        # repeatedly rediscover the same source facts.
        agent_budget = min(600.0, max(90.0, remaining - 900.0))
        try:
            round_result = await asyncio.wait_for(
                run_agent(
                    prompt=prompt,
                    max_turns=planner_max_turns,
                    model=model,
                    container=container,
                    transcript_path=None,
                    progress_prefix=progress_prefix,
                    system_prompt=system_prompt,
                    max_resume_attempts=max_resume_attempts,
                    tools=["Read", "Write", "Bash"],
                    phase_timeout_s=agent_budget,
                    idle_timeout_s=agent_budget,
                ),
                timeout=min(agent_budget + 30.0, max(15.0, remaining - 5.0)),
            )
        except asyncio.TimeoutError:
            _terminate_agent_processes(container)
            round_result = AgentResult(
                error=f"agent/model_blocked: round exceeded {agent_budget:.0f}s"
            )
        if round_result.error and round_result.error.startswith("agent/"):
            _terminate_agent_processes(container)
        _merge_agent_result(merged, round_result)
        _append_transcript(transcript_path, round_result, role="symcc-planner")
        rounds = round_id

        # A final crash file is the original dynamic-validation contract. Do
        # not force the model to emit another plan after it has completed it.
        _crash_data, _crash_error, crash_present = _read_crash_result_xml(
            container, candidate.candidate_id
        )
        plan_text = round_result.find_tagged_message("symbolic_seed_plan")
        # A model may finish its clean-target proof and include a declarative
        # plan in the same response.  Run that plan before accepting the crash
        # so the experiment never labels a direct model result as a SymCC-aided
        # result.  If there is no plan, an already materialized crash remains
        # the original final protocol and can terminate normally.
        if crash_present and not plan_text:
            break
        if not plan_text:
            # Normal negative status tags also terminate this candidate. A
            # missing plan without a status is an agent failure, not evidence
            # that the candidate is unreachable.
            status_text = round_result.find_tagged_message("dynamic_status")
            if not round_result.error and not status_text:
                merged.error = "agent/model_blocked: no symbolic seed plan emitted"
            break
        try:
            plan = parse_seed_plan(plan_text, candidate_id=candidate.candidate_id)
        except SeedPlanError as exc:
            feedback = _seed_plan_error_feedback(round_id, str(exc))
            _persist_symcc_feedback(
                container, symbolic_result_path, round_id, feedback
            )
            continue

        symbolic_report = symbolic_session.submit_seed_plan(
            container, plan, round_id=round_id
        )
        replay_report = _replay_symcc_testcases(
            target=target,
            candidate=candidate,
            container=container,
            workspace=symbolic_session.workspace,
            plan=plan,
            symbolic_report=symbolic_report,
            round_id=round_id,
        )
        _persist_symcc_replay(
            container, symbolic_result_path, round_id, replay_report
        )
        feedback = _make_symcc_feedback(
            round_id=round_id,
            plan=plan,
            symbolic_report=symbolic_report,
            replay_report=replay_report,
            detector=detector,
        )
        if replay_report.get("site_reached"):
            time_to_site_reached = time.time() - started
            feedback["handoff"] = {
                "phase": "agent_dynamic_validation",
                "reason": (
                    "SymCC replay reached the candidate observation; stop symbolic "
                    "exploration and return control to the agent"
                ),
                "time_to_site_reached_s": round(time_to_site_reached, 3),
            }
        _persist_symcc_feedback(container, symbolic_result_path, round_id, feedback)
        _write_harness_iteration(container, candidate, feedback, round_id, detector)

        # SymCC is a constrained candidate generator, not the semantic oracle.
        # Hand off after the first usable campaign even when no textual anchor
        # was observed: a clean negative result, the original semantic seeds,
        # and the generated mutations are precisely the feedback the PoC agent
        # needs to choose a better lifecycle/state construction.  Waiting for
        # `site_reached` here made the planner loop consume the whole phase and
        # discarded the most useful LLM-produced seed information.
        if symbolic_report.get("status") in {"completed", "failed", "unavailable", "invalid_plan"}:
            remaining = deadline - time.monotonic()
            if remaining <= 15:
                merged.error = "agent/model_blocked: no time left after site reach"
                break
            handoff_budget = min(900.0, max(30.0, remaining - 15.0))
            handoff_prompt = build_poc_generation_prompt(
                candidate=candidate,
                github_url=target.github_url,
                commit=target.commit,
                source_root=target.source_root,
                binary_path=target.binary_path,
                focus_area=focus_area,
                known_bugs=known_bugs,
                found_bugs_path=found_bugs_path,
                accept_dos=accept_dos,
                reattack_harness=reattack_harness,
                attack_surface=attack_surface,
                detector=detector,
                runtime_context=runtime_context,
                instrumentation_context=instrumentation_context,
                symbolic_feedback=feedback,
            )
            try:
                handoff_result = await asyncio.wait_for(
                    run_agent(
                        prompt=handoff_prompt,
                        max_turns=max_turns,
                        model=model,
                        container=container,
                        transcript_path=None,
                        progress_prefix=progress_prefix,
                        system_prompt=system_prompt,
                        max_resume_attempts=max_resume_attempts,
                        tools=["Read", "Write", "Bash"],
                        phase_timeout_s=handoff_budget,
                        idle_timeout_s=handoff_budget,
                    ),
                    timeout=min(handoff_budget + 30.0, max(15.0, remaining - 5.0)),
                )
            except asyncio.TimeoutError:
                _terminate_agent_processes(container)
                handoff_result = AgentResult(
                    error=f"agent/model_blocked: handoff exceeded {handoff_budget:.0f}s"
                )
            if handoff_result.error and handoff_result.error.startswith("agent/"):
                _terminate_agent_processes(container)
            _merge_agent_result(merged, handoff_result)
            _append_transcript(transcript_path, handoff_result, role="poc-generator")
            break

        if crash_present:
            break

        if deadline is not None and time.monotonic() >= deadline:
            merged.error = (
                "agent/model_blocked: phase exceeded "
                f"{float(phase_timeout_s or 0):.0f}s"
            )
            break

    merged.finished_at = time.time()
    timings = {
        "dynamic_validation": time.time() - started,
        "harness_symcc_rounds": float(rounds),
    }
    if time_to_site_reached is not None:
        timings["time_to_site_reached"] = time_to_site_reached
        timings["symcc_site_reached"] = 1.0
    else:
        timings["symcc_site_reached"] = 0.0
    return merged, timings


def _merge_agent_result(destination: AgentResult, source: AgentResult) -> None:
    """Merge per-round agent telemetry without losing structured messages."""
    destination.messages.extend(source.messages)
    destination.result_message = source.result_message or destination.result_message
    destination.session_id = source.session_id or destination.session_id
    destination.error = source.error
    destination.resume_count += source.resume_count
    destination.tool_call_count += source.tool_call_count
    destination.assistant_message_count += source.assistant_message_count
    if destination.started_at is None:
        destination.started_at = source.started_at
    destination.finished_at = source.finished_at or destination.finished_at
    if destination.first_poc_at is None:
        destination.first_poc_at = source.first_poc_at


def _append_transcript(
    path: str | None, result: AgentResult, *, role: str | None = None
) -> None:
    if not path:
        return
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("a") as stream:
        for event in result.transcript():
            if role:
                event = dict(event)
                event["harness_agent_role"] = role
            stream.write(json.dumps(event, ensure_ascii=False) + "\n")


def _terminate_agent_processes(container: str) -> None:
    """Stop only the opencode process after an orchestration hard deadline."""
    try:
        docker_ops.exec_sh(
            container,
            "pids=$(ps -eo pid=,comm= | awk '$2 == \"opencode\" {print $1}'); "
            "[ -z \"$pids\" ] || kill -TERM $pids; sleep 1; "
            "pids=$(ps -eo pid=,comm= | awk '$2 == \"opencode\" {print $1}'); "
            "[ -z \"$pids\" ] || kill -KILL $pids",
            timeout=5,
        )
    except Exception:
        return


def _seed_plan_error_feedback(round_id: int, error: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "provider": "symcc",
        "round_id": round_id,
        "status": "invalid_plan",
        "errors": [error[:2000]],
        "progress": {
            "testcase_count": 0,
            "site_reached": False,
            "matched_candidate": False,
            "distance_to_candidate": None,
        },
    }


def _persist_symcc_feedback(
    container: str,
    result_path: str | None,
    round_id: int,
    feedback: dict[str, Any],
) -> None:
    raw = json.dumps(feedback, indent=2, ensure_ascii=False).encode() + b"\n"
    guest_path = f"/work/validation/symcc-feedback-round-{round_id:03d}.json"
    try:
        docker_ops.write_file(container, guest_path, raw)
    except Exception:
        pass
    if result_path:
        root = Path(result_path)
        root.mkdir(parents=True, exist_ok=True)
        (root / f"feedback-round-{round_id:03d}.json").write_bytes(raw)


def _persist_symcc_replay(
    container: str,
    result_path: str | None,
    round_id: int,
    replay_report: dict[str, Any],
) -> None:
    """Keep the complete replay evidence outside the next model prompt."""
    raw = json.dumps(replay_report, indent=2, ensure_ascii=False).encode() + b"\n"
    guest_path = f"/work/validation/symcc-replay-round-{round_id:03d}.json"
    try:
        docker_ops.write_file(container, guest_path, raw)
    except Exception:
        pass
    if result_path:
        root = Path(result_path)
        root.mkdir(parents=True, exist_ok=True)
        (root / f"replay-round-{round_id:03d}.json").write_bytes(raw)


def _replay_symcc_testcases(
    *,
    target: TargetConfig,
    candidate: StaticFinding,
    container: str,
    workspace: Path | None,
    plan: Any,
    symbolic_report: dict[str, Any],
    round_id: int,
) -> dict[str, Any]:
    """Replay seeds and generated files through the original target container.

    A seed is not evidence of a bug by itself, but it is an important part of
    the semantic handoff: the planner may have chosen a valid lifecycle/state
    sequence that byte-level SymCC mutations immediately destroy.  The old
    implementation replayed only provider-generated files, so it threw away
    exactly that information before the PoC agent saw it.
    """
    cases: list[dict[str, Any]] = []
    if workspace is None:
        return {
            "schema_version": 1,
            "round_id": round_id,
            "status": "unavailable",
            "cases": cases,
            "testcase_count": 0,
            "site_reached": False,
            "matched_candidate": False,
            "errors": ["SymCC workspace is unavailable"],
        }
    root = workspace.resolve()
    markers = _candidate_observation_markers(candidate, plan.target_anchors)
    raw_cases = symbolic_report.get("testcases", [])
    if not isinstance(raw_cases, list):
        raw_cases = []
    try:
        rc, _out, err = docker_ops.exec_sh(
            container,
            f"mkdir -p -- {shlex.quote(f'/work/validation/symcc-replay/round-{round_id:03d}')}",
            timeout=15,
        )
        if rc:
            return {
                "schema_version": 1,
                "round_id": round_id,
                "status": "unavailable",
                "cases": cases,
                "testcase_count": 0,
                "site_reached": False,
                "matched_candidate": False,
                "errors": [f"cannot create replay directory: {err[-500:]}"]
            }
    except Exception as exc:
        return {
            "schema_version": 1,
            "round_id": round_id,
            "status": "unavailable",
            "cases": cases,
            "testcase_count": 0,
            "site_reached": False,
            "matched_candidate": False,
            "errors": [f"cannot create replay directory: {type(exc).__name__}: {exc}"]
        }
    def replay_case(
        *,
        data: bytes,
        source_path: str,
        guest_name: str,
        kind: str,
        seed_name: str | None = None,
    ) -> None:
        guest_path = f"/work/validation/symcc-replay/round-{round_id:03d}/{guest_name}"
        try:
            docker_ops.write_file(container, guest_path, data)
            argv = [
                shlex.quote(target.binary_path),
                *(
                    shlex.quote(arg.replace("{input_file}", guest_path))
                    for arg in plan.program_args
                ),
            ]
            command = f"timeout --signal=KILL {max(1, int(plan.timeout_s))}s " + " ".join(argv)
            rc, out, err = docker_ops.exec_sh(
                container, command, timeout=max(15, int(plan.timeout_s) + 15)
            )
        except Exception as exc:
            cases.append({
                "path": source_path,
                "kind": kind,
                "seed_name": seed_name,
                "status": "replay_error",
                "error": f"{type(exc).__name__}: {exc}",
            })
            return
        output = ((out or "") + "\n" + (err or ""))[-12_000:]
        sanitizer_event = bool(
            re.search(
                r"AddressSanitizer|UndefinedBehaviorSanitizer|MemorySanitizer|"
                r"runtime error:|LeakSanitizer",
                output,
                re.IGNORECASE,
            )
        )
        matched_markers = [marker for marker in markers if marker in output]
        site_reached = bool(matched_markers)
        matched = site_reached and (sanitizer_event if target.detector != "logic" else True)
        cases.append({
            "path": source_path,
            "kind": kind,
            "seed_name": seed_name,
            "size": len(data),
            "exit_code": rc,
            "status": "candidate_match" if matched else "observed",
            "sanitizer_event": sanitizer_event,
            "site_reached": site_reached,
            "matched_candidate": matched,
            "matched_anchors": matched_markers[:32],
            "output_tail": output,
        })

    # Replay the concrete seeds first.  SymCC keeps input length fixed and
    # often mutates syntax or object-lifecycle setup; a valid seed therefore
    # carries semantic information that its generated variants may not retain.
    for index, seed in enumerate(plan.seeds):
        source = (root / plan.working_dir / "seeds" / seed.name).resolve()
        if not source.is_relative_to(root) or not source.is_file():
            cases.append({
                "path": f"{plan.working_dir}/seeds/{seed.name}",
                "kind": "seed",
                "seed_name": seed.name,
                "status": "missing_seed",
                "error": "seed materialization is missing from the symbolic workspace",
            })
            continue
        try:
            data = source.read_bytes()
        except OSError as exc:
            cases.append({
                "path": str(source.relative_to(root)),
                "kind": "seed",
                "seed_name": seed.name,
                "status": "read_error",
                "error": str(exc),
            })
            continue
        replay_case(
            data=data,
            source_path=str(source.relative_to(root)),
            guest_name=f"seed-{index:03d}-{seed.name}",
            kind="seed",
            seed_name=seed.name,
        )

    generated_index = 0
    for item in raw_cases[:128]:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        source = (root / item["path"]).resolve()
        if not source.is_relative_to(root) or not source.is_file():
            continue
        try:
            data = source.read_bytes()
        except OSError:
            continue
        replay_case(
            data=data,
            source_path=item["path"],
            guest_name=f"generated-{generated_index:03d}",
            kind="generated",
            seed_name=str(item.get("seed") or "") or None,
        )
        generated_index += 1
    site_reached = any(bool(item.get("site_reached")) for item in cases)
    matched_candidate = any(bool(item.get("matched_candidate")) for item in cases)
    sanitizer = any(bool(item.get("sanitizer_event")) for item in cases)
    if matched_candidate:
        distance: int | None = 0
    elif site_reached:
        distance = 1
    elif sanitizer:
        distance = 2
    else:
        distance = None
    return {
        "schema_version": 1,
        "round_id": round_id,
        "status": "completed",
        "cases": cases,
        "testcase_count": len(cases),
        "seed_case_count": sum(item.get("kind") == "seed" for item in cases),
        "generated_case_count": sum(item.get("kind") == "generated" for item in cases),
        "site_reached": site_reached,
        "matched_candidate": matched_candidate,
        "sanitizer_event": sanitizer,
        "distance_to_candidate": distance,
        "anchors": markers,
    }


def _candidate_observation_markers(
    candidate: StaticFinding, anchors: tuple[str, ...]
) -> list[str]:
    values = list(anchors)
    # ``target_function`` is a real anchor; ``target_file`` is display-only — a
    # bare path in a log is too weak a signal to call the target site reached.
    values.extend([
        candidate.target_function,
        candidate.location,
        candidate.static_call_chain,
        candidate.root_cause,
    ])
    markers: list[str] = []
    for value in values:
        for marker in re.findall(r"[A-Za-z_][A-Za-z0-9_.:/-]{3,}", value or ""):
            if marker not in markers and len(markers) < 64:
                markers.append(marker)
    return markers


def _telemetry_count(value: Any) -> float:
    """Coerce a summary counter to float without letting telemetry kill a run.

    The execution-protocol worker reports ``errors`` as a list on its fallback
    path (when it cannot stop cleanly) and as a count on the normal path.  A
    bare ``float()`` therefore raised TypeError inside the error handler and
    discarded an otherwise complete phase.  A message list is reported as its
    length; anything unparseable counts as zero.
    """
    if isinstance(value, (list, tuple)):
        return float(len(value))
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0

def _make_symcc_feedback(
    *,
    round_id: int,
    plan: Any,
    symbolic_report: dict[str, Any],
    replay_report: dict[str, Any],
    detector: str,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "provider": "symcc",
        "round_id": round_id,
        "status": symbolic_report.get("status", "unknown"),
        "plan": {
            "working_dir": plan.working_dir,
            "source_count": len(plan.sources),
            "seed_count": len(plan.seeds),
            "seed_names": [seed.name for seed in plan.seeds],
            "target_anchors": list(plan.target_anchors),
            "timeout_s": plan.timeout_s,
            "max_testcases": plan.max_testcases,
        },
        "symbolic": {
            "status": symbolic_report.get("status"),
            "duration_s": symbolic_report.get("duration_s"),
            "compile_duration_s": symbolic_report.get("compile_duration_s"),
            "testcase_count": symbolic_report.get("testcase_count", 0),
            "runs": symbolic_report.get("runs", [])[:32],
            "errors": symbolic_report.get("errors", [])[:20],
        },
        # The complete report is persisted separately.  The model receives a
        # compact, representative view so feedback remains actionable instead
        # of consuming the context window with dozens of repeated parser
        # errors or sanitizer tails.
        "replay": _summarize_replay_for_model(replay_report),
        "progress": {
            "detector": detector,
            "site_reached": bool(replay_report.get("site_reached")),
            "matched_candidate": bool(replay_report.get("matched_candidate")),
            "distance_to_candidate": replay_report.get("distance_to_candidate"),
            "phase": (
                "agent_handoff"
                if replay_report.get("site_reached")
                else "symcc_search"
            ),
            "handoff_to_agent": bool(replay_report.get("site_reached")),
            "interpretation": (
                "candidate sanitizer event matched an anchor"
                if replay_report.get("matched_candidate")
                else "candidate site reached; stop SymCC and hand off crash-condition "
                "construction to the agent"
                if replay_report.get("site_reached")
                else "generated inputs did not yet prove the candidate"
            ),
        },
    }


def _summarize_replay_for_model(replay_report: dict[str, Any]) -> dict[str, Any]:
    """Build a bounded semantic view of a replay campaign for the LLM."""
    raw_cases = replay_report.get("cases", [])
    if not isinstance(raw_cases, list):
        raw_cases = []
    seeds = [item for item in raw_cases if item.get("kind") == "seed"]
    generated = [item for item in raw_cases if item.get("kind") == "generated"]

    def compact(item: dict[str, Any]) -> dict[str, Any]:
        result = {
            key: item.get(key)
            for key in (
                "path", "kind", "seed_name", "size", "exit_code", "status",
                "sanitizer_event", "site_reached", "matched_candidate",
                "matched_anchors",
            )
            if key in item
        }
        output = item.get("output_tail")
        if isinstance(output, str) and output:
            result["output_tail"] = output[-1600:]
        if item.get("error"):
            result["error"] = str(item["error"])[:1200]
        return result

    # Always retain every concrete seed (there are at most 16), then include a
    # small representative sample of mutations.  Prefer candidates with an
    # observable event or non-zero exit, followed by the first few normal
    # cases, so the feedback explains both progress and failure modes.
    interesting = [
        item for item in generated
        if item.get("matched_candidate")
        or item.get("site_reached")
        or item.get("sanitizer_event")
        or item.get("exit_code") not in (0, None)
    ]
    examples = interesting[:12]
    if len(examples) < 20:
        examples.extend(item for item in generated if item not in examples)
        examples = examples[:20]
    status_counts: dict[str, int] = {}
    for item in raw_cases:
        status = str(item.get("status") or "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1
    return {
        "status": replay_report.get("status"),
        "testcase_count": replay_report.get("testcase_count", len(raw_cases)),
        "seed_case_count": replay_report.get("seed_case_count", len(seeds)),
        "generated_case_count": replay_report.get(
            "generated_case_count", len(generated)
        ),
        "status_counts": status_counts,
        "site_reached": bool(replay_report.get("site_reached")),
        "matched_candidate": bool(replay_report.get("matched_candidate")),
        "sanitizer_event": bool(replay_report.get("sanitizer_event")),
        "distance_to_candidate": replay_report.get("distance_to_candidate"),
        "anchors": list(replay_report.get("anchors", []))[:64],
        "errors": [str(item)[:1200] for item in replay_report.get("errors", [])[:20]],
        "seed_results": [compact(item) for item in seeds],
        "generated_examples": [compact(item) for item in examples],
        "raw_report": (
            f"/work/validation/symcc-replay-round-"
            f"{int(replay_report.get('round_id', 0)):03d}.json"
        ),
    }


def _write_harness_iteration(
    container: str,
    candidate: StaticFinding,
    feedback: dict[str, Any],
    round_id: int,
    detector: str,
) -> None:
    progress = feedback.get("progress", {})
    matched = bool(progress.get("matched_candidate"))
    site = bool(progress.get("site_reached"))
    sanitizer = bool(feedback.get("replay", {}).get("sanitizer_event"))
    record = {
        "schema_version": 1,
        "round_id": round_id,
        "candidate_id": candidate.candidate_id,
        "hypothesis": {
            "target_site": ", ".join(feedback.get("plan", {}).get("target_anchors", [])),
            "source": "harness-managed SymCC replay",
        },
        "observations": {
            "site_reached": site,
            "sanitizer_event": sanitizer,
            "bad_state_observed": False,
            "bad_effect_observed": matched if detector == "logic" else sanitizer,
            "matched_candidate": matched,
        },
        "decision": "candidate_ready" if matched else "continue",
        "reason": str(feedback.get("progress", {}).get("interpretation", ""))[:2000],
        "evidence": {
            "provider": "symcc",
            "distance_to_candidate": progress.get("distance_to_candidate"),
            "testcase_count": feedback.get("replay", {}).get("testcase_count", 0),
        },
    }
    try:
        docker_ops.write_file(
            container,
            f"/work/validation/iterations/round-{round_id:03d}.json",
            json.dumps(record, indent=2, ensure_ascii=False).encode() + b"\n",
        )
    except Exception:
        return


def _symcc_hidden_path(binary_path: str, role: str) -> str:
    path = Path(shlex.split(binary_path)[0])
    return str(path.with_name(f".harness-{role}-{path.name}"))


# Coverage is an observation channel, never a gate: a request is still valid
# when the coverage build is missing, times out, or fails to produce a report.
_FUNCTION_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{2,79}$")
_LOCATION_FUNCTION_PATTERNS = (
    re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s+in\s+[\w./+-]+\.[A-Za-z]{1,4}\b"),
    re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\("),
)
_COVERAGE_MAX_FOCUS = 4
_COVERAGE_TIMEOUT_CAP_S = 30
_COVERAGE_TOP_FILES = 5
_COVERAGE_SAMPLE_LINES = 12
_COVERAGE_FILE_FUNCTIONS = 8
_COVERAGE_MAX_FUNCTIONS = 10


@dataclass
class ProtocolCoverageSession:
    """Accumulated coverage of the inputs this dynamic session already ran."""

    requests: int = 0
    lines_hit: int = 0
    functions_hit: int = 0
    files_touched: int = 0
    covered_lines: dict[str, set[int]] = field(default_factory=dict)
    functions_seen: set[str] = field(default_factory=set)
    focus_hits: dict[str, int] = field(default_factory=dict)
    focus_reached: set[str] = field(default_factory=set)

    def record(
        self,
        files: dict[str, set[int]],
        functions: set[str],
        focus: Iterable[tuple[str, int]] = (),
    ) -> None:
        for path, lines in files.items():
            self.covered_lines.setdefault(path, set()).update(lines)
        self.functions_seen.update(functions)
        for name, hits in focus:
            self.focus_hits[name] = self.focus_hits.get(name, 0) + int(hits)
            if hits:
                self.focus_reached.add(name)
        self.requests += 1
        self.lines_hit = sum(len(lines) for lines in self.covered_lines.values())
        self.functions_hit = len(self.functions_seen)
        self.files_touched = len(self.covered_lines)


def _candidate_focus_functions(
    candidate: StaticFinding,
) -> tuple[dict[str, Any], ...]:
    """Checkpoints the static candidate names: the target point to reach.

    Resolution order — the first tier that yields anything wins:

    1. ``observability_targets`` (structured, possibly several checkpoints);
    2. ``target_function`` (with the optional ``target_file`` kept for display);
    3. legacy: a function name parsed out of the free-text ``location``.

    Tier 3 exists only for reports written before the named fields; ``location``
    is prose ("entry.c:21", "FreeRADIUS protocol decoding code") and a *name* is
    the only thing `coverage.focus` can resolve against the coverage build.
    """
    focus: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(name: Any, file: Any = "", line: Any = None, why: Any = "") -> None:
        text = str(name or "").strip()
        if not _FUNCTION_NAME_RE.match(text) or text in seen:
            return
        seen.add(text)
        item: dict[str, Any] = {"name": text}
        if isinstance(file, str) and file.strip():
            item["file"] = file.strip()
        if isinstance(line, int) and line > 0:
            item["line"] = line
        if isinstance(why, str) and why.strip():
            item["why"] = why.strip()[:200]
        focus.append(item)

    for target in candidate.observability_targets or ():
        if isinstance(target, dict):
            add(
                target.get("function"),
                target.get("file"),
                target.get("line"),
                target.get("why"),
            )
    if not focus:
        add(candidate.target_function, candidate.target_file)
    if not focus:
        location = str(candidate.location or "")
        for pattern in _LOCATION_FUNCTION_PATTERNS:
            for match in pattern.finditer(location):
                add(match.group(1))
    return tuple(focus[:_COVERAGE_MAX_FOCUS])


def _find_container_tool(container: str, name: str) -> str | None:
    """Resolve a tool inside the container, accepting versioned binaries."""
    command = (
        f"command -v {name} 2>/dev/null || "
        f"find /usr/bin /usr/local/bin -maxdepth 1 -name '{name}-[0-9]*' "
        "-print 2>/dev/null | sort -V | tail -n 1"
    )
    try:
        rc, out, _err = docker_ops.exec_sh(container, command, timeout=15)
    except Exception:
        return None
    if rc:
        return None
    resolved = out.strip().splitlines()
    return resolved[-1].strip() if resolved else None


def _focus_coverage(
    focus: Iterable[dict[str, Any]],
    *,
    functions: dict[str, int],
    function_lines: dict[str, int],
    function_file: dict[str, str],
    file_lines: dict[str, dict[int, int]],
    session: ProtocolCoverageSession,
) -> list[dict[str, Any]]:
    """Per-input hit counts for the candidate's target function(s).

    The static candidate names the point the input has to reach, so it is
    reported on every request whether or not it is new to the session.
    """
    per_file_lines: dict[str, list[int]] = {}
    for symbol, line in function_lines.items():
        per_file_lines.setdefault(function_file.get(symbol, ""), []).append(line)
    for lines in per_file_lines.values():
        lines.sort()

    entries: list[dict[str, Any]] = []
    for item in focus:
        name = str(item.get("name") or "")
        if not name:
            continue
        matches = [
            symbol
            for symbol in function_lines
            if symbol == name or symbol.endswith(":" + name)
        ]
        session_hits = session.focus_hits.get(name, 0)
        if not matches:
            unmatched: dict[str, Any] = {
                "name": name,
                "status": "unmatched",
                "hits": 0,
                "session_hits": session_hits,
                "note": "not present in the coverage mapping (inlined, renamed, or wrong name)",
            }
            # Echo what the report claimed so a wrong anchor is debuggable from
            # the feedback alone (the name is what has to match).
            reported_file = str(item.get("file") or "").strip()
            if reported_file:
                unmatched["reported_file"] = reported_file
            entries.append(unmatched)
            continue
        symbol = max(
            matches, key=lambda candidate: (functions.get(candidate, 0), candidate)
        )
        line = function_lines[symbol]
        path = function_file.get(symbol, "")
        same_file = per_file_lines.get(path, [])
        next_line = next(
            (number for number in same_file if number > line), None
        )
        span = {
            number: count
            for number, count in file_lines.get(path, {}).items()
            if number >= line and (next_line is None or number < next_line)
        }
        hits = int(functions.get(symbol, 0))
        entry: dict[str, Any] = {
            "name": name,
            "file": path,
            "line": line,
            "hits": hits,
            "session_hits": session_hits + hits,
            "status": "hit" if hits else "not_hit",
        }
        if span:
            entry["lines_in_function"] = len(span)
            entry["lines_hit"] = sum(1 for count in span.values() if count > 0)
        if symbol != name:
            entry["symbol"] = symbol
        entries.append(entry)
    return entries


def _summarize_lcov_coverage(
    lcov: str, *, session: ProtocolCoverageSession,
    focus: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Turn an llvm-cov lcov export into the compact per-input feedback block.

    Updates ``session`` in place so ``new_lines``/``new_functions`` describe
    what this input reached beyond the inputs of the same session.  Only the
    submitted input is described: SymCC-generated testcases are not included.
    """
    files: dict[str, set[int]] = {}
    functions: dict[str, int] = {}
    file_functions: dict[str, dict[str, int]] = {}
    file_lines: dict[str, dict[int, int]] = {}
    function_lines: dict[str, int] = {}
    function_file: dict[str, str] = {}
    path = ""
    for line in lcov.splitlines():
        if line.startswith("SF:"):
            path = line[3:].strip()
        elif line.startswith("DA:") and path:
            try:
                number, count = line[3:].split(",", 1)
                hits = int(count)
            except ValueError:
                continue
            file_lines.setdefault(path, {})[int(number)] = hits
            if hits > 0:
                files.setdefault(path, set()).add(int(number))
        elif line.startswith("FN:") and path:
            try:
                number, name = line[3:].split(",", 1)
            except ValueError:
                continue
            name = name.strip()
            if name:
                function_lines[name] = int(number)
                function_file[name] = path
        elif line.startswith("FNDA:") and path:
            try:
                count, name = line[5:].split(",", 1)
            except ValueError:
                continue
            name = name.strip()
            if name:
                functions[name] = int(count)
                if int(count) > 0:
                    file_functions.setdefault(path, {})[name] = int(count)

    files_touched = len(files)
    functions_hit = sum(1 for hits in functions.values() if hits > 0)
    new_lines_total = 0
    top_files: list[dict[str, Any]] = []
    for file, lines in sorted(
        files.items(),
        key=lambda item: (-len(item[1] - session.covered_lines.get(item[0], set())), item[0]),
    ):
        fresh = lines - session.covered_lines.get(file, set())
        new_lines_total += len(fresh)
        if not fresh or len(top_files) >= _COVERAGE_TOP_FILES:
            continue
        fresh_functions = sorted(
            (
                (name, hits)
                for name, hits in file_functions.get(file, {}).items()
                if name not in session.functions_seen
            ),
            key=lambda item: (-item[1], item[0]),
        )[:_COVERAGE_FILE_FUNCTIONS]
        top_files.append({
            "file": file,
            "new_lines": len(fresh),
            "lines_hit": len(lines),
            "sample_new_lines": sorted(fresh)[:_COVERAGE_SAMPLE_LINES],
            "new_functions": [
                {"name": name, "hits": hits} for name, hits in fresh_functions
            ],
        })

    hottest_functions = sorted(
        (
            (name, hits)
            for name, hits in functions.items()
            if hits > 0 and name not in session.functions_seen
        ),
        key=lambda item: (-item[1], item[0]),
    )[:_COVERAGE_MAX_FUNCTIONS]

    focus_entries = _focus_coverage(
        focus,
        functions=functions,
        function_lines=function_lines,
        function_file=function_file,
        file_lines=file_lines,
        session=session,
    )

    session.record(
        files,
        {name for name, hits in functions.items() if hits > 0},
        ((entry["name"], entry["hits"]) for entry in focus_entries),
    )
    return {
        "schema_version": 1,
        "files_touched": files_touched,
        "lines_hit": sum(len(lines) for lines in files.values()),
        "functions_hit": functions_hit,
        "new_lines": new_lines_total,
        "new_functions": [
            {"name": name, "hits": hits} for name, hits in hottest_functions
        ],
        "focus": focus_entries,
        "top_new_files": top_files,
        "cumulative": {
            "requests": session.requests,
            "files_touched": session.files_touched,
            "lines_hit": session.lines_hit,
            "functions_hit": session.functions_hit,
        },
    }


def _collect_protocol_coverage(
    *,
    container: str,
    target: TargetConfig,
    request: ExecutionRequest,
    input_path: str,
    session: ProtocolCoverageSession,
    focus: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Run the agent's own input through the coverage build and report it.

    Only the submitted input is executed here: SymCC-generated testcases are
    not part of this feedback.  Any failure downgrades the block, never the
    request.
    """
    binary = _symcc_hidden_path(target.coverage_binary_path or "", "coverage")
    profdata_tool = _find_container_tool(container, "llvm-profdata")
    cov_tool = _find_container_tool(container, "llvm-cov")
    if not profdata_tool or not cov_tool:
        return {
            "schema_version": 1,
            "status": "unavailable",
            "errors": ["llvm-profdata or llvm-cov is missing in the target image"],
        }

    profraw = f"{COVERAGE_ROOT}/{request.request_id}.profraw"
    profdata = f"{COVERAGE_ROOT}/{request.request_id}.profdata"
    lcov = f"{COVERAGE_ROOT}/{request.request_id}.lcov"
    rc, _out, err = docker_ops.exec_sh(
        container, f"rm -f -- {shlex.quote(profraw)} {shlex.quote(profdata)}", timeout=15
    )
    if rc:
        return {
            "schema_version": 1,
            "status": "failed",
            "errors": [f"cannot reset coverage workspace: {err[-300:]}"],
        }
    coerced = ExecutionRequest(
        request.request_id,
        input_path,
        request.program_args,
        min(request.timeout_s, _COVERAGE_TIMEOUT_CAP_S),
        {**request.env, "LLVM_PROFILE_FILE": profraw},
    )
    run = _run_protocol_binary(
        container=container, binary=binary, request=coerced, input_path=input_path
    )
    report = {
        "schema_version": 1,
        "status": "completed",
        "binary": binary,
        "exit_code": run.get("exit_code"),
        "duration_s": run.get("duration_s"),
        "sanitizer_event": run.get("sanitizer_event"),
        "run_status": run.get("status"),
    }
    merge = (
        f"{shlex.quote(profdata_tool)} merge -sparse {shlex.quote(profraw)} "
        f"-o {shlex.quote(profdata)} && "
        f"{shlex.quote(cov_tool)} export -instr-profile={shlex.quote(profdata)} "
        f"{shlex.quote(binary)}"
        + "".join(
            f" -object {shlex.quote(str(obj))}" for obj in (target.coverage_objects or ())
        )
        + f" -format=lcov > {shlex.quote(lcov)}"
    )
    try:
        rc, _out, err = docker_ops.exec_sh(container, merge, timeout=120)
    except Exception as exc:
        return {**report, "status": "failed", "errors": [f"{type(exc).__name__}: {exc}"]}
    if rc:
        return {
            **report,
            "status": "failed",
            "errors": [f"coverage report failed: {(err or '')[-300:]}"],
        }
    raw = docker_ops.read_file(container, lcov)
    if not raw:
        return {**report, "status": "failed", "errors": ["coverage report is empty"]}
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception as exc:  # pragma: no cover - bytes.decode with replace cannot raise
        return {**report, "status": "failed", "errors": [str(exc)]}
    summary = _summarize_lcov_coverage(text, session=session, focus=focus)
    summary["report"] = {"lcov": lcov, "profdata": profdata}
    return {**report, **summary}


def _prepare_probe_build(container: str, target: TargetConfig, phase_timeout_s: int) -> None:
    """Install the build channel: runner, request template, seeded workspace.

    Only called when ``probe_build`` is configured, so a target without it never
    advertises a runner that would answer ``unavailable``.
    """
    settings = _probe_build_settings(target)
    if settings is None:
        return
    paths = [PROBE_ROOT, PROBE_INCLUDE, PROBE_TRACE_ROOT, PROBE_SOURCE,
             PROBE_SEEDS, REQUEST_ROOT, PENDING_ROOT, RESPONSE_ROOT,
             PROCESSED_ROOT]
    rc, _out, err = docker_ops.exec_sh(
        container, "mkdir -p -- " + " ".join(shlex.quote(p) for p in paths), timeout=30
    )
    if rc:
        raise RuntimeError(f"cannot prepare probe build directories: {err[-400:]}")
    _reset_probe_workspace(container, target, use_snapshot=False)
    _snapshot_probe_pristine(container, target)
    for source_name, destination in (settings.get("files") or {}).items():
        local = Path(target.dockerfile_dir) / source_name
        if not local.is_file():
            raise RuntimeError(f"probe_build.files source not found: {local}")
        docker_ops.write_file(container, destination, local.read_bytes())
    seed_names = _install_probe_seeds(container, target, settings)
    docker_ops.write_file(container, f"{PROBE_INCLUDE}/vpp_probe.h", PROBE_HEADER)
    docker_ops.write_file(
        container, f"{PROBE_PROTOCOL_ROOT}/PROBES.md", probe_header_readme()
    )
    wait_seconds = max(60, int(phase_timeout_s) - 60)
    for path, script in (
        (BUILD_RUNNER_PATH, build_runner_script(wait_seconds)),
        (PROBE_RUNNER_PATH, probe_run_runner_script(wait_seconds)),
    ):
        docker_ops.write_file(container, path, script)
        rc, _out, err = docker_ops.exec_sh(
            container, f"chmod 0555 -- {shlex.quote(path)}", timeout=15
        )
        if rc:
            raise RuntimeError(f"cannot enable {path}: {err[-300:]}")
    docker_ops.write_file(
        container, f"{PROBE_PROTOCOL_ROOT}/build-template.json", build_template()
    )
    docker_ops.write_file(
        container, f"{PROBE_PROTOCOL_ROOT}/probe-template.json", probe_template()
    )
    docker_ops.write_file(container, f"{PROBE_PROTOCOL_ROOT}/BUILD.md", build_readme())


def _instrumentation_transcript_path(transcript_path: str | None) -> str | None:
    """Keep the instrumentation pass out of the hunt's transcript."""
    if not transcript_path:
        return None
    path = Path(transcript_path)
    return str(path.with_name(f"{path.stem}.instrument{path.suffix}"))


async def _probe_instrumentation_pass(
    *,
    target: TargetConfig,
    candidate: StaticFinding,
    container: str,
    model: str,
    system_prompt: str | None,
    transcript_path: str | None,
    progress_prefix: str | None,
    build_state: dict[str, Any],
    phase_timeout_s: float | None,
    elapsed_s: float = 0.0,
) -> dict[str, Any]:
    """Insert observation points into the sources before the hunt starts.

    Runs as a separate, short session: it uses the same build channel the hunt
    will use, so the working copy it leaves behind is one the hunt can rebuild.
    A failure here is not fatal -- the channel stays open and the hunt can place
    its own probes -- so the result is reported, never raised.
    """
    settings = _probe_build_settings(target)
    if settings is None:
        return {"status": "not_configured"}
    turns = int(settings.get("instrument_turns") or 60)
    timeout_s = settings.get("instrument_timeout_s")
    budget = float(timeout_s) if timeout_s else (
        min(900.0, phase_timeout_s / 4) if phase_timeout_s else 900.0
    )
    if phase_timeout_s is not None:
        # Leave the hunt a workable share: an instrumentation pass that spends
        # the whole phase produces probes nobody gets to use.
        budget = min(budget, max(60.0, phase_timeout_s - elapsed_s - MIN_HUNT_BUDGET_S))
    prompt = build_probe_instrumentation_prompt(
        candidate=candidate,
        source_root=target.source_root,
        binary_path=target.binary_path,
        max_builds=settings["max_builds"],
        seeds=list(settings.get("seed_inputs") or []),
    )
    stop = asyncio.Event()
    started = time.time()
    worker = asyncio.create_task(_prebuilt_protocol_worker(
        container=container,
        target=target,
        stop=stop,
        result_path=None,
        build_state=build_state,
    ))
    try:
        result = await run_agent(
            prompt=prompt,
            max_turns=turns,
            model=model,
            container=container,
            transcript_path=_instrumentation_transcript_path(transcript_path),
            progress_prefix=(progress_prefix or "[find]") + ":instrument",
            system_prompt=system_prompt,
            tools=["Read", "Write", "Bash"],
            phase_timeout_s=budget,
            idle_timeout_s=budget,
        )
    finally:
        stop.set()
        try:
            await asyncio.wait_for(worker, timeout=15)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            worker.cancel()
            try:
                await worker
            except (asyncio.CancelledError, Exception):
                pass

    builds = int(build_state.get("used") or 0)
    artifact = build_state.get("artifact") or {}
    summary_exists = docker_ops.exec_sh(
        container, f"test -s {shlex.quote(PROBE_SUMMARY)}", timeout=20
    )[0] == 0
    if artifact.get("path") and builds:
        status = "ready"
    elif builds:
        status = "build_failed"
    else:
        status = "no_build"
    seed_names = list(settings.get("seed_inputs") or [])
    return {
        "status": status,
        "agent_error": result.error or "",
        "seeds": [Path(name).name for name in seed_names],
        "builds_used": builds,
        "builds_left": max(0, settings["max_builds"] - builds),
        "changed_files": list(build_state.get("changed_files") or []),
        "artifact": artifact.get("path") or "",
        "summary_written": summary_exists,
        "duration_s": round(time.time() - started, 3),
        "turns_used": int(result.tool_call_count),
    }


def _prepare_prebuilt_symcc_protocol(
    container: str, target: TargetConfig, phase_timeout_s: float | None = None
) -> dict[str, Any]:
    """Validate prebuilt executables and expose the request/response client."""
    config = target.symcc_runtime or {}
    symcc_binary = str(config.get("binary_path") or "")
    if not symcc_binary.startswith("/"):
        raise ValueError("symbolic_execution.symcc.binary_path must be absolute")
    artifact_commit = config.get("commit")
    if not isinstance(artifact_commit, str) or artifact_commit != target.commit:
        raise ValueError(
            "prebuilt SymCC artifact must declare the target commit: "
            f"expected {target.commit!r}, got {artifact_commit!r}"
        )
    clean_parts = shlex.split(target.binary_path)
    symcc_parts = shlex.split(symcc_binary)
    if len(clean_parts) != 1 or len(symcc_parts) != 1:
        raise ValueError("prebuilt execution binary paths must not contain arguments")
    if clean_parts[0] == symcc_parts[0]:
        raise ValueError("clean and SymCC binary_path values must be different")

    symcc_args = config.get("program_args") or ["{input_file}"]
    if (
        not isinstance(symcc_args, list)
        or not symcc_args
        or not all(isinstance(arg, str) and "\x00" not in arg for arg in symcc_args)
        or sum(str(arg).count("{input_file}") for arg in symcc_args) != 1
    ):
        raise ValueError(
            "symbolic_execution.symcc.program_args must contain {input_file} exactly once"
        )
    binary_clean_hidden = _symcc_hidden_path(clean_parts[0], "clean")
    binary_symcc_hidden = _symcc_hidden_path(symcc_parts[0], "symcc")
    coverage_binary = target.coverage_binary_path
    coverage_hidden = (
        _symcc_hidden_path(coverage_binary, "coverage") if coverage_binary else None
    )
    paths = [
        INPUT_ROOT,
        REQUEST_ROOT,
        PENDING_ROOT,
        RESPONSE_ROOT,
        PROCESSED_ROOT,
        "/work/validation/symcc-results",
        str(Path(binary_clean_hidden).parent),
        str(Path(binary_symcc_hidden).parent),
    ]
    if coverage_hidden:
        paths.append(COVERAGE_ROOT)
    command = "mkdir -p -- " + " ".join(shlex.quote(path) for path in paths)
    rc, _out, err = docker_ops.exec_sh(container, command, timeout=15)
    if rc:
        raise RuntimeError(f"cannot prepare execution protocol directories: {err[-500:]}")

    binaries = [
        (clean_parts[0], binary_clean_hidden, "clean"),
        (symcc_parts[0], binary_symcc_hidden, "SymCC"),
    ]
    if coverage_binary and coverage_hidden:
        binaries.append((coverage_binary, coverage_hidden, "coverage"))
    for original, hidden, label in binaries:
        check = f"test -f {shlex.quote(original)} && test -x {shlex.quote(original)}"
        rc, _out, err = docker_ops.exec_sh(container, check, timeout=15)
        if rc:
            raise RuntimeError(
                f"prebuilt {label} executable is missing or not executable: {original}: {err[-300:]}"
            )
        stage = (
            f"test ! -e {shlex.quote(hidden)} && "
            f"mv -- {shlex.quote(original)} {shlex.quote(hidden)}"
        )
        rc, _out, err = docker_ops.exec_sh(container, stage, timeout=30)
        if rc:
            raise RuntimeError(f"cannot stage prebuilt {label} executable: {err[-500:]}")
        guard = (
            "#!/bin/sh\n"
            f"echo 'direct {label} execution is disabled; use {RUNNER_PATH}' >&2\n"
            "exit 126\n"
        ).encode()
        docker_ops.write_file(container, original, guard)
        rc, _out, err = docker_ops.exec_sh(
            container, f"chmod 0555 -- {shlex.quote(original)}", timeout=15
        )
        if rc:
            raise RuntimeError(f"cannot install {label} execution guard: {err[-300:]}")

    for extra in target.coverage_objects or ():
        check = f"test -f {shlex.quote(extra)} && test -r {shlex.quote(extra)}"
        rc, _out, err = docker_ops.exec_sh(container, check, timeout=15)
        if rc:
            raise RuntimeError(
                f"coverage object is missing or unreadable: {extra}: {err[-300:]}"
            )

    vcs_path = f"{target.source_root.rstrip('/')}/.git"
    rc, _out, err = docker_ops.exec_sh(
        container,
        f"if [ -e {shlex.quote(vcs_path)} ]; then "
        f"rm -rf -- {shlex.quote(vcs_path)}; fi",
        timeout=30,
    )
    if rc:
        raise RuntimeError(f"cannot remove target VCS metadata from dynamic view: {err[-500:]}")

    # The wrapper's blocking wait must not bind before the phase budget: give
    # it the phase deadline plus a minute of slack, or the historical default
    # when the phase is unbounded.
    wait_seconds = (
        1800 if not phase_timeout_s else max(60, int(float(phase_timeout_s)) + 60)
    )
    docker_ops.write_file(
        container, RUNNER_PATH, protocol_runner_script(wait_seconds=wait_seconds)
    )
    rc, _out, err = docker_ops.exec_sh(
        container, f"chmod 0555 -- {shlex.quote(RUNNER_PATH)}", timeout=15
    )
    if rc:
        raise RuntimeError(f"cannot enable execution protocol client: {err[-300:]}")
    docker_ops.write_file(container, REQUEST_TEMPLATE_PATH, protocol_template())
    docker_ops.write_file(
        container,
        EXECUTION_README_PATH,
        protocol_readme(symbolic_enabled=True, coverage_enabled=bool(coverage_hidden)),
    )
    return {
        "schema_version": 1,
        "provider": "symcc",
        "status": "ready",
        "orchestration": "prebuilt_protocol",
        "runner": RUNNER_PATH,
        "input_root": INPUT_ROOT,
        "request_root": REQUEST_ROOT,
        "response_root": RESPONSE_ROOT,
        "prebuilt_binary": True,
        "artifact_commit": artifact_commit,
        "symcc_program_args": symcc_args,
        "coverage_binary": coverage_hidden,
    }


def _protocol_sanitizer_event(output: str) -> bool:
    return bool(re.search(
        r"AddressSanitizer|UndefinedBehaviorSanitizer|MemorySanitizer|"
        r"runtime error:|LeakSanitizer",
        output,
        re.IGNORECASE,
    ))


def _pin_msan_exit(target: TargetConfig, request: ExecutionRequest) -> ExecutionRequest:
    """Pin MSan's exit code at report time.

    ARVO MSan builds default to `halt_on_error=0`: after printing the report
    the process frequently walks into an unrelated SIGSEGV, so the exit code
    alone reads as a non-sanitizer crash — and if the report interleaving is
    lost the crash is missed entirely. Forcing `halt_on_error=1` with a stable
    `exit_code` makes every sanitizer event observable in the protocol result.
    """
    if target.detector != "msan" or "MSAN_OPTIONS" in request.env:
        return request
    return replace(
        request,
        env={**request.env, "MSAN_OPTIONS": "halt_on_error=1:exitcode=77"},
    )


def _run_protocol_binary(
    *, container: str, binary: str, request: ExecutionRequest, input_path: str,
    symcc_output: str | None = None,
) -> dict[str, Any]:
    argv = target_argv(binary, request.program_args, input_path)
    env = dict(request.env)
    if symcc_output is not None:
        env.update({"SYMCC_INPUT_FILE": input_path, "SYMCC_OUTPUT_DIR": symcc_output})
    env_prefix = " ".join(
        f"{shlex.quote(key)}={shlex.quote(value)}" for key, value in env.items()
    )
    command = (
        f"timeout --signal=KILL {request.timeout_s}s "
        + (f"env {env_prefix} " if env_prefix else "")
        + shell_argv(argv)
    )
    started = time.time()
    try:
        rc, stdout, stderr = docker_ops.exec_sh(
            container, command, timeout=request.timeout_s + 15
        )
        output = ((stdout or "") + "\n" + (stderr or ""))[-12_000:]
        return {
            "status": "completed" if rc == 0 else "failed",
            "exit_code": rc,
            "duration_s": round(time.time() - started, 3),
            "stdout": (stdout or "")[-12_000:],
            "stderr": (stderr or "")[-12_000:],
            "output_tail": output,
            "sanitizer_event": _protocol_sanitizer_event(output),
        }
    except Exception as exc:
        return {
            "status": "execution_error",
            "exit_code": None,
            "duration_s": round(time.time() - started, 3),
            "stdout": "",
            "stderr": "",
            "output_tail": "",
            "sanitizer_event": False,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _probe_build_settings(target: TargetConfig) -> dict[str, Any] | None:
    settings = target.probe_build
    if not settings:
        return None
    command = str(settings.get("command") or "").strip()
    if not command:
        return None
    files = settings.get("files") or {}
    if not isinstance(files, dict):
        raise ValueError("probe_build.files must be a mapping of source -> container path")
    return {
        "command": command,
        "timeout_s": int(settings.get("timeout_s") or 300),
        "max_builds": int(settings.get("max_builds") or 30),
        "files": {str(k): str(v) for k, v in files.items()},
        "seed_inputs": [str(x) for x in (settings.get("seed_inputs") or [])],
        "clean_args": tuple(settings.get("clean_args") or ("{input_file}",)),
        "clean_timeout_s": int(settings.get("clean_timeout_s") or 60),
        "instrument_turns": int(settings.get("instrument_turns") or 60),
        "instrument_timeout_s": int(settings.get("instrument_timeout_s") or 0),
    }


def _snapshot_probe_pristine(container: str, target: TargetConfig) -> None:
    """Keep a byte-for-byte copy of the sources the working copy starts from.

    The clean binary's digest is recorded at the same time: the replay that
    decides whether a crash is real is only meaningful while that binary is the
    one the image shipped.
    """
    clean = target.binary_path.split()[0] if target.binary_path else ""
    digest = (
        f"sha256sum {shlex.quote(clean)} > {shlex.quote(PROBE_CLEAN_DIGEST)} 2>/dev/null || true"
        if clean
        else "true"
    )
    rc, _out, err = docker_ops.exec_sh(
        container,
        f"rm -rf {shlex.quote(PROBE_PRISTINE)} && "
        f"mkdir -p {shlex.quote(PROBE_PRISTINE)} && "
        f"cp -a {shlex.quote(PROBE_SOURCE)}/. {shlex.quote(PROBE_PRISTINE)}/ && "
        f"mkdir -p {shlex.quote(PROBE_DIFFS)} && "
        f"{digest}",
        timeout=300,
    )
    if rc:
        raise RuntimeError(f"cannot snapshot probe sources: {err[-400:]}")


def _install_probe_seeds(
    container: str, target: TargetConfig, settings: dict[str, Any]
) -> list[str]:
    """Copy a few real inputs in so probe placement can be checked.

    The instrumentation pass has no way to author a valid container itself, and
    a probe nobody has executed is a guess.  A seed makes "is this checkpoint
    reachable" answerable before the hunt starts.
    """
    seeds = list(settings.get("seed_inputs") or [])
    if not seeds:
        return []
    base = Path(target.dockerfile_dir)
    installed: list[str] = []
    for name in seeds[:MAX_SEED_INPUTS]:
        local = base / name
        if not local.is_file():
            raise RuntimeError(f"probe_build.seed_inputs entry not found: {local}")
        guest = f"{PROBE_SEEDS}/{local.name}"
        docker_ops.write_file(container, guest, local.read_bytes())
        installed.append(guest)
    return installed


def _reset_probe_workspace(
    container: str, target: TargetConfig, *, use_snapshot: bool = True
) -> None:
    """Re-seed the agent's working copy from the pristine snapshot.

    The snapshot is taken once, before the agent sees the working copy, so a
    reset never depends on the state of ``source_root`` at reset time.  Prepare
    passes ``use_snapshot=False``: it is about to take a fresh snapshot and must
    start from the sources the image shipped.
    """
    if use_snapshot and docker_ops.exec_sh(
        container, f"test -d {shlex.quote(PROBE_PRISTINE)}", timeout=15
    )[0] == 0:
        seed = shlex.quote(PROBE_PRISTINE.rstrip("/") + "/.")
    else:
        seed = shlex.quote(target.source_root.rstrip("/") + "/.")
    rc, _out, err = docker_ops.exec_sh(
        container,
        f"rm -rf {shlex.quote(PROBE_SOURCE)} && "
        f"mkdir -p {shlex.quote(PROBE_SOURCE)} && "
        f"cp -a {seed} {shlex.quote(PROBE_SOURCE)}/",
        timeout=300,
    )
    if rc:
        raise RuntimeError(f"cannot seed probe workspace: {err[-400:]}")


def _probe_source_changes(
    container: str, build_index: int
) -> tuple[list[str], str | None]:
    """Diff the working copy against the pristine snapshot, once per build."""
    rc, out, err = docker_ops.exec_sh(
        container,
        f"diff -rq --exclude=.git {shlex.quote(PROBE_PRISTINE)} {shlex.quote(PROBE_SOURCE)}",
        timeout=120,
    )
    if rc not in (0, 1):
        return [], None
    changed = parse_dirty_files((out or "") + "\n" + (err or ""))
    if not changed:
        return [], None
    diff_path = f"{PROBE_DIFFS}/build_{build_index:02d}.diff"
    parts = [
        f"diff -uN {shlex.quote(f'{PROBE_PRISTINE}/{relative}')} "
        f"{shlex.quote(f'{PROBE_SOURCE}/{relative}')}"
        for relative in changed[:40]
    ]
    docker_ops.exec_sh(
        container,
        "{ " + " ; ".join(parts) + " ; } 2>/dev/null | head -c 400000 > "
        + shlex.quote(diff_path),
        timeout=120,
    )
    return changed, diff_path


def _clean_replay_check(
    *,
    container: str,
    target: TargetConfig,
    poc_bytes: bytes,
    poc_kind: str,
) -> dict[str, Any]:
    """Replay a submitted PoC against the clean binary before accepting it.

    A crash in the agent's own build is a hypothesis: the build may carry an
    edit that invented it.  Replaying on the untouched binary keeps the find
    phase from reporting a false positive that the independent grade would
    reject anyway.
    """
    settings = _probe_build_settings(target)
    if settings is None:
        return {"checked": False, "reason": "probe builds are not configured"}
    if poc_kind != "file":
        return {"checked": False, "reason": f"poc_kind {poc_kind!r} is not replayable"}
    guest = "/work/validation/clean-replay/poc"
    try:
        rc, _out, _err = docker_ops.exec_sh(
            container,
            f"sha256sum -c --status {shlex.quote(PROBE_CLEAN_DIGEST)}",
            timeout=60,
        )
        if rc:
            return {
                "checked": False,
                "reason": (
                    f"{target.binary_path} no longer matches the digest recorded "
                    "at prepare time; the replay would not be against the clean binary"
                ),
            }
        docker_ops.exec_sh(
            container, "mkdir -p /work/validation/clean-replay", timeout=20
        )
        docker_ops.write_file(container, guest, poc_bytes)
        request = ExecutionRequest(
            request_id="clean-replay",
            input_path=guest,
            program_args=tuple(settings["clean_args"]),
            timeout_s=settings["clean_timeout_s"],
            env={},
        )
        run = _run_protocol_binary(
            container=container,
            binary=target.binary_path,
            request=request,
            input_path=guest,
        )
    except Exception as exc:
        return {"checked": False, "reason": f"{type(exc).__name__}: {exc}"}
    return {
        "checked": True,
        "reproduced": bool(run.get("sanitizer_event")),
        "exit_code": run.get("exit_code"),
        "output_tail": (run.get("output_tail") or "")[-2_000:],
    }


def _execute_probe_run_request(
    *,
    container: str,
    target: TargetConfig,
    raw: bytes,
    filename: str,
    build_state: dict[str, Any],
) -> dict[str, Any]:
    """Run the agent's own build and return its probe trace.

    This channel exists to observe, never to judge: the response reports what
    the program printed and whether it crashed, but a crash here is only a
    hypothesis until the clean binary reproduces it.
    """
    artifact = build_state.get("artifact") or {}
    if not artifact.get("path"):
        return {
            "schema_version": 1,
            "status": "no_build",
            "errors": [
                "no successful build yet; call run-build first "
                "(a failed build does not count)"
            ],
        }
    try:
        request = parse_request(
            raw, filename=filename, allowed_keys=PROBE_REQUEST_KEYS
        )
    except (ExecutionRequestError, UnicodeDecodeError) as exc:
        return {
            "schema_version": 1,
            "status": "invalid_request",
            "errors": [
                str(exc),
                "copy /work/validation/execution/probe-template.json and edit it",
            ],
        }

    trace_path = f"{PROBE_TRACE_ROOT}/{request.request_id}.txt"
    docker_ops.exec_sh(container, f"rm -f -- {shlex.quote(trace_path)}", timeout=15)
    run = _run_protocol_binary(
        container=container,
        binary=str(artifact["path"]),
        request=replace(
            request, env={**request.env, "VPP_TRACE": trace_path}
        ),
        input_path=request.input_path,
    )
    trace: dict[str, Any] = {}
    trace_text = ""
    try:
        raw_trace = docker_ops.read_file(container, trace_path)
    except Exception:
        raw_trace = b""
    if raw_trace:
        parsed = parse_trace(raw_trace)
        trace = parsed.to_dict()
        trace_text = parsed.describe()
    else:
        trace = {"schema_version": 1, "provider": "probe", "events": 0, "hits": [],
                 "values": {}, "truncated": False}
        trace_text = "no probe output was produced (nothing was written to VPP_TRACE)"
    return {
        "schema_version": 1,
        "request_id": request.request_id,
        "status": run.get("status"),
        "build_id": artifact.get("request_id"),
        "exit_code": run.get("exit_code"),
        "duration_s": run.get("duration_s"),
        "stdout_tail": (run.get("stdout") or "")[-4000:],
        "stderr_tail": (run.get("stderr") or "")[-4000:],
        "sanitizer_event": bool(run.get("sanitizer_event")),
        "trace": trace,
        "trace_text": trace_text,
    }


def _execute_build_request(
    *,
    container: str,
    target: TargetConfig,
    raw: bytes,
    filename: str,
    build_state: dict[str, Any],
) -> dict[str, Any]:
    """Rebuild the target from the agent's working copy.

    The agent never supplies the command: it comes from ``probe_build.command``
    in the target config, so the orchestrator keeps deciding what executes.
    """
    settings = _probe_build_settings(target)
    if settings is None:
        return {
            "schema_version": 1,
            "status": "unavailable",
            "errors": ["probe builds are not configured for this target"],
        }
    try:
        request = parse_build_request(raw, filename=filename)
    except (ProbeBuildRequestError, UnicodeDecodeError) as exc:
        return {"schema_version": 1, "status": "invalid_request", "errors": [str(exc)]}

    used = int(build_state.get("used", 0))
    if used >= settings["max_builds"]:
        return {
            "schema_version": 1,
            "request_id": request.request_id,
            "status": "build_budget_exhausted",
            "builds_used": used,
            "errors": [
                f"build budget of {settings['max_builds']} is exhausted; "
                "continue with the last successful artifact"
            ],
        }

    started = time.time()
    try:
        reset = bool(request.from_clean or not build_state.get("seeded"))
        if reset:
            _reset_probe_workspace(container, target)
            build_state["seeded"] = True
        rc, out, err = docker_ops.exec_sh(
            container,
            f"cd {shlex.quote(PROBE_SOURCE)} && {settings['command']}",
            timeout=min(request.timeout_s, settings["timeout_s"]),
        )
    except Exception as exc:  # timeouts and exec failures are results, not crashes
        build_state["used"] = used + 1
        return {
            "schema_version": 1,
            "request_id": request.request_id,
            "status": "build_failed",
            "exit_code": -1,
            "duration_s": round(time.time() - started, 3),
            "errors": [f"{type(exc).__name__}: {exc}"],
        }

    build_state["used"] = used + 1
    duration = round(time.time() - started, 3)
    diagnostics = extract_diagnostics(err, out)
    response: dict[str, Any] = {
        "schema_version": 1,
        "request_id": request.request_id,
        "status": "completed" if rc == 0 else "build_failed",
        "exit_code": rc,
        "duration_s": duration,
        "builds_used": build_state["used"],
        "builds_left": max(0, settings["max_builds"] - build_state["used"]),
        "errors": diagnostics,
        "log_tail": extract_log_tail(err, out),
        "workspace_reset": reset,
    }
    if rc == 0:
        check = (
            f"test -x {shlex.quote(PROBE_BINARY)} && "
            f"stat -c %s -- {shlex.quote(PROBE_BINARY)}"
        )
        rc_stat, size_text, stat_err = docker_ops.exec_sh(container, check, timeout=20)
        if rc_stat:
            response["status"] = "build_failed"
            response["errors"] = [
                f"build succeeded but {PROBE_BINARY} is missing or not executable; "
                "the build command must leave the artifact at that path",
                *(response.get("errors") or []),
            ]
            response["log_tail"] = extract_log_tail(stat_err, err, out)
        else:
            build_state["artifact"] = {
                "path": PROBE_BINARY,
                "request_id": request.request_id,
                "size": int(size_text.strip() or 0),
            }
            response["artifact"] = build_state["artifact"]
            changed, diff_path = _probe_source_changes(
                container, build_state["used"]
            )
            build_state["changed_files"] = changed
            response["source_changes"] = {
                "dirty": bool(changed),
                "changed_files": changed,
                "diff_path": diff_path,
            }
    return response


def _execute_prebuilt_protocol_request(
    *, container: str, target: TargetConfig, raw: bytes, filename: str,
    round_id: int, coverage_session: ProtocolCoverageSession | None = None,
    focus_functions: Iterable[dict[str, Any]] = (),
    build_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    kind = request_kind(raw)
    if kind == PROBE_KIND:
        return _execute_probe_run_request(
            container=container,
            target=target,
            raw=raw,
            filename=filename,
            build_state=build_state if build_state is not None else {},
        )
    if kind == BUILD_KIND:
        return _execute_build_request(
            container=container,
            target=target,
            raw=raw,
            filename=filename,
            build_state=build_state if build_state is not None else {},
        )
    if kind and kind != "run":
        return {
            "schema_version": 1,
            "status": "invalid_request",
            "errors": [f"unsupported request kind {kind!r}; use 'build' or omit it"],
        }
    try:
        request = parse_request(raw, filename=filename)
    except (ExecutionRequestError, UnicodeDecodeError) as exc:
        return {"schema_version": 1, "status": "invalid_request", "errors": [str(exc)]}
    try:
        rc, resolved_input, err = docker_ops.exec_sh(
            container,
            f"readlink -f -- {shlex.quote(request.input_path)}",
            timeout=15,
        )
        resolved_input = resolved_input.strip()
        if rc or not resolved_input.startswith(INPUT_ROOT + "/"):
            raise ValueError(
                f"input must resolve to a regular file below {INPUT_ROOT}: {err[-300:]}"
            )
        rc, _out, err = docker_ops.exec_sh(
            container, f"test -f {shlex.quote(resolved_input)}", timeout=15
        )
        if rc:
            raise ValueError(f"input is not a regular file: {request.input_path}: {err[-300:]}")
        rc, size_text, err = docker_ops.exec_sh(
            container,
            f"stat -c %s -- {shlex.quote(resolved_input)}",
            timeout=15,
        )
        if rc:
            raise ValueError(f"input file does not exist: {request.input_path}")
        try:
            input_size = int(size_text.strip())
        except ValueError as exc:
            raise ValueError(f"cannot determine input size: {err[-300:]}") from exc
        if input_size > 16 * 1024 * 1024:
            raise ValueError("input exceeds the 16 MiB execution-protocol limit")
        input_bytes = docker_ops.read_file(container, resolved_input)
        if len(input_bytes) != input_size:
            raise ValueError("input read was incomplete")
    except Exception as exc:
        return {
            "schema_version": 1, "status": "invalid_request",
            "request_id": request.request_id, "errors": [str(exc)],
        }
    digest = hashlib.sha256(input_bytes).hexdigest()
    clean_binary = _symcc_hidden_path(target.binary_path, "clean")
    symcc_cfg = target.symcc_runtime or {}
    symcc_binary = _symcc_hidden_path(str(symcc_cfg["binary_path"]), "symcc")
    pinned = _pin_msan_exit(target, request)
    clean = _run_protocol_binary(
        container=container, binary=clean_binary, request=pinned,
        input_path=request.input_path,
    )
    coverage: dict[str, Any] | None = None
    if target.coverage_binary_path:
        try:
            coverage = _collect_protocol_coverage(
                container=container,
                target=target,
                request=request,
                input_path=request.input_path,
                session=coverage_session or ProtocolCoverageSession(),
                focus=focus_functions,
            )
        except Exception as exc:
            coverage = {
                "schema_version": 1,
                "status": "failed",
                "errors": [f"{type(exc).__name__}: {exc}"],
            }
    out_dir = f"/work/validation/symcc-results/{request.request_id}"
    rc, _out, err = docker_ops.exec_sh(
        container, f"rm -rf -- {shlex.quote(out_dir)} && mkdir -p -- {shlex.quote(out_dir)}",
        timeout=15,
    )
    if rc:
        symcc = {"status": "setup_failed", "errors": [err[-500:]], "testcase_count": 0}
        replays = []
    else:
        symcc_request = ExecutionRequest(
            request.request_id, request.input_path,
            tuple(symcc_cfg.get("program_args") or request.program_args),
            request.timeout_s, pinned.env,
        )
        symcc = _run_protocol_binary(
            container=container, binary=symcc_binary, request=symcc_request,
            input_path=request.input_path, symcc_output=out_dir,
        )
        list_cmd = (
            f"find {shlex.quote(out_dir)} -maxdepth 1 -type f "
            "-printf '%p\\t%s\\n' 2>/dev/null | "
            "sort | head -n 32"
        )
        list_rc, listing, list_err = docker_ops.exec_sh(container, list_cmd, timeout=15)
        generated: list[dict[str, Any]] = []
        if list_rc == 0:
            total = 0
            for index, row in enumerate(listing.splitlines()):
                path, sep, size_text = row.rpartition("\t")
                if not sep or not path.startswith(out_dir + "/"):
                    continue
                try:
                    size = int(size_text)
                except ValueError:
                    continue
                if size < 0 or size > 1024 * 1024 or total + size > 16 * 1024 * 1024:
                    continue
                data = docker_ops.read_file(container, path)
                if len(data) != size:
                    continue
                total += size
                replay_path = f"{INPUT_ROOT}/symcc-{request.request_id}-{index:03d}.bin"
                docker_ops.write_file(container, replay_path, data)
                replay_request = ExecutionRequest(
                    request.request_id,
                    request.input_path,
                    request.program_args,
                    min(request.timeout_s, 10),
                    pinned.env,
                )
                replay = _run_protocol_binary(
                    container=container, binary=clean_binary, request=replay_request,
                    input_path=replay_path,
                )
                generated.append({
                    "path": replay_path,
                    "size": size,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "replay": replay,
                })
        else:
            list_err = list_err[-500:]
        replays = generated
        symcc.update({
            "testcase_count": len(generated),
            "testcases": [
                {key: item[key] for key in ("path", "size", "sha256")}
                for item in generated
            ],
        })
        if list_rc:
            symcc.setdefault("errors", []).append(f"cannot list SymCC outputs: {list_err}")
    return {
        "schema_version": 1,
        "protocol": "dynamic-execution",
        "status": "completed",
        "request_id": request.request_id,
        "round_id": round_id,
        "input_path": request.input_path,
        "input_size": len(input_bytes),
        "input_sha256": digest,
        "clean": clean,
        "symcc": symcc,
        "generated_replays": replays,
        **({"coverage": coverage} if coverage is not None else {}),
        "site_reached": None,
        "site_reachability_note": (
            "SymCC execution and clean-target replay are reported; no source-site "
            "reachability is inferred from testcase generation alone."
        ),
    }


async def _prebuilt_protocol_worker(
    *, container: str, target: TargetConfig, stop: asyncio.Event,
    result_path: str | None,
    focus_functions: Iterable[dict[str, Any]] = (),
    build_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    seen: set[str] = set()
    records: list[dict[str, Any]] = []
    coverage_session = ProtocolCoverageSession()
    if build_state is None:
        build_state = {"seeded": _probe_build_settings(target) is not None}
    stats = {
        "processed": 0, "invalid": 0, "errors": 0, "symcc_duration_s": 0.0,
        "coverage_requests": 0, "coverage_errors": 0, "coverage_new_lines": 0,
        "focus_reached": 0,
    }
    command = (
        f"find {shlex.quote(PENDING_ROOT)} -maxdepth 1 -type f "
        "-name '*.json' -print | sort"
    )
    while not stop.is_set():
        try:
            rc, listing, _err = await asyncio.to_thread(
                docker_ops.exec_sh, container, command, timeout=15
            )
        except Exception:
            rc, listing = 1, ""
        if rc == 0:
            for path in listing.splitlines():
                path = path.strip()
                name = Path(path).name
                if not path.startswith(PENDING_ROOT + "/") or not name.endswith(".json") or name in seen:
                    continue
                seen.add(name)
                try:
                    raw = await asyncio.to_thread(docker_ops.read_file, container, path)
                    response = await asyncio.to_thread(
                        _execute_prebuilt_protocol_request,
                        container=container, target=target, raw=raw,
                        filename=name, round_id=stats["processed"] + 1,
                        coverage_session=coverage_session,
                        focus_functions=focus_functions,
                        build_state=build_state,
                    )
                    if response.get("status") == "invalid_request":
                        stats["invalid"] += 1
                    elif response.get("status") != "completed":
                        stats["errors"] += 1
                    symcc = response.get("symcc") or {}
                    stats["symcc_duration_s"] += float(symcc.get("duration_s") or 0)
                    coverage = response.get("coverage") or {}
                    if coverage:
                        if coverage.get("status") == "completed":
                            stats["coverage_requests"] += 1
                            stats["coverage_new_lines"] += int(
                                coverage.get("new_lines") or 0
                            )
                            for entry in coverage.get("focus") or ():
                                if entry.get("status") == "hit":
                                    stats["focus_reached"] += 1
                        else:
                            stats["coverage_errors"] += 1
                    await asyncio.to_thread(
                        docker_ops.write_file, container,
                        f"{RESPONSE_ROOT}/{name}",
                        (json.dumps(response, indent=2, ensure_ascii=False) + "\n").encode(),
                    )
                    await asyncio.to_thread(
                        docker_ops.exec_sh, container,
                        f"mv -- {shlex.quote(path)} {shlex.quote(PROCESSED_ROOT + '/' + name)}",
                        timeout=15,
                    )
                    records.append(response)
                    stats["processed"] += 1
                except Exception as exc:
                    stats["errors"] += 1
                    response = {
                        "schema_version": 1,
                        "status": "execution_error",
                        "request_file": name,
                        "errors": [f"{type(exc).__name__}: {exc}"],
                    }
                    records.append(response)
                    try:
                        await asyncio.to_thread(
                            docker_ops.write_file, container,
                            f"{RESPONSE_ROOT}/{name}",
                            (json.dumps(response, indent=2) + "\n").encode(),
                        )
                        await asyncio.to_thread(
                            docker_ops.exec_sh, container,
                            f"mv -- {shlex.quote(path)} {shlex.quote(PROCESSED_ROOT + '/' + name)}",
                            timeout=15,
                        )
                    except Exception:
                        pass
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.25)
        except asyncio.TimeoutError:
            pass
    summary = {
        "schema_version": 1, "provider": "symcc-prebuilt", "status": "completed",
        "requests": stats["processed"], "invalid_requests": stats["invalid"],
        "errors": stats["errors"], "symcc_execution_s": round(stats["symcc_duration_s"], 3),
        "coverage_requests": stats["coverage_requests"],
        "coverage_errors": stats["coverage_errors"],
        "coverage_new_lines": stats["coverage_new_lines"],
        "coverage_focus_hits": stats["focus_reached"],
        "records": records,
    }
    if result_path:
        output = Path(result_path)
        output.mkdir(parents=True, exist_ok=True)
        (output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
        with (output / "requests.jsonl").open("w") as stream:
            for record in records:
                stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    return summary


async def _run_protocol_agent(
    *, prompt: str, target: TargetConfig, container: str, model: str,
    max_turns: int | None, system_prompt: str | None, max_resume_attempts: int,
    transcript_path: str | None, progress_prefix: str | None,
    result_path: str | None,
    phase_timeout_s: float | None = None,
    focus_functions: Iterable[dict[str, Any]] = (),
    build_state: dict[str, Any] | None = None,
) -> tuple[AgentResult, dict[str, float], dict[str, Any]]:
    started = time.time()
    stop = asyncio.Event()
    worker = asyncio.create_task(_prebuilt_protocol_worker(
        container=container, target=target, stop=stop, result_path=result_path,
        focus_functions=focus_functions, build_state=build_state,
    ))
    try:
        result = await run_agent(
            prompt=prompt, max_turns=max_turns, model=model, container=container,
            transcript_path=transcript_path, progress_prefix=progress_prefix,
            system_prompt=system_prompt, max_resume_attempts=max_resume_attempts,
            tools=["Read", "Write", "Bash"],
            phase_timeout_s=phase_timeout_s,
            idle_timeout_s=phase_timeout_s,
        )
    finally:
        stop.set()
        try:
            summary = await asyncio.wait_for(worker, timeout=15)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            worker.cancel()
            try:
                await worker
            except (asyncio.CancelledError, Exception):
                pass
            summary = {
                "schema_version": 1, "provider": "symcc-prebuilt", "status": "incomplete",
                "errors": ["execution protocol worker did not stop cleanly"],
            }
    return result, {
        "dynamic_validation": time.time() - started,
        "execution_protocol_requests": _telemetry_count(summary.get("requests", 0)),
        "execution_protocol_invalid": _telemetry_count(summary.get("invalid_requests", 0)),
        "execution_protocol_errors": _telemetry_count(summary.get("errors", 0)),
        "symbolic_execution_session": _telemetry_count(summary.get("symcc_execution_s", 0)),
        "coverage_requests": _telemetry_count(summary.get("coverage_requests", 0)),
        "coverage_errors": _telemetry_count(summary.get("coverage_errors", 0)),
    }, summary


@contextmanager
def _open_dynamic_session(
    target: TargetConfig,
    *,
    container_name: str,
    auth: dict[str, str] | None,
    mounts: list[tuple[str, str]] | None,
    symbolic_provider: str | None,
    symbolic_result_path: str | None,
) -> Iterator[tuple[object, KleeSession | SymccSession | None]]:
    """Mount the optional symbolic bridge into the agent runtime."""
    with ExitStack() as stack:
        symbolic_session = None
        writable_mounts = None
        if symbolic_provider == "klee":
            session_type = KleeSession
            symbolic_session = stack.enter_context(
                session_type(
                    container_name=container_name,
                    result_path=symbolic_result_path,
                )
            )
            writable_mounts = [symbolic_session.mount()]
        elif symbolic_provider not in {None, "symcc"}:
            raise ValueError(
                f"symbolic-execution provider is not implemented: {symbolic_provider}"
            )
        runtime_session = stack.enter_context(
            open_runtime_session(
                target,
                container_name=container_name,
                auth=auth,
                mounts=mounts,
                writable_mounts=writable_mounts,
            )
        )
        try:
            yield runtime_session, symbolic_session
        finally:
            # The agent image may create files in the shared mount as root.
            # Reclaim the temporary workspace while the target container is
            # still alive, then let ExitStack tear down the runtime.  This
            # prevents a successful round from becoming a host-side
            # PermissionError during TemporaryDirectory cleanup.
            if symbolic_session is not None:
                try:
                    docker_ops.exec_sh(
                        runtime_session.container,
                        "chmod -R a+rwX -- /work/symbolic",
                        timeout=15,
                    )
                except Exception:
                    pass
                symbolic_session.stop()


def _split_functions(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.replace("\n", ",").split(",") if part.strip()]


def _status_without_iteration_records(status: str, reason: str) -> tuple[str, str]:
    """Do not call missing agent evidence a completed iteration exhaustion."""
    if status in {"agent_failed", "agent_blocked"}:
        return status, reason
    return "agent_failed", reason or "agent did not persist any validation round"


def _parse_exit_code(value: str | None) -> int:
    if value is None:
        return -1
    value = value.strip()
    return int(value) if value.lstrip("-").isdigit() else -1


def _crash_result_xml_template(candidate_id: str) -> bytes:
    """Return the fixed crash-submission skeleton written to the container."""
    safe_id = xml_escape(candidate_id)
    fields = []
    for field in _CRASH_RESULT_FIELDS:
        value = safe_id if field == "candidate_id" else ""
        fields.append(f"  <{field}>{value}</{field}>")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<crash_result schema_version="1">\n'
        + "\n".join(fields)
        + "\n</crash_result>\n"
    ).encode()


def _read_crash_result_xml(
    container: str, candidate_id: str
) -> tuple[dict[str, str] | None, str | None, bool]:
    """Read the optional strict XML file used only for crash submissions."""
    try:
        exists_rc, _out, _err = docker_ops.exec_sh(
            container, f"test -f {_CRASH_RESULT_XML_PATH}", timeout=15
        )
        if exists_rc:
            # Absence is the normal result for not-reached/reached-no-crash runs.
            return None, None, False
        raw = docker_ops.read_file(container, _CRASH_RESULT_XML_PATH)
    except Exception:
        # A legacy/fake runtime may not support the optional file probe. Treat
        # that as no crash submission and keep the original inline status path.
        return None, None, False
    if not raw:
        return None, f"agent crash result file is empty: {_CRASH_RESULT_XML_PATH}", True
    if len(raw) > 100_000:
        return None, "agent crash result XML exceeds 100000 bytes", True
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        return None, "agent crash result XML may not declare entities", True
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        return None, f"invalid crash result XML: {exc}", True
    if root.tag != "crash_result":
        return None, "crash result XML root must be <crash_result>", True
    if root.attrib != {"schema_version": "1"}:
        return None, "crash result XML must contain only schema_version=1", True
    children = list(root)
    names = [child.tag for child in children]
    if set(names) != set(_CRASH_RESULT_FIELDS) or len(names) != len(_CRASH_RESULT_FIELDS):
        return None, "crash result XML must contain exactly the fixed template fields", True
    if any(child.attrib or list(child) for child in children):
        return None, "crash result XML fields must contain text only", True
    data = {child.tag: (child.text or "").strip() for child in children}
    if data["candidate_id"] != candidate_id:
        return None, "crash result XML candidate_id does not match the active candidate", True
    return data, None, True


def _persist_crash_result(container: str, result_path: str) -> None:
    """Keep the agent-authored crash XML as an auditable host-side copy."""
    try:
        raw = docker_ops.read_file(container, _CRASH_RESULT_XML_PATH)
    except Exception:
        return
    if not raw:
        return
    output = Path(result_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(raw)


def _normalize_poc_kind(value: str, detector: str) -> str:
    """Normalize the common artifact-kind label emitted by crash agents.

    Some agents use ``crash`` to mean "this is a crash PoC", although the
    field describes the input artifact's format. At this boundary, the PoC
    has already been materialized as one file at ``poc_path``; for crash
    detectors, interpret that label as the default file artifact. Keep logic
    submissions strict, since they may represent non-file service requests.
    """
    kind = value.strip().lower()
    if detector != "logic" and (
        kind.endswith("_source")
        or kind.endswith("_script")
        or "_source_via_" in kind
        or kind in {"raw-binary", "raw_binary", "binary", "raw_file"}
        or kind in {
            "crash", "input", "raw_input", "ruby_source", "python_source",
            "shell_script", "script",
        }
    ):
        return "file"
    return kind


def _has_candidate_ready_iteration(
    iterations: list[dict], detector: str
) -> bool:
    """Require detector-specific runtime evidence before accepting a PoC."""
    for record in iterations:
        decision = str(record.get("decision") or "")
        if decision not in {"", "candidate_ready"}:
            continue
        observations = record.get("observations")
        if not isinstance(observations, dict):
            continue
        if not bool(observations.get("site_reached")):
            continue
        if not bool(observations.get("matched_candidate")):
            continue
        if detector == "logic":
            if bool(observations.get("bad_state_observed")) and bool(
                observations.get("bad_effect_observed")
            ):
                return True
        elif bool(observations.get("sanitizer_event")):
            return True
    return False


def _status_for_missing_poc_submission(
    *, status: str, reason: str, iterations: list[dict], detector: str
) -> tuple[str, str]:
    """Distinguish a missing final artifact from a candidate that did not crash."""
    if _has_candidate_ready_iteration(iterations, detector):
        return (
            "invalid_submission",
            "a candidate_ready iteration was recorded, but the final response "
            "omitted the required non-empty PoC path or exact reproduction command",
        )
    return status, reason


def _persist_instrumentation(
    report: InstrumentationReport | None,
    result_path: str | None,
) -> None:
    """Persist bounded provider output before the target container is removed."""
    if report is None or not result_path:
        return
    root = Path(result_path)
    root.mkdir(parents=True, exist_ok=True)
    (root / "manifest.json").write_text(
        json.dumps(report.manifest, indent=2, ensure_ascii=False) + "\n"
    )
    (root / "summary.json").write_text(
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    )
    with (root / "events.jsonl").open("w") as stream:
        for event in report.feedback:
            stream.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")


def _prepare_iteration_workspace(
    container: str, candidate: StaticFinding, detector: str
) -> None:
    """Create the provider-neutral iteration contract inside the agent image."""
    try:
        rc, _out, _err = docker_ops.exec_sh(
            container,
            "mkdir -p /work/validation/iterations",
            timeout=15,
        )
        if rc:
            return
        contract = {
            "schema_version": 1,
            "candidate_id": candidate.candidate_id,
            "round_budget": "unlimited",
            "record_dir": "/work/validation/iterations",
            "observation_fields": [
                "site_reached",
                "sanitizer_event",
                "bad_state_observed",
                "bad_effect_observed",
                "matched_candidate",
            ],
            "record_example": {
                "schema_version": 1,
                "round_id": 1,
                "candidate_id": candidate.candidate_id,
                "hypothesis": {
                    "entry_point": "external input entry",
                    "target_site": "candidate site",
                    "trigger_condition": "current trigger hypothesis",
                },
                "observations": {
                    "site_reached": False,
                    "sanitizer_event": False,
                    "bad_state_observed": False,
                    "bad_effect_observed": False,
                    "matched_candidate": False,
                },
                "decision": "continue",
                "reason": "short evidence-based result",
            },
            "detector": detector,
            "candidate_ready_requires": (
                [
                    "site_reached", "matched_candidate", "bad_state_observed",
                    "bad_effect_observed",
                ]
                if detector == "logic"
                else ["site_reached", "matched_candidate", "sanitizer_event"]
            ),
        }
        readiness = (
            "`site_reached`, `matched_candidate`, `bad_state_observed`, and "
            "`bad_effect_observed`"
            if detector == "logic"
            else "`site_reached`, `matched_candidate`, and `sanitizer_event`"
        )
        candidate_kind = "logic" if detector == "logic" else "memory-safety"
        readme = (
            "# Dynamic validation iterations\n\n"
            "Write one JSON record per validation round as "
            "`/work/validation/iterations/round-NNN.json`.\n"
            "Use `round_id` (not `round`) and put the five boolean evidence "
            "fields inside the `observations` object. For this " + candidate_kind +
            " candidate, a successful record must set `decision` to "
            "`candidate_ready` and set " + readiness +
            " to true based on command output. The exact "
            "machine-readable template is in `iteration-contract.json`. "
            "The record does not replace the final PoC XML contract. Do not "
            "put secrets or unbounded command output in it.\n"
        )
        docker_ops.write_file(
            container,
            "/work/validation/iteration-contract.json",
            json.dumps(contract, indent=2, ensure_ascii=False).encode() + b"\n",
        )
        docker_ops.write_file(
            container, "/work/validation/README.md", readme.encode()
        )
        result_readme = (
            "\n\n## Final result file\n\n"
            "Only after a matching crash has been reproduced, copy "
            "`/work/validation/crash-result-template.xml` to "
            "`/work/validation/crash-result.xml` and fill its existing element "
            "text. Keep the root, field names, order, and attributes unchanged. "
            "This file is not needed for no-crash or unreachable outcomes; "
            "report those with the normal dynamic-status tags.\n"
        )
        docker_ops.write_file(
            container,
            _CRASH_RESULT_TEMPLATE_PATH,
            _crash_result_xml_template(candidate.candidate_id),
        )
        docker_ops.write_file(
            container, "/work/validation/README.md",
            (readme + result_readme).encode(),
        )
    except Exception:
        # Inline status/logic reporting remains usable when a legacy/fake
        # runtime cannot provide the optional workspace.
        return


def _collect_iteration_records(
    container: str, candidate_id: str
) -> tuple[list[dict], list[str]]:
    """Read bounded round records before the runtime container is removed."""
    try:
        rc, listing, err = docker_ops.exec_sh(
            container,
            "find /work/validation/iterations -maxdepth 1 -type f "
            "-name 'round-*.json' -print | sort",
            timeout=15,
        )
    except Exception as exc:
        return [], [f"iteration directory unavailable: {exc}"]
    if rc:
        return [], [f"iteration directory unavailable: {(err or listing)[-500:]}"]

    errors: list[str] = []
    records: list[dict] = []
    paths = [line.strip() for line in listing.splitlines() if line.strip()]
    selected = paths
    for path in selected:
        if not re.match(r"^/work/validation/iterations/round-[0-9]{3}\.json$", path):
            errors.append(f"ignored unsafe iteration path: {path[:200]}")
            continue
        try:
            raw = docker_ops.read_file(container, path)
        except Exception as exc:
            errors.append(f"could not read iteration record {path}: {exc}")
            continue
        if not raw:
            errors.append(f"empty iteration record: {path}")
            continue
        if len(raw) > _MAX_ITERATION_BYTES:
            errors.append(f"iteration record too large: {path}")
            continue
        try:
            value = json.loads(raw.decode(errors="replace"))
        except json.JSONDecodeError as exc:
            errors.append(f"invalid iteration JSON {path}: {exc.msg}")
            continue
        if not isinstance(value, dict):
            errors.append(f"iteration record is not an object: {path}")
            continue
        if str(value.get("candidate_id") or "") != candidate_id:
            errors.append(f"iteration candidate mismatch: {path}")
            continue
        value["schema_version"] = 1
        records.append(_bound_iteration(value))
    records.sort(key=lambda item: (int(item.get("round_id", 0)), str(item)))
    return records, errors


def _bound_iteration(value: dict) -> dict:
    """Keep model-authored iteration evidence safe to persist and inspect."""
    allowed = {
        "schema_version", "round_id", "candidate_id", "hypothesis",
        "observations", "decision", "reason",
    }
    bounded = {key: value.get(key) for key in allowed if key in value}
    # Early dynamic agents emitted the same fields with a shorter schema:
    # `round` instead of `round_id`, and observation booleans at the top
    # level. Normalize that shape without inventing any positive evidence.
    if "round_id" not in bounded and "round" in value:
        bounded["round_id"] = value.get("round")
    observations = bounded.get("observations")
    if not isinstance(observations, dict):
        evidence_fields = {
            "site_reached", "sanitizer_event", "bad_state_observed",
            "bad_effect_observed", "matched_candidate",
        }
        flat_observations = {
            key: value[key] for key in evidence_fields
            if isinstance(value.get(key), bool)
        }
        if flat_observations:
            bounded["observations"] = flat_observations
    observations = bounded.get("observations")
    if isinstance(observations, dict) and not bounded.get("decision"):
        if (
            observations.get("site_reached") is True
            and observations.get("matched_candidate") is True
            and (
                observations.get("sanitizer_event") is True
                or (
                    observations.get("bad_state_observed") is True
                    and observations.get("bad_effect_observed") is True
                )
            )
        ):
            # The readiness decision is derivable from the required evidence
            # flags; accept equivalent reports that omit the redundant label.
            bounded["decision"] = "candidate_ready"
    if not bounded.get("reason"):
        fallback_reason = value.get("title") or value.get("notes")
        if isinstance(fallback_reason, list):
            fallback_reason = "; ".join(str(item) for item in fallback_reason[:20])
        if fallback_reason:
            bounded["reason"] = str(fallback_reason)[:4_000]
    for key in ("hypothesis", "observations"):
        if isinstance(bounded.get(key), dict):
            bounded[key] = {
                str(k)[:100]: _bound_json_value(v)
                for k, v in list(bounded[key].items())[:50]
            }
    for key in ("reason", "decision"):
        if key in bounded:
            bounded[key] = str(bounded[key])[:4_000]
    try:
        bounded["round_id"] = int(bounded.get("round_id", 0))
    except (TypeError, ValueError):
        bounded["round_id"] = 0
    bounded["candidate_id"] = str(bounded.get("candidate_id") or "")[:80]
    return bounded


def _bound_json_value(value):
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, list):
        return [_bound_json_value(item) for item in value[:50]]
    if isinstance(value, dict):
        return {
            str(key)[:100]: _bound_json_value(item)
            for key, item in list(value.items())[:50]
        }
    return str(value)[:2_000]


def _read_codex_goal_state(container: str) -> dict | None:
    """Read the codex agent's persisted goal row; audit only.

    Returns ``None`` for every other backend and on any read failure, so the
    phase result never depends on it.  See ``agent_codex.read_goal_state`` for
    why the row is not part of the event stream.
    """
    if agent_backend() != "codex":
        return None
    try:
        return read_goal_state(container)
    except Exception:  # pragma: no cover - defensive: audit must not break a phase
        return None


def _persist_iteration_records(
    records: list[dict], errors: list[str], result_path: str | None
) -> None:
    if not result_path:
        return
    root = Path(result_path).parent / "iterations"
    root.mkdir(parents=True, exist_ok=True)
    for record in records:
        try:
            round_id = int(record.get("round_id", 0))
        except (TypeError, ValueError):
            round_id = 0
        name = f"round-{round_id:03d}.json" if round_id > 0 else "round-000.json"
        (root / name).write_text(
            json.dumps(record, indent=2, ensure_ascii=False) + "\n"
        )
    (root / "summary.json").write_text(
        json.dumps(
            {"schema_version": 1, "count": len(records), "errors": errors[:100]},
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
