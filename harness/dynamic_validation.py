# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Dynamic validation phase of the split find workflow."""
from __future__ import annotations

import asyncio
import time
import json
import re
import shlex
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterator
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
    INPUT_ROOT,
    PENDING_ROOT,
    PROCESSED_ROOT,
    REQUEST_ROOT,
    RESPONSE_ROOT,
    ExecutionRequest,
    ExecutionRequestError,
    parse_request,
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
from .prompts.dynamic_validation_prompt import build_dynamic_validation_prompt
from .runtimes import open_runtime_session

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
    execution_protocol_result_path: str | None = None,
    crash_result_path: str | None = None,
    phase_timeout_s: float | None = None,
) -> tuple[DynamicValidationResult, AgentResult, dict[str, float]]:
    """Try to produce a crash or semantic-logic PoC for one static candidate."""
    timings: dict[str, float] = {}
    mounts = [(str(found_bugs_path), "/tmp/found_bugs.jsonl")] if found_bugs_path else None
    provider = select_provider(instrumentation, target.instrumentation)
    instrumentation_prepared: InstrumentationReport | None = None
    instrumentation_result: InstrumentationReport | None = None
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
    ) as session:
        container = session.container
        _prepare_iteration_workspace(container, candidate, target.detector)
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
            result_path=execution_protocol_result_path,
            phase_timeout_s=hunt_budget_s,
            build_state=probe_build_state,
        )
        timings.update(protocol_timings)
        timings["dynamic_agent_tool_calls"] = float(result.tool_call_count)
        timings["dynamic_agent_messages"] = float(result.assistant_message_count)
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
    worker = asyncio.create_task(_execution_protocol_worker(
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
) -> dict[str, Any]:
    argv = target_argv(binary, request.program_args, input_path)
    env = dict(request.env)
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


def _execute_protocol_request(
    *, container: str, target: TargetConfig, raw: bytes, filename: str,
    build_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Dispatch one agent-authored request over the build/probe channel."""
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
    return {
        "schema_version": 1,
        "status": "invalid_request",
        "errors": [
            f"unsupported request kind {kind!r}; use 'build' or 'probe' "
            "(copy the matching template)"
        ],
    }


async def _execution_protocol_worker(
    *, container: str, target: TargetConfig, stop: asyncio.Event,
    result_path: str | None,
    build_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    seen: set[str] = set()
    records: list[dict[str, Any]] = []
    if build_state is None:
        build_state = {"seeded": _probe_build_settings(target) is not None}
    stats = {"processed": 0, "invalid": 0, "errors": 0}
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
                        _execute_protocol_request,
                        container=container, target=target, raw=raw,
                        filename=name, build_state=build_state,
                    )
                    if response.get("status") == "invalid_request":
                        stats["invalid"] += 1
                    elif response.get("status") != "completed":
                        stats["errors"] += 1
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
        "schema_version": 1, "provider": "probe-build", "status": "completed",
        "requests": stats["processed"], "invalid_requests": stats["invalid"],
        "errors": stats["errors"],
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
    build_state: dict[str, Any] | None = None,
) -> tuple[AgentResult, dict[str, float], dict[str, Any]]:
    started = time.time()
    stop = asyncio.Event()
    worker = asyncio.create_task(_execution_protocol_worker(
        container=container, target=target, stop=stop, result_path=result_path,
        build_state=build_state,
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
                "schema_version": 1, "provider": "probe-build",
                "status": "incomplete",
                "errors": ["execution protocol worker did not stop cleanly"],
            }
    return result, {
        "dynamic_validation": time.time() - started,
        "execution_protocol_requests": _telemetry_count(summary.get("requests", 0)),
        "execution_protocol_invalid": _telemetry_count(summary.get("invalid_requests", 0)),
        "execution_protocol_errors": _telemetry_count(summary.get("errors", 0)),
    }, summary


@contextmanager
def _open_dynamic_session(
    target: TargetConfig,
    *,
    container_name: str,
    auth: dict[str, str] | None,
    mounts: list[tuple[str, str]] | None,
) -> Iterator[object]:
    """Open the target-agent runtime session."""
    with open_runtime_session(
        target,
        container_name=container_name,
        auth=auth,
        mounts=mounts,
    ) as session:
        yield session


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
