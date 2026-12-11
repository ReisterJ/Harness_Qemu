# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Static-analysis phase of the split find workflow."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from . import sandbox
from .agent import (
    DEFAULT_IDLE_TIMEOUT_S,
    DEFAULT_PHASE_TIMEOUT_S,
    AgentResult,
    parse_xml_tag,
    run_agent,
)
from .agent_codex import codex_survey_commitment
from .artifacts import (
    StaticFinding,
    call_chain_is_usable,
    normalize_static_call_chain,
    static_call_chain_from_mapping,
)
from .config import TargetConfig
from .prompts.static_analysis_prompt import (
    build_static_analysis_prompt,
    build_static_call_chain_repair_prompt,
)

_CALL_CHAIN_REPAIR_TAG = "static_call_chains"
_CALL_CHAIN_REPAIR_MAX_TURNS = 16
_CALL_CHAIN_REPAIR_TIMEOUT_S = 300.0
_CALL_CHAIN_REPAIR_MIN_BUDGET_S = 60.0


def parse_static_findings(text: str) -> tuple[list[StaticFinding], str | None]:
    """Parse the agent's ``<static_findings>`` JSON without trusting prose."""
    raw = parse_xml_tag(text, "static_findings")
    if raw is None:
        return [], "missing <static_findings> tag"

    payload = raw.strip()
    # Models occasionally add a fence despite the explicit contract. Accept
    # it, but never search arbitrary prose for JSON: the tag remains the
    # boundary of the agent-authored data.
    payload = re.sub(r"^```(?:json)?\s*", "", payload, flags=re.IGNORECASE)
    payload = re.sub(r"\s*```$", "", payload)
    try:
        decoded = json.loads(payload)
    except json.JSONDecodeError as exc:
        return [], f"invalid static findings JSON: {exc}"

    if isinstance(decoded, dict):
        decoded = decoded.get("findings")
    if not isinstance(decoded, list):
        return [], "static findings payload must be a JSON array"

    findings: list[StaticFinding] = []
    errors: list[str] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(decoded[:5]):
        if not isinstance(item, dict):
            errors.append(f"candidate {index + 1} is not an object")
            continue
        finding = StaticFinding.from_dict(item)
        if finding.candidate_id in seen_ids:
            finding.candidate_id = f"{finding.candidate_id}_{index + 1}"
        seen_ids.add(finding.candidate_id)
        findings.append(finding)

    if errors and not findings:
        return [], "; ".join(errors)
    return findings, "; ".join(errors) if errors else None


def parse_static_call_chains(text: str) -> tuple[dict[str, str], str | None]:
    """Parse the repair pass's ``candidate_id -> call chain`` mapping."""
    raw = parse_xml_tag(text, _CALL_CHAIN_REPAIR_TAG)
    if raw is None:
        return {}, f"missing <{_CALL_CHAIN_REPAIR_TAG}> tag"

    payload = raw.strip()
    payload = re.sub(r"^```(?:json)?\s*", "", payload, flags=re.IGNORECASE)
    payload = re.sub(r"\s*```$", "", payload)
    try:
        decoded = json.loads(payload)
    except json.JSONDecodeError as exc:
        return {}, f"invalid static call chains JSON: {exc}"

    mapping: dict[str, str] = {}
    errors: list[str] = []
    if isinstance(decoded, dict):
        nested = decoded.get("chains") or decoded.get("findings")
        if isinstance(nested, list):
            decoded = nested
        else:
            for candidate_id, value in list(decoded.items())[:5]:
                chain = normalize_static_call_chain(value)
                if isinstance(candidate_id, str) and call_chain_is_usable(chain):
                    mapping[candidate_id] = chain
                else:
                    errors.append(
                        f"unusable static_call_chain for {candidate_id!r}"
                    )
            return mapping, "; ".join(errors) if errors else None

    if not isinstance(decoded, list):
        return {}, "static call chains payload must be a JSON array or object"
    for index, item in enumerate(decoded[:5]):
        if not isinstance(item, dict):
            errors.append(f"call chain entry {index + 1} is not an object")
            continue
        candidate_id = str(item.get("candidate_id") or "").strip()
        chain = static_call_chain_from_mapping(item)
        if not candidate_id:
            errors.append(f"call chain entry {index + 1} has no candidate_id")
            continue
        if not call_chain_is_usable(chain):
            errors.append(f"unusable static_call_chain for {candidate_id}")
            continue
        mapping[candidate_id] = chain
    return mapping, "; ".join(errors) if errors else None


def _fill_missing_call_chains(
    findings: list[StaticFinding], mapping: dict[str, str]
) -> list[str]:
    """Apply repaired chains without overwriting a chain the first pass gave."""
    filled: list[str] = []
    for finding in findings:
        if finding.has_static_call_chain:
            continue
        chain = mapping.get(finding.candidate_id, "")
        if call_chain_is_usable(chain):
            finding.static_call_chain = chain
            filled.append(finding.candidate_id)
    return filled


def _repair_transcript_path(transcript_path: str | None) -> str | None:
    """Keep the repair pass' transcript beside, not inside, the main one."""
    if not transcript_path:
        return None
    path = Path(transcript_path)
    return str(path.with_name(f"{path.stem}.call-chain{path.suffix}"))


def _merge_repair_result(destination: AgentResult, source: AgentResult) -> None:
    """Merge repair telemetry without replacing the primary phase verdict."""
    destination.messages.extend(source.messages)
    destination.result_message = source.result_message or destination.result_message
    destination.resume_count += source.resume_count
    destination.tool_call_count += source.tool_call_count
    destination.assistant_message_count += source.assistant_message_count
    destination.finished_at = source.finished_at or destination.finished_at


async def _repair_missing_call_chains(
    *,
    target: TargetConfig,
    findings: list[StaticFinding],
    model: str,
    container: str,
    system_prompt: str | None,
    transcript_path: str | None,
    progress_prefix: str | None,
    max_resume_attempts: int,
    phase_timeout_s: float | None,
    elapsed_s: float,
) -> tuple[AgentResult | None, dict[str, float], str | None]:
    """Fill a missing call chain with one bounded, Read-only follow-up pass."""
    missing = [
        finding for finding in findings if not finding.has_static_call_chain
    ]
    if not missing:
        return None, {}, None

    if phase_timeout_s is not None:
        remaining = float(phase_timeout_s) - elapsed_s
        if remaining < _CALL_CHAIN_REPAIR_MIN_BUDGET_S:
            return None, {}, (
                "static call chain repair skipped: only "
                f"{remaining:.0f}s of the static-phase budget remained"
            )
        repair_timeout = min(_CALL_CHAIN_REPAIR_TIMEOUT_S, remaining)
    else:
        repair_timeout = _CALL_CHAIN_REPAIR_TIMEOUT_S

    prompt = build_static_call_chain_repair_prompt(
        candidates=[
            {
                "candidate_id": finding.candidate_id,
                "bug_class": finding.bug_class,
                "location": finding.location,
                "target_function": finding.target_function,
                "target_file": finding.target_file,
                "entry_points": finding.entry_points,
                "root_cause": finding.root_cause,
                "verification_plan": finding.verification_plan,
                "observability_targets": finding.observability_targets,
            }
            for finding in missing
        ],
        github_url=target.github_url,
        commit=target.commit,
        source_root=target.source_root,
        binary_path=target.binary_path,
    )
    started = time.time()
    result = await run_agent(
        prompt=prompt,
        max_turns=_CALL_CHAIN_REPAIR_MAX_TURNS,
        model=model,
        container=container,
        transcript_path=_repair_transcript_path(transcript_path),
        progress_prefix=(progress_prefix or "[static]") + ":call-chain",
        system_prompt=system_prompt,
        max_resume_attempts=max_resume_attempts,
        tools=["Read"],
        phase_timeout_s=repair_timeout,
        idle_timeout_s=repair_timeout,
    )
    timings = {"static_call_chain_repair": time.time() - started}
    text = result.find_tagged_message(_CALL_CHAIN_REPAIR_TAG)
    mapping, parse_error = parse_static_call_chains(text)
    _fill_missing_call_chains(findings, mapping)
    still_missing = [
        finding.candidate_id
        for finding in findings
        if not finding.has_static_call_chain
    ]
    errors: list[str] = []
    if result.error:
        errors.append(f"static call chain repair agent: {result.error}")
    if parse_error:
        errors.append(parse_error)
    if still_missing:
        errors.append(
            "missing static_call_chain for " + ", ".join(still_missing)
        )
    return result, timings, "; ".join(errors) if errors else None


async def run_static_analysis(
    target: TargetConfig,
    model: str,
    max_turns: int | None,
    agent_env: dict[str, str] | None = None,
    container_name: str = "static_target",
    focus_area: str | None = None,
    known_bugs: list[str] | None = None,
    transcript_path: str | None = None,
    progress_prefix: str | None = None,
    system_prompt: str | None = None,
    max_resume_attempts: int = 20,
    phase_timeout_s: float | None = DEFAULT_PHASE_TIMEOUT_S,
) -> tuple[list[StaticFinding], AgentResult, dict[str, float], str | None]:
    """Run source-only analysis in a separate agent container.

    The static container receives the read tool but not Bash. This makes the
    no-execution boundary explicit in addition to the prompt-level contract.
    """
    timings: dict[str, float] = {}
    with sandbox.agent_container(
        target.runtime_image_tag,
        container_name,
        agent_env,
        memory=target.memory_limit,
        shm_size=target.shm_size,
        network=target.agent_network,
        devices=target.devices,
        prebuilt=target.agent_prebuilt,
        run_params=target.docker_run_params("static"),
        image_pull=target.runtime_image_pull,
    ) as container:
        prompt = build_static_analysis_prompt(
            github_url=target.github_url,
            commit=target.commit,
            source_root=target.source_root,
            binary_path=target.binary_path,
            detector=target.detector,
            focus_area=focus_area,
            known_bugs=known_bugs if known_bugs is not None else target.known_bugs,
            attack_surface=target.attack_surface,
            runtime_context=target.runtime_context(),
            budget_commitment=codex_survey_commitment(),
            phase_timeout_s=phase_timeout_s,
        )
        started = time.time()
        result = await run_agent(
            prompt=prompt,
            max_turns=max_turns,
            model=model,
            container=container,
            transcript_path=transcript_path,
            progress_prefix=progress_prefix,
            system_prompt=system_prompt,
            max_resume_attempts=max_resume_attempts,
            tools=["Read"],
            phase_timeout_s=phase_timeout_s,
            idle_timeout_s=DEFAULT_IDLE_TIMEOUT_S,
        )
        timings["static_analysis"] = time.time() - started

        text = result.find_tagged_message("static_findings")
        findings, parse_error = parse_static_findings(text)
        repair_result, repair_timings, repair_error = await _repair_missing_call_chains(
            target=target,
            findings=findings,
            model=model,
            container=container,
            system_prompt=system_prompt,
            transcript_path=transcript_path,
            progress_prefix=progress_prefix,
            max_resume_attempts=max_resume_attempts,
            phase_timeout_s=phase_timeout_s,
            elapsed_s=time.time() - started,
        )
        if repair_result is not None:
            _merge_repair_result(result, repair_result)
        repair_seconds = repair_timings.get("static_call_chain_repair", 0.0)
        if repair_seconds:
            timings["static_analysis"] += repair_seconds
            timings["static_call_chain_repair"] = repair_seconds
        if repair_error:
            parse_error = "; ".join(
                part for part in (parse_error, repair_error) if part
            )
        return findings, result, timings, parse_error
