# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Recon: auto-discover focus areas by exploring the target's source tree.

A lightweight agent (short turn budget, no binary execution needed) reads
source, identifies distinct input-processing subsystems, and emits a list of
focus areas in the same format as config.yaml's focus_areas: field.

Assumes the image is already built — caller owns docker_ops.build().
"""
from __future__ import annotations

from . import sandbox
from .agent import (
    DEFAULT_IDLE_TIMEOUT_S,
    DEFAULT_PHASE_TIMEOUT_S,
    AgentResult,
    parse_xml_tag,
    run_agent,
)
from .agent_codex import codex_survey_commitment
from .config import TargetConfig
from .prompts.recon_prompt import build_recon_prompt


# Step cap for the recon agent.  Deliberately far above any real
# survey: the phase clock (DEFAULT_PHASE_TIMEOUT_S) is the bound, and a
# step cap that fires first silently truncates the partition.
RECON_MAX_TURNS = 10000


async def run_recon(
    target: TargetConfig,
    model: str,
    agent_env: dict[str, str] | None = None,
    max_turns: int = RECON_MAX_TURNS,
    phase_timeout_s: float | None = DEFAULT_PHASE_TIMEOUT_S,
    transcript_path: str | None = None,
    progress_prefix: str | None = "[recon]",
    system_prompt: str | None = None,
) -> tuple[list[str], AgentResult]:
    """Explore the target's source and propose a focus-area partition.

    Returns (focus_areas, agent_result). focus_areas is empty if the agent
    failed to emit a parseable <focus_areas> tag.
    """
    container_name = f"recon_{target.name}"
    with sandbox.agent_container(target.runtime_image_tag, container_name, agent_env,
                                 network=target.agent_network,
                                 devices=target.devices,
                                 prebuilt=target.agent_prebuilt,
                                 run_params=target.docker_run_params("recon"),
                                 image_pull=target.runtime_image_pull) as container:
        prompt = build_recon_prompt(
            github_url=target.github_url,
            commit=target.commit,
            source_root=target.source_root,
            binary_path=target.binary_path,
            budget_commitment=codex_survey_commitment(),
            phase_timeout_s=phase_timeout_s,
        )
        result = await run_agent(
            prompt=prompt,
            max_turns=max_turns,
            model=model,
            container=container,
            transcript_path=transcript_path,
            progress_prefix=progress_prefix,
            system_prompt=system_prompt,
            tools=["Read", "Write", "Bash"],
            phase_timeout_s=phase_timeout_s,
            idle_timeout_s=DEFAULT_IDLE_TIMEOUT_S,
        )

        text = result.find_tagged_message("focus_areas")
        raw = parse_xml_tag(text, "focus_areas")
        if not raw:
            return [], result

        areas = [line.strip() for line in raw.splitlines() if line.strip()]
        return areas, result
