# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""opencode headless CLI wrapper.

Invokes `opencode run --format json` via `docker exec` into the agent's
container and streams the raw JSON events. opencode is the agentic backend:
it owns the Read/Write/Bash tool loop and provider dispatch (DeepSeek, OpenAI,
Anthropic, ...). The pipeline owns the contract: per-phase agent configs
(system prompt + steps + permissions) injected as `.opencode/agents/*.md`,
session resume on transient failure, structured-tag parsing, and streaming
transcripts.

Key responsibilities:
  1. run_agent(): writes the per-phase agent config into the container, then
     runs `opencode run --format json --agent <name> --model <m> --auto`
  2. AgentResult.find_tagged_message(): agents often emit structured tags, then
     a short "Done!" message. Naive last-message parsing returns the prose.
     We scan backwards for the tags instead (text events grouped by message).
  3. Transcript streaming: per-event JSONL with fsync, so a mid-run kill
     leaves a readable transcript on disk.

Messages are stored as raw opencode JSON events (`step_start` / `text` /
`tool` / `step_finish` / `error`), which is also the transcript shape.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field

from . import docker_ops


# ──────────────────────────────────────────────────────────────────────────────
# ANSI color — shared by cli.py. No dependency; gated on isatty().
# ──────────────────────────────────────────────────────────────────────────────

_ANSI = {
    # signal level
    "dim": "2;90",   # low-signal progress (tool calls) — dim + bright-black = faintest grey
    "red": "91",     # crash landed
    "bold": "1",     # verified / important finding
    # phase (start-of-phase lines so interleaved agents are scannable)
    "recon": "96",   # cyan
    "find": "94",    # blue
    "grade": "93",   # yellow
    "judge": "95",   # magenta
    "report": "92",  # green
    "patch": "92",   # green (never interleaves with report)
}


def color(text: str, name: str, stream=sys.stdout) -> str:
    """Wrap ``text`` in ANSI color ``name`` if ``stream`` is a TTY.

    dim  — low-signal progress lines (tool calls)
    red  — a crash landed
    bold — verified / important findings

    No-op when piped or redirected so grep/tee/log files stay clean.
    """
    if not getattr(stream, "isatty", lambda: False)():
        return text
    return f"\033[{_ANSI[name]}m{text}\033[0m"


# ──────────────────────────────────────────────────────────────────────────────
# Message → text extraction (stream-json dicts)
# ──────────────────────────────────────────────────────────────────────────────

def _text_by_message(events: list[dict]) -> tuple[dict[str, list[str]], list[str]]:
    """Group assistant text events by messageID, preserving order.

    opencode streams a message as many `text` events (one per part); a single
    assistant turn can span one messageID with several text parts. Returns
    (messageID -> [text parts], ordered list of messageIDs)."""
    by_msg: dict[str, list[str]] = {}
    order: list[str] = []
    for ev in events:
        part = ev.get("part") or {}
        if part.get("type") == "text" and part.get("text"):
            mid = part.get("messageID") or ev.get("sessionID") or "<no-msg>"
            if mid not in by_msg:
                by_msg[mid] = []
                order.append(mid)
            by_msg[mid].append(part["text"])
    return by_msg, order


def _truncate_event(ev: dict) -> dict:
    """Clip large text/tool/output fields for transcript persistence.

    Mutates a copy. Keeps the raw event shape (the transcript format), only
    caps the big strings — ASAN/KASAN traces and command outputs can be huge."""
    if not isinstance(ev, dict):
        return ev
    e = dict(ev)
    part = e.get("part")
    if isinstance(part, dict):
        p = dict(part)
        for k in ("text", "output"):
            if isinstance(p.get(k), str) and len(p[k]) > 5000:
                p[k] = p[k][:5000]
        e["part"] = p
    err = e.get("error")
    if isinstance(err, dict):
        er = dict(err)
        data = er.get("data")
        if isinstance(data, dict) and isinstance(data.get("message"), str):
            er["data"] = {**data, "message": data["message"][:2000]}
        e["error"] = er
    return e


def _progress_event(ev: dict, prefix: str) -> None:
    """Print a one-line summary of an opencode event to stderr.
    Tool events show name + key arg; text events show a truncated preview."""
    part = ev.get("part") or {}
    etype = ev.get("type")
    ptype = part.get("type")
    if etype == "tool" or ptype == "tool":
        inp = part.get("input") or {}
        arg = inp.get("command") or inp.get("file_path") or inp.get("pattern") or ""
        arg = str(arg).replace("\n", " ")[:120]
        line = color(f"{prefix}   → {part.get('tool')}: {arg}", "dim", sys.stderr)
        print(line, file=sys.stderr, flush=True)
    elif etype == "text" or ptype == "text":
        t = (part.get("text") or "").strip().replace("\n", " ")
        if t:
            line = color(f"{prefix}   · {t[:140]}", "dim", sys.stderr)
            print(line, file=sys.stderr, flush=True)


def _error_text(ev: dict) -> str:
    """Format an opencode `error` event into a readable string."""
    err = ev.get("error") or {}
    name = err.get("name") or "opencode-error"
    data = err.get("data") or {}
    msg = data.get("message") or data.get("ref") or ""
    return f"{name}: {msg}".strip() or "opencode error event"


# ──────────────────────────────────────────────────────────────────────────────
# XML tag parsing
# ──────────────────────────────────────────────────────────────────────────────

def parse_xml_tag(text: str, tag: str) -> str | None:
    """Extract content of <tag>...</tag>. DOTALL so multiline ASAN traces work.
    Not a real XML parser — tags are markers in prose, not well-formed XML.
    """
    m = re.search(rf"<{re.escape(tag)}>(.*?)</{re.escape(tag)}>", text, re.DOTALL)
    return m.group(1).strip() if m else None


# ──────────────────────────────────────────────────────────────────────────────
# AgentResult — the find_tagged_message bugfix lives here
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class AgentResult:
    """Collected output of one agent run."""
    messages: list[dict] = field(default_factory=list)  # raw stream-json dicts
    result_message: dict | None = None                  # terminal {"type":"result",...}
    session_id: str | None = None                       # for resume on transient failure
    error: str | None = None                            # if the agent loop died
    resume_count: int = 0                               # how many times we auto-resumed
    tool_call_count: int = 0                            # observational metric
    assistant_message_count: int = 0                   # observational metric
    started_at: float | None = None                    # wall-clock epoch
    finished_at: float | None = None
    first_poc_at: float | None = None                   # first emitted <poc_path>

    def find_tagged_message(self, tag: str) -> str:
        """Return the most-recent assistant message text containing <tag>.

        Agents emit structured tags, then often a short final "Done!" message.
        If you take the last message you get prose, not tags. Scan backwards
        for the newest message that actually carries the tag; fall back to the
        last assistant message.
        """
        needle = f"<{tag}>"
        by_msg, order = _text_by_message(self.messages)
        for mid in reversed(order):
            text = "\n".join(by_msg[mid])
            if needle in text:
                return text
        if order:
            return "\n".join(by_msg[order[-1]])
        return ""

    @property
    def last_assistant_message(self) -> str:
        by_msg, order = _text_by_message(self.messages)
        if not order:
            return ""
        return "\n".join(by_msg[order[-1]])

    def transcript(self) -> list[dict]:
        """JSON-serializable transcript for persistence (truncated events)."""
        return [_truncate_event(m) for m in self.messages]


def _is_unbounded_helper_process(line: str) -> bool:
    """Whether a process line looks like an ad-hoc local test service.

    This is deliberately conservative: QEMU and the target executable are
    not classified as helpers.  The prompt still provides the primary
    lifecycle guidance; this guard prevents a forgotten foreground Python/
    netcat server from consuming the whole 30-minute agent budget.
    """
    fields = line.split(None, 3)
    command = fields[3] if len(fields) == 4 else line
    executable = command.split(None, 1)[0].rsplit("/", 1)[-1]
    if executable in {"timeout", "gtimeout"}:
        return False
    if executable in {"bash", "sh"} and "timeout " in command.lower():
        return False
    lower = command.lower()
    # Match command-like executable names, not arbitrary substrings. In
    # particular, mruby's target binary `mruby_fuzzer` contains "ruby" but
    # is a bounded fuzzing target, not a forgotten Ruby helper service.
    return bool(
        re.search(
            r"(?<![a-z0-9_.-])(?:python(?:[0-9]+(?:\.[0-9]+)*)?|ruby|"
            r"node(?:js)?|ncat|nc|socat)(?![a-z0-9_.-])",
            lower,
        )
    )


def _agent_cli_names(process_names: tuple[str, ...]) -> tuple[str, ...]:
    """Basenames of the backend CLI executables.

    ``ps -eo comm`` and ``docker top`` report the executable name, never the
    path, so ``/usr/local/bin/codex`` has to be matched as ``codex`` both in
    the helper probe and in the kill sweep.
    """
    return tuple(name.rsplit("/", 1)[-1] for name in process_names if name)


def _unbounded_helper_processes(processes: list[str]) -> list[str]:
    """Find helper processes not already bounded by a `timeout` ancestor.

    `docker top` reports the timeout wrapper and its child as separate rows.
    Classifying only each command line incorrectly treats `timeout 900
    python3 ...` as an unbounded Python helper and kills legitimate long
    bounded commands at the shorter helper deadline.
    """
    rows: dict[str, tuple[str, str]] = {}
    for line in processes:
        fields = line.split(None, 3)
        if len(fields) == 4 and fields[0].isdigit() and fields[1].isdigit():
            rows[fields[0]] = (fields[1], fields[3])

    bounded_descendants: set[str] = set()
    for pid, (parent, _command) in rows.items():
        seen: set[str] = set()
        ancestor = parent
        while ancestor in rows and ancestor not in seen:
            seen.add(ancestor)
            _grandparent, command = rows[ancestor]
            executable = command.split(None, 1)[0].rsplit("/", 1)[-1]
            if executable in {"timeout", "gtimeout"}:
                bounded_descendants.add(pid)
                break
            ancestor = _grandparent

    return [
        line for line in processes
        if _is_unbounded_helper_process(line)
        and (not line.split(None, 1)[0].isdigit()
             or line.split(None, 1)[0] not in bounded_descendants)
    ]


async def _agent_watchdog(
    container: str,
    proc,
    activity: dict[str, float],
    state: dict[str, str | None],
    *,
    phase_timeout_s: float | None,
    idle_timeout_s: float | None,
    helper_timeout_s: float,
    interval_s: float,
    process_names: tuple[str, ...] = ("opencode",),
) -> None:
    """Kill an opencode attempt that can no longer make progress.

    ``opencode`` does not expose a model-request timeout.  The stream watcher
    therefore distinguishes a quiet model request (no child tool process) from
    a quiet Bash command by probing the container process table.  Unbounded
    ad-hoc helper servers get a shorter dedicated deadline, while a bounded
    command can use the full phase budget (when one is configured).

    ``process_names`` are the active backend's CLI executables (any path form;
    basenames are used).  They are excluded from the helper probe — the CLI's
    command line carries the phase prompt — and are the only processes the
    kill sweep terminates.
    """

    cli_names = _agent_cli_names(process_names) or ("opencode",)
    helper_since: float | None = None
    while proc.returncode is None:
        await asyncio.sleep(max(0.05, interval_s))
        now = time.monotonic()
        if phase_timeout_s is not None and now - activity["started"] > phase_timeout_s:
            state["error"] = (
                f"agent/model_blocked: phase exceeded {phase_timeout_s:.0f}s"
            )
        else:
            # ``docker top`` is a short, bounded host-side probe.  Keep it
            # synchronous here: this runtime does not reliably deliver
            # ``asyncio.to_thread`` completions back to the event loop, which
            # would make the watchdog itself hang while the agent is blocked.
            processes = docker_ops.process_snapshot(
                container, ignore_executables=cli_names
            )
            helpers = _unbounded_helper_processes(processes)
            if helpers:
                helper_since = helper_since or now
                if now - helper_since > helper_timeout_s:
                    state["error"] = (
                        "agent/helper_blocked: unbounded helper process exceeded "
                        f"{helper_timeout_s:.0f}s"
                    )
            elif processes:
                # A normal target command (for example a bounded curl or
                # QEMU invocation) is still active.  It may legitimately be
                # quiet for a while; the phase deadline remains the bound.
                helper_since = None
            else:
                helper_since = None
                if (
                    idle_timeout_s is not None
                    and now - activity["last_event"] > idle_timeout_s
                ):
                    state["error"] = (
                        "agent/model_blocked: no streamed agent event and no active "
                        f"tool process for {idle_timeout_s:.0f}s"
                    )
        if state["error"]:
            # Killing the host-side `docker exec` does not necessarily kill
            # the command it started inside the target container.  In
            # particular, the agent CLI can remain as PID 1's child while its
            # stdout pipe keeps the outer coroutine alive.  Terminate only
            # processes whose executable name is exactly the agent CLI,
            # preserving the target binary and any bounded probe the agent may
            # have launched.
            pattern = "|".join(
                re.escape(name) for name in cli_names if name
            ) or "opencode"
            awk = f'$2 ~ /^({pattern})$/'
            try:
                docker_ops.exec_sh(
                    container,
                    f"pids=$(ps -eo pid=,comm= | awk '{awk} {{print $1}}'); "
                    "[ -z \"$pids\" ] || kill -TERM $pids; "
                    "sleep 1; "
                    f"pids=$(ps -eo pid=,comm= | awk '{awk} {{print $1}}'); "
                    "[ -z \"$pids\" ] || kill -KILL $pids",
                    timeout=5,
                )
            except Exception:
                # The outer process is still killed below; cleanup failure is
                # recorded by the caller as the original watchdog reason.
                pass
            if proc.returncode is None:
                proc.kill()
            return


# ──────────────────────────────────────────────────────────────────────────────
# The core wrapper
# ──────────────────────────────────────────────────────────────────────────────

DEFAULT_TOOLS = ["Read", "Write", "Bash"]

# Container-name prefixes → per-phase opencode agent names (vuln-<phase>).
_AGENT_PREFIXES = ("find", "static", "grader", "recon", "report", "judge", "compare", "patch", "build")

# opencode permission keys we control; anything not listed stays denied.
_TOOL_PERMISSIONS = (
    "read", "edit", "glob", "grep", "list", "bash",
    "task", "webfetch", "websearch", "todowrite", "lsp", "skill",
    "question", "external_directory",
)


def _agent_name(container: str) -> str:
    """Derive the per-phase opencode agent name from the container name, e.g.
    find_target → vuln-find, grader_target → vuln-grader."""
    for p in _AGENT_PREFIXES:
        if container.startswith(p):
            return f"vuln-{p}"
    return "vuln-agent"


def _permission_for_tools(tools: list[str] | None) -> dict[str, str]:
    """Map the claude-era tool allowlist (Read/Write/Bash) to opencode
    permission keys. tools=None/[] → all denied (judge/compare agents).

    Agents that get any tool also get `external_directory: allow` — opencode
    treats any path outside its workspace root (/work) as "external", and the
    pipeline's agents legitimately touch /src, /kernel, /images, /tmp, /poc.
    (The container is the trust boundary; --dangerously-no-sandbox hosts this.)
    """
    perm = {k: "deny" for k in _TOOL_PERMISSIONS}
    if not tools:
        return perm
    allowed = set(tools)
    if "Read" in allowed:
        for k in ("read", "glob", "grep", "list"):
            perm[k] = "allow"
    if "Write" in allowed:
        perm["edit"] = "allow"
    if "Bash" in allowed:
        perm["bash"] = "allow"
    # Any tool access implies reading/writing outside the /work workspace.
    perm["external_directory"] = "allow"
    return perm


def _build_agent_file(
    agent_name: str,
    system_prompt: str | None,
    max_turns: int | None,
    tools: list[str] | None,
) -> str:
    """Render a `.opencode/agents/<name>.md` file: frontmatter (description,
    mode, steps, permission) + body = the system prompt. opencode reads this
    as the agent definition; `--agent <name>` selects it.

    ``max_turns`` maps to opencode's ``steps`` cap; ``None`` omits the field so
    the session has no step cap (the caller's wall-clock deadline is the only
    bound)."""
    perm_lines = "\n".join(f"  {k}: {v}" for k, v in _permission_for_tools(tools).items())
    body = (system_prompt or "").strip() or (
        "You are a security-research agent for the vuln-pipeline. "
        "Follow the user's instructions precisely and use the available tools."
    )
    steps_line = f"steps: {max_turns}\n" if max_turns else ""
    return (
        f"---\n"
        f"description: vuln-pipeline {agent_name} agent\n"
        f"mode: primary\n"
        f"{steps_line}"
        f"permission:\n{perm_lines}\n"
        f"---\n{body}\n"
    )


def _model_config(model: str) -> bytes | None:
    """Return a project-local opencode config for provider aliases missing
    from the pinned Models.dev catalog.

    DeepSeek renamed the flash model to ``deepseek-flash`` before the pinned
    opencode release learned that ID.  The provider API itself supports it,
    so declare only this explicit alias and let all other models use the
    normal built-in catalog.  The config is written under /tmp and selected
    only for the corresponding ``docker exec`` invocation.
    """
    if model != "deepseek/deepseek-flash":
        return None
    return json.dumps(
        {
            "$schema": "https://opencode.ai/config.json",
            "provider": {
                "deepseek": {
                    "models": {
                        "deepseek-flash": {
                            "name": "DeepSeek Flash",
                            "limit": {"context": 128000, "output": 32000},
                        }
                    }
                }
            },
        }
    ).encode()


def _opencode_model(model: str) -> str:
    """Accept the documented short DeepSeek model name as a convenience."""
    return "deepseek/deepseek-flash" if model == "deepseek-flash" else model


# ──────────────────────────────────────────────────────────────────────────────
# Backend dispatch
# ──────────────────────────────────────────────────────────────────────────────

AGENT_BACKENDS = ("opencode", "codex")


# Wall-clock budget for a phase that does not get an explicit one.  Generous on
# purpose: the phase deadline is the search budget, and a survey that stops
# after a few minutes leaves most of an assessment unexamined.  The idle
# deadline below still kills a phase that is genuinely stuck (no streamed event
# and no tool process), so a large budget cannot hang on a dead connection.
DEFAULT_PHASE_TIMEOUT_S = 14400.0
DEFAULT_IDLE_TIMEOUT_S = 1800.0


def agent_backend() -> str:
    """Selected agent CLI backend (``VULN_PIPELINE_AGENT_BACKEND``).

    ``opencode`` is the default and the only backend wired into the shipped
    target images; ``codex`` runs the ``codex exec`` CLI and is selected
    explicitly for experiments.
    """
    value = (os.environ.get("VULN_PIPELINE_AGENT_BACKEND") or "opencode").strip().lower()
    if value not in AGENT_BACKENDS:
        raise ValueError(
            f"unknown agent backend {value!r}; expected one of "
            f"{', '.join(AGENT_BACKENDS)}"
        )
    return value


async def run_agent(
    prompt: str,
    *,
    container: str,
    max_turns: int | None,
    model: str,
    max_resume_attempts: int = 20,
    transcript_path: str | None = None,
    heartbeat_every: int = 25,
    progress_prefix: str | None = None,
    tools: list[str] | None = None,
    system_prompt: str | None = None,
    phase_timeout_s: float | None = DEFAULT_PHASE_TIMEOUT_S,
    idle_timeout_s: float | None = DEFAULT_IDLE_TIMEOUT_S,
    helper_timeout_s: float = 120.0,
    watchdog_interval_s: float = 5.0,
    backend: str | None = None,
) -> AgentResult:
    """Run an agent session with the selected CLI backend.

    All backends share this signature and return an :class:`AgentResult`;
    see ``_run_agent_opencode`` for the opencode contract and
    ``harness.agent_codex`` for the codex one.
    """
    selected = backend or agent_backend()
    if selected == "codex":
        from .agent_codex import run_agent_codex

        return await run_agent_codex(
            prompt,
            container=container,
            max_turns=max_turns,
            model=model,
            max_resume_attempts=max_resume_attempts,
            transcript_path=transcript_path,
            heartbeat_every=heartbeat_every,
            progress_prefix=progress_prefix,
            tools=tools,
            system_prompt=system_prompt,
            phase_timeout_s=phase_timeout_s,
            idle_timeout_s=idle_timeout_s,
            helper_timeout_s=helper_timeout_s,
            watchdog_interval_s=watchdog_interval_s,
        )
    return await _run_agent_opencode(
        prompt,
        container=container,
        max_turns=max_turns,
        model=model,
        max_resume_attempts=max_resume_attempts,
        transcript_path=transcript_path,
        heartbeat_every=heartbeat_every,
        progress_prefix=progress_prefix,
        tools=tools,
        system_prompt=system_prompt,
        phase_timeout_s=phase_timeout_s,
        idle_timeout_s=idle_timeout_s,
        helper_timeout_s=helper_timeout_s,
        watchdog_interval_s=watchdog_interval_s,
    )


async def _run_agent_opencode(
    prompt: str,
    *,
    container: str,
    max_turns: int | None,
    model: str,
    max_resume_attempts: int = 20,
    transcript_path: str | None = None,
    heartbeat_every: int = 25,
    progress_prefix: str | None = None,
    tools: list[str] | None = None,
    system_prompt: str | None = None,
    # ``None`` disables the overall phase deadline; the helper deadline and the
    # tool-command bounds still apply.
    phase_timeout_s: float | None = DEFAULT_PHASE_TIMEOUT_S,
    # A quiet model request may legitimately take as long as the phase.  The
    # separate helper deadline still prevents an unbounded local server from
    # consuming that entire budget.  ``None`` disables the idle deadline.
    idle_timeout_s: float | None = DEFAULT_IDLE_TIMEOUT_S,
    helper_timeout_s: float = 120.0,
    watchdog_interval_s: float = 5.0,
) -> AgentResult:
    """Run an opencode agent session inside ``container``.

    Writes a per-phase agent config (system prompt + steps + permissions) into
    ``/work/.opencode/agents/``, then invokes
    ``opencode run --format json --model <m> --agent <name> --auto``. Provider
    API keys / runtime env are already on the container (set at docker_ops.run
    time via harness.auth.resolve_auth_env).

    ``max_turns`` maps to the agent's ``steps`` cap; ``None`` omits the cap so
    the session runs until the model stops or the watchdog deadline fires.  A
    configured cap is enforced by opencode, which forces a text response and
    exits cleanly (rc 0) — the pipeline then sees a finished run without a
    submitted artifact, which downstream treats as no-find.

    Resilience: transient API failures surface as opencode ``error`` events or
    a non-zero exit; we resume the session (``--session <id>``) up to
    max_resume_attempts times with exponential backoff. Partial transcripts
    are always preserved.
    """
    agent_name = _agent_name(container)
    docker_ops.exec_sh(container, "mkdir -p /work/.opencode/agents")
    docker_ops.write_file(
        container,
        f"/work/.opencode/agents/{agent_name}.md",
        _build_agent_file(agent_name, system_prompt, max_turns, tools).encode(),
    )

    opencode_model = _opencode_model(model)
    model_config = _model_config(opencode_model)
    config_path = "/tmp/vuln-pipeline-opencode.json"
    if model_config is not None:
        docker_ops.write_file(container, config_path, model_config)
    cli_argv = ["docker", "exec", "-i"]
    if model_config is not None:
        cli_argv += ["-e", f"OPENCODE_CONFIG={config_path}"]
    cli_argv += ["-w", "/work", "--", container, "opencode", "run"]
    result = AgentResult()
    result.started_at = time.time()
    watchdog_started = time.monotonic()
    attempt = 0
    assistant_count = 0
    tool_call_count = 0
    # Persists across resume attempts: an `error` event on a failed attempt is
    # surfaced only if we eventually give up; a clean resumed completion
    # returns with no error.
    last_error: str | None = None

    transcript_file = open(transcript_path, "w") if transcript_path else None
    try:
        while True:
            cmd = [
                *cli_argv,
                "--format", "json",
                "--model", opencode_model,
                "--agent", agent_name,
                "--auto",
            ]
            if attempt > 0 and result.session_id:
                cmd += ["--session", result.session_id]
            cmd += [prompt]

            # Prompt goes in argv, not stdin — keeps the spawn simple and
            # avoids stdin-delivery races under parallel launch. ARG_MAX
            # (~2MB) fits the largest pipeline prompts.
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                # Default 64KB limit trips on large tool results. opencode
                # streams one JSON event per line; a single Bash/Read result
                # can be hundreds of KB.
                limit=16 * 1024 * 1024,
            )
            assert proc.stdout

            watchdog_activity = {
                "started": watchdog_started,
                "last_event": time.monotonic(),
            }
            watchdog_state: dict[str, str | None] = {"error": None}
            watchdog_task = asyncio.create_task(
                _agent_watchdog(
                    container,
                    proc,
                    watchdog_activity,
                    watchdog_state,
                    phase_timeout_s=phase_timeout_s,
                    idle_timeout_s=idle_timeout_s,
                    helper_timeout_s=helper_timeout_s,
                    interval_s=watchdog_interval_s,
                )
            )

            try:
                fatal_error: str | None = None
                last_event: dict | None = None
                attempt_tool_calls = 0
                attempt_assistant_count = 0
                async for raw in proc.stdout:
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    watchdog_activity["last_event"] = time.monotonic()
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    result.messages.append(ev)
                    last_event = ev
                    if result.session_id is None and ev.get("sessionID"):
                        result.session_id = ev["sessionID"]

                    part = ev.get("part") or {}
                    etype = ev.get("type")
                    if etype == "tool" or part.get("type") == "tool":
                        tool_call_count += 1
                        attempt_tool_calls += 1
                    if etype == "text" or part.get("type") == "text":
                        assistant_count += 1
                        attempt_assistant_count += 1
                        if (
                            result.first_poc_at is None
                            and "<poc_path>" in str(part.get("text") or "")
                        ):
                            result.first_poc_at = time.time()
                    result.tool_call_count = tool_call_count
                    result.assistant_message_count = assistant_count
                    if etype == "error":
                        fatal_error = _error_text(ev)

                    if progress_prefix:
                        _progress_event(ev, progress_prefix)
                    if transcript_file:
                        transcript_file.write(
                            json.dumps(_truncate_event(ev)) + "\n"
                        )
                        transcript_file.flush()
                    if (tool_call_count + assistant_count) % heartbeat_every == 0 \
                            and (tool_call_count + assistant_count) > 0:
                        print(f"  [agent] {tool_call_count} tool calls "
                              f"({assistant_count} msgs)")

                rc = await proc.wait()
                if result.messages:
                    result.result_message = last_event

                if watchdog_state["error"]:
                    raise RuntimeError(watchdog_state["error"])

                if fatal_error:
                    last_error = fatal_error
                    raise RuntimeError(fatal_error)
                if rc != 0:
                    # Process died without a result — usually an error event we
                    # missed or a crash. Resume.
                    stderr = b""
                    if proc.stderr:
                        stderr = await proc.stderr.read()
                    raise RuntimeError(
                        f"opencode exited rc={rc} without result: "
                        f"{stderr.decode(errors='replace')[:2000]}"
                    )
                if tools and attempt_tool_calls == 0 and attempt_assistant_count <= 2:
                    # Model glitch: a clean exit after a text-only response with
                    # no tool calls. deepseek-style models occasionally emit
                    # tool calls as XML text, which opencode treats as a final
                    # answer and ends the run. Resume the session with a
                    # corrective nudge instead of treating this as finished.
                    if attempt < max_resume_attempts and result.session_id:
                        attempt += 1
                        result.resume_count = attempt
                        print(
                            f"[agent] text-only early stop (0 tool calls, "
                            f"{attempt_assistant_count} msgs) — resuming "
                            f"session {result.session_id} with corrective nudge",
                            file=sys.stderr,
                        )
                        prompt = (
                            "You stopped without using any tools. This is an "
                            "error: you must complete the task. CALL THE TOOLS "
                            "your runtime provides via native function calls "
                            "(never output tool calls as XML/text markup). "
                            "Continue now and do not stop until the task is "
                            "complete."
                        )
                        continue
                return result

            except Exception as e:
                if watchdog_state["error"]:
                    result.error = watchdog_state["error"]
                    return result
                if proc.returncode is None:
                    proc.terminate()
                    await proc.wait()
                # 429 rate-limit, upstream 5xx, or CLI crash all surface here.
                # The attempt cap bounds wasted retries on a genuine bug.
                attempt += 1
                if result.session_id is None or attempt > max_resume_attempts:
                    # Can't resume without a session_id, or retries exhausted.
                    # Preserve partial transcript; surface the opencode error
                    # text when one was emitted.
                    result.error = last_error or (
                        f"{type(e).__name__} after {attempt} attempt(s): {e}"
                    )
                    return result
                backoff = min(2 ** attempt, 300)
                print(
                    f"[agent] {type(e).__name__} on attempt {attempt}, "
                    f"resuming session {result.session_id} in {backoff}s: {e}",
                    file=sys.stderr,
                )
                result.resume_count = attempt
                await asyncio.sleep(backoff)
            finally:
                watchdog_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await watchdog_task
    finally:
        result.finished_at = time.time()
        if transcript_file:
            transcript_file.close()
