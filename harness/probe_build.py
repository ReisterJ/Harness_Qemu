# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Opt-in probe-build protocol.

The agent may rebuild the target from source with its own observation
statements (printers at the points it wants to see) and then run that build
through a separate channel.  Three things make this safe to allow:

* the agent never supplies a command -- the build line comes from the target's
  ``probe_build.command`` so the orchestrator keeps deciding what runs;
* the rebuilt artifact lands at a fixed path and is never the clean binary, so
  the crash oracle used for grading stays untouched;
* the sources the working copy starts from are snapshotted first, so an edit is
  always recoverable, always shows up as a diff, and a crash that only exists
  in an edited build is caught by replaying the PoC on the clean binary.

This module owns only the request contract and the in-container runner.  The
execution side lives in ``dynamic_validation`` next to the run protocol.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

PROBE_ROOT = "/work/build"
PROBE_PROTOCOL_ROOT = "/work/validation/execution"
PROBE_SOURCE = f"{PROBE_ROOT}/src"
PROBE_BINARY = f"{PROBE_ROOT}/probe"
PROBE_LOG = f"{PROBE_ROOT}/build.log"
BUILD_KIND = "build"
PROBE_KIND = "probe"
PROBE_REQUEST_KEYS = frozenset(
    {"schema_version", "request_id", "kind", "input_path", "program_args",
     "timeout_s", "env"}
)
BUILD_RUNNER_PATH = "/work/validation/run-build"
PROBE_RUNNER_PATH = "/work/validation/run-probe"
PROBE_INCLUDE = f"{PROBE_ROOT}/include"
PROBE_TRACE_ROOT = f"{PROBE_ROOT}/traces"
# A byte-for-byte copy of the sources taken before the agent gets the working
# copy.  Every reset restores from here, so an edit -- deliberate or accidental
# -- can always be undone and always shows up as a diff.
PROBE_PRISTINE = f"{PROBE_ROOT}/pristine"
PROBE_DIFFS = f"{PROBE_ROOT}/diffs"
PROBE_CLEAN_DIGEST = f"{PROBE_ROOT}/clean.sha256"
PROBE_SUMMARY = f"{PROBE_ROOT}/PROBES.md"
PROBE_SEEDS = "/work/validation/inputs"
MAX_SEED_INPUTS = 32
MAX_CHANGED_FILES = 200

# Compiler diagnostics are the point of the build channel, but a full make log
# is thousands of lines.  Keep every error, a few warnings, and a tail.
MAX_ERROR_ENTRIES = 40
MAX_ERROR_LINE_CHARS = 500
MAX_LOG_TAIL_CHARS = 8_000

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
_ERROR_LINE = re.compile(r"\b(?:fatal error|error):", re.IGNORECASE)
_ALLOWED_KEYS = {"schema_version", "request_id", "kind", "timeout_s", "from_clean"}


class ProbeBuildRequestError(ValueError):
    """The request cannot be honoured under the probe-build contract."""


@dataclass(frozen=True)
class ProbeBuildRequest:
    request_id: str
    timeout_s: int
    from_clean: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "request_id": self.request_id,
            "kind": BUILD_KIND,
            "timeout_s": self.timeout_s,
            "from_clean": self.from_clean,
        }


def request_kind(raw: bytes | str) -> str | None:
    """Return the ``kind`` of a protocol request, or None if it is unnamed.

    Tolerant on purpose: a malformed request must reach the ordinary parser so
    the agent gets the usual ``invalid_request`` diagnostics rather than a
    second error dialect.
    """
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        value = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(value, dict):
        return None
    kind = value.get("kind")
    if kind is None:
        return None
    return kind if isinstance(kind, str) else ""


def parse_build_request(
    raw: bytes | str, *, filename: str | None = None, max_timeout_s: int = 900
) -> ProbeBuildRequest:
    text = raw.decode("utf-8", errors="strict") if isinstance(raw, bytes) else raw
    if len(text.encode("utf-8")) > 8 * 1024:
        raise ProbeBuildRequestError("build request exceeds the 8 KiB limit")
    try:
        value = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProbeBuildRequestError(f"build request is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ProbeBuildRequestError("build request must be a JSON object")
    unknown = set(value) - _ALLOWED_KEYS
    if unknown:
        raise ProbeBuildRequestError(
            f"build request has unsupported field(s): {', '.join(sorted(unknown))}"
        )
    if value.get("schema_version") != 1:
        raise ProbeBuildRequestError("build request must be schema_version 1")
    if value.get("kind") != BUILD_KIND:
        raise ProbeBuildRequestError(f"build request kind must be {BUILD_KIND!r}")
    request_id = value.get("request_id")
    if not isinstance(request_id, str) or not _SAFE_ID.fullmatch(request_id):
        raise ProbeBuildRequestError("request_id must be a safe identifier")
    if filename is not None:
        expected = PurePosixPath(filename).name.removesuffix(".json")
        if expected != request_id:
            raise ProbeBuildRequestError("request_id does not match request filename")
    timeout = value.get("timeout_s", 300)
    if isinstance(timeout, bool) or not isinstance(timeout, int):
        raise ProbeBuildRequestError("timeout_s must be an integer number of seconds")
    if not 1 <= timeout <= max_timeout_s:
        raise ProbeBuildRequestError(f"timeout_s must be between 1 and {max_timeout_s}")
    from_clean = value.get("from_clean", False)
    if not isinstance(from_clean, bool):
        raise ProbeBuildRequestError("from_clean must be a boolean")
    return ProbeBuildRequest(request_id=request_id, timeout_s=timeout, from_clean=from_clean)


def extract_diagnostics(*streams: str) -> list[str]:
    """Keep the compiler errors and a short log tail.

    Order is preserved so the first reported error -- usually the real one --
    reaches the agent before the cascade that follows it.
    """
    seen: set[str] = set()
    errors: list[str] = []
    for stream in streams:
        for line in (stream or "").splitlines():
            stripped = line.rstrip()
            if not stripped or not _ERROR_LINE.search(stripped):
                continue
            clipped = stripped[:MAX_ERROR_LINE_CHARS]
            if clipped in seen:
                continue
            seen.add(clipped)
            errors.append(clipped)
            if len(errors) >= MAX_ERROR_ENTRIES:
                return errors
    return errors


def extract_log_tail(*streams: str) -> str:
    merged = "\n".join((stream or "").rstrip() for stream in streams if stream)
    merged = merged.strip()
    if len(merged) <= MAX_LOG_TAIL_CHARS:
        return merged
    return "…[truncated]\n" + merged[-MAX_LOG_TAIL_CHARS:]


_SOURCE_SUFFIXES = (
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inc",
    ".S", ".s", ".asm", ".py", ".rs", ".go",
)


def parse_dirty_files(text: str) -> list[str]:
    """Changed paths from ``diff -rq pristine working`` output.

    Paths are reported relative to the source root so the agent can map them
    onto what it edited without knowing the absolute layout.  Directories the
    build itself creates are dropped: a working copy that has been compiled
    once is full of object files, and listing them would bury the actual edits.
    """
    changed: list[str] = []
    seen: set[str] = set()

    def normalize(raw: str) -> str:
        for prefix in (f"{PROBE_PRISTINE}/", f"{PROBE_SOURCE}/"):
            if raw.startswith(prefix):
                raw = raw[len(prefix):]
                break
        return raw[2:] if raw.startswith("./") else raw

    for line in (text or "").splitlines():
        line = line.strip()
        entry: tuple[str, str] | None = None
        if line.startswith("Files ") and " and " in line:
            entry = (line[6:].split(" and ", 1)[0].strip(), "file")
        elif line.startswith("Only in "):
            location, _, name = line[8:].rpartition(": ")
            if name:
                side = "added" if location.startswith(PROBE_SOURCE) else "removed"
                entry = (f"{location.rstrip('/')}/{name}", side)
        if entry is None:
            continue
        relative, side = normalize(entry[0]), entry[1]
        if not relative or relative in seen:
            continue
        if relative == ".git" or relative.startswith(".git/"):
            continue
        if side == "added" and not relative.endswith(_SOURCE_SUFFIXES):
            continue
        seen.add(relative)
        changed.append(relative)
        if len(changed) >= MAX_CHANGED_FILES:
            break
    return changed



def _runner_script(tool: str, what: str, wait_seconds: int) -> bytes:
    """One handshake for every tool, so the audit trail cannot diverge."""
    template = b'''#!/bin/sh
set -eu
[ "$#" -eq 1 ] || { echo "usage: __TOOL__ REQUEST.json" >&2; exit 2; }
request=$1
case "$request" in /work/validation/execution/requests/*.json) ;; *) echo "request must be under execution/requests" >&2; exit 2;; esac
[ -f "$request" ] || { echo "request does not exist: $request" >&2; exit 2; }
name=$(basename "$request")
case "$name" in *.json) id=${name%.json} ;; *) exit 2;; esac
case "$id" in ''|*[!A-Za-z0-9_.-]*) echo "unsafe request id" >&2; exit 2;; esac
mkdir -p /work/validation/execution/pending /work/validation/execution/responses /work/validation/execution/processed
pending="/work/validation/execution/pending/$name"
response="/work/validation/execution/responses/$name"
processed="/work/validation/execution/processed/$name"
if [ -f "$processed" ]; then
  echo "request id already consumed; create a new request id for every __WHAT__" >&2
  exit 3
fi
[ ! -f "$pending" ] || cmp -s -- "$request" "$pending" || { echo "request id already pending" >&2; exit 3; }
cp -- "$request" "$pending"
wait_seconds=${EXECUTION_PROTOCOL_WAIT_SECONDS:-__WAIT_SECONDS__}
elapsed=0
while [ "$elapsed" -lt "$wait_seconds" ]; do
  [ ! -f "$response" ] || { cat "$response"; exit 0; }
  sleep 1; elapsed=$((elapsed + 1))
done
echo "__WHAT__ protocol timed out waiting for $name" >&2
exit 124
'''
    return (
        template.replace(b"__TOOL__", tool.encode())
        .replace(b"__WHAT__", what.encode())
        .replace(b"__WAIT_SECONDS__", str(int(wait_seconds)).encode())
    )


def build_runner_script(wait_seconds: int = 1800) -> bytes:
    """`run-build`: publish a build request and block for the response."""
    return _runner_script("/work/validation/run-build", "build", wait_seconds)


def probe_run_runner_script(wait_seconds: int = 1800) -> bytes:
    """`run-probe`: execute the agent's own build and collect a trace."""
    return _runner_script("/work/validation/run-probe", "probe run", wait_seconds)


def build_template() -> bytes:
    return (json.dumps({
        "schema_version": 1,
        "request_id": "build-001",
        "kind": BUILD_KIND,
        "timeout_s": 300,
        "from_clean": False,
    }, indent=2, ensure_ascii=False) + "\n").encode()


def probe_template() -> bytes:
    return (json.dumps({
        "schema_version": 1,
        "request_id": "probe-001",
        "kind": PROBE_KIND,
        "input_path": "/work/validation/inputs/example.bin",
        "program_args": ["{input_file}"],
        "timeout_s": 60,
    }, indent=2, ensure_ascii=False) + "\n").encode()


def build_readme() -> bytes:
    return f"""# Probe build

`{BUILD_RUNNER_PATH} <request.json>` rebuilds the target from your working copy
and returns the compiler diagnostics.  Use it to add observation statements and
then run the result with `run-probe`.

Working copy: `{PROBE_SOURCE}` (edit this, not `{{source_root}}`).
Artifact: the build must leave an executable at `{PROBE_BINARY}`.
The clean binary used for the final verdict is never replaced.

Request fields:

- `schema_version`: 1
- `request_id`: must match the file name
- `kind`: `build`
- `timeout_s`: 1..900
- `from_clean`: rebuild from the pristine sources, discarding your edits

`{PROBE_PRISTINE}` is a byte-for-byte copy of the pristine sources taken before
you were given the working copy, so nothing you do to the working copy is
unrecoverable.  Every successful build also writes a diff against it to
`{PROBE_DIFFS}/build_<n>.diff`, and the response reports `source_changes` with
the files you touched.

The working copy is already seeded when you start, so edits you make before
your first build survive it.  The response carries `exit_code`, `duration_s`,
`errors` (compiler error lines, deduplicated, up to {MAX_ERROR_ENTRIES}),
`log_tail`, and `workspace_reset` -- true means the build started from a fresh
copy and any edits you had made are gone.  A failed build is a normal result:
read `errors`, fix, and submit a new request id.

A crash in your build is a hypothesis, not a finding: the submitted PoC is
replayed against the clean binary before it can be accepted, and a crash that
only happens in an edited build is reported as `false_positive`.

You cannot choose the build command; it comes from the target configuration.
""".encode()

