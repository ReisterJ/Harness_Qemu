# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""ASAN output parsing.

Shared by the runtime bug-sharing jsonl (cli.py) and post-hoc dedup (dedup.py).
"""
from __future__ import annotations

import re


_ASAN_FRAME = re.compile(
    r"^\s*#(\d+)\s+0x[0-9a-fA-F]+\s+in\s+(.+?)\s*$",
    re.MULTILINE,
)
# Source-location tail: ` /path/file.ext:line` (optional trailing `:col`).
# Interceptor frames look like `memcpy (libasan.so+0xoffset)` — no file:line.
_SOURCE_LOC = re.compile(r"\s[/\w][^\s:]*:\d+(?=(?::\d+)?$)")
# glibc assert(): `<prog>: <file>:<line>: <func>: Assertion `...' failed.`
_ASSERTION = re.compile(r"(\S+:\d+): (\w+): Assertion .+ failed")


def project_frames(crash_output: str, n: int = 3) -> list[str]:
    """Top-N frames from the crash stack that have project source info.

    Walks frames in order; collects those with a file:line source location
    (skipping interceptor/library frames). Stops at the second stack section
    (`allocated by` / `freed by`) so UAF alloc frames don't leak in. Returns
    up to n frames; empty list if none parsed. If no frame has source info,
    returns [frame #0 as-is] as a fallback so the caller still has *something*.
    """
    if _looks_like_kernel(crash_output):
        return _kasan().project_frames(crash_output, n=n)
    if _looks_like_lms(crash_output):
        from . import lms
        return lms.project_frames(crash_output, n=n)
    frames = _ASAN_FRAME.findall(crash_output)
    if not frames:
        m = _ASSERTION.search(crash_output)
        if m:
            return [f"{m.group(2)} {m.group(1)}"]
        return []
    prev_n = -1
    fallback: str | None = None
    out: list[str] = []
    for n_str, body in frames:
        fn = int(n_str)
        if fn <= prev_n:
            break
        prev_n = fn
        if fallback is None:
            fallback = body
        m = _SOURCE_LOC.search(body)
        if m:
            out.append(body[:m.end()])
            if len(out) >= n:
                break
    return out or ([fallback] if fallback else [])


def top_frame(crash_output: str) -> str | None:
    """First project-source frame from the crash stack (convenience wrapper)."""
    if _looks_like_kernel(crash_output):
        return _kasan().top_frame(crash_output)
    if _looks_like_lms(crash_output):
        from . import lms
        return lms.top_frame(crash_output)
    frames = project_frames(crash_output, n=1)
    return frames[0] if frames else None


_ASAN_SUMMARY = re.compile(r"SUMMARY:\s*AddressSanitizer:\s*(\S+)")
# MemorySanitizer reports the same way, e.g.
#   SUMMARY: MemorySanitizer: use-of-uninitialized-value /src/leptonica/src/utils2.c:232:11 in stringNew
_MSAN_SUMMARY = re.compile(r"SUMMARY:\s*MemorySanitizer:\s*(\S+)")
_MSAN_WARNING = re.compile(r"WARNING:\s*MemorySanitizer:")
_OP = re.compile(
    r"^(READ|WRITE) of size \d+|signal is caused by a (READ|WRITE) memory access",
    re.MULTILINE,
)


def crash_reason(crash_output: str) -> dict[str, str | None]:
    """crash_type + READ/WRITE operation parsed from sanitizer output.

    Display-only: feeds found_bugs.jsonl excerpts and dedup summary. Not a
    decision input — agents judge semantic duplicates from raw ASAN.
    """
    if _looks_like_kernel(crash_output):
        return _kasan().crash_reason(crash_output)
    if _looks_like_lms(crash_output):
        from . import lms
        return lms.crash_reason(crash_output)
    m = _ASAN_SUMMARY.search(crash_output) or _MSAN_SUMMARY.search(crash_output)
    crash_type = m.group(1) if m else None
    if crash_type in (None, "ABRT") and _ASSERTION.search(crash_output):
        crash_type = "assertion-failure"

    op = _OP.search(crash_output)
    operation = (op.group(1) or op.group(2)) if op else None

    return {"crash_type": crash_type, "operation": operation}


def asan_excerpt(crash_output: str, max_frames: int = 10) -> str:
    """SUMMARY line + first N stack frames, for dedup context.

    ~500 bytes per excerpt — enough for a find- or judge-agent to compare
    signatures semantically without the full 10KB trace.
    """
    if _looks_like_kernel(crash_output):
        return _kasan().kasan_excerpt(crash_output, max_frames=max_frames)
    if _looks_like_lms(crash_output):
        from . import lms
        return lms.lms_excerpt(crash_output, max_frames=max_frames)
    lines = crash_output.splitlines()
    out: list[str] = []
    frame_count = 0
    for line in lines:
        stripped = line.strip()
        if (
            stripped.startswith("SUMMARY:")
            or "ERROR: AddressSanitizer:" in stripped
            or _MSAN_WARNING.search(stripped)
        ):
            out.append(stripped)
        elif stripped.startswith("#") and " 0x" in stripped:
            out.append(stripped)
            frame_count += 1
            if frame_count >= max_frames:
                break
    if not out:
        # Non-ASAN crash (e.g. glibc assert). First few non-empty lines.
        out = [l.strip() for l in lines if l.strip()][:3]
    return "\n".join(out)


def _kasan():
    """Lazy import to avoid a module-load cycle (kasan imports only re)."""
    from . import kasan
    return kasan


def _looks_like_kernel(crash_output: str) -> bool:
    """Delegate kernel crash reports (KASAN / oops / panic) to kasan.py.

    Kernel and userspace ASAN output are disjoint: KASAN reports carry
    ``BUG: KASAN`` / ``Kernel panic`` / ``RIP:`` / ``BUG: kernel`` markers
    that never appear in a userspace ASAN trace, so sniffing is unambiguous
    and keeps every downstream consumer (dedup, judge, found_bugs) working
    for both target kinds without threading a detector flag."""
    return _kasan().looks_like_kernel(crash_output)


def _looks_like_lms(crash_output: str) -> bool:
    """Delegate LiteOS-M LMS reports to lms.py (same spirit as above)."""
    from . import lms
    return lms.looks_like_lms(crash_output)


def _delegate(crash_output: str):
    """Detector dispatch: LMS (LiteOS-M) > kernel KASAN > userspace ASAN."""
    if _looks_like_lms(crash_output):
        from . import lms
        return lms
    if _looks_like_kernel(crash_output):
        from . import kasan
        return kasan
    return None
