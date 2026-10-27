# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Probe trace: the observation channel the agent writes for itself.

The agent adds ``VPP_*`` calls to the target source, rebuilds through the build
channel, and every run then emits lines like::

    @@VPP i    res_id       -1
    @@VPP p    pf_pred      (nil)
    @@VPP hit  enh_parser   1

Compared with coverage this is smaller, semantic, and chosen by the agent --
but it is also agent-authored, so nothing here may be trusted as evidence on
its own.  A trace says what the program printed, never that a bug is present;
only the clean binary decides that.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .instrumentation.base import ExecutionFeedback, input_sha256

TRACE_PREFIX = "@@VPP"
MAX_TRACE_BYTES = 4 * 1024 * 1024
MAX_TRACE_EVENTS = 200_000
MAX_NAMES = 400
MAX_VALUES_PER_NAME = 8
MAX_VALUE_CHARS = 200


@dataclass
class ProbeTrace:
    """A bounded, ordered summary of one run's probe output."""

    events: int = 0
    hits: list[str] = field(default_factory=list)
    hit_counts: dict[str, int] = field(default_factory=dict)
    values: dict[str, list[str]] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    unparsed: int = 0
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "schema_version": 1,
            "provider": "probe",
            "events": self.events,
            "hits": list(self.hits),
            "hit_counts": dict(self.hit_counts),
            "values": {k: list(v) for k, v in self.values.items()},
            "counts": dict(self.counts),
            "unparsed_lines": self.unparsed,
            "truncated": self.truncated,
        }

    def describe(self, *, limit: int = 40) -> str:
        """One compact block for the agent's prompt."""
        lines: list[str] = []
        if self.hits:
            lines.append("reached checkpoints (in first-seen order):")
            for name in self.hits[:limit]:
                count = self.hit_counts.get(name, 1)
                lines.append(f"  {name}" + (f"  x{count}" if count > 1 else ""))
        dropped = False
        if self.values:
            lines.append("observed values:")
            for name in list(self.values)[:limit]:
                seen = self.values[name]
                total = self.counts.get(name, len(seen))
                rendered = ", ".join(seen)
                if total > len(seen):
                    dropped = True
                    rendered += f", … (+{total - len(seen)} more)"
                lines.append(f"  {name} = {rendered}")
        if not self.hits and not self.values:
            lines.append("no probe output was produced")
        if dropped:
            lines.append(
                f"(per-name values keep the first {MAX_VALUES_PER_NAME}; the count "
                "after each name is complete. Use an _ONCE variant or a distinct "
                "name per condition when you need the later occurrences.)"
            )
        if self.truncated:
            lines.append("(trace truncated: summary keeps first occurrences only)")
        if self.unparsed:
            lines.append(f"({self.unparsed} line(s) did not match the probe format)")
        return "\n".join(lines)


def parse_trace(raw: bytes | str, *, budget: int = MAX_TRACE_EVENTS) -> ProbeTrace:
    """Parse ``@@VPP`` lines into a bounded summary.

    Bounded on purpose: a probe inside a decode loop can emit millions of
    lines, and handing that to a model is worse than useless.  Only the first
    occurrence order and a few values per name survive.
    """
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    trace = ProbeTrace()
    if len(text) > MAX_TRACE_BYTES:
        text = text[:MAX_TRACE_BYTES]
        trace.truncated = True
    for line in text.splitlines():
        if trace.events >= budget:
            trace.truncated = True
            break
        stripped = line.strip()
        if not stripped.startswith(TRACE_PREFIX):
            if stripped:
                trace.unparsed += 1
            continue
        parts = stripped.split(None, 3)
        if len(parts) < 3:
            trace.unparsed += 1
            continue
        kind = parts[1]
        name = parts[2]
        value = parts[3] if len(parts) > 3 else ""
        if not name or len(name) > MAX_VALUE_CHARS:
            trace.unparsed += 1
            continue
        trace.events += 1
        trace.counts[name] = trace.counts.get(name, 0) + 1
        if kind == "hit":
            if name not in trace.hit_counts:
                if len(trace.hits) >= MAX_NAMES:
                    trace.truncated = True
                    continue
                trace.hits.append(name)
            trace.hit_counts[name] = trace.hit_counts.get(name, 0) + 1
            continue
        bucket = trace.values.setdefault(name, [])
        if len(bucket) < MAX_VALUES_PER_NAME:
            bucket.append(value[:MAX_VALUE_CHARS])
    return trace


def to_execution_feedback(
    trace: ProbeTrace, *, run_id: str, input_bytes: bytes, status: str,
    exit_code: int | None = None, duration_ms: int | None = None,
    stdout: str = "", stderr: str = "",
) -> ExecutionFeedback:
    """Adapt a probe trace to the provider-neutral observation contract.

    Values land in ``comparisons`` because that is the only field carrying
    named observations; ``capabilities`` states exactly which fields this
    provider fills, so a consumer cannot mistake an empty list for evidence.
    """
    comparisons = tuple(
        {"name": name, "values": list(values)} for name, values in trace.values.items()
    )
    reached = tuple(
        {"name": name, "hits": count} for name, count in trace.hit_counts.items()
    )
    return ExecutionFeedback(
        provider="probe",
        run_id=run_id,
        input_sha256=input_sha256(input_bytes),
        status=status,
        exit_code=exit_code,
        duration_ms=duration_ms,
        capabilities=("reached_locations", "comparisons", "stdout", "stderr"),
        reached_locations=reached,
        comparisons=comparisons,
        stdout=stdout,
        stderr=stderr,
    )


PROBE_HEADER = r'''/* vpp_probe.h -- observation statements for the probe build.
 *
 * Provided by the harness.  Each call appends one line to the file named by
 * $VPP_TRACE and does nothing when that variable is unset, so the same binary
 * can be run with and without tracing.  The write is a plain write(2) with no
 * buffering, so output produced before a crash still reaches the file.
 *
 * Keep probes off hot paths.  If a probe must sit in a loop, use the _ONCE
 * variants, which emit only on first encounter.
 */
#ifndef VPP_PROBE_H
#define VPP_PROBE_H

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static inline void vpp_emit(const char *kind, const char *name, const char *value)
{
    const char *path = getenv("VPP_TRACE");
    char buf[512];
    int n, fd;
    if (path == NULL || path[0] == '\0' || name == NULL) return;
    fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    n = snprintf(buf, sizeof buf, "@@VPP %s %s %s\n", kind, name,
                 value != NULL ? value : "");
    if (n > 0) {
        size_t len = (size_t) n < sizeof buf ? (size_t) n : sizeof buf - 1;
        ssize_t written = write(fd, buf, len);
        (void) written;
    }
    close(fd);
}

static inline void vpp_emit_int(const char *name, long long value)
{
    char buf[32];
    snprintf(buf, sizeof buf, "%lld", value);
    vpp_emit("i", name, buf);
}

static inline void vpp_emit_ptr(const char *name, const void *value)
{
    char buf[32];
    if (value == NULL) {
        vpp_emit("p", name, "(nil)");
        return;
    }
    snprintf(buf, sizeof buf, "%p", value);
    vpp_emit("p", name, buf);
}

#define VPP_HIT(name)        vpp_emit("hit", (name), "1")
#define VPP_I(name, value)   vpp_emit_int((name), (long long) (value))
#define VPP_P(name, value)   vpp_emit_ptr((name), (const void *) (value))
#define VPP_B(name, value)   vpp_emit_int((name), (value) ? 1LL : 0LL)
#define VPP_S(name, value)   vpp_emit("s", (name), \
    (value) != NULL ? (const char *) (value) : "(nil)")

/* _ONCE answers "was this reached".  It is the wrong tool for a site that
 * runs in a loop and whose value changes per iteration: it records the first
 * iteration and hides the one you are looking for.  _LIMIT records the first
 * N occurrences, which is what you want when the variation is the point. */
#define VPP_HIT_LIMIT(name, times) \
    do { static int vpp_lim_hit = 0; \
         if (vpp_lim_hit < (times)) { vpp_lim_hit++; VPP_HIT(name); } } while (0)
#define VPP_I_LIMIT(name, value, times) \
    do { static int vpp_lim_i = 0; \
         if (vpp_lim_i < (times)) { vpp_lim_i++; VPP_I(name, value); } } while (0)
#define VPP_P_LIMIT(name, value, times) \
    do { static int vpp_lim_p = 0; \
         if (vpp_lim_p < (times)) { vpp_lim_p++; VPP_P(name, value); } } while (0)
#define VPP_B_LIMIT(name, value, times) \
    do { static int vpp_lim_b = 0; \
         if (vpp_lim_b < (times)) { vpp_lim_b++; VPP_B(name, value); } } while (0)

#define VPP_HIT_ONCE(name) \
    do { static int vpp_once_hit = 0; \
         if (!vpp_once_hit) { vpp_once_hit = 1; VPP_HIT(name); } } while (0)
#define VPP_I_ONCE(name, value) \
    do { static int vpp_once_i = 0; \
         if (!vpp_once_i) { vpp_once_i = 1; VPP_I(name, value); } } while (0)
#define VPP_P_ONCE(name, value) \
    do { static int vpp_once_p = 0; \
         if (!vpp_once_p) { vpp_once_p = 1; VPP_P(name, value); } } while (0)

#endif /* VPP_PROBE_H */
'''.encode()


def probe_header_readme() -> bytes:
    return """# Observation statements (vpp_probe.h)

`/work/build/include/vpp_probe.h` is on the include path of the probe build.

    #include "vpp_probe.h"
    VPP_HIT("enh_parser_entered");
    VPP_I("res_id", ps_ctxt->i4_res_id);
    VPP_P("pf_inter_lyr_pred", ps_lyr_mem->pf_inter_lyr_pred);

Each call appends one line to `$VPP_TRACE` (the harness sets it per run) and is
a no-op when unset.  Writes are unbuffered, so lines emitted before a crash are
still in the file.

- `VPP_HIT` marks a checkpoint; `VPP_I`/`VPP_P`/`VPP_B`/`VPP_S` record values.
- Keep probes off hot paths.  Inside a loop, pick the variant by what you are
  asking:
  - `*_ONCE` answers "was this reached at all" and records the first iteration
    only.  Do not use it for a value that changes per iteration -- it hides the
    variation you are usually looking for.
  - `*_LIMIT(name, value, n)` records the first n occurrences.  Use it when the
    value at iteration 3 is the question.
- The summary keeps the first 8 values per name and says how many it dropped;
  a `_LIMIT(name, value, 8)` therefore shows the loop's first eight values
  without hiding the count.
- Names must not contain spaces.
- A trace records what the program printed.  It is not evidence of a bug: only
  the clean binary decides whether a crash is real.

## Running your build with a trace

Copy `probe-template.json` and edit it; do not invent fields.

    {
      "schema_version": 1,
      "request_id": "probe-001",
      "kind": "probe",
      "input_path": "/work/validation/inputs/example.bin",
      "program_args": ["{input_file}"],
      "timeout_s": 60
    }

- `request_id` must match the file name and is single-use.
- `input_path` must point inside `/work/validation/inputs`: that is where your
  candidate inputs live.
- `program_args` is the argv for your build and must contain `{input_file}`
  exactly once; the harness replaces it with `input_path`.
- The trace location is chosen by the harness and exported as `VPP_TRACE`, so
  you never set it.

The response reports `status`, `exit_code`, `sanitizer_event`, and two readings
of the same trace: `trace.events` / `trace.hits` / `trace.values` and
`trace_text`.  A crash here is a hypothesis -- the clean binary is the oracle.
""".encode()
