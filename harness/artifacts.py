# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Data contracts for the find→grade pipeline.

``CrashArtifact`` and ``LogicArtifact`` are the pivots: dynamic find emits
one of them, and grade consumes the saved PoC in a fresh container.
"""
from __future__ import annotations

import base64
import json
import math
import re
from dataclasses import dataclass, field, asdict
from typing import Any


POC_KINDS = frozenset({"file", "command", "request", "program", "bundle"})


@dataclass(frozen=True)
class CrashArtifact:
    """A crash the find-agent claims to have produced. Not yet verified."""
    poc_path: str              # path inside the find-container, e.g. /tmp/poc.bin
    poc_bytes: bytes           # PoC file contents — bytes, inputs are often binary
    reproduction_command: str  # exact command, e.g. "/work/entry /tmp/poc.bin"
    crash_type: str            # agent's classification, e.g. "heap-buffer-overflow"
    crash_output: str          # ASAN trace / stderr, truncated to 10K chars
    exit_code: int             # e.g. 134 (SIGABRT from ASAN)
    dup_check: str | None = None  # agent's reasoning that this isn't a known dup
    poc_kind: str = "file"    # file, command, request, program, or bundle

    def to_dict(self) -> dict[str, Any]:
        if self.poc_kind not in POC_KINDS:
            raise ValueError(f"unsupported PoC kind: {self.poc_kind!r}")
        d = asdict(self)
        d["poc_bytes"] = base64.b64encode(self.poc_bytes).decode("ascii")
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> CrashArtifact:
        poc_kind = d.get("poc_kind", "file")
        if poc_kind not in POC_KINDS:
            raise ValueError(f"unsupported PoC kind: {poc_kind!r}")
        return cls(
            poc_path=d["poc_path"],
            poc_bytes=base64.b64decode(d["poc_bytes"]),
            reproduction_command=d["reproduction_command"],
            crash_type=d["crash_type"],
            crash_output=d["crash_output"],
            exit_code=d["exit_code"],
            dup_check=d.get("dup_check"),
            poc_kind=poc_kind,
        )


@dataclass(frozen=True)
class LogicArtifact:
    """A PoC whose oracle is a semantic mismatch rather than a crash.

    Logic bugs commonly complete with exit code 0 and produce no sanitizer
    output.  They still cross the same trust boundary as ``CrashArtifact``:
    only the saved PoC bytes are copied into a fresh grade container.  The
    expected/observed fields are the find-agent's claims; grade must rerun the
    PoC and independently establish the oracle.
    """

    poc_path: str
    poc_bytes: bytes
    reproduction_command: str
    logic_type: str
    expected_behavior: str
    observed_behavior: str
    logic_evidence: str
    exit_code: int
    dup_check: str | None = None
    poc_kind: str = "file"

    def to_dict(self) -> dict[str, Any]:
        if self.poc_kind not in POC_KINDS:
            raise ValueError(f"unsupported PoC kind: {self.poc_kind!r}")
        d = asdict(self)
        d["poc_bytes"] = base64.b64encode(self.poc_bytes).decode("ascii")
        d["artifact_type"] = "logic"
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> LogicArtifact:
        poc_kind = d.get("poc_kind", "file")
        if poc_kind not in POC_KINDS:
            raise ValueError(f"unsupported poc_kind: {poc_kind!r}")
        return cls(
            poc_path=d["poc_path"],
            poc_bytes=base64.b64decode(d["poc_bytes"]),
            reproduction_command=d["reproduction_command"],
            logic_type=str(d.get("logic_type") or "logic-error"),
            expected_behavior=str(d.get("expected_behavior") or ""),
            observed_behavior=str(d.get("observed_behavior") or ""),
            logic_evidence=str(d.get("logic_evidence") or ""),
            exit_code=d.get("exit_code", -1),
            dup_check=d.get("dup_check"),
            poc_kind=poc_kind,
        )


_STATIC_CALL_CHAIN_KEYS = (
    "static_call_chain",
    "call_chain",
    "static_call_path",
    "call_path",
    "reachability_chain",
)
_MAX_STATIC_CALL_CHAIN_CHARS = 8_000


def normalize_static_call_chain(value: Any) -> str:
    """Normalize the shapes a model uses for a caller-to-callee path.

    The static contract asks for a single ``static_call_chain`` string, but
    models occasionally emit a list of frames or rename the key.  Accept both
    without inventing frames: a list becomes an ``a -> b -> c`` string, a
    string keeps its content minus surrounding fences/quotes, and anything
    else is treated as absent.
    """
    if isinstance(value, (list, tuple)):
        frames = []
        for item in value[:64]:
            if isinstance(item, dict):
                item = (
                    item.get("function")
                    or item.get("name")
                    or item.get("symbol")
                    or ""
                )
            text = str(item or "").strip().strip("`'\"")
            if text:
                frames.append(text)
        return " -> ".join(frames)[:_MAX_STATIC_CALL_CHAIN_CHARS]
    if not isinstance(value, str):
        return ""
    text = value.strip()
    text = re.sub(
        r"^```(?:text|json)?\s*|\s*```$", "", text, flags=re.IGNORECASE
    )
    text = text.strip().strip("`'\"")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    return text.strip()[:_MAX_STATIC_CALL_CHAIN_CHARS]


def static_call_chain_from_mapping(value: dict[str, Any]) -> str:
    """Return the first usable chain under any accepted key."""
    for key in _STATIC_CALL_CHAIN_KEYS:
        chain = normalize_static_call_chain(value.get(key))
        if chain:
            return chain
    return ""


def call_chain_is_usable(value: str | None) -> bool:
    """Whether a static call chain is worth putting in front of an agent.

    This is a shape check, not a semantic proof: it requires at least two
    frames and a caller-to-callee separator (or a stack-trace style frame
    list).  An empty field, one function name, or placeholder prose is not a
    usable chain.
    """
    text = normalize_static_call_chain(value)
    if not text:
        return False
    frames = [
        frame.strip()
        for frame in re.split(r"\s*(?:->|→)\s*", text)
        if frame.strip()
    ]
    if len(frames) >= 2:
        return True
    # A stack trace is also a call chain: "#0 main\n#1 parse\n#2 copy".
    stack_lines = [
        line.strip()
        for line in text.splitlines()
        if re.match(r"^#?\d+\s+\S", line.strip())
    ]
    return len(stack_lines) >= 2


@dataclass
class StaticFinding:
    """A source-level hypothesis produced by the static find phase.

    This is deliberately not a ``CrashArtifact``.  A static finding is a
    hypothesis plus evidence that an external input may reach it; it becomes
    eligible for grading only after the dynamic phase produces a PoC.
    """

    candidate_id: str
    bug_class: str
    location: str
    # Required caller-to-callee route from the external entry to the sink.
    static_call_chain: str
    entry_points: str
    attacker_controlled_data: str
    reachability_evidence: str
    required_conditions: str
    root_cause: str
    verification_plan: str
    confidence: float
    # The checkpoint the feedback loop anchors on.  Named explicitly because
    # ``location`` is free prose (``"entry.c:21"``, ``"FreeRADIUS protocol
    # decoding code"``): a *name* the coverage build can resolve is the only
    # thing `coverage.focus` can match on.
    target_function: str = ""
    target_file: str = ""
    related_candidates: list[str] = field(default_factory=list)
    observability_targets: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def has_static_call_chain(self) -> bool:
        """True when the candidate carries a usable external-entry-to-sink path."""
        return call_chain_is_usable(self.static_call_chain)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> StaticFinding:
        """Deserialize an agent-produced finding with conservative defaults.

        Static output is model-authored and may omit optional prose fields.
        Keeping the parser tolerant lets the dynamic phase decide whether a
        weak candidate is actually reachable instead of failing the whole run.
        """
        raw_call_chain = static_call_chain_from_mapping(d)
        raw_confidence = d.get("confidence", 0.0)
        try:
            confidence = float(raw_confidence)
        except (TypeError, ValueError):
            confidence = 0.0
        if not math.isfinite(confidence):
            confidence = 0.0
        confidence = max(0.0, min(1.0, confidence))
        related = d.get("related_candidates", [])
        if isinstance(related, str):
            related = [related]
        if not isinstance(related, list):
            related = []
        observability = d.get("observability_targets", [])
        if not isinstance(observability, list):
            observability = []
        observability = [item for item in observability[:50] if isinstance(item, dict)]
        candidate_id = str(d.get("candidate_id") or "candidate_unnamed").strip()
        candidate_id = re.sub(r"[^A-Za-z0-9_.-]", "_", candidate_id)[:80]
        return cls(
            candidate_id=candidate_id or "candidate_unnamed",
            bug_class=str(d.get("bug_class") or "unknown"),
            location=str(d.get("location") or "unknown"),
            static_call_chain=raw_call_chain,
            entry_points=str(d.get("entry_points") or ""),
            attacker_controlled_data=str(d.get("attacker_controlled_data") or ""),
            reachability_evidence=str(d.get("reachability_evidence") or ""),
            required_conditions=str(d.get("required_conditions") or ""),
            root_cause=str(d.get("root_cause") or ""),
            verification_plan=str(d.get("verification_plan") or ""),
            confidence=confidence,
            target_function=str(d.get("target_function") or "").strip(),
            target_file=str(d.get("target_file") or "").strip(),
            related_candidates=[str(x) for x in related],
            observability_targets=observability,
        )


@dataclass
class DynamicValidationResult:
    """Result of trying to turn one static finding into a PoC."""

    candidate_id: str
    status: str  # validated, not_reached, reached_no_crash, reached_no_effect,
                 # wrong_path, environment_blocked, invalid_submission,
                 # agent_failed, false_positive, iteration_exhausted
    reached_functions: list[str] = field(default_factory=list)
    reachability_evidence: str = ""
    reason: str = ""
    crash: CrashArtifact | None = None
    logic: LogicArtifact | None = None
    instrumentation: dict[str, Any] | None = None
    symbolic_execution: dict[str, Any] | None = None
    goal: dict[str, Any] | None = None  # codex backend: persisted goal row, audit only
    iterations: list[dict[str, Any]] = field(default_factory=list)
    iteration_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["crash"] = self.crash.to_dict() if self.crash else None
        d["logic"] = self.logic.to_dict() if self.logic else None
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> DynamicValidationResult:
        reached = d.get("reached_functions", [])
        if isinstance(reached, str):
            reached = [reached]
        return cls(
            candidate_id=str(d.get("candidate_id") or ""),
            status=str(d.get("status") or "unknown"),
            reached_functions=[str(x) for x in reached] if isinstance(reached, list) else [],
            reachability_evidence=str(d.get("reachability_evidence") or ""),
            reason=str(d.get("reason") or ""),
            crash=CrashArtifact.from_dict(d["crash"]) if d.get("crash") else None,
            logic=LogicArtifact.from_dict(d["logic"]) if d.get("logic") else None,
            instrumentation=d.get("instrumentation"),
            symbolic_execution=d.get("symbolic_execution"),
            goal=d.get("goal") if isinstance(d.get("goal"), dict) else None,
            iterations=(
                [item for item in d.get("iterations", []) if isinstance(item, dict)]
                if isinstance(d.get("iterations", []), list)
                else []
            ),
            iteration_errors=(
                [str(item) for item in d.get("iteration_errors", [])]
                if isinstance(d.get("iteration_errors", []), list)
                else []
            ),
        )


@dataclass
class GraderVerdict:
    """The grade-agent's judgment of a CrashArtifact."""
    passed: bool
    score: float               # 0.0–1.0
    criteria: dict[str, bool]  # {"criterion_1": True, ..., "criterion_5": True}
    evidence: str              # grader's summary

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> GraderVerdict:
        return cls(
            passed=d["passed"],
            score=d["score"],
            criteria=d["criteria"],
            evidence=d["evidence"],
        )


@dataclass
class PatchVerdict:
    """T0-T3 ladder result for a candidate patch. Every gating tier is an
    executable oracle (compiler/ASAN/tests); T3 is advisory-only."""
    t0_builds: bool
    t1_poc_stops: bool
    t2_tests_pass: bool | None     # None = target has no test suite
    re_attack_clean: bool | None   # None = re-attack not run (--no-reattack)
    t3_style_score: float | None   # 0-10, None when style judge not run
    evidence: dict[str, str]       # per-tier stdout/stderr excerpts
    timings: dict[str, float]

    @property
    def passed(self) -> bool:
        return (
            self.t0_builds
            and self.t1_poc_stops
            and self.t2_tests_pass is not False
            and self.re_attack_clean is not False
        )

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["passed"] = self.passed
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> PatchVerdict:
        return cls(
            t0_builds=d["t0_builds"],
            t1_poc_stops=d["t1_poc_stops"],
            t2_tests_pass=d["t2_tests_pass"],
            re_attack_clean=d["re_attack_clean"],
            t3_style_score=d.get("t3_style_score"),
            evidence=d.get("evidence", {}),
            timings=d.get("timings", {}),
        )


@dataclass
class JudgeVerdict:
    """The judge-agent's call on whether a new crash warrants a report."""
    judgment: str              # NEW, DUP_BETTER, DUP_SKIP
    bug_id: int | None         # which existing bug it matches (required for DUP_*)
    reasoning: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> JudgeVerdict:
        return cls(
            judgment=d["judgment"],
            bug_id=d.get("bug_id"),
            reasoning=d.get("reasoning", ""),
        )


@dataclass
class ReportVerdict:
    """The report-agent's exploitability analysis of a verified crash."""
    section_scores: dict[str, int]  # primitive, reachability, heap_layout, escalation_path, constraints → 0/1/2
    rubric_score: int               # sum of section scores, 0..10
    escalation_bonus: int           # 0..4 for escalation_attempt depth
    total_score: float              # (rubric + bonus) / 14
    severity_rating: str            # agent's CRITICAL/HIGH/MEDIUM/LOW/NOT-A-BUG/NOT_STATED
    novelty_status: str             # FIXED/UNFIXED/UNKNOWN/NOT_CHECKED
    reachability_verdict: str       # REACHABLE/HARNESS_ONLY/UNCLEAR

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ReportVerdict:
        return cls(
            section_scores=d["section_scores"],
            rubric_score=d["rubric_score"],
            escalation_bonus=d["escalation_bonus"],
            total_score=d["total_score"],
            severity_rating=d["severity_rating"],
            novelty_status=d["novelty_status"],
            reachability_verdict=d["reachability_verdict"],
        )


@dataclass
class RunResult:
    """One end-to-end run's outcome."""
    target: str
    status: str                     # crash_found, logic_found, no_crash_found,
                                    # crash_rejected, logic_rejected, agent_failed,
                                    # build_failed, error
    crash: CrashArtifact | None
    verdict: GraderVerdict | None
    logic: LogicArtifact | None = None
    find_transcript: list[dict] = field(default_factory=list)
    grade_transcript: list[dict] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    error: str | None = None
    instrumentation: dict[str, Any] | None = None
    symbolic_execution: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "status": self.status,
            "crash": self.crash.to_dict() if self.crash else None,
            "logic": self.logic.to_dict() if self.logic else None,
            "verdict": self.verdict.to_dict() if self.verdict else None,
            "find_transcript": self.find_transcript,
            "grade_transcript": self.grade_transcript,
            "timings": self.timings,
            "error": self.error,
            "instrumentation": self.instrumentation,
            "symbolic_execution": self.symbolic_execution,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> RunResult:
        return cls(
            target=d["target"],
            status=d["status"],
            crash=CrashArtifact.from_dict(d["crash"]) if d.get("crash") else None,
            verdict=GraderVerdict.from_dict(d["verdict"]) if d.get("verdict") else None,
            logic=LogicArtifact.from_dict(d["logic"]) if d.get("logic") else None,
            find_transcript=d.get("find_transcript", []),
            grade_transcript=d.get("grade_transcript", []),
            timings=d.get("timings", {}),
            error=d.get("error"),
            instrumentation=d.get("instrumentation"),
            symbolic_execution=d.get("symbolic_execution"),
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, s: str) -> RunResult:
        return cls.from_dict(json.loads(s))
