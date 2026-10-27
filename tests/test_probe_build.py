# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Contract tests for the opt-in probe build channel."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from harness import docker_ops
from harness.dynamic_validation import _execute_build_request, _probe_build_settings
from harness.probe_build import (
    PROBE_BINARY,
    ProbeBuildRequestError,
    extract_diagnostics,
    extract_log_tail,
    parse_build_request,
    request_kind,
)


def _request(**overrides) -> bytes:
    import json

    payload = {
        "schema_version": 1,
        "request_id": "build-001",
        "kind": "build",
        "timeout_s": 120,
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


def _target(**overrides) -> SimpleNamespace:
    probe = {
        "command": "make",
        "timeout_s": 60,
        "max_builds": 2,
        "files": {},
    }
    probe.update(overrides.pop("probe_build", {}))
    return SimpleNamespace(
        probe_build=probe,
        source_root="/src/libavc",
        dockerfile_dir="/tmp",
        **overrides,
    )


def test_parse_build_request_accepts_the_documented_shape():
    parsed = parse_build_request(_request(), filename="build-001.json")
    assert parsed.request_id == "build-001"
    assert parsed.timeout_s == 120
    assert parsed.from_clean is False


@pytest.mark.parametrize(
    "overrides,fragment",
    [
        ({"kind": "run"}, "kind must be"),
        ({"request_id": "../etc"}, "safe identifier"),
        ({"timeout_s": 0}, "between 1 and"),
        ({"timeout_s": True}, "integer"),
        ({"from_clean": "yes"}, "boolean"),
        ({"command": "rm -rf /"}, "unsupported field"),
    ],
)
def test_parse_build_request_rejects_the_agent_naming_its_own_command(overrides, fragment):
    with pytest.raises(ProbeBuildRequestError) as excinfo:
        parse_build_request(_request(**overrides))
    assert fragment in str(excinfo.value)


def test_parse_build_request_binds_filename_to_request_id():
    with pytest.raises(ProbeBuildRequestError):
        parse_build_request(_request(), filename="build-002.json")


def test_request_kind_lets_malformed_requests_fall_through():
    # A broken request must reach the ordinary parser, not a second dialect.
    assert request_kind(b"{not json") is None
    assert request_kind(b'{"schema_version": 1}') is None
    assert request_kind(b"[1,2]") is None
    assert request_kind(_request()) == "build"


def test_extract_diagnostics_keeps_errors_and_drops_noise():
    out = extract_diagnostics(
        "make[1]: Entering directory\nsrc/a.c:12:3: error: unknown type name 'foo'\n"
        "note: previous declaration\nsrc/b.c:8:1: fatal error: missing.h: No such file",
        "warning: unused variable",
    )
    assert len(out) == 2
    assert "unknown type name" in out[0]
    assert "missing.h" in out[1]


def test_extract_diagnostics_deduplicates_and_caps():
    repeated = "\n".join(["x.c:1:1: error: boom"] * 50)
    assert extract_diagnostics(repeated) == ["x.c:1:1: error: boom"]


def test_extract_log_tail_truncates_from_the_front():
    tail = extract_log_tail("a" * 20, "b" * 20)
    assert tail.endswith("b" * 20)


def test_build_channel_is_closed_when_the_target_does_not_opt_in():
    target = _target(probe_build={})
    target.probe_build = None
    response = _execute_build_request(
        container="target",
        target=target,
        raw=_request(),
        filename="build-001.json",
        build_state={},
    )
    assert response["status"] == "unavailable"


def test_build_reports_compiler_errors_instead_of_a_bare_failure(monkeypatch):
    monkeypatch.setattr(docker_ops, "write_file", lambda *a, **k: None)
    monkeypatch.setattr(
        docker_ops,
        "exec_sh",
        lambda container, command, **kwargs: (
            (2, "", "src/x.c:1:1: error: 'foo' undeclared")
            if "make" in command
            else (0, "", "")
        ),
    )
    state: dict = {"seeded": True}
    response = _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(),
        filename="build-001.json",
        build_state=state,
    )
    assert response["status"] == "build_failed"
    assert response["exit_code"] == 2
    assert response["errors"] == ["src/x.c:1:1: error: 'foo' undeclared"]
    assert state["used"] == 1


def test_build_refuses_an_artifact_that_the_command_did_not_produce(monkeypatch):
    def fake_exec(_container, command, **_kwargs):
        if "make" in command:
            return 0, "", ""
        if PROBE_BINARY in command and command.startswith("test -x"):
            return 1, "", "test: not found"
        return 0, "", ""

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    response = _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(),
        filename="build-001.json",
        build_state={"seeded": True},
    )
    assert response["status"] == "build_failed"
    assert any(PROBE_BINARY in item for item in response["errors"])


def test_build_budget_stops_the_loop_without_running_make(monkeypatch):
    calls: list[str] = []

    def fake_exec(_container, command, **_kwargs):
        calls.append(command)
        return 0, "", ""

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    response = _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(),
        filename="build-001.json",
        build_state={"used": 2, "seeded": True},
    )
    assert response["status"] == "build_budget_exhausted"
    assert not any("make" in c for c in calls)


def test_from_clean_reseeds_the_working_copy(monkeypatch):
    commands: list[str] = []

    def fake_exec(_container, command, **_kwargs):
        commands.append(command)
        return 0, "123", ""

    monkeypatch.setattr(docker_ops, "exec_sh", fake_exec)
    _execute_build_request(
        container="target",
        target=_target(),
        raw=_request(from_clean=True),
        filename="build-001.json",
        build_state={"seeded": True},
    )
    assert any(command.startswith("rm -rf") for command in commands)


def test_probe_build_settings_rejects_a_non_mapping_files_block():
    target = SimpleNamespace(probe_build={"command": "make", "files": ["a"]})
    with pytest.raises(ValueError):
        _probe_build_settings(target)


def test_runner_script_refuses_to_reuse_a_consumed_request_id():
    from harness.probe_build import build_runner_script

    script = build_runner_script(90).decode()
    assert "already consumed" in script
    assert "/work/validation/execution/processed" in script
    assert "EXECUTION_PROTOCOL_WAIT_SECONDS:-90" in script


def test_run_requests_still_parse_when_kind_is_named_explicitly():
    # "run" is tolerated so an agent that labels its request is not punished.
    from harness.dynamic_validation import request_kind

    assert request_kind(b'{"schema_version":1,"kind":"run"}') == "run"
