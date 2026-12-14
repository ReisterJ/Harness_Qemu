"""Tests for harness-owned dynamic input requests and probe-build dispatch."""
import json

import pytest

from harness import docker_ops
from harness.artifacts import StaticFinding
from harness.dynamic_validation import _telemetry_count
from harness.execution_protocol import (
    INPUT_ROOT,
    ExecutionRequestError,
    parse_request,
    target_argv,
)


def _request(**changes):
    value = {
        "schema_version": 1,
        "request_id": "round-001",
        "input_path": f"{INPUT_ROOT}/candidate.bin",
        "program_args": ["--input", "{input_file}"],
        "timeout_s": 15,
        "env": {"MODE": "probe"},
    }
    value.update(changes)
    return value


def test_parse_execution_request_accepts_safe_input_and_unique_id():
    parsed = parse_request(json.dumps(_request()).encode(), filename="round-001.json")
    assert parsed.request_id == "round-001"
    assert parsed.input_path == f"{INPUT_ROOT}/candidate.bin"
    assert parsed.program_args == ("--input", "{input_file}")


@pytest.mark.parametrize("changes", [
    {"input_path": "/tmp/outside.bin"},
    {"input_path": f"{INPUT_ROOT}/../outside.bin"},
    {"program_args": ["{input_file}", "{input_file}"]},
    {"timeout_s": 301},
    {"timeout_s": 1.5},
    {"request_id": "bad/id"},
])
def test_parse_execution_request_rejects_invalid_contract(changes):
    with pytest.raises(ExecutionRequestError):
        parse_request(json.dumps(_request(**changes)))


def test_parse_execution_request_binds_filename_to_request_id():
    with pytest.raises(ExecutionRequestError, match="filename"):
        parse_request(json.dumps(_request()), filename="round-002.json")


def test_target_argv_keeps_arguments_separate_and_substitutes_input():
    argv = target_argv(
        "/out/target", ("--input", "{input_file}", "--label", "two words"),
        f"{INPUT_ROOT}/seed.bin",
    )
    assert argv == [
        "/out/target", "--input", f"{INPUT_ROOT}/seed.bin",
        "--label", "two words",
    ]

def test_iteration_contract_reports_unlimited_rounds(monkeypatch):
    """The container contract no longer quotes a round budget at all."""
    from harness.dynamic_validation import _prepare_iteration_workspace

    written: dict[str, bytes] = {}
    monkeypatch.setattr(docker_ops, "exec_sh", lambda *a, **k: (0, "", ""))
    monkeypatch.setattr(
        docker_ops, "write_file",
        lambda _c, path, data, *a, **k: written.setdefault(path, data),
    )

    finding = StaticFinding(
        candidate_id="candidate_001",
        bug_class="null-pointer-dereference",
        location="decoder/svc/isvcd_parse_epslice.c",
        static_call_chain="",
        entry_points="",
        attacker_controlled_data="",
        reachability_evidence="",
        required_conditions="",
        root_cause="missing initialisation tracking",
        verification_plan="craft an SVC bitstream",
        confidence=0.5,
    )
    _prepare_iteration_workspace("target", finding, "asan")
    contract_path = "/work/validation/iteration-contract.json"
    assert contract_path in written, sorted(written)
    contract = json.loads(written[contract_path])
    assert contract["round_budget"] == "unlimited"
    assert "max_iterations" not in contract

@pytest.mark.parametrize(
    "value,expected",
    [
        (0, 0.0),
        (7, 7.0),
        ("12", 12.0),
        (None, 0.0),
        (["boom", "traceback line"], 2.0),
        ((), 0.0),
        ({"unexpected": "shape"}, 0.0),
    ],
)
def test_telemetry_count_survives_worker_fallback_shapes(value, expected):
    """The worker reports ``errors`` as a list when it cannot stop cleanly."""
    assert _telemetry_count(value) == expected


def test_execute_protocol_request_rejects_unknown_kind():
    from harness.dynamic_validation import _execute_protocol_request

    response = _execute_protocol_request(
        container="target",
        target=object(),
        raw=json.dumps({**_request(), "kind": "run"}).encode(),
        filename="round-001.json",
        build_state={},
    )
    assert response["status"] == "invalid_request"
    assert "unsupported request kind" in response["errors"][0]
