# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Request contract for harness-owned dynamic execution."""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

PROTOCOL_ROOT = "/work/validation/execution"
INPUT_ROOT = "/work/validation/inputs"
REQUEST_ROOT = f"{PROTOCOL_ROOT}/requests"
PENDING_ROOT = f"{PROTOCOL_ROOT}/pending"
RESPONSE_ROOT = f"{PROTOCOL_ROOT}/responses"
PROCESSED_ROOT = f"{PROTOCOL_ROOT}/processed"

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
_SAFE_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


class ExecutionRequestError(ValueError):
    """A request cannot be executed under the protocol contract."""


@dataclass(frozen=True)
class ExecutionRequest:
    request_id: str
    input_path: str
    program_args: tuple[str, ...]
    timeout_s: int
    env: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "request_id": self.request_id,
            "input_path": self.input_path,
            "program_args": list(self.program_args),
            "timeout_s": self.timeout_s,
            "env": dict(self.env),
        }


def parse_request(raw: bytes | str, *, filename: str | None = None,
                  max_timeout_s: int = 300,
                  allowed_keys: frozenset[str] | None = None) -> ExecutionRequest:
    if isinstance(raw, bytes):
        if len(raw) > 128 * 1024:
            raise ExecutionRequestError("request exceeds the 128 KiB limit")
        text = raw.decode("utf-8", errors="strict")
    else:
        if len(raw.encode("utf-8")) > 128 * 1024:
            raise ExecutionRequestError("request exceeds the 128 KiB limit")
        text = raw
    try:
        value = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExecutionRequestError(f"request is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ExecutionRequestError("request must be a schema_version 1 JSON object")
    if allowed_keys is not None:
        unknown = sorted(set(value) - allowed_keys)
        if unknown:
            raise ExecutionRequestError(
                "unknown request field(s): "
                + ", ".join(unknown)
                + "; allowed fields are "
                + ", ".join(sorted(allowed_keys))
            )
    request_id = value.get("request_id")
    if not isinstance(request_id, str) or not _SAFE_ID.fullmatch(request_id):
        raise ExecutionRequestError("request_id must be a safe identifier")
    if filename is not None:
        expected = PurePosixPath(filename).name.removesuffix(".json")
        if expected != request_id:
            raise ExecutionRequestError("request_id does not match request filename")

    input_path = value.get("input_path")
    if not isinstance(input_path, str) or "\x00" in input_path:
        raise ExecutionRequestError("input_path must be a NUL-free string")
    path = PurePosixPath(input_path)
    if not input_path.startswith(INPUT_ROOT + "/") or any(
        part in {"", ".", ".."} for part in path.parts
    ):
        raise ExecutionRequestError(f"input_path must stay below {INPUT_ROOT}")

    args = value.get("program_args")
    if not isinstance(args, list) or not 1 <= len(args) <= 64 or not all(
        isinstance(item, str) and "\x00" not in item for item in args
    ):
        raise ExecutionRequestError("program_args must contain 1..64 strings")
    if any(len(item) > 4096 for item in args):
        raise ExecutionRequestError("program_args entries must be at most 4096 characters")
    if sum(item.count("{input_file}") for item in args) != 1:
        raise ExecutionRequestError("program_args must contain {input_file} exactly once")
    if any("{" in item.replace("{input_file}", "") for item in args):
        raise ExecutionRequestError("program_args contains an unsupported placeholder")

    timeout = value.get("timeout_s", 120)
    if isinstance(timeout, bool) or not isinstance(timeout, int):
        raise ExecutionRequestError("timeout_s must be an integer number of seconds")
    timeout_s = timeout
    if not 1 <= timeout_s <= max_timeout_s:
        raise ExecutionRequestError(f"timeout_s must be between 1 and {max_timeout_s}")

    raw_env = value.get("env", {})
    if not isinstance(raw_env, dict) or len(raw_env) > 32:
        raise ExecutionRequestError("env must be an object with at most 32 entries")
    env: dict[str, str] = {}
    for key, item in raw_env.items():
        if not isinstance(key, str) or not _SAFE_ENV_KEY.fullmatch(key):
            raise ExecutionRequestError(f"unsafe environment variable name: {key!r}")
        if not isinstance(item, (str, int, float, bool)):
            raise ExecutionRequestError(f"environment value for {key!r} is not scalar")
        normalized = str(item)
        if len(normalized) > 4096:
            raise ExecutionRequestError(f"environment value for {key!r} is too long")
        env[key] = normalized
    return ExecutionRequest(request_id, input_path, tuple(args), timeout_s, env)


def target_argv(binary_path: str, program_args: tuple[str, ...],
                input_path: str) -> list[str]:
    if not isinstance(binary_path, str) or not binary_path.strip():
        raise ExecutionRequestError("target binary_path is empty")
    binary = shlex.split(binary_path)
    if not binary or any("\x00" in item for item in binary):
        raise ExecutionRequestError("target binary_path is invalid")
    return [*binary, *(item.replace("{input_file}", input_path) for item in program_args)]


def shell_argv(argv: list[str]) -> str:
    return " ".join(shlex.quote(item) for item in argv)
