# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""ASAN output parsing: crash_type + operation extraction, raw excerpt construction."""
import json

from harness.asan import crash_reason, asan_excerpt
from harness.artifacts import CrashArtifact, RunResult
from harness.cli import _write_result


# ── crash_reason ─────────────────────────────────────────────────────────────

ASAN_OVERFLOW_WRITE = """\
==79==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f5837100030
WRITE of size 17 at 0x7f5837100030 thread T0
    #0 0x7f58396817ee in memcpy (/usr/local/lib64/libasan.so.8+0xf27ee)
    #1 0x4012e9 in parse_bravo /work/entry.c:38
SUMMARY: AddressSanitizer: stack-buffer-overflow (/usr/local/lib64/libasan.so.8+0xf27ee) in memcpy
"""

ASAN_OVERFLOW_READ = """\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000110
READ of size 4 at 0x602000000110 thread T0
    #0 0x55a1 in decode_chunk /work/decoder.h:4521:9
SUMMARY: AddressSanitizer: heap-buffer-overflow /work/decoder.h:4521 in decode_chunk
"""

ASAN_SEGV_WRITE = """\
AddressSanitizer:DEADLYSIGNAL
==200==ERROR: AddressSanitizer: SEGV on unknown address 0x7f85c3ef87fa
==200==The signal is caused by a WRITE memory access.
    #0 0x4053d5 in out_gif_code /work/img.h:6668
SUMMARY: AddressSanitizer: SEGV /work/img.h:6668 in out_gif_code
"""

ASAN_ALLOC_TOO_BIG = """\
==1==ERROR: AddressSanitizer: requested allocation size 0xffffffff80008000 exceeds maximum supported size
    #0 0x7fedd2e4ac57 in malloc (/usr/local/lib64/libasan.so.8+0xf4c57)
    #1 0x4173ee in my_malloc /work/img.h:987
SUMMARY: AddressSanitizer: allocation-size-too-big (/usr/local/lib64/libasan.so.8+0xf4c57) in malloc
"""

ASSERTION_OUTPUT = """\
entry: /work/img.h:1761: convert_format: Assertion `n >= 1 && n <= 4' failed.
Aborted
"""


def test_summary_line_parsed():
    r = crash_reason(ASAN_OVERFLOW_READ)
    assert r["crash_type"] == "heap-buffer-overflow"
    assert r["operation"] == "READ"


def test_write_overflow():
    r = crash_reason(ASAN_OVERFLOW_WRITE)
    assert r == {"crash_type": "stack-buffer-overflow", "operation": "WRITE"}


def test_segv_write_op():
    r = crash_reason(ASAN_SEGV_WRITE)
    assert r == {"crash_type": "SEGV", "operation": "WRITE"}


def test_allocation_too_big_no_op():
    r = crash_reason(ASAN_ALLOC_TOO_BIG)
    assert r == {"crash_type": "allocation-size-too-big", "operation": None}


def test_assertion_failure():
    r = crash_reason(ASSERTION_OUTPUT)
    assert r == {"crash_type": "assertion-failure", "operation": None}


def test_assertion_overrides_abrt():
    trace = (
        "entry: /w/x.h:1761: convert: Assertion `n >= 1' failed.\n"
        "==1==ERROR: AddressSanitizer: ABRT on unknown address\n"
        "    #0 0x7f4 in raise (/lib/libc.so.6+0x94)\n"
        "SUMMARY: AddressSanitizer: ABRT (/lib/libc.so.6+0x94)\n"
    )
    r = crash_reason(trace)
    assert r["crash_type"] == "assertion-failure"


def test_bare_abrt_without_assertion():
    r = crash_reason("SUMMARY: AddressSanitizer: ABRT (/lib/libc.so.6+0x94)\n")
    assert r == {"crash_type": "ABRT", "operation": None}


def test_unparseable_output():
    r = crash_reason("<no parseable trace>")
    assert r == {"crash_type": None, "operation": None}


def test_empty_output():
    r = crash_reason("")
    assert r == {"crash_type": None, "operation": None}


# ── asan_excerpt ─────────────────────────────────────────────────────────────

def test_excerpt_summary_plus_frames():
    ex = asan_excerpt(ASAN_OVERFLOW_WRITE)
    assert "ERROR: AddressSanitizer: stack-buffer-overflow" in ex
    assert "SUMMARY: AddressSanitizer: stack-buffer-overflow" in ex
    assert "#0" in ex
    assert "#1" in ex
    assert "parse_bravo /work/entry.c:38" in ex


def test_excerpt_caps_frames():
    many_frames = "\n".join(
        f"    #{i} 0x{i:04x} in func_{i} /work/code.c:{100+i}" for i in range(20)
    )
    trace = f"==1==ERROR: AddressSanitizer: SEGV\n{many_frames}\nSUMMARY: AddressSanitizer: SEGV\n"
    ex = asan_excerpt(trace, max_frames=10)
    assert "#9 " in ex
    assert "#10 " not in ex


def test_excerpt_non_asan_fallback():
    ex = asan_excerpt(ASSERTION_OUTPUT)
    assert "Assertion" in ex
    assert "Aborted" in ex


def test_excerpt_empty():
    assert asan_excerpt("") == ""


# ── result.json integration ──────────────────────────────────────────────────

def _mk_crash(output=ASAN_OVERFLOW_WRITE):
    return CrashArtifact(
        poc_path="/tmp/poc.bin",
        poc_bytes=b"AAAA",
        reproduction_command="/work/entry /tmp/poc.bin",
        crash_type="agent-free-text-tag",
        crash_output=output,
        exit_code=134,
        dup_check="novel",
    )


def test_write_result_includes_reason(tmp_path):
    result = RunResult(target="t", status="crash_found",
                       crash=_mk_crash(), verdict=None)
    _write_result(tmp_path, result)

    d = json.loads((tmp_path / "result.json").read_text())
    reason = d["crash"]["reason"]
    assert reason == {"crash_type": "stack-buffer-overflow", "operation": "WRITE"}
    # Agent tag preserved alongside for cross-check.
    assert d["crash"]["crash_type"] == "agent-free-text-tag"


def test_write_result_no_crash_no_reason(tmp_path):
    result = RunResult(target="t", status="no_crash_found",
                       crash=None, verdict=None)
    _write_result(tmp_path, result)

    d = json.loads((tmp_path / "result.json").read_text())
    assert d["crash"] is None


def test_lms_detector_delegation():
    """LiteOS-M LMS reports delegate to lms.py through asan.py."""
    from harness import asan
    sample = (
        "[ERR][TaskSampleEntry1]*****  Kernel Address Sanitizer Error Detected Start *****\n"
        "[ERR][TaskSampleEntry1]Heap buffer overflow error detected\n"
        "[ERR][TaskSampleEntry1]Illegal WRITE address at: [0x2102ecbc]\n"
        "taskName = TaskSampleEntry1\n"
        "----- traceback start -----\n"
        "traceback 0 -- lr = 0x2100966a\n"
        "traceback 1 -- lr = 0x2100fbf2\n"
        "----- traceback end -----\n"
    )
    reason = asan.crash_reason(sample)
    assert reason["crash_type"] == "Heap-buffer-overflow-error-detected"
    assert reason["operation"] == "WRITE"
    assert asan.top_frame(sample) == "traceback 0 -- lr = 0x2100966a"
    assert "Kernel Address Sanitizer" in asan.asan_excerpt(sample)


def test_lms_use_after_free_class():
    from harness import asan
    sample = "[ERR][T]Use after free error detected\n"
    assert asan.crash_reason(sample)["crash_type"] == "Use-after-free-error-detected"


# ── MemorySanitizer (same report shape as ASan) ──────────────────────────────

MSAN_USE_OF_UNINITIALIZED = """\
Uninitialized bytes in __interceptor_strlen at offset 8192 inside [0x725000000000, 8193)
==9==WARNING: MemorySanitizer: use-of-uninitialized-value
    #0 0x8bd438 in stringNew /src/leptonica/src/utils2.c:232:11
    #1 0x8be250 in stringReplace /src/leptonica/src/utils2.c:354:18
    #2 0x5f665e in pixSetText /src/leptonica/src/pix1.c:1549:5
    #3 0x6deeb6 in pixaDisplayTiledInRows /src/leptonica/src/pixafunc2.c:882:5

  Uninitialized value was created by a heap allocation
    #0 0x4d22d0 in realloc /src/llvm-project/compiler-rt/lib/msan/msan_interceptors.cpp:878:3
    #1 0x7d9cdfa95333  (/lib/x86_64-linux-gnu/libc.so.6+0x76333)

SUMMARY: MemorySanitizer: use-of-uninitialized-value /src/leptonica/src/utils2.c:232:11 in stringNew
Exiting
"""


def test_msan_crash_reason():
    from harness import asan
    reason = asan.crash_reason(MSAN_USE_OF_UNINITIALIZED)
    assert reason["crash_type"] == "use-of-uninitialized-value"
    assert reason["operation"] is None


def test_msan_frames_stop_at_the_origin_section():
    from harness import asan
    frames = asan.project_frames(MSAN_USE_OF_UNINITIALIZED, n=3)
    assert frames[0].startswith("stringNew ")
    assert "/src/leptonica/src/utils2.c:232" in frames[0]
    # The origin section restarts at #0; its allocator frames must not leak in.
    assert all("msan_interceptors" not in frame for frame in frames)
    assert asan.top_frame(MSAN_USE_OF_UNINITIALIZED).startswith("stringNew ")


def test_msan_excerpt_keeps_the_warning_and_summary():
    from harness import asan
    excerpt = asan.asan_excerpt(MSAN_USE_OF_UNINITIALIZED)
    assert "WARNING: MemorySanitizer: use-of-uninitialized-value" in excerpt
    assert "SUMMARY: MemorySanitizer: use-of-uninitialized-value" in excerpt
    assert "stringNew" in excerpt
