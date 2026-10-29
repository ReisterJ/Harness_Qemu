# Seeds

`svc-two-layer-64x64.bin` — 206 bytes: a 10-byte fuzzer control prefix followed by
a three-frame, two-spatial-layer SVC stream.

Its only purpose is to let the pre-hunt instrumentation pass prove that the
checkpoints it just inserted are actually reached. Without it the pass runs on
whatever input it can invent, and an unverified probe is indistinguishable from
a probe on a path the input never takes.

## How it was made

Deterministic, from this target's own encoder:

```sh
cmake -S /src/libavc -B /tmp/enc -DENABLE_SVC=ON -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/enc -j"$(nproc)" --target svcenc
python3 -c 'from pathlib import Path; Path("/tmp/flat.yuv").write_bytes(bytes(64*64*3//2*3))'
/tmp/enc/svcenc --input /tmp/flat.yuv --output /tmp/raw.264 \
  --width 64 --height 64 --num_frames 3 \
  --num_spatial_layers 2 --spatial_res_ratio 2.0 --num_temporal_layers 1 \
  --max_level 42 --entropy 0 --profile BASE --rc 0 --qp_i 30 --qp_p 30 --num_cores 1
```

The 10-byte prefix is not container syntax — it is how `svc_dec_fuzzer.cpp`
picks the codec configuration from the input bytes:

| offset | field | value here | effect |
| --- | --- | --- | --- |
| 6 | `OFFSET_COLOR_FORMAT` | 0 | first supported colour format |
| 7 | `OFFSET_NUM_CORES` | 1 | 2 cores |
| 8 | `OFFSET_ARCH` | 0 | first supported architecture |
| 9 | `OFFSET_TGT_LAYER` | 1 | **decode the enhancement layer** |

Byte 9 is load-bearing. With `tgtLayer = 0` the decoder targets the base layer
only and never parses the enhancement slice, so every SVC checkpoint stays dark
even though the stream looks correct — measured, not assumed.

The remaining 196 bytes hold SPS, subset SPS, two PPS, and three access units
each carrying an SVC prefix (type 14), a base slice and a type-20 enhancement
slice.

## What it reaches

Run on a build instrumented at the entry points:

```text
reached checkpoints (in first-seen order):
  video_decode  x11
  parse_epslice
  enh_cavlc
```

## Rules

- It must not crash. A seed that crashes would hand the answer to the phase that
  is supposed to reason about reachability.
- It is not a reproducer and must never be treated as one.
