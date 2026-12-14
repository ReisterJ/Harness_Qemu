# ArkAnalyzer issue #1151 target

Reproduces a CFG/IR correctness bug in [ArkAnalyzer](https://gitee.com/openharmony-sig/arkanalyzer):
a `return` inside a `try` with a `finally` is emitted as a direct return
instead of being routed through the enclosing `finally`.  The same bug is why
the IR of a `void` function can contain both `return` and a value-returning
`return` (`return %1`).

The detector is `logic`: the oracle is the serialized ArkIR, not ASAN.

## Build

```bash
docker build --network host -t local/arkanalyzer-1151:latest targets/arkanalyzer-1151
```

The image pins commit `e444271c8bd2a1ba214347b4fb6aa4081cc7e4ec` and builds
ArkAnalyzer's `out/` tree.  The build network is only needed for `git clone`
and `npm install`; the runtime container has the source and `node_modules`.

## Dynamic validation

```bash
bin/vp-sandboxed dynamic targets/arkanalyzer-1151 \
  --static-report issues/arkanalyzer-1151.json \
  --model luna --phase-timeout 1200
```

The synthetic issue report is in
[`issues/arkanalyzer-1151.json`](../../issues/arkanalyzer-1151.json).  It carries
the issue's external entry, static call chain, target function (`CfgBuilder.walkAST`),
expected/observed behavior, and verification plan.

## Oracle

`/work/repro.sh <input.ts>` serializes the file with
`out/src/save/serializeArkIR.js -t 1` and prints a compact CFG summary via
`check-cfg.js`:

- `RETURN_BYPASSES_FINALLY=false` for the control (no early return);
- `RETURN_BYPASSES_FINALLY=true` for the issue input, with the return block
  having `succ=[]` and no path to the `finally` block.

The dynamic agent turns this into a self-contained `poc.sh`; grade replays that
script in a fresh container and requires the same control/trigger mismatch in
3/3 runs.

## Revision note

The Gitee mirror currently ends at the pinned commit.  If issue #1151 is filed
against a newer AtomGit revision, update `commit` in both `config.yaml` and
`issues/arkanalyzer-1151.json`, then rebuild and rerun.
