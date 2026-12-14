#!/bin/sh
# Serialize one TypeScript file with ArkAnalyzer and summarize the CFG.
# Usage: /work/repro.sh <input.ts> [output-dir]
set -eu

input="$1"
outdir="${2:-/tmp/ark-out}"
mkdir -p "$outdir"
base=$(basename "$input")
out="$outdir/$base.json"

cd /work/arkanalyzer
node out/src/save/serializeArkIR.js "$input" "$out" -t 1
node /work/check-cfg.js "$out" foo
