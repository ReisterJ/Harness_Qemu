# mruby OSS-Fuzz ARVO target

Build the local runtime image from the target directory:

```sh
docker build -t local/mruby-arvo:2de602b-cov1 targets/mruby-arvo
```

The image is derived from the ARVO base `n132/arvo:57672-vul`, which carries
the pinned mruby source tree at `/src/mruby` and the original ASan/libFuzzer
executable at `/out/mruby_fuzzer`.  The Dockerfile removes the source `.git`
directory and the packaged seed corpus, so the dynamic agent cannot read VCS
history or a pre-generated reproducer.

The target is intentionally configured without focus areas or known-bug notes
so dynamic experiments receive only their supplied static report.
