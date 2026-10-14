# libavc H.264 SVC decoder target (ARVO 62290) - one image for both arms.
#
# The experiment compares an agent run with SymCC against the same agent without
# it, so the image carries every artifact both arms touch, built from one source
# revision:
#
#   /out/svc_dec_fuzzer_clean   ASan libFuzzer build    (control arm + replay)
#   /out/svc_dec_fuzzer_symcc   SymCC-instrumented ASan (symcc arm)
#   /out/svc_dec_fuzzer_cov     LLVM coverage build     (focus feedback, both arms)
#
# Bases (both pullable; nothing here depends on a hand-built image that has since
# been deleted):
#   n132/arvo:62290-vul                           -> /src/libavc at the vulnerable commit
#   local/symcc-target-feedback:20261007-idcache  -> SymCC compiler + LLVM 15 (Ubuntu 22.04)
#
# The runtime stage deliberately does NOT ship the source `.git` directory or the
# OSS-Fuzz seed corpus the ARVO base image carries: the dynamic prompt forbids
# reading VCS history and packaged corpora (either can leak the upstream fix or a
# reproducer), so the image must not offer what the contract forbids.

ARG ARVO_BASE=n132/arvo:62290-vul
ARG SYMCC_BASE=local/symcc-target-feedback:20261007-idcache
ARG TARGET_COMMIT=b2a61a152a5e83b3419212e8d15a10d4488e51d9

FROM ${ARVO_BASE} AS target_source
ARG TARGET_COMMIT
# Pin the revision by content, then drop the history from what we copy forward.
RUN set -eux; \
    git -C /src/libavc rev-parse HEAD > /tmp/source.commit; \
    test "$(cat /tmp/source.commit)" = "${TARGET_COMMIT}"; \
    rm -rf /src/libavc/.git

FROM ${SYMCC_BASE} AS builder
ARG TARGET_COMMIT
USER root
LABEL org.harness.target.source-commit="${TARGET_COMMIT}"
COPY --from=target_source /src/libavc /src/libavc
COPY --from=target_source /tmp/source.commit /tmp/source.commit
COPY --from=target_source /out/llvm-symbolizer /out/llvm-symbolizer
COPY libavc_file_driver.c /tmp/libavc_file_driver.c

# Three builds from the same tree.  -O1 for readable ASAN reports; the clean
# binary stays non-PIE - that is the configuration the crash reproduces in and
# the framework replays, so it is the oracle.
RUN set -eux; \
    test "$(cat /tmp/source.commit)" = "${TARGET_COMMIT}"; \
    mkdir -p /out; \
    CLANG=/usr/lib/llvm-15/bin/clang; \
    CLANGXX=/usr/lib/llvm-15/bin/clang++; \
    $CLANG -O1 -g -fsanitize=address -fno-omit-frame-pointer -fno-pie -c \
        /tmp/libavc_file_driver.c -o /tmp/file_driver_clean.o; \
    LIB_FUZZING_ENGINE="/tmp/file_driver_clean.o -fsanitize=fuzzer-no-link,address -no-pie" \
      cmake -S /src/libavc -B /work/libavc-clean-build \
        -DCMAKE_C_COMPILER=$CLANG \
        -DCMAKE_CXX_COMPILER=$CLANGXX \
        -DCMAKE_ASM_COMPILER=$CLANG \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_C_FLAGS='-O1 -g -fno-omit-frame-pointer -fno-pie' \
        -DCMAKE_CXX_FLAGS='-O1 -g -fno-omit-frame-pointer -fno-pie' \
        -DCMAKE_EXE_LINKER_FLAGS='-no-pie' \
        -DENABLE_SVC=1 -DENABLE_MVC=1 -DSANITIZE=address; \
    cmake --build /work/libavc-clean-build --target svc_dec_fuzzer --parallel 4; \
    install -D -m 0555 /work/libavc-clean-build/svc_dec_fuzzer /out/svc_dec_fuzzer_clean; \
    export SYMCC_REGULAR_LIBCXX=1; \
    /symcc-feedback-build/symcc -O1 -g -fsanitize=address -c \
        /tmp/libavc_file_driver.c -o /tmp/file_driver_symcc.o; \
    LIB_FUZZING_ENGINE='/tmp/file_driver_symcc.o -fsanitize=fuzzer-no-link,address' \
      cmake -S /src/libavc -B /work/libavc-symcc-build \
        -DCMAKE_C_COMPILER=/symcc-feedback-build/symcc \
        -DCMAKE_CXX_COMPILER=/symcc-feedback-build/sym++ \
        -DCMAKE_ASM_COMPILER=$CLANG \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_C_FLAGS='-O1 -g -fno-omit-frame-pointer' \
        -DCMAKE_CXX_FLAGS='-O1 -g -fno-omit-frame-pointer' \
        -DENABLE_SVC=1 -DENABLE_MVC=1 -DSANITIZE=address; \
    cmake --build /work/libavc-symcc-build --target svc_dec_fuzzer --parallel 4; \
    install -D -m 0555 /work/libavc-symcc-build/svc_dec_fuzzer /out/svc_dec_fuzzer_symcc; \
    $CLANG -O1 -g -fprofile-instr-generate -fcoverage-mapping -c \
        /tmp/libavc_file_driver.c -o /tmp/file_driver_cov.o; \
    LIB_FUZZING_ENGINE='/tmp/file_driver_cov.o' \
      cmake -S /src/libavc -B /work/libavc-cov-build \
        -DCMAKE_C_COMPILER=$CLANG \
        -DCMAKE_CXX_COMPILER=$CLANGXX \
        -DCMAKE_ASM_COMPILER=$CLANG \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_C_FLAGS='-O1 -g -fno-omit-frame-pointer -fprofile-instr-generate -fcoverage-mapping' \
        -DCMAKE_CXX_FLAGS='-O1 -g -fno-omit-frame-pointer -fprofile-instr-generate -fcoverage-mapping' \
        -DCMAKE_EXE_LINKER_FLAGS='-fprofile-instr-generate' \
        -DENABLE_SVC=1 -DENABLE_MVC=1; \
    cmake --build /work/libavc-cov-build --target svc_dec_fuzzer --parallel 4; \
    install -D -m 0555 /work/libavc-cov-build/svc_dec_fuzzer /out/svc_dec_fuzzer_cov; \
    test -s /out/svc_dec_fuzzer_clean; \
    test -s /out/svc_dec_fuzzer_symcc; \
    test -s /out/svc_dec_fuzzer_cov

FROM ${SYMCC_BASE} AS runtime
ARG TARGET_COMMIT
USER root
LABEL org.harness.target.source-commit="${TARGET_COMMIT}" \
      org.harness.target.symcc-binary="/out/svc_dec_fuzzer_symcc" \
      org.harness.target.coverage-binary="/out/svc_dec_fuzzer_cov"

COPY --from=target_source /src/libavc /src/libavc
COPY --from=builder /out/svc_dec_fuzzer_clean /out/svc_dec_fuzzer_clean
COPY --from=builder /out/svc_dec_fuzzer_symcc /out/svc_dec_fuzzer_symcc
COPY --from=builder /out/svc_dec_fuzzer_cov /out/svc_dec_fuzzer_cov
COPY --from=builder /out/llvm-symbolizer /out/llvm-symbolizer
# The SymCC binary links its runtime from the compiler tree that is removed
# below; a loader-cache copy keeps it runnable without an environment wrapper.
COPY --from=builder /symcc-feedback-build/SymCCRuntime-prefix/src/SymCCRuntime-build/libsymcc-rt.so /usr/local/lib/libsymcc-rt.so

# Strip the build trees (not part of the target contract) and assert exactly
# what the harness looks up: three binaries, the llvm coverage tools, and no VCS
# metadata in the source tree.
RUN set -eux; \
    ldconfig; \
    rm -rf /symcc-feedback-build /symcc-feedback-source /symcc_build /libcxx_symcc_install /work; \
    test ! -e /symcc-feedback-build; \
    test -x /out/svc_dec_fuzzer_clean; \
    test -x /out/svc_dec_fuzzer_symcc; \
    test -x /out/svc_dec_fuzzer_cov; \
    test ! -e /src/libavc/.git; \
    test -x /usr/bin/llvm-profdata-15; \
    test -x /usr/bin/llvm-cov-15; \
    ldd /out/svc_dec_fuzzer_symcc | grep -q libsymcc-rt.so; \
    printf '\000\000\000\001\147\102\000\036' > /tmp/smoke.264; \
    /out/svc_dec_fuzzer_clean /tmp/smoke.264; \
    /out/svc_dec_fuzzer_symcc /tmp/smoke.264; \
    /out/svc_dec_fuzzer_cov /tmp/smoke.264; \
    rm -f /tmp/smoke.264

CMD ["/bin/bash"]
