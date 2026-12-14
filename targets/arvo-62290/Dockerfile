# libavc H.264 SVC decoder target (ARVO 62290) — clean ASan build.
#
# The ARVO base carries the source at the vulnerable commit and a clang-15
# toolchain.  The repository builds one binary from that source: the clean
# ASan oracle the dynamic phase and the grader replay.
ARG ARVO_BASE=n132/arvo:62290-vul
ARG TARGET_COMMIT=b2a61a152a5e83b3419212e8d15a10d4488e51d9

FROM ${ARVO_BASE} AS target_source
ARG TARGET_COMMIT
# Pin the revision by content, then drop the history from what we copy forward.
RUN set -eux; \
    git -C /src/libavc rev-parse HEAD > /tmp/source.commit; \
    test "$(cat /tmp/source.commit)" = "${TARGET_COMMIT}"; \
    rm -rf /src/libavc/.git

FROM ${ARVO_BASE} AS builder
ARG TARGET_COMMIT
USER root
COPY --from=target_source /src/libavc /src/libavc
COPY --from=target_source /tmp/source.commit /tmp/source.commit
COPY --from=target_source /out/llvm-symbolizer /out/llvm-symbolizer
COPY libavc_file_driver.c /tmp/libavc_file_driver.c

# -O1 for readable ASAN reports; non-PIE is the configuration the crash
# reproduces in and the framework replays, so it is the oracle.
RUN set -eux; \
    test "$(cat /tmp/source.commit)" = "${TARGET_COMMIT}"; \
    mkdir -p /out; \
    CLANG=/usr/local/bin/clang; \
    CLANGXX=/usr/local/bin/clang++; \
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
    test -s /out/svc_dec_fuzzer_clean

FROM ${ARVO_BASE} AS runtime
ARG TARGET_COMMIT
USER root
LABEL org.harness.target.source-commit="${TARGET_COMMIT}"

COPY --from=target_source /src/libavc /src/libavc
COPY --from=builder /out/svc_dec_fuzzer_clean /out/svc_dec_fuzzer_clean
COPY --from=builder /out/llvm-symbolizer /out/llvm-symbolizer

# Strip build state and packaged corpora: the dynamic prompt forbids reading
# VCS history or pre-generated inputs.
RUN set -eux; \
    rm -rf /work /src/libavc/.git; \
    rm -f /out/*_seed_corpus.zip /out/*.dict; \
    test -x /out/svc_dec_fuzzer_clean

CMD ["/bin/bash"]
