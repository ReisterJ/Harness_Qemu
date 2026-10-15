# leptonica pageseg fuzzer target (ARVO 28181) — MSan clean binary plus the
# two feedback builds (SymCC, LLVM coverage) used by the execution protocol.
#
#   /out/pageseg_fuzzer        -> MemorySanitizer build (ARVO-provided, verbatim)
#   /out/pageseg_fuzzer_symcc  -> SymCC-instrumented build, file driver
#   /out/pageseg_fuzzer_cov    -> clang-15 coverage build, file driver
#
# The clean oracle is copied out of the ARVO image instead of being rebuilt:
# its MSan instrumentation needs every one of the eight bundled dependencies
# to be built with the same sanitizer, and the ARVO image already did that.
# The feedback builds do not need MSan — they only have to explore paths and
# produce testcases — so they are built from the pristine source tree with
# the toolchain the base image carries.
#
# The ARVO source tree still holds object files from its own build; every
# repository is reset to its checked-out commit so `make` cannot reuse them.
#
# jbigkit's Makefile hard-codes CC=gcc for its compile steps, so its link
# steps only inherit the exported LDFLAGS — clang-only profile flags such as
# -fprofile-instr-generate would make gcc fail there and leave libjbig.a
# unbuilt, which in turn breaks leptonica's configure.  That single make
# line therefore clears LDFLAGS; the static library it produces is fine
# either way (nothing in the fuzzed code path uses JBIG).

FROM n132/arvo:28181-vul AS target-source
ARG TARGET_COMMIT=e6f9d395a5323ffef78482cdeaf75b76e810569e
RUN test "$(git -C /src/leptonica rev-parse HEAD)" = "${TARGET_COMMIT}" \
    && test -x /out/pageseg_fuzzer

FROM local/symcc-target-feedback:20261007-idcache AS toolchain
USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       autoconf automake libtool libtool-bin pkg-config nasm git \
    && rm -rf /var/lib/apt/lists/*

FROM toolchain AS common
USER root
COPY --from=target-source /src/ /src/
COPY pageseg_file_driver.c /tmp/pageseg_file_driver.c
RUN set -eux; \
    for dep in zlib zstd jbigkit libjpeg-turbo libpng libwebp libtiff leptonica; do \
      git -C "/src/${dep}" clean -dfx -q; \
      git -C "/src/${dep}" checkout -q -- .; \
    done; \
    sed -i 's|for f in \$SRC/leptonica/prog/fuzzing/\*_fuzzer.cc; do|for f in \$SRC/leptonica/prog/fuzzing/pageseg_fuzzer.cc; do|' \
      /src/leptonica/prog/fuzzing/oss-fuzz-build.sh; \
    grep -q 'for f in \$SRC/leptonica/prog/fuzzing/pageseg_fuzzer.cc; do' \
      /src/leptonica/prog/fuzzing/oss-fuzz-build.sh; \
    sed -i 's|^make -j$(nproc) lib$|LDFLAGS= make -j$(nproc) lib|' \
      /src/leptonica/prog/fuzzing/oss-fuzz-build.sh; \
    grep -q '^LDFLAGS= make -j$(nproc) lib$' \
      /src/leptonica/prog/fuzzing/oss-fuzz-build.sh; \
    sed -n '1,/^# leptonica$/p' /src/leptonica/prog/fuzzing/oss-fuzz-build.sh > /tmp/deps-only.sh; \
    sed -n '/^# leptonica$/,$p' /src/leptonica/prog/fuzzing/oss-fuzz-build.sh > /tmp/lept-only.sh; \
    grep -q '^# libz$' /tmp/deps-only.sh; \
    grep -q 'LEPTONICA_LIBS' /tmp/lept-only.sh; \
    mkdir -p /out /work

FROM common AS symcc-target
USER root
ARG TARGET_COMMIT=e6f9d395a5323ffef78482cdeaf75b76e810569e
ENV CC="/symcc-feedback-build/symcc" \
    CXX="/symcc-feedback-build/sym++" \
    CCC="/symcc-feedback-build/sym++" \
    SRC="/src" \
    OUT="/out" \
    WORK="/work" \
    FUZZING_ENGINE="libfuzzer" \
    LIB_FUZZING_ENGINE="/tmp/pageseg-file-driver.o" \
    CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fno-pie -no-pie -Wno-unused-command-line-argument" \
    CXXFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -stdlib=libc++ -fno-pie -no-pie -Wno-unused-command-line-argument" \
    LDFLAGS="-no-pie" \
    SYMCC_FEEDBACK_MAP_DIR="/out/symcc-feedback-map-raw" \
    SYMCC_SOURCE_ROOT="/src/leptonica" \
    SYMCC_SOURCE_COMMIT="${TARGET_COMMIT}"
# The eight dependencies unrelated to the SPIX path are built with plain
# clang: the fuzzed code path (pixReadMemSpix and the pixa/boxa helpers)
# lives entirely inside leptonica, so the symbolic input never needs to
# cross into them — and running libtiff's C++ sources through the SymCC
# pass takes unbounded time (observed: >20 min on tif_stream.cxx).
RUN set -eux; \
    CC=/usr/lib/llvm-15/bin/clang \
    CXX=/usr/lib/llvm-15/bin/clang++ \
    CCC=/usr/lib/llvm-15/bin/clang++ \
    CFLAGS="-O1 -g -fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION" \
    CXXFLAGS="-O1 -g -fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION" \
    LDFLAGS="" \
    bash -e /tmp/deps-only.sh

RUN set -eux; \
    mkdir -p "$SYMCC_FEEDBACK_MAP_DIR"; \
    /symcc-feedback-build/symcc -O1 -g -fno-pie -c \
      /tmp/pageseg_file_driver.c -o /tmp/pageseg-file-driver.o; \
    cd /src/leptonica; bash -e /tmp/lept-only.sh; \
    install -D -m 0555 /out/pageseg_fuzzer /out/pageseg_fuzzer_symcc; \
    find /out/symcc-feedback-map-raw -type f -name '*.jsonl' -print0 \
      | sort -z | xargs -0 -r cat > /out/symcc-feedback-map.jsonl; \
    test -s /out/pageseg_fuzzer_symcc; \
    readelf -h /out/pageseg_fuzzer_symcc | grep -Eq 'Type:[[:space:]]+EXEC'

FROM common AS coverage-target
USER root
ENV CC="/usr/lib/llvm-15/bin/clang" \
    CXX="/usr/lib/llvm-15/bin/clang++" \
    CCC="/usr/lib/llvm-15/bin/clang++" \
    SRC="/src" \
    OUT="/out" \
    WORK="/work" \
    FUZZING_ENGINE="libfuzzer" \
    LIB_FUZZING_ENGINE="/tmp/pageseg-file-driver.o" \
    CFLAGS="-O1 -g -fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fno-pie -no-pie -Wno-unused-command-line-argument -fprofile-instr-generate -fcoverage-mapping" \
    CXXFLAGS="-O1 -g -fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -fno-pie -no-pie -Wno-unused-command-line-argument -fprofile-instr-generate -fcoverage-mapping" \
    LDFLAGS="-no-pie -fprofile-instr-generate"
RUN set -eux; \
    /usr/lib/llvm-15/bin/clang -O1 -g -fno-pie -fprofile-instr-generate -fcoverage-mapping \
      -c /tmp/pageseg_file_driver.c -o /tmp/pageseg-file-driver.o; \
    cd /src/leptonica; bash -e /src/build.sh; \
    install -D -m 0555 /out/pageseg_fuzzer /out/pageseg_fuzzer_cov; \
    test -s /out/pageseg_fuzzer_cov; \
    readelf -h /out/pageseg_fuzzer_cov | grep -Eq 'Type:[[:space:]]+EXEC'

FROM toolchain AS runtime
USER root
LABEL org.harness.target.source-commit="e6f9d395a5323ffef78482cdeaf75b76e810569e" \
      org.harness.target.symcc-binary="/out/pageseg_fuzzer_symcc" \
      org.harness.target.coverage-binary="/out/pageseg_fuzzer_cov"
COPY --from=target-source /out/pageseg_fuzzer /out/pageseg_fuzzer
COPY --from=common /src/ /src/
COPY --from=symcc-target /out/pageseg_fuzzer_symcc /out/pageseg_fuzzer_symcc
COPY --from=symcc-target /out/symcc-feedback-map.jsonl /out/symcc-feedback-map.jsonl
COPY --from=coverage-target /out/pageseg_fuzzer_cov /out/pageseg_fuzzer_cov
COPY --from=symcc-target /symcc-feedback-build/SymCCRuntime-prefix/src/SymCCRuntime-build/libsymcc-rt.so /usr/local/lib/libsymcc-rt.so
# sym++ links the feedback binary against the toolchain's shared libc++, which
# lives under /libcxx_symcc_install — a directory this stage removes.
COPY --from=symcc-target /libcxx_symcc_install/lib/x86_64-unknown-linux-gnu/libc++.so.1.0 /usr/local/lib/libc++.so.1.0
COPY --from=symcc-target /libcxx_symcc_install/lib/x86_64-unknown-linux-gnu/libc++abi.so.1.0 /usr/local/lib/libc++abi.so.1.0
# Smoke: the ARVO MSan binary segfaults on an empty input (a libFuzzer
# corner), so it is exercised via -help=1 instead; the two driver binaries
# exit 2 on a missing input file, which proves they start and reach their
# argument handling.  Finally a valid minimal SPIX input (1x1, 1bpp, built
# here and deleted right after) must yield SymCC testcases — this catches a
# silent loss of symbolic input, such as the _FILE_OFFSET_BITS=64 redirect
# of open() to open64() that SymCC's open-replacement does not match.
RUN set -eux; \
    rm -rf /symcc-feedback-build /symcc-feedback-source /symcc_build /libcxx_symcc_install; \
    rm -f /tmp/poc /tmp/pageseg_file_driver.c /tmp/pageseg-file-driver.o; \
    rm -rf /src/leptonica/.git /src/libpng/.git /src/libjpeg-turbo/.git \
           /src/libwebp/.git /src/zlib/.git /src/zstd/.git /src/jbigkit/.git \
           /src/libtiff/.git; \
    rm -f /out/*_seed_corpus.zip /out/*.dict; \
    chmod 0555 /out/pageseg_fuzzer /out/pageseg_fuzzer_symcc /out/pageseg_fuzzer_cov; \
    test -x /out/pageseg_fuzzer; \
    test -x /out/pageseg_fuzzer_symcc; \
    test -x /out/pageseg_fuzzer_cov; \
    ln -sf libc++.so.1.0 /usr/local/lib/libc++.so.1; \
    ln -sf libc++abi.so.1.0 /usr/local/lib/libc++abi.so.1; \
    ldconfig; \
    ldd /out/pageseg_fuzzer_symcc | grep -q libsymcc-rt.so; \
    ! ldd /out/pageseg_fuzzer_symcc | grep -q 'not found'; \
    test ! -e /src/leptonica/.git; \
    test -z "$(ls /out/*_seed_corpus.zip 2>/dev/null)"; \
    ex=0; timeout 20 /out/pageseg_fuzzer -help=1 >/dev/null 2>&1 || ex=$?; test "$ex" -ne 126 -a "$ex" -ne 127; \
    ex=0; timeout 20 /out/pageseg_fuzzer_symcc /nonexistent-input || ex=$?; test "$ex" -eq 2; \
    ex=0; LLVM_PROFILE_FILE=/tmp/smoke.profraw timeout 20 /out/pageseg_fuzzer_cov /nonexistent-input || ex=$?; test "$ex" -eq 2; \
    rm -f /tmp/smoke.profraw default.profraw; \
    printf 'spix\001\000\000\000\001\000\000\000\001\000\000\000\001\000\000\000\000\000\000\000\004\000\000\000\000\000\000\000' > /tmp/smoke-spix.bin; \
    mkdir -p /tmp/smoke-symcc-out; \
    SYMCC_INPUT_FILE=/tmp/smoke-spix.bin SYMCC_OUTPUT_DIR=/tmp/smoke-symcc-out timeout 60 /out/pageseg_fuzzer_symcc /tmp/smoke-spix.bin >/dev/null 2>&1 || true; \
    test "$(ls /tmp/smoke-symcc-out | wc -l)" -ge 1; \
    rm -rf /tmp/smoke-spix.bin /tmp/smoke-symcc-out; \
    command -v llvm-profdata-15 >/dev/null; \
    command -v llvm-cov-15 >/dev/null
