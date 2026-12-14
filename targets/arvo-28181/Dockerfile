# leptonica pageseg fuzzer target (ARVO 28181) — MSan clean binary.
#
# The ARVO base already ships the MemorySanitizer build of the target; the
# repository does not rebuild it because its MSan instrumentation requires
# every bundled dependency to be built with the same sanitizer.
FROM n132/arvo:28181-vul

ARG TARGET_COMMIT=e6f9d395a5323ffef78482cdeaf75b76e810569e

RUN set -eux; \
    test "$(git -C /src/leptonica rev-parse HEAD)" = "${TARGET_COMMIT}"; \
    find /src -maxdepth 3 -name .git -type d -prune -exec rm -rf {} +; \
    rm -f /out/*_seed_corpus.zip /out/*.dict; \
    test -x /out/pageseg_fuzzer

CMD ["/bin/bash"]
