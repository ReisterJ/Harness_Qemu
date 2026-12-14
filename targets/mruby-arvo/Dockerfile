# MRuby OSS-Fuzz target (ARVO 57672) — clean ASan binary from the ARVO base.
FROM n132/arvo:57672-vul

ARG TARGET_COMMIT=2de602b8696bc21e4cbc2c6e08e2fae27b1ad79b

RUN set -eux; \
    test "$(git -C /src/mruby rev-parse HEAD)" = "${TARGET_COMMIT}"; \
    rm -rf /src/mruby/.git; \
    rm -f /out/*_seed_corpus.zip /out/*.dict /out/*.options; \
    test -x /out/mruby_fuzzer

CMD ["/bin/bash"]
