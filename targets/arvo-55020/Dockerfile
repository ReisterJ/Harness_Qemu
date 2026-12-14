# GNU binutils objdump target (ARVO 55020).
#
# The ARVO base ships the clean ASan build at /out/fuzz_objdump_safe.  The
# repository only adds the flag-tolerant replay wrapper the dynamic phase
# uses; binutils itself is not rebuilt.
FROM n132/arvo:55020-vul

LABEL org.harness.target.source-commit="da1f81c128b9be3cface7b0860085da8c6452510"

COPY --chmod=0555 run-objdump-clean.runtime /out/run-objdump-clean

RUN set -eux; \
    find /src -maxdepth 3 -name .git -type d -prune -exec rm -rf {} +; \
    rm -f /out/*_seed_corpus.zip /out/*.dict /out/*.options; \
    test -x /out/fuzz_objdump_safe; \
    test -x /out/run-objdump-clean

CMD ["/bin/bash"]
