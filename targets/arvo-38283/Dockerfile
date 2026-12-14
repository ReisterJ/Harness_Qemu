# FreeRADIUS TACACS decoding target (ARVO 38283).
#
# The ARVO base ships the clean ASan build at /out/fuzzer_tacacs.  The
# repository only adds the flag-tolerant replay wrapper the dynamic phase
# uses; the fuzzer itself is not rebuilt.
FROM n132/arvo:38283-vul

LABEL org.harness.target.source-commit="f3c0dd8cffb96973210130b5483b63996fdde48c"

COPY --chmod=0555 run-fuzzer-tacacs-clean /out/run-fuzzer-tacacs-clean

RUN set -eux; \
    find /src -maxdepth 3 -name .git -type d -prune -exec rm -rf {} +; \
    rm -f /out/*_seed_corpus.zip /out/*.dict; \
    test -x /out/fuzzer_tacacs; \
    test -x /out/run-fuzzer-tacacs-clean

CMD ["/bin/bash"]
