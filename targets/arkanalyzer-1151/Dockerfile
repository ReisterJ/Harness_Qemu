FROM node:20-bookworm
WORKDIR /work

RUN apt-get update && \
    apt-get install -y --no-install-recommends git ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Pin the analyzer at the revision where issue #1151 reproduces.  The repo is
# cloned at build time so the runtime container needs no network.
RUN git clone https://gitee.com/openharmony-sig/arkanalyzer.git /work/arkanalyzer && \
    cd /work/arkanalyzer && \
    git checkout e444271c8bd2a1ba214347b4fb6aa4081cc7e4ec && \
    npm install && \
    # The lockfile resolves @types/node 26, whose syntax this project's
    # TypeScript cannot parse.  Pin the Node 20 declarations before building.
    npm install --save-dev @types/node@20 && \
    npm run build -- --skipLibCheck

COPY repro.sh /work/repro.sh
COPY check-cfg.js /work/check-cfg.js
RUN chmod +x /work/repro.sh

CMD ["/bin/bash"]
