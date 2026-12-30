# Build context: repository root. x86-64 only.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS lean
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev libpq-dev zstd \
    && rm -rf /var/lib/apt/lists/*
# The same release as core/lean-toolchain, pinned by checksum instead of installed through elan.
ARG LEAN_VERSION=4.37.1
ARG LEAN_SHA256=dd354d8f12414de3ca9c53290c70c38f4272bd6d6c9b659da24fd3438873bea1
RUN curl -fsSL -o /tmp/lean.tar.zst \
        "https://github.com/leanprover/lean4/releases/download/v${LEAN_VERSION}/lean-${LEAN_VERSION}-linux.tar.zst" \
    && echo "${LEAN_SHA256}  /tmp/lean.tar.zst" | sha256sum -c - \
    && mkdir /opt/lean \
    && tar -C /opt/lean --strip-components=1 --zstd -xf /tmp/lean.tar.zst \
    && rm /tmp/lean.tar.zst
ENV PATH=/opt/lean/bin:$PATH

FROM lean AS build
WORKDIR /src/core
COPY core ./
# An image is only built from an engine whose proofs and tests pass.
COPY fixtures /src/fixtures
RUN grep -qx "leanprover/lean4:v${LEAN_VERSION}" lean-toolchain \
    && ./test.sh \
    && lake build configguard-server \
    && strip .lake/build/bin/configguard-server

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS cli
COPY --from=build /src/core/.lake/build/bin/configguard /usr/local/bin/configguard
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/configguard"]

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq5 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin configguard
COPY --from=build /src/core/.lake/build/bin/configguard-server /usr/local/bin/configguard-server
COPY deploy/api-entrypoint.sh /usr/local/bin/api-entrypoint
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["api-entrypoint"]
# Bash can open TCP connections, which saves installing an HTTP client.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=1s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /api/v1/health HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3 && head -n 1 <&3 | grep -q ' 200 '"]
