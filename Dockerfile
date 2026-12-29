# Images of a release: `hub` runs the hub; `host` only carries the files that a host needs (nothing runs in it).
# Both are cross-compiled, so either machine can build them: docker buildx build --platform linux/arm64 --target hub .
FROM --platform=$BUILDPLATFORM rust:1.100-slim-trixie AS build
ARG TARGETARCH
WORKDIR /src
RUN case "$TARGETARCH" in amd64) gcc=x86-64 rust=x86_64 ;; arm64) gcc=aarch64 rust=aarch64 ;; *) echo "no support for $TARGETARCH" >&2; exit 1 ;; esac \
    && if [ "$TARGETARCH" != "$(dpkg --print-architecture)" ]; then \
         apt-get update -qq && apt-get install -y -qq --no-install-recommends "gcc-$gcc-linux-gnu" "libc6-dev-$TARGETARCH-cross" >/dev/null; fi \
    && rustup target add "$rust-unknown-linux-gnu" && echo "$rust-unknown-linux-gnu" > /target
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY web/dist web/dist
COPY systemd systemd
# Shown by `nedry version`.
ARG NEDRY_COMMIT=
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target,id=nedry-release-$TARGETARCH \
    t=$(cat /target) && cargo build --release --locked --target "$t" -p nedry -p nedry-hub -p nedry-notify \
    && mkdir /out && cp "target/$t/release/nedry" "target/$t/release/nedry-hub" "target/$t/release/nedry-notify" /out/

FROM scratch AS host
COPY --from=build /out/nedry /out/nedry-notify /
COPY LICENSE /

# Distroless: no shell. It has the certificate authorities that push notifications need.
FROM gcr.io/distroless/cc-debian13:nonroot AS hub
COPY --from=build /out/nedry-hub /usr/local/bin/nedry-hub
COPY LICENSE /
ENTRYPOINT ["/usr/local/bin/nedry-hub"]
