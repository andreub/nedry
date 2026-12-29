# Throwaway images for the demo: the hub and two pretend hosts.
FROM rust:1.100-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY web/dist web/dist
COPY systemd systemd
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked -p nedry -p nedry-hub -p nedry-notify && cp target/release/nedry target/release/nedry-hub target/release/nedry-notify /usr/local/bin/

FROM debian:trixie-slim AS demo
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates procps busybox >/dev/null && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1002 --create-home --shell /bin/bash bot \
    && useradd --system --uid 990 --shell /usr/sbin/nologin nedry-notify
COPY --from=build /usr/local/bin/nedry /usr/local/bin/nedry-hub /usr/local/bin/nedry-notify /usr/local/bin/
ENV USER=bot

# A host with a real systemd, for reading repositories.
FROM demo AS git
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd dbus git openssh-client >/dev/null && rm -rf /var/lib/apt/lists/*
CMD ["/lib/systemd/systemd"]

FROM demo
