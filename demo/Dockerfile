# Throwaway images for the demo: the hub and two pretend hosts.
FROM rust:1.100-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY web/dist web/dist
COPY systemd systemd
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked -p nedry -p nedry-hub -p nedry-keeper -p nedry-notify -p nedry-testkey && cd target/release && cp nedry nedry-hub nedry-keeper nedry-notify pretend-github /usr/local/bin/

FROM debian:trixie-slim AS demo
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates procps busybox >/dev/null && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1002 --create-home --shell /bin/bash bot \
    && useradd --system --uid 990 --shell /usr/sbin/nologin nedry-notify
COPY --from=build /usr/local/bin/nedry /usr/local/bin/nedry-hub /usr/local/bin/nedry-notify /usr/local/bin/
ENV USER=bot

# A host with a real systemd and a pretend GitHub, for the repositories.
FROM demo AS git
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd dbus git openssh-client openssh-server jq openssl >/dev/null && rm -rf /var/lib/apt/lists/*
COPY demo/github.sh /usr/local/bin/
COPY --from=build /usr/local/bin/pretend-github /usr/local/bin/nedry-keeper /usr/local/bin/
# The user of the keeper: `ssh` needs its name.
RUN useradd --system --uid 65533 --no-create-home --shell /usr/sbin/nologin keeper
CMD ["/lib/systemd/systemd"]

FROM demo
