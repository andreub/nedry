FROM rust:1.100-slim-trixie
RUN rustup component add clippy rustfmt
