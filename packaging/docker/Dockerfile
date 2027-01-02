FROM rust:1-bookworm AS builder
ARG WIREBEAM_RELEASE_PUBKEY=""
ENV WIREBEAM_RELEASE_PUBKEY=${WIREBEAM_RELEASE_PUBKEY}
WORKDIR /src
COPY client/ ./client/
RUN cargo build --release --manifest-path client/Cargo.toml

FROM debian:bookworm-slim
ENV WIREBEAM_AUTO_UPDATE=0
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/client/target/release/wirebeam /usr/local/bin/wirebeam
COPY --from=builder /src/client/target/release/wirebeam-daemon /usr/local/bin/wirebeam-daemon
ENTRYPOINT ["/usr/local/bin/wirebeam-daemon"]
