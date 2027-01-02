# For reproducible production builds, pin both base images to immutable @sha256 digests:
#   --build-arg RUST_IMAGE=rust:1-bookworm@sha256:<digest>
#   --build-arg DEBIAN_IMAGE=debian:bookworm-slim@sha256:<digest>
ARG RUST_IMAGE=rust:1-bookworm
ARG DEBIAN_IMAGE=debian:bookworm-slim

FROM ${RUST_IMAGE} AS builder
ARG WIREBEAM_RELEASE_PUBKEY=""
ARG REQUIRE_RELEASE_PUBKEY=0
ENV WIREBEAM_RELEASE_PUBKEY=${WIREBEAM_RELEASE_PUBKEY}
RUN if [ -z "${WIREBEAM_RELEASE_PUBKEY}" ]; then \
      if [ "${REQUIRE_RELEASE_PUBKEY}" = "1" ]; then \
        echo "ERROR: WIREBEAM_RELEASE_PUBKEY must be set when REQUIRE_RELEASE_PUBKEY=1" >&2; exit 1; \
      fi; \
      echo "WARNING: building without pinned WIREBEAM_RELEASE_PUBKEY (self-updates will remain disabled unless configured)" >&2; \
    fi
WORKDIR /src
COPY client/ ./client/
RUN cargo build --release --manifest-path client/Cargo.toml

FROM ${DEBIAN_IMAGE}
ENV WIREBEAM_AUTO_UPDATE=0
ENV WIREBEAM_CONFIG_DIR=/var/lib/wirebeam
ENV WIREBEAM_SOCKET=/var/run/wirebeam/daemon.sock
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates iproute2 libcap2-bin \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --system wirebeam \
  && useradd --system --gid wirebeam --no-create-home --shell /usr/sbin/nologin wirebeam \
  && mkdir -p /var/lib/wirebeam /var/run/wirebeam \
  && chown wirebeam:wirebeam /var/lib/wirebeam /var/run/wirebeam \
  && chmod 0700 /var/lib/wirebeam \
  && chmod 0755 /var/run/wirebeam
COPY --from=builder /src/client/target/release/wirebeam /usr/local/bin/wirebeam
COPY --from=builder /src/client/target/release/wirebeam-daemon /usr/local/bin/wirebeam-daemon
RUN setcap cap_net_admin+ep /usr/local/bin/wirebeam-daemon
# Note: run with `--cap-add=NET_ADMIN --device=/dev/net/tun` so non-root `USER wirebeam`
# retains CAP_NET_ADMIN via file capabilities to manage the TUN device.
# For container exit-node deployments that invoke iptables NAT internally, run with
# `--user 0 --cap-add=NET_ADMIN --cap-add=NET_RAW --device=/dev/net/tun` (and ensure iptables is installed).
USER wirebeam
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["test", "-S", "/var/run/wirebeam/daemon.sock"]
ENTRYPOINT ["/usr/local/bin/wirebeam-daemon"]
