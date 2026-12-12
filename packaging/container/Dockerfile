# syntax=docker/dockerfile:1.7
#
# One file, five runtime targets:
#   cli      outsy (operator CLI, also the healthcheck probe)           nonroot
#   node     outsyd (unprivileged daemon)                               nonroot
#   helper   outsy-helper (privileged host-networking helper)           root + CAP_NET_ADMIN
#   control  outsy-control (coordinator)                                nonroot
#   relay    outsy-relay (opaque datagram relay)                        nonroot
#
# Build from the repository root:
#   docker build -f packaging/container/Dockerfile --target node -t outsy/node .
#
# The node is deliberately two containers, mirroring the two systemd units:
# `helper` is the only piece that needs privileges, `node` never does. They share
# the /run/outsy volume (helper.sock, outsyd.sock). Run both with host networking,
# since the helper reconciles routes, nftables and the tunnel of the host:
#   helper: --network host --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun
#   node:   --network host (no capabilities)
# The tunnel descriptor is passed from helper to daemon over the unix socket.

ARG RUST_VERSION=1
ARG DEBIAN=bookworm

FROM rust:${RUST_VERSION}-${DEBIAN} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake clang pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
ENV CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_INCREMENTAL=0
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release \
      -p outsy -p outsyd -p outsy-helper -p outsy-control -p outsy-relay \
 && mkdir /out \
 && cp target/release/outsy target/release/outsyd target/release/outsy-helper \
       target/release/outsy-control target/release/outsy-relay /out/

# Binaries link only glibc, libgcc_s and libm: distroless/cc is enough.
FROM gcr.io/distroless/cc-debian12:nonroot AS base-nonroot
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="outsy" \
      org.opencontainers.image.description="Reach one device on another network, not the whole network" \
      org.opencontainers.image.source="https://github.com/nky001/outsy" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
ENV OUTSY_CONFIG=/etc/outsy/node.toml \
    OUTSY_STATE_DIR=/var/lib/outsy \
    OUTSY_RUN_DIR=/run/outsy

# ---------------------------------------------------------------- cli
FROM base-nonroot AS cli
COPY --from=build /out/outsy /usr/local/bin/outsy
ENTRYPOINT ["/usr/local/bin/outsy"]
CMD ["--help"]

# ---------------------------------------------------------------- node
FROM base-nonroot AS node
COPY --from=build /out/outsyd /usr/local/bin/outsyd
COPY --from=build /out/outsy /usr/local/bin/outsy
LABEL io.outsy.requires="shared volume /run/outsy with the helper; host network namespace; no capabilities"
VOLUME ["/var/lib/outsy", "/run/outsy"]
# Exec-form healthcheck: distroless has no shell. `outsy doctor` fails when the
# lease expired, the helper is unreachable or host state drifted.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/outsy", "doctor"]
ENTRYPOINT ["/usr/local/bin/outsyd"]
CMD ["run"]

# ---------------------------------------------------------------- helper
# Needs ip(8) and nft(8) to reconcile host networking, so it cannot be distroless.
FROM debian:${DEBIAN}-slim AS helper
ARG VERSION=dev
ARG REVISION=unknown
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 nftables ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/outsy-helper /usr/local/bin/outsy-helper
LABEL org.opencontainers.image.title="outsy-helper" \
      org.opencontainers.image.description="Applies routes and firewall rules for an Outsy node" \
      org.opencontainers.image.source="https://github.com/nky001/outsy" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      io.outsy.requires="root, --network host, CAP_NET_ADMIN, CAP_NET_RAW, /dev/net/tun"
# Shared with the node container (uid 65532), which adds its own socket here. A new
# named volume takes these permissions; sticky keeps the helper's socket its own.
RUN install -d -m 1775 -g 65532 /run/outsy
ENV OUTSY_RUN_DIR=/run/outsy
VOLUME ["/run/outsy", "/var/lib/outsy-helper"]
# 65532 is the uid of the distroless `nonroot` user that runs the node image.
ENTRYPOINT ["/usr/local/bin/outsy-helper", "serve", \
  "--socket", "/run/outsy/helper.sock", \
  "--journal", "/var/lib/outsy-helper/journal.json", \
  "--allow-uid", "65532"]

# ---------------------------------------------------------------- control
FROM base-nonroot AS control
COPY --from=build /out/outsy-control /usr/local/bin/outsy-control
LABEL io.outsy.requires="udp/7444, state dir with trust.json and issuer.json (outsy network export-control), cert and key (outsy service issue)"
VOLUME ["/var/lib/outsy-control"]
EXPOSE 7444/udp
# QUIC over UDP: probe with the binary itself is not available, so liveness is
# the process; orchestrators should alert on restarts and on `outsy status`.
ENTRYPOINT ["/usr/local/bin/outsy-control"]
CMD ["--state", "/var/lib/outsy-control", "--cert", "/etc/outsy/control.pem", "--key", "/etc/outsy/control.key", "--listen", "0.0.0.0:7444"]

# ---------------------------------------------------------------- relay
FROM base-nonroot AS relay
COPY --from=build /out/outsy-relay /usr/local/bin/outsy-relay
LABEL io.outsy.requires="udp/7445 plus the allocation port range, trust.json, cert and key, signed policy file"
EXPOSE 7445/udp
ENTRYPOINT ["/usr/local/bin/outsy-relay"]
CMD ["--listen", "0.0.0.0:7445", "--trust", "/etc/outsy/trust.json", "--cert", "/etc/outsy/relay.pem", "--key", "/etc/outsy/relay.key", "--policy", "/var/lib/outsy-control/current.json"]
