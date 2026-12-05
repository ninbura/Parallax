# syntax=docker/dockerfile:1
# Parallax gateway image: the engine binary plus everything that touches packets.
# Runs host-networked with NET_ADMIN (see compose.yml).
#
# The default target builds the binary from source. `--target release` takes
# the static binaries CI built and tested instead, from dist/parallax-<arch>/
# (.github/workflows/release.yml, docs/releasing.md).

# Keep in sync with rust-toolchain.toml.
FROM rust:1.100.0-alpine AS build
RUN apk add --no-cache musl-dev curl bash \
    && rustup target add wasm32-unknown-unknown
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY assets/brand ./assets/brand
COPY assets/gateway ./assets/gateway
COPY assets/client/app.svg ./assets/client/app.svg
COPY assets/client/app-linux-32.png ./assets/client/app-linux-32.png
COPY crates ./crates
# brand files the web GUI embeds: Bead's live renderer and the favicon
COPY assets/source/bead.js ./assets/source/bead.js
COPY assets/gateway/favicon.svg ./assets/gateway/favicon.svg
COPY assets/fonts/Allo-latin.woff2 ./assets/fonts/Allo-latin.woff2
COPY assets/vendor/kubai ./assets/vendor/kubai
COPY dev/build-gui-assets.sh ./dev/build-gui-assets.sh
# The cargo registry, the target dir and the GUI tool downloads live in BuildKit cache
# mounts, so a rebuild after a small change recompiles only what changed. The cache isn't
# part of the image, so the binary is copied out to /out.
#
# PARALLAX_FAST_BUILD=1 (set by dev/staging/compose.yml only) trades runtime speed for build
# speed: light optimisation, incremental compiling and many codegen units, so a small change
# rebuilds in about a minute. Release images keep the default (0) and build as before.
ARG PARALLAX_FAST_BUILD=0
RUN --mount=type=cache,id=parallax-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=parallax-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=parallax-target,target=/src/target \
    --mount=type=cache,id=parallax-gui-tools,target=/root/.cache/parallax-gui-tools \
    if [ "$PARALLAX_FAST_BUILD" = 1 ]; then \
        export CARGO_PROFILE_RELEASE_OPT_LEVEL=1 CARGO_PROFILE_RELEASE_INCREMENTAL=true \
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 CARGO_PROFILE_RELEASE_LTO=false; \
    fi \
    && ./dev/build-gui-assets.sh \
    && PARALLAX_GUI_REQUIRE_BUNDLE=1 cargo build --release -p parallax-cli \
    && mkdir -p /out && cp target/release/parallax /out/parallax \
    && strip /out/parallax

FROM alpine:3.24 AS runtime
# wireguard-tools: wg/wg-quick; nftables: nft; iptables+ipset: fallback backend;
# iproute2: ip; tailscale: subnet-router node (M2 drives it). DNS is built in.
RUN apk add --no-cache \
        wireguard-tools nftables iptables ipset iproute2 tailscale \
        bind-tools curl ca-certificates tini
COPY docker/entrypoint.sh /usr/local/bin/parallax-entrypoint
COPY packaging/tailscale/tailscaled.json /usr/share/parallax/tailscaled.json
COPY LICENSE-MIT LICENSE-APACHE /usr/share/licenses/parallax/
RUN chmod +x /usr/local/bin/parallax-entrypoint \
    && mkdir -p /etc/parallax /var/lib/parallax /var/lib/tailscale
# PARALLAX_CONFIG is imported into the database (PARALLAX_DB) on the first start.
ENV PARALLAX_CONFIG=/etc/parallax/parallax.toml \
    PARALLAX_DB=/var/lib/parallax/parallax.db \
    PARALLAX_OUT=/var/lib/parallax
VOLUME ["/etc/parallax", "/var/lib/parallax", "/var/lib/tailscale"]
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/parallax-entrypoint"]
CMD ["run"]
LABEL org.opencontainers.image.source=https://github.com/parallax-vpn/parallax-server \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

FROM runtime AS release
ARG TARGETARCH
COPY --chmod=0755 dist/parallax-${TARGETARCH}/parallax /usr/local/bin/parallax
COPY dist/parallax-${TARGETARCH}/THIRD-PARTY-LICENSES /usr/share/licenses/parallax/

FROM runtime AS local
COPY --from=build /out/parallax /usr/local/bin/parallax
