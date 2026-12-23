# Pinned builder for the measured tee-service binary (spec §9).
#
# Everything that can influence the binary is pinned here or in the source tree:
#   - base image by digest (rust 1.100.1, Debian trixie);
#   - apt packages from a fixed snapshot.debian.org date;
#   - the Rust toolchain/components/target from rust-toolchain.toml, installed now so the
#     build itself runs with --network=none.
# Built and run by `cargo xtask builder` / `cargo xtask build`; never used as a runtime base.
FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578

ARG SNAPSHOT=20261201T000000Z
RUN rm -f /etc/apt/sources.list.d/* \
 && echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} trixie main" > /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*

# Same channel as rust-toolchain.toml (which rustup honours inside /build).
RUN rustup toolchain install 1.100.1 --profile minimal \
      --component rustfmt --component clippy --target x86_64-unknown-linux-musl \
 && rustup default 1.100.1

ENV TZ=UTC LC_ALL=C SOURCE_DATE_EPOCH=0 \
    CC_x86_64_unknown_linux_musl=musl-gcc \
    CARGO_INCREMENTAL=0
WORKDIR /build
