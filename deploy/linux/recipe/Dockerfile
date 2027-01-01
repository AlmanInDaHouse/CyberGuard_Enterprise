# The agent for Linux, built the same on any machine with Docker (SPEC-043 §Operational §10,
# point 4): one static executable for x86-64, with its libraries and C's inside. rust-ci runs it.
#
#   docker build -f deploy/linux/recipe/Dockerfile --output <directory> .
#
# BUILD CONTEXT = repo ROOT. Without the argument CG_RELEASE_VERSION, a release's X.Y.Z, the
# executable says that it is a development version (agent/cg-agent/src/version.rs).

# musl-tools is the C compiler for the target: part of ring is in C.
FROM rust:1.93.0-slim-trixie@sha256:760ad1d638d70ebbd0c61e06210e1289cbe45ff6425e3ea6e01241de3e14d08e AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /repo
COPY rust-toolchain.toml ./
RUN rustup target add x86_64-unknown-linux-musl
COPY Cargo.toml Cargo.lock ./
COPY agent agent
ARG CG_RELEASE_VERSION
RUN cargo build --locked --release -p cg-agent --target x86_64-unknown-linux-musl \
 && cp target/x86_64-unknown-linux-musl/release/cg-agent /cg-agent \
 && readelf --program-headers --dynamic /cg-agent > /cg-agent.elf \
 && ! grep -E 'INTERP|NEEDED' /cg-agent.elf
# It runs as the service or enrolls, and nothing else (SPEC-043 Amendment 2027-01-01, item 9).
COPY deploy/linux/recipe/check.sh /check.sh
RUN sh /check.sh /cg-agent

# linux_ac_001: it uses no library of the system's. It runs where there is none.
FROM scratch AS check
COPY --from=build /cg-agent /cg-agent
RUN ["/cg-agent", "--version"]

FROM scratch AS executable
COPY --from=check /cg-agent /cg-agent
