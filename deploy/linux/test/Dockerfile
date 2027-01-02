# A machine for the tests of the agent's package where there is none to spend (SPEC-043, Harness):
# a container with a systemd, a journal and a bus of its own, and the tests in /tests. machine.sh
# builds it and runs them.
#
# BUILD CONTEXT = repo ROOT. What it installs is at the system's last update each time it is built
# anew; OpenSSH and sudo the tests install themselves, as on a runner of GitHub's.
ARG UBUNTU=24.04

# The tests as executables that run on either system, with the recipe's toolchain.
FROM rust:1.93.0-slim-trixie@sha256:760ad1d638d70ebbd0c61e06210e1289cbe45ff6425e3ea6e01241de3e14d08e AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /repo
COPY rust-toolchain.toml ./
RUN rustup target add x86_64-unknown-linux-musl
COPY Cargo.toml Cargo.lock ./
COPY agent agent
RUN cargo test --locked -p cg-agent --features machine-tests --target x86_64-unknown-linux-musl \
      --no-run --test linux_ac_011_machine --test linux_ac_012_package \
 && mkdir /tests \
 && for test in linux_ac_011_machine linux_ac_012_package; do \
      cp "$(find target/x86_64-unknown-linux-musl/debug/deps -name "$test-*" -executable)" "/tests/$test" \
      || exit 1; done

FROM ubuntu:${UBUNTU} AS machine
ENV DEBIAN_FRONTEND=noninteractive
# What systemd is told of where it runs.
ENV container=docker
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus sudo procps \
 && rm -rf /var/log/journal && mkdir /var/log/journal
# What only a machine with hardware and a network of its own has use for, and the timers that would
# install packages during a test.
RUN systemctl mask systemd-networkd.service systemd-resolved.service systemd-logind.service \
      systemd-udevd.service systemd-udev-trigger.service getty.target console-getty.service \
      apt-daily.timer apt-daily-upgrade.timer
# The tests act nowhere but where this is, or on a runner of GitHub's
# (agent/cg-agent/tests/machine/guard.rs).
RUN touch /etc/cyberguard-test-machine
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

FROM machine
COPY --from=build /tests /tests
