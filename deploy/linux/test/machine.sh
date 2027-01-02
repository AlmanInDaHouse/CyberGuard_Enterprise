#!/usr/bin/env bash
# The tests of the agent's package on a system that can be used up (SPEC-043, the [M] criteria), on a
# computer with Docker. From anywhere in the repository:
#
#   bash deploy/linux/test/machine.sh <24.04|26.04> [what the tests' executables take]
#
# It builds the package by the recipe, from the last commit's date and as a release 1.2.3, and then a
# container with a systemd of its own, where it installs the first, puts the second over it, and makes
# and deletes accounts. It installs nothing on this computer. At the end it removes the container and
# its image, and leaves the packages in target/linux-packages. With CG_TEST_PACKAGES set to a folder
# that has both already, it builds none.
#
# The container has more rights than one has by itself, as README.md says. It needs Docker 28.
set -euo pipefail
# Git Bash on Windows would take a container's paths for its own.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../../.."
system=${1:?the system: 24.04 or 26.04}
shift

packages=${CG_TEST_PACKAGES:-target/linux-packages}
if [ -z "${CG_TEST_PACKAGES:-}" ]; then
  rm -rf "$packages"
  build() {
    docker build -f deploy/linux/recipe/Dockerfile --target package --output "$packages" \
      --build-arg SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)" --build-arg "$1" .
  }
  build CG_COMMIT="$(git rev-parse HEAD)"
  build CG_RELEASE_VERSION=1.2.3
fi
commit=$(cd "$packages" && ls cyberguard-agent_0.0.0~*_amd64.deb)

machine=cg-linux-machine-$system
trap 'docker rm --force --volumes "$machine" > /dev/null 2>&1 || true; docker rmi "$machine" > /dev/null 2>&1 || true' EXIT
docker build -f deploy/linux/test/Dockerfile --build-arg UBUNTU="$system" -t "$machine" .
# What its systemd needs, and a second one inside it: to mount, its own control groups to write, /proc
# and /sys uncovered, and no filter of calls; and the journal, to read the path of another user's
# program. They are not `--privileged`, which adds the devices of the machine where Docker runs and
# every other right. They are not a wall either: whoever is root in a container that may mount, with no
# filter, can come to be root of that machine.
docker run --detach --name "$machine" --hostname web-01 --cgroupns=private \
  --cap-add SYS_ADMIN --cap-add SYS_PTRACE \
  --security-opt writable-cgroups=true --security-opt systempaths=unconfined \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --tmpfs /run --tmpfs /run/lock "$machine" > /dev/null
docker exec "$machine" systemctl is-system-running --wait || true
docker exec "$machine" mkdir /packages
for package in "$commit" cyberguard-agent_1.2.3_amd64.deb; do
  docker cp --quiet "$packages/$package" "$machine:/packages/"
done

code=0
for test in linux_ac_012_package linux_ac_011_machine; do
  docker exec --env CG_TEST_DEB="/packages/$commit" \
    --env CG_TEST_DEB_NEXT=/packages/cyberguard-agent_1.2.3_amd64.deb \
    "$machine" "/tests/$test" --test-threads=1 --nocapture "$@" || code=1
done
exit "$code"
