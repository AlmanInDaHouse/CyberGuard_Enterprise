# The agent for Linux

What builds the agent for Linux and its package ([SPEC-043](../../docs/specs/SPEC-043-linux-agent.md), [ADR-0025](../../docs/adr/0025-linux-agent.md)). How the package is installed, used and taken away is in [the operator's guide](../../docs/operations/linux-agent.md).

| Folder | What it has |
|---|---|
| [`recipe/`](recipe/) | The one recipe, for any machine with Docker, which makes the executable and the package. `rust-ci`, `package-ci` and the release run it. Under [`notices/`](recipe/notices/), the licences of what the Rust toolchain puts in the executable. |
| [`package/`](package/) | What the package has beside the executable: its unit, its account, an example of the configuration and its three scripts. `build.sh` puts it together, in the recipe, and `check.sh` reads what a release publishes. |
| [`test/`](test/) | The tests of the recipe, and a container where the package can be installed on a computer that is not to be changed. |

## The package, from a commit of main

Until there is a release, a server gets a package built from a full commit SHA of `main`. On a machine with Docker and git:

```sh
git clone https://github.com/AlmanInDaHouse/CyberGuard_Enterprise && cd CyberGuard_Enterprise
git checkout <the commit's full SHA>
docker build -f deploy/linux/recipe/Dockerfile --target package --output packages \
  --build-arg CG_COMMIT="$(git rev-parse HEAD)" \
  --build-arg SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)" .
sha256sum packages/*.deb
```

It takes some minutes and leaves two files in `packages/`:

- `cyberguard-agent_<version>_amd64.deb`. Its version is `0.0.0~<the commit's date>.<its SHA>`, which `apt` takes as older than any release and than any later commit.
- `cyberguard-agent-<version>-amd64-third-party-notices.txt`, the notices of the third-party software in the executable, which the package installs as its `copyright`.

The same commit gives the same bytes again while the recipe's base image and its compiler packages are the same. A working tree with changes of its own is not that commit, whatever the version says.

A release's package is made in the same way, with `--build-arg CG_RELEASE_VERSION=<X.Y.Z>` in place of `CG_COMMIT`. The executable then says that version; otherwise it says that it is a development one.

## The executable alone

```sh
docker build -f deploy/linux/recipe/Dockerfile --output <directory> .
```

leaves `cg-agent`, one static executable for x86-64, in `<directory>`. It fails when that is not static, or has a console run ([`check.sh`](recipe/check.sh)).

## Tests

- **On a real system** (linux_ac_011, linux_ac_012 and the [M] halves of 002, 003 and 004): `agent/cg-agent/tests/linux_ac_011_machine.rs` and `linux_ac_012_package.rs`, behind the feature `machine-tests`. They install the package, make accounts and end services, as root, so they run on a runner of GitHub's, in `package-ci`, or in the container of [`test/`](test/Dockerfile), and refuse to act anywhere else. On a computer with Docker, one system at a time, some 20 minutes each:

  ```sh
  bash deploy/linux/test/machine.sh 24.04
  bash deploy/linux/test/machine.sh 26.04
  ```

  **Its container is not a wall.** A systemd needs rights that a container does not have by itself: to mount, to write its own control groups, and no filter of its calls. [`machine.sh`](test/machine.sh) gives those and not `--privileged`, so it has none of the devices of the machine where Docker runs, which on Windows and macOS is Docker Desktop's and not the computer. But whoever is root in it could come to be root of that machine. So it runs the tests of this repository and nothing of anybody else's, and it is removed at the end. From the network the tests take the system's own packages, from Ubuntu's servers, and nothing else: the CyberGuard that the agent talks to is in the container, and no port of it is open outside. It needs Docker 28 or later.

- **Of the recipe,** in `package-ci`: `node --test "deploy/linux/test/*.test.mjs"`. Those that need `dpkg-deb` or a package that was built skip without it.
