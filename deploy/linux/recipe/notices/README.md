# Notices of what the toolchain puts in

The licence and copyright of each thing that the Rust toolchain links into the agent for Linux and that is not of the Rust project, as its authors publish it. [`linux-notices.mjs`](../../../../.github/scripts/linux-notices.mjs) gives them in the package's `copyright` (SPEC-043 §Operational §10, point 6). Each file is for one version, which that script reads in the toolchain: a toolchain with another version fails the build until its text is read and added here.

| File | Source | SHA-256 |
|---|---|---|
| `musl-1.2.5.txt` | `COPYRIGHT` of `musl-1.2.5.tar.gz` (`a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`), from `https://musl.libc.org/releases/` | `f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af` |
| `libunwind-21.1.8.txt` | `libunwind/LICENSE.TXT` of LLVM 21.1.8 (commit `2078da43e25a4623cab2d0d60decddf709aaea28`) | `b5efebcaca80879234098e52d1725e6d9eb8fb96a19fce625d39184b705f7b6d` |

GCC's start files, `crtbegin` and `crtend`, have theirs in the toolchain itself: `GPL-3.0-or-later.txt` and `GCC-exception-3.1.txt` of its `share/doc/rust/licenses`.
