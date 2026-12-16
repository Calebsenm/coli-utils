# coli-utils

Small Rust utilities for the **ColiOS** console: session handling,
the console getty, and the PAM password helper. They live in one
workspace so the session and authentication pieces stay together.

## Crates

| Crate | What it is |
|---|---|
| `coli-tty` | Library for terminal/session syscalls (open a TTY, `setsid`, `TIOCSCTTY`, stdio wiring, fd cleanup). |
| `coli-getty` | The `coli-getty` binary: opens the console TTY, shows the banner and `exec`s `login`. It does not authenticate. |
| `coli-chkpwd` | The `unix_chkpwd` binary (glibc): PAM helper that reads the password from a pipe, looks it up with NSS and compares it with `crypt_r`. Exit codes and protocol match Linux-PAM. |
| `coli-pkg` | The `coli` binary: installs static binaries from GitHub releases (`github:owner/repo[@version]`, SHA-256 digest required); `install`/`remove`/`list` only, no catalog to maintain. |

## Build and test

Builds run on Linux (not Windows):

```bash
make check        # fmt-check + clippy (-D warnings) + tests
make build-musl   # coli-getty, static musl -> target/x86_64-unknown-linux-musl/release/coli-getty
make build-chkpwd # unix_chkpwd, dynamic glibc -> target/x86_64-unknown-linux-gnu/release/unix_chkpwd
make build-pkg    # coli package manager, static musl -> target/x86_64-unknown-linux-musl/release/coli
```

`coli-chkpwd` is glibc on purpose: it needs NSS and libcrypt from the
system, same as the C helper it replaces. Static musl would break NSS.

`coli` installs prebuilt GitHub release binaries
(`github:owner/repo[@version]`); there is no catalog to maintain.

The exact commit used by a ColiOS build is pinned as `COLI_UTILS_PIN`
in the main repo's `coli-build/pins.env`.
