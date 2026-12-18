# ADR-0034: MSRV follows the dependency floor, and its CI check has a version-free name

**Status:** Accepted · 2026-12-17 · issue [#925](https://github.com/randomparity/rusty-imap-mcp/issues/925)

## Context

The workspace declared MSRV 1.88.0 and pinned the development toolchain to
1.94.0. Dependabot's `cargo-major` group (#912, superseded by #935) could not
merge: `mail-parser` 1.0.0 declares `rust-version = "1.98"` and `parking_lot`
0.13.0 declares 1.95, both above the floor and the pinned toolchain. Every Rust
job on those PRs failed.

The MSRV CI job was named `test (MSRV 1.88.0)`, and that name is a required
status-check context on `main`. Any floor raise therefore renamed a required
check. The PR raising it showed BLOCKED, waiting on a context that no longer
reported, until an admin edited branch protection.

## Decision

1. **The MSRV is the lowest Rust release that admits the dependency set the
   project intends to take.** For #925 that is 1.98.0, the `mail-parser` 1.0
   floor. The floor rises when a wanted dependency needs it, in its own PR, and
   not earlier.
2. **The dev toolchain is 1.100.1**, the newest stable release that was at
   least two weeks old when #925 was scoped. `rust-toolchain.toml` and every
   pinned dev-toolchain `toolchain:` in the workflows carry the same value;
   the MSRV job carries the floor instead, and jobs on `stable` are unaffected.
3. **The `fuzz` and `html-oracle` sub-workspaces declare `rust-version` equal
   to the dev toolchain.** That keeps them at or above the workspace MSRV, and
   the `html-oracle checks` job is pinned to that toolchain.
   `crates/rimap-server/fuzz` declares no floor and is out of this record.
4. **The MSRV CI job is named `test (MSRV)`.** The version lives only in its
   `toolchain:` input and `RUSTUP_TOOLCHAIN` override, the justfile `MSRV`,
   and `[workspace.package] rust-version`. The override is needed because
   `rust-toolchain.toml` outranks the `rustup default` the toolchain action
   sets; a step fails the job unless `rustc` reports the floor. A later floor
   raise changes no required context.

## Consequences

- Unless it is reverted, the PR that renames the job is the last one that
  needs a branch-protection edit. An admin replaces the required context
  `test (MSRV 1.88.0)` with `test (MSRV)` just before merging that PR. Until
  the swap, that PR shows BLOCKED. After it, every other open PR stays blocked
  until it updates from `main`. A revert needs the reverse swap.
- The job name no longer shows the floor. Readers find it in the justfile or
  the workspace manifest.
- Raising the dev toolchain surfaces new rustc and clippy diagnostics. They are
  fixed in the same PR, so `just ci` stays at zero warnings.
- Users building from source need Rust 1.98.0 or newer.
- Release containers compile with the `rust-toolchain.toml` channel, which
  rustup installs in the container. The image tag supplies only the bookworm
  userland. `rust:1.98.0-bookworm` has no linux/s390x image, so the s390x leg
  uses `rust:1.97.0-bookworm`.

## Considered & rejected

- **Keep the version in the job name.** verified: branch protection lists
  `test (MSRV 1.88.0)` as a required context (`gh api
  repos/randomparity/rusty-imap-mcp/branches/main/protection --jq
  '.required_status_checks.contexts'`, 2026-12-17), so each raise renames a
  required check and needs an admin edit.
- **Raise the MSRV to 1.95, the `parking_lot` 0.13 floor.** verified:
  `mail-parser` 1.0.0 declares `rust-version = "1.98"` on crates.io, so 1.95
  still blocks #926.
- **Set the MSRV equal to the dev toolchain.** judgment: it raises the floor
  for source builders without a dependency that needs it.
- **Set the sub-workspace floors to the workspace MSRV.** judgment: this
  breaks the existing convention that these crates track the toolchain they
  are linted and built with, and nothing ever builds them on 1.98.0.
