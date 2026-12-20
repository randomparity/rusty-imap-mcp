# mail-builder 2.0 bump — design (issue #952)

## Problem

`mail-builder` 1.0 is the workspace's only outbound RFC 5322 serializer, used solely by
`crates/rimap-server/src/tools/compose/message_builder.rs`. 2.0.2 is current. It moves base64
and quoted-printable encoding into a new `encodify` crate (rust-version 1.89, below MSRV
1.98.0), removes the public `encoders` module (unused here), and changes some outbound bytes.

Probe (`mail-builder = "2.0"`, `cargo update -p mail-builder`, compose tests on 1.100.1): it
compiles unchanged; three of the five `outbound_bytes_snapshots` pass and two differ. Both
diffs are the same change: the empty line between a multipart header block and its first
`--BOUNDARY` line is gone (`forward_wraps_original_as_base64`, and both multipart levels of
`html_and_attachments_with_non_ascii_filename`). The 2.0.1 changelog records it: "Multipart
bodies no longer start with an empty line before the first boundary (#14)". RFC 2046 §5.1.1
makes the preamble optional (`multipart-body := [preamble CRLF] dash-boundary ...`), so both
forms are valid, and the snapshot tests' `mail-parser` round-trip assertions still pass.

Other 2.x changelog entries change bytes the corpus does not pin: long plain-ASCII
unstructured headers fold between words instead of becoming `us-ascii` Q encoded-words
(2.0.2); ASCII parameter values over 78 characters become RFC 2231 quoted continuations, and
non-tab/CR/LF control characters in display names and text headers become encoded-words
(2.0.1); controls in an address are dropped (2.0.0). `validate_header_text` rejects only
CR, LF, NUL, `<` and `>` in addresses and names, and a composed subject is not filtered, so
other controls (for example U+0001) in a display name or subject now leave as encoded-words
instead of raw bytes — a hardening, not a regression; forwarded subjects are already stripped
of all controls by `forwarded_subject`.

## Scope

1. `Cargo.toml`: `mail-builder = "2.0"`; replace the 1.0 comment with a dated (2026-12-18)
   SC-DEP-09 re-audit note for mail-builder 2.0.2 and encodify 1.0.3; drop "Requires Rust 1.88".
2. Lockfiles: `cargo update -p mail-builder` in the root and in `crates/rimap-server/fuzz`
   (each adds only `encodify`; `memchr`, `simdutf8` and `web-time` are already locked). Not
   `just realign-fuzz-locks`: it also re-resolves unrelated fuzz-only packages (`jobserver`,
   and with a pin-back, tempfile's `getrandom` edge). `fuzz/`, `html-oracle` and the
   compiler-probe fixture locks do not contain mail-builder and stay unchanged; their checks
   (`check-fuzz-lock-parity`, `check-compiler-probe-locks`, oracle `--locked`) must pass.
3. Snapshots: accept exactly the two inspected diffs above; the PR names the changelog entry.
   Add one snapshot, `long_ascii_subject_and_filename`, whose >78-character ASCII subject and
   attachment filename trigger the 2.x folding and RFC 2231 continuation forms, with
   `mail-parser` round-trip assertions on the subject, disposition filename and `name`.
4. Comments in `message_builder.rs` that name `mail_builder` 1.0 behaviour are restated for 2.0
   where still true. No production code change, no ADR, no `deny.toml` change (`cargo deny` passes).

encodify audit (1.0.3 source): `build.rs` reads only `CARGO_CFG_TARGET_ARCH`,
`CARGO_CFG_TARGET_FEATURE` and `CARGO_CFG_ENCODIFY_SCALAR` and emits `rustc-cfg` lines for SIMD
kernel selection; no proc-macros; `unsafe_code = "deny"` crate-wide but allowed in 28
non-test modules — the SIMD kernels plus the buffer, display, hex, RFC 2047, QP-words and
UTF-7 helpers, which write ASCII-only bytes into `String`s unchecked (249 non-test lines
matching `unsafe {` or `unsafe fn`; upstream's `undocumented_unsafe_blocks` lint is not
enforced in our build); no
`std::fs`, `std::net`, `std::process` or env access in `src/`; deps `memchr`, `simdutf8`;
Apache-2.0 OR MIT; same publisher (Stalwart Labs) as mail-builder and mail-parser.
mail-builder 2.0.2 keeps `#![forbid(unsafe_code)]` and no `build.rs`; besides encodify it adds
a `web-time` edge declared only for `wasm32-unknown-unknown`, which is already locked and not
compiled for this workspace's targets. encodify is a new dependency, not a `base64`
replacement here: mail-builder 1.0 had no `base64` edge. The supply-chain reviewer reviews
this audit and the lock diff. 2.0.2 was published 2026-12-16, inside the repository's 7-day
Dependabot cooldown; it is adopted as a reviewed exception because its diff from 2.0.1 is
header text folding and encoding only (five safe-code files).

## Failure model

- Actors and deployments: an MCP client composing, drafting or forwarding mail through the
  local server; the receiving SMTP/IMAP server and mail clients parsing the bytes; CI and
  developer builds on the declared release targets (x86_64 and aarch64 select SIMD kernels).
- Invariants and assets: header-injection safety of outbound messages; Bcc never in DATA;
  forwarded originals byte-preserving inside base64; attachment and body base64/QP framing;
  MSRV 1.98.0 build; lockfile parity.
- Accepted failure classes: unpinned 2.x byte changes listed in Problem (long ASCII subject
  folding, long ASCII parameter continuations, control characters as encoded-words) —
  RFC-conformant per upstream; the first two are pinned and round-tripped by the new
  snapshot, control-character encoding is not exercised by any test; memory-safety defects
  in encodify's `unsafe` code (the SIMD kernels and the buffer/append helpers listed in the
  audit), whose worst outbound consequence is uninitialised heap bytes in sent mail —
  accepted dependency risk on the audit above, the same publisher already supplies the
  inbound parser.
- Covered elsewhere: advisories and licences — `cargo deny` (`just deny`, pre-push); real-SMTP
  delivery — Docker e2e suites in `just ci`; the mail-parser 1.0 port — #926.

Threat model: no boundary is added; the existing compose → serializer boundary is unchanged
and its controls (address/subject/content-type validation, Bcc omission) stay in
`message_builder.rs`. The new trust is build-time (`encodify` build script) and run-time
(`encodify` unsafe code) trust in the dependency, held by the audit and review above.
Out of scope: auditing encodify's SIMD correctness beyond its own tests and lints.

## Success

- `mail-builder = "2.0"` resolves to 2.0.2 in `Cargo.lock` and `crates/rimap-server/fuzz/Cargo.lock`;
  each of those two lockfile diffs touches only the `mail-builder` and `encodify` entries.
- The two snapshot diffs equal exactly the removed empty preamble line; the other three pass.
- `just check-fuzz-lock-parity`, `just check-compiler-probe-locks` and `just realign-oracle-lock`
  pass with no diff to `fuzz/`, `html-oracle/` or fixture locks; `cargo deny` passes with no new skip.
- `RIMAP_REQUIRE_DOCKER=1 just ci` passes (stable 1.100.1 and the MSRV 1.98.0 arm).

## Validation

- focused-test: outbound bytes — `cargo nextest run -p rimap-server --lib outbound_bytes_snapshots`
  red on 2.0 with the old snapshots (two failures above), green after accepting the two diffs;
  the new case is green on 2.0 and its round-trip assertions are shown to bite by mutating the
  expected filename once.
- task-test-not-applicable: `Cargo.toml` and source comments — prose; no executable consumer.
- task-test-not-applicable: lockfiles — guarded by the existing parity, probe and `--locked` checks.
- full: `RIMAP_REQUIRE_DOCKER=1 just ci`, including `test-msrv` and the Docker SMTP e2e tests.
