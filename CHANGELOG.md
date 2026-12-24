# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Bump ammonia to 4.2.7 for RUSTSEC-2026-0716. The advisory needs the `math` and
  `set` tags to be allowed, and the HTML sanitizer allows neither.
- Require tokio 1.54.1, which fixes the `Interval` use-after-free in the yanked
  1.54.0 (RUSTSEC-2026-0384).
- Bump rmcp to 3.9.0 for RUSTSEC-2026-0457 and RUSTSEC-2026-0462. Both affect
  rmcp's client transports, which this server does not enable.
- `cargo deny` ignores RUSTSEC-2026-0441 (pin-utils unmaintained, reached only
  through async-imap) until async-imap drops the dependency.

### Changed

- A contained IMAP response-parser panic now surfaces as the new
  `ImapError::ParserPanic { op, outcome_unknown }` variant instead of
  `ImapError::Protocol(Error::Bad(..))`, so it is no longer mistaken for a
  server `BAD`. Its message is `IMAP response parser panicked during <op>`. For
  a mutating operation (append, move, store, delete, expunge, folder
  create/rename/delete) it adds that the outcome is unknown and the server may
  have applied the change. The error code stays `ERR_IMAP_PROTOCOL` (#986).
- Raise the minimum supported Rust version (MSRV) to 1.98.0, from 1.88.0, so the
  pending `mail-parser` 1.0 update, which requires Rust 1.98, can land. The
  development toolchain moves to 1.100.1. The CI MSRV check is now named
  `test (MSRV)` (ADR-0034).
- Public named-field data records in `rimap-core`, `rimap-authz`, `rimap-config`,
  `rimap-content`, `rimap-imap`, and `rimap-smtp` are now non-exhaustive.
  Where available, downstream code must use a provided constructor or `Default`
  plus field assignment. Records that expose neither route are no longer
  externally constructible; obtain those values from the producer API.
  Add `..` to downstream record patterns.
- Exact-E0639 downstream compiler probes now copy committed fixture lockfiles
  and run Cargo with `--locked --offline`. A required focused guard keeps direct
  temporary-downstream Cargo compiler probes in tracked integration tests and
  both fixture graphs pinned to the reviewed workspace lock. See #838 and
  ADR-0027.

### Fixed

- `list_attachments` now decodes RFC 2231 (`filename*0*=UTF-8''...`) and
  RFC 2047 (`=?utf-8?Q?...?=`) attachment names from `BODYSTRUCTURE`, which
  IMAP servers report undecoded, and reads the `Content-Disposition`
  `filename` before the `Content-Type` `name`, the same precedence as
  `fetch_message` and `download_attachment`. Non-ASCII names previously
  listed as `null` or as the raw encoded word, and a part whose two names
  differed listed a different name than the one downloaded. Names now pass
  through the same filename sanitizer and `security_warnings`. New public
  helper: `rimap_content::attachment_filename_from_params`;
  `rimap_imap::types::BodyStructure::Single` gains `disposition_params`
  (breaking for code that constructs or exhaustively matches it).

## [0.2.0] - 2026-08-21

### Added

- Boot now reports each account's effective tool matrix, marking every explicit
  per-tool verdict as account-written or inherited from
  `[defaults.security.tools]`. An inherited `allow` on an account tightened to
  `posture = "readonly"` is visible without running anything: it appears in a
  `tracing::info!` line at startup, in a new `tool_matrix` field on the
  `process_start` audit record (present for single- and multi-account configs
  alike), and in a new `Explicit tool overrides:` section of
  `rusty-imap-mcp --dry-run`. All three render the same rows from one producer.
  `process_start` records written before this field parse unchanged. See #632
  and `docs/audit-log.md`.
- Boot now also reports each account's resolved `protected_folders` and
  `expunge_folders`, marking every entry `account`, `inherited`, or
  `discovered`. An `inherited` entry under `expunge_folders` is the #624
  widening that makes a folder expungeable on an account that never asked for
  it, and it now appears in the `tool_matrix` entries of the `process_start`
  audit record and in two new `--dry-run` sections. Records written before
  these fields parse unchanged, and an absent list reads as *unknown*, not as
  an empty one. See #696 and `docs/audit-log.md`.
- **New boot log line `effective folder policy`, one per account, carrying the
  *complete* protected-folder list.** (It was the only place that list
  appeared, until the `folder_policy` audit record below.)
  `protected_folders` gains the server's RFC 6154 special-use folders at boot
  (`[Gmail]/Sent Mail` and friends), and that union is what the `FolderGuard`
  is built from. Neither the `process_start` audit record nor `--dry-run` can
  carry it: both run before any IMAP session exists. This line is emitted at
  `info` level after the guard is built, tags each entry with its origin, and
  carries `special_use_discovery=ran` — so `grep 'effective folder policy'` is
  how an operator sees which folders a running server actually protects. The
  two pre-discovery renderings say `not_run` rather than presenting a shorter
  list as complete. #696.
- **New audit record kind `folder_policy`, one per account, carrying the
  folder lists the `FolderGuard` was actually built from** — including the
  server's RFC 6154 special-use folders, tagged `discovered`. Until now the
  enforced union reached only the `effective folder policy` log line and left
  no trace in the audit trail; `process_start` structurally could not carry it,
  being written before any IMAP session exists. The new record is written per
  account once that account's guard is constructed, so an account that fails
  *before its guard is built* leaves none — while `process_start` still carries
  every configured account's matrix, unchanged in timing and content (#632 is
  untouched). `--dry-run` is unchanged: it has no IMAP session and so nothing to
  add. Readers carrying the unknown-kind skip (also new in this release) tolerate
  the new kind, though `audit merge` run by such a binary omits these records
  from its output; `v0.1.0`, which predates that skip, aborts on them instead.
  See #761, ADR-0021, and `docs/audit-log.md`.
- crates.io publishing of all 8 workspace crates on stable `v*` tags, via a
  new `publish-crates` release job. Publishes in dependency order with an
  idempotent, rate-limit-aware `scripts/publish-crates.sh`, gated by
  `cargo-semver-checks` and the `crates-io` deployment environment. See #544 /
  ADR-0004 and RELEASING.md.

### Fixed

- The audit reader now skips a record whose `kind` it does not recognize
  instead of treating the file as corrupt. `docs/audit-log.md` has told readers
  to do this since #706, but the bundled one did not: an unrecognized `kind` is
  a serde failure, and `stream_records` aborted on any non-trailing parse
  failure — so `rimap audit merge` on a fleet whose files include one written
  by a newer version stopped at the first record it did not know, and adding a
  record kind was a de facto breaking change for every reader in the field. The
  skip is not silent: `stream_records` returns a `StreamSummary` (`matched` and
  `skipped_unknown_kind`) in place of a bare count, and `audit merge` prints
  the skipped count to stderr, so a merge that read *past* records is
  distinguishable from one that read the whole file. **The tolerance stops
  there.** A line malformed for any other reason — invalid JSON, a missing or
  non-string `kind`, a known `kind` whose payload will not deserialize — still
  aborts with its line number, because an audit trail that swallowed those
  would hide the corruption it exists to expose. A torn trailing line is still
  separately tolerated. See #717 and `docs/audit-log.md`.

- The registrations still outstanding when the shutdown drain's budget expired
  now reach the audit trail, as `process_end.undrained_dispatches`. They used
  to go to a `tracing::warn!` and nowhere else — and stderr is the channel an
  MCP client routinely discards, so a reader holding only the audit file could
  not tell a run that drained cleanly from one that left dispatches running
  past `process_end`. A non-zero count is the record stating that terminality
  is *unverified* for its own run — it measures an exceeded bound, not a
  sighting of a record following `process_end`. Records written before this
  field parse unchanged, and a clean run states its zero explicitly rather
  than omitting it. See #680, #645 / ADR-0015, and `docs/audit-log.md`.
- The shutdown-drain warning on stderr no longer calls its count a number of
  tool dispatches. A registration is a tool dispatch *or* an audit write one
  of them offloaded, so the count bounds the dispatches involved from above
  rather than equalling them — an operator alerting on the value, or comparing
  it against `total_tool_calls`, read it as more dispatches than were actually
  cut. The warning now reads `outstanding registrations outlived the shutdown
  drain` and states the bound; alerting keyed on the old text needs re-keying.
  No behaviour change, and `process_end.undrained_dispatches` is unaffected.
  See #691 and `docs/audit-log.md`.
- `process_end` is now the terminal audit record of its process. The server
  cancels and drains in-flight tool dispatches before writing it, so a connect
  the shutdown cuts records its `auth` entry (`ERR_CANCELLED`) *before*
  `process_end` instead of appending after it — or losing it, or tearing the
  JSONL tail. The same drain also stops an in-flight dispatch from holding the
  process exit for its own command timeout. See #645 and `docs/audit-log.md`.
- Multi-account configs now merge `[defaults.security]`, `[defaults.limits]`,
  and `[defaults.credentials]` into each account **key by key**. Previously an
  account that wrote the corresponding table at all discarded the whole
  `[defaults]` block, and every key it left unset silently reverted to the
  built-in default rather than the operator's configured one. See #624 /
  ADR-0013.

### Changed

- **API break: `AuthEvent::host` and `AuthEvent::username` are now
  `rimap_core::Host` and `rimap_core::Username` rather than bare `String`
  (#748).** Both are `pub` single-field newtypes, re-exported from
  `rimap_core` and `rimap_audit::record`. `AuthEvent::new` takes them in the
  same positions, so a transposed `host` / `username` call no longer compiles
  (rustc E0308) — passed bare they were two `String`s separated only by a
  `u16`, and a transposition type-checked and wrote a login identity into the
  `host` field of a record that is never rewritten. A `compile_fail,E0308`
  doctest on `AuthEvent::new` holds it. The wrappers also give the "`username`
  must never carry credential material" rule a single greppable construction
  site instead of a positional argument at every call site.

  Downstream impact: wrap at the call (`Host(host)`, `Username(username)`) and
  read through `.0`. No `From`/`Into` conversions are provided on purpose — an
  inferred `.into()` in argument position would restore exactly the
  transposition the newtypes exist to reject. `rimap_config::model::ImapConfig`
  is unchanged: it is a deserialization boundary with named TOML keys, where
  the transposition is not expressible.

  **No on-disk change.** Both are `#[serde(transparent)]`, so an `auth` line is
  the same bytes and the byte-exact goldens in
  `crates/rimap-audit/tests/non_exhaustive_record.rs` are unchanged. That test
  file's round-trip case gains the two `auth` goldens it lacked, which is the
  read direction: a line already on disk still parses.
- **API break: `rimap_audit::record::AccountToolMatrix::new` takes three
  further arguments (#696).** The signature is now
  `new(account, posture, tools, protected_folders, special_use_discovery,
  expunge_folders)`. Adding the fields is additive — `AccountToolMatrix` is
  `#[non_exhaustive]` (#706) and all three are `#[serde(default)]`, so the
  on-disk format is unchanged for existing records — but none of them
  defaults in the constructor, because each empty or absent value is an
  affirmative claim ("nothing protected", "nothing expungeable", "this list
  predates discovery") a caller must make deliberately. New `FolderEntry`
  (also `#[non_exhaustive]`), `FolderSource`, and `SpecialUseDiscovery` types
  come with them.
  `rimap_config::validate::ValidatedAccountConfig` gains
  `account_written_protected_folders` / `account_written_expunge_folders`,
  which is additive (that type is `#[non_exhaustive]` since #707). Absorbed by
  the planned `0.2.0`; no version bump.
- **API break: `rimap_audit::stream_records` returns `StreamSummary` instead of
  `usize` (#717).** The new type carries `matched` — the old return value — plus
  `skipped_unknown_kind`, the count of lines skipped because their `kind` is not
  one the running binary recognizes. A bare count could not express the
  difference between a file read whole and one read past, which is the whole
  point of the skip. `StreamSummary` is `#[non_exhaustive]` with no constructor
  and no `Default`, so a later pass can report another number additively and
  nothing downstream can mint an all-zero summary asserting a skip-free read it
  never performed. Absorbed by the planned `0.2.0`; no version bump.
- **API break: `rimap_audit::record::ProcessEnd::new` takes a fourth argument
  (#680).** The signature is now
  `new(reason, total_tool_calls, records_lost, undrained_dispatches)`. Adding
  the field itself is additive — `ProcessEnd` is `#[non_exhaustive]` (#706) and
  the field is `#[serde(default)]` — but the constructor's arity is not, and it
  is the only way a downstream crate can build the type. It is a required
  parameter rather than a defaulted setter for the reason `records_lost` is: a
  zero is an affirmative, durable claim that no dispatch outlived the drain,
  and a caller that never assigned it would publish that claim without
  measuring it. Absorbed by the planned `0.2.0`; no version bump.
- **API break: every `pub` struct in `rimap_config::model` is now
  `#[non_exhaustive]` (#665).** All 16 of them — `Config`, `ImapConfig`,
  `SmtpConfig`, `SecurityConfig`, `LookalikeConfig`, `LimitsConfig`,
  `AuditConfig`, `AttachmentsConfig`, `CredentialsConfig`,
  `MultiAccountConfig`, `DefaultsConfig`, `RawAccountConfig`, and the four
  `Account*Overrides` types. Adding a config field is no longer a breaking
  change, which is the failure #648 hit when one new `LimitsConfig` field
  forced the workspace to `0.2.0`. This aligns `rimap-config` with
  `rimap_content::output`, which has carried the same policy since Sprint 4b.

  Downstream impact: the struct literal is no longer available outside the
  crate, and **that includes functional-update syntax** — `..Default::default()`
  is still a struct expression, so rustc rejects it too (E0639). Construct
  these types as `let mut c = T::default(); c.field = …;`, or via the new
  constructors below. Pattern matches need a trailing `..`.

  `ImapConfig`, `SmtpConfig`, and `AuditConfig` have no `Default` and gain
  `ImapConfig::new(host, port, username)`,
  `SmtpConfig::new(host, port, encryption, username)`, and
  `AuditConfig::new(path)`. Each takes exactly the fields the TOML schema
  requires and fills the rest with the value the loader applies for an omitted
  key. `Config`, `MultiAccountConfig`, and `RawAccountConfig` deliberately gain
  neither a `Default` nor a constructor: they are file-load roots from
  `load_and_validate` / `load_from_path`, and a `Default` for them would mint a
  config with an empty `host` and `username` — the invalid state validation
  exists to reject.
- **API break: `rimap_config::validate::ValidatedAccountConfig` and
  `ValidatedMultiConfig` are now `#[non_exhaustive]` (#707).** These are the
  two `pub` structs the validation pipeline outputs, and both are still
  growing: #632 broke them one field ago by adding `account_written_tools`.
  Marking them makes a future field additive. Sibling of #665, which applied
  the same policy to `rimap_config::model`.

  Downstream impact: the struct literal is no longer available outside the
  crate, and **that includes functional-update syntax** — `..Default::default()`
  is still a struct expression, so rustc rejects it too (E0639). Neither type
  gains a `Default`: in production a validated config is obtainable only from
  `validate_multi` / `validate_legacy_as_multi` / `load_and_validate`, which is
  what makes "validated" mean something, and a `Default` would mint the
  unvalidated state those entry points exist to reject. Adjust a value from
  one of those entry points by field assignment; pattern matches need a
  trailing `..`.

  For test code, the `test-support` feature adds
  `ValidatedAccountConfig::new_for_tests(id, imap)` and
  `ValidatedMultiConfig::new_for_tests(audit, attachments)` — each takes the
  fields with no meaningful default and fills the rest with the value the
  validator resolves for an omitted key, leaving the remainder to field
  assignment. They sit behind the same gate as `validate_multi_allowing_empty`
  so the production surface keeps offering exactly one way in.
- **API break: every `pub` struct *defined in* `rimap_audit::record` is now
  `#[non_exhaustive]`, along with the three writer-input structs (#706).** The
  12 record types — `AuditRecord`, `ProcessStart`, `ProcessEnd`, `ToolStart`,
  `ToolEnd`, `ConfigEvent`, `ResultSummary`, `Provenance`,
  `AttachmentProvenance`, `AccountSummary`, `AccountToolMatrix`, `ToolVerdict`
  — plus `ProcessStartInputs`, `ToolStartInputs`, and `ToolEndInputs`. These
  broke twice in one week: #647 added `ProcessEnd::records_lost` and #632 added
  `tool_matrix` to `ProcessStart` and `ProcessStartInputs`. Both were genuine
  breaking changes that `cargo semver-checks` reported as clean, because it
  baselines on `v0.1.0` and a declared `0.2.0-dev` major bump permits any break
  (`0 checks: 0 pass, 253 skip`). Third of the `#[non_exhaustive]` siblings,
  after #665 and #707.

  **Two record-adjacent types were out of this change's scope**, and both have
  since been covered by their own entries below. `AuthEvent` backs the `auth`
  kind but is defined in `rimap_core::auth_event` and only re-exported from
  `rimap_audit::record`, because `rimap-imap` constructs it without depending
  on `rimap-audit`; marking it needed a constructor in `rimap-core` and a
  sweep of `rimap-imap`, which is #716. `AuditOptions`, `Filter`, and
  `TrailingState` were #715.

  Downstream impact: the struct literal is no longer available outside the
  crate, and **that includes functional-update syntax** — `..Default::default()`
  is still a struct expression, so rustc rejects it too (E0639). Construct via
  the new constructors, which take the fields that have no safe default:
  `ToolStartInputs::new(tool, account, posture_effective, redacted, hash)`.
  Reach the remaining fields by assignment — they stay `pub` — as in
  `let mut i = ToolEndInputs::new(start_seq, tool, status, duration_ms,
  provenance); i.account = …;`, which is the type where `account` genuinely is
  defaulted. Pattern matches need a trailing `..`.

  Constructors were added only where something outside `rimap-audit` actually
  builds the type: `AuditRecord::new`, `ProcessEnd::new`, `ToolVerdict::new`,
  `AccountToolMatrix::new`, `AttachmentProvenance::new`, `Provenance::new`, and
  one on each of the three `*Inputs` (`AccountSummary::new` already existed).
  `ProcessStart`, `ToolStart`,
  `ToolEnd`, and `ConfigEvent` get none — the writer alone builds them — and
  `ResultSummary` keeps `Default` as its only constructor, since every field is
  `#[serde(default)]`. The `ids` newtypes (`Seq`, `ProcessId`, `Timestamp`) and
  every enum are deliberately left exhaustive; the module docs say why.

  Two constructors depart from the rule the sibling changes followed, that a
  constructor takes exactly the fields serde treats as required. Both are
  fields whose default is an affirmative claim rather than an absent value,
  which a caller who never assigned them would publish without measuring:
  `ProcessEnd::new` takes `records_lost`, a zero there being a durable claim
  that the process lost no records; and `ToolStartInputs::new` takes `account`
  and `posture_effective`, where a `None` posture is written to disk as
  `"infrastructure"` — the record that a dispatch bypassed per-account posture
  gating by design. `ToolEndInputs::new` keeps defaulting its `account`,
  because `start_seq` names the paired `tool_start` that carries it.

  **No on-disk change.** `#[non_exhaustive]` is a Rust-visibility construct and
  does not reach serde; an unchanged record serializes to the same bytes it did
  before. `crates/rimap-audit/tests/non_exhaustive_record.rs` holds that as
  byte-exact golden lines, and `docs/audit-log.md` ("Compatibility contract")
  now states what "additive" means for a record on disk, which the Rust-level
  guarantee does not by itself provide.
- **API break: `rimap_audit`'s three non-record `pub` structs are now
  `#[non_exhaustive]` (#715).** `AuditOptions`, `Filter`, and `TrailingState`.
  `AuditOptions` is the live risk: it is the audit writer's whole
  configuration surface (`path`, `rotate_bytes`, `rotate_keep`,
  `retention_seconds`, `fail_open`, `initial_seq`) and it grows whenever a
  rotation or retention knob is added, so every such addition was a breaking
  change the semver gate could not report. Fourth of the `#[non_exhaustive]`
  siblings, after #665, #707, and #706.

  Downstream impact: the struct literal is no longer available outside the
  crate, and **that includes functional-update syntax** — `..Default::default()`
  is still a struct expression, so rustc rejects it too (E0639). Pattern
  matches need a trailing `..`.

  `AuditOptions` gains `AuditOptions::new(path, initial_seq)` — the two fields
  with no defensible default — and leaves the rest inert: rotation disabled,
  no retention, fail-closed. `initial_seq` is a parameter rather than a
  defaulted `Seq::FIRST` for the reason `ProcessEnd::new` takes
  `records_lost`: `AuditWriter::open` plumbs it into the sequence counter and
  checks it against nothing, so a defaulted first-record value is an
  affirmative claim that this is a fresh chain, and a caller who never checked
  would put duplicate `seq` values into an append-only log. Continuing an
  existing file means passing
  `read_trailing_state(path)?.last_seq.map_or(Seq::FIRST, Seq::next)`.

  The rotation and retention fields are deliberately *not* the config-layer
  defaults (10 MiB / keep 5), which belong to
  `rimap_config::model::AuditConfig::new`; a caller wanting them reads a
  loaded config, as the server's boot path does. Note the two same-named
  constructors differ on purpose. Depart from the inert values by assignment:
  `let mut o = AuditOptions::new(path, Seq::FIRST); o.rotate_bytes = …;`.

  `Filter` and `TrailingState` gain no constructor — both already derive
  `Default`, which is the right starting point for each (all-`None` "match
  everything", and "nothing readable" respectively), and `TrailingState` is an
  output type callers read from `read_trailing_state` rather than build.

  **No on-disk change:** none of the three is serialized to the audit file, so
  unlike #706 there is no format contract to prove.
  `crates/rimap-audit/tests/non_exhaustive_record.rs` gains a section pinning
  the construction contract from outside the crate, and each type carries
  `compile_fail,E0639` doctests — the enforcing half, since an integration
  test compiles just as well without the attribute. That file's header now
  states the convention for the crate: every new `pub` struct is born
  `#[non_exhaustive]` rather than retrofitted.
- **API break: `rimap_core::AuthEvent` is now `#[non_exhaustive]` and gains
  `AuthEvent::new` (#716).** This is the `auth` audit record's payload — the
  last of the five `#[non_exhaustive]` siblings, after #665, #707, #706, and
  #715, and the one payload the others could not reach: it is defined in
  `rimap-core` (so `rimap-imap` can build one without depending on
  `rimap-audit`) and only re-exported from `rimap_audit::record`. Adding a
  field to it was a breaking change the semver gate could not report, and it
  had already grown one that way (`credential_source`, #78). `AuthResult` is
  an enum and stays exhaustive, matching #665 and #706.

  Downstream impact: the struct literal is no longer available outside
  `rimap-core`, and **that includes functional-update syntax** —
  `..AuthEvent::new(…)` is still a struct expression, so rustc rejects it too
  (E0639). Pattern matches need a trailing `..`.

  The constructor is
  `AuthEvent::new(result, host, port, username, tls_fingerprint_sha256,
  fingerprint_match, error_code, credential_source)`, and `account` is reached
  by assignment: `let mut e = AuthEvent::new(…); e.account = …;`. The split
  follows the rule `ProcessEnd::new` and `AuditOptions::new` established — a
  default that asserts something is a parameter — and each of the four
  `Option`s has a load-bearing `None`: *no fingerprint was observed*, *the
  config pinned nothing*, *no error code*, *the attempt ended before
  credential resolution ran*. `credential_source` is a parameter even though
  `skip_serializing_if` omits it when absent, because an omitted key is not a
  neutral silence: `docs/audit-log.md` binds a reader to treat an absent field
  as *unknown* rather than benign, so a forgotten assignment would be
  indistinguishable on disk from the genuine pre-resolution failure the field
  documents. `account` stays assignment-reached because it is an operator
  label rather than a security fact — `None` is the ordinary shape of a
  single-account deployment.

  **No on-disk change.** `#[non_exhaustive]` is a Rust-visibility construct
  that serde never sees, and neither is a constructor, so an `auth` line
  already written still reads and re-writes byte-identically.
  `crates/rimap-audit/tests/non_exhaustive_record.rs` keeps the pre-existing
  success golden unchanged through the new construction path and adds a
  failure-shape one pinning `error_code` and `credential_source`, plus a
  section-4 construction contract and an argument-mapping test — `host` and
  `username` are both `String` in the signature, and a transposition would
  write a login identity into the host field of a forensic record. The type
  carries `compile_fail,E0639` doctests as the enforcing half; both were
  confirmed to fail with `Test compiled successfully, but it's marked
  compile_fail` when the attribute is removed. The module docs and re-export
  comment in `rimap_audit::record` no longer carve `auth` out, and
  `docs/audit-log.md` now names `auth` as covered.
- **Behaviour break for multi-account configs (#624).** Because the fix above
  makes accounts inherit keys they previously reverted, an account carrying a
  partial `[accounts.security]` block can come out *more* permissive after
  upgrading:
  - it now inherits `[defaults.security.tools]` verdicts, including `allow`
    entries — and an explicit `allow` permits a tool regardless of posture, so
    an account marked `posture = "readonly"` can acquire `delete_message`,
    `export_messages`, or `send_email`;
  - it now inherits `[defaults.security] expunge_folders` in place of the
    built-in empty list, which is the one way a folder can become expungeable
    that was not before;
  - it now inherits `[defaults.security] protected_folders`, which narrows
    protection whenever that list is shorter than the built-in
    `INBOX`/`Sent`/`Drafts`/`Trash`.

  Some configs that previously started will now fail validation instead, all
  fail-closed: an inherited `send_email = "allow"` requires `[accounts.smtp]`,
  an inherited `export_messages = "allow"` requires a server-private
  `[attachments].download_dir`, and an inherited `protected_folders` may now
  overlap an account's own `expunge_folders`.

  Run `rusty-imap-mcp --dry-run` before and after upgrading and diff the
  per-account output. It prints posture, per-tool verdicts, infrastructure
  tools, both folder lists, IMAP capabilities, and the TLS fingerprint, each
  verdict and folder marked `account` or `inherited` — so all three widenings
  above are visible without reading your config. Look for
  `Trash(inherited)`-style entries under `Expunge folders:`: that is a folder
  made expungeable by `[defaults.security]` on an account that never asked
  for it. No `[limits]` field is printed, so limit changes still need a
  by-hand diff. See #632 and #696.
- `rimap-config`: `RawAccountConfig::{security, limits, credentials}` change
  type to the new `AccountSecurityOverrides` / `AccountLimitsOverrides` /
  `AccountCredentialsOverrides` mirror structs. Breaking for direct consumers
  of the crate's model types.
- Version model: `Cargo.toml` now carries the next planned version with a
  `-dev` suffix (e.g. `0.1.1-dev`); release-prep strips it and a
  `post-release-bump` job re-bumps after each release. See ADR-0003.
- **Next planned release is `0.2.0`, not `0.1.1`** — the manifest moved from
  `0.1.1-dev` to `0.2.0-dev`. `rimap-config`'s `LimitsConfig` gained a `pub`
  field (`tool_call_timeout_seconds`, #594 / ADR-0012) after `v0.1.0`, and it
  is a `pub` struct with all-`pub` fields and no `#[non_exhaustive]`, so an
  external struct literal written against `v0.1.0` no longer compiles. Under
  SemVer at `0.x` the minor field carries breaking changes, so a patch release
  could not have shipped it honestly. **No action is needed by anyone today** —
  crates.io holds only `0.0.0` placeholder reservations, so no real `v0.1.0`
  was ever published and nothing downstream can have built against it; the
  bump is what keeps that true at the first genuine publish. Caught by the
  per-PR `cargo-semver-checks` gate added for #633 (PR #651). The same bump
  also covers the `RawAccountConfig` break noted above and any further break
  landing in this release cycle — they all diff against the same `v0.1.0` tag.
  See #648.
- `rimap-content` now declares `license = "(MIT OR Apache-2.0) AND
  Unicode-3.0"` to cover its vendored Unicode 16.0 TR39 `confusables.txt` data
  (correcting a stale note that misnamed the license `Unicode-DFS-2016`). Every
  crate now carries `keywords`/`categories` for crates.io discoverability.

## [0.1.0] - 2026-07-10

### Fixed

- A read tool call resumed after an idle gap now recovers transparently
  instead of returning `ERR_CONNECTION_LOST` on the first try. When the IMAP
  server has closed a cached session during inactivity, `with_session` now
  reconnects and retries the command **once** — but only for idempotent
  read-only ops (`list_folders`, `status`, `select`, `search`,
  `thread_related`, `fetch`, `fetch_body`). Mutating ops (`store`, `move`,
  `append`, `delete_message`, `expunge`, folder create/rename/delete) are
  never auto-retried, since a re-sent write could double-apply after a
  mid-command disconnect; they still invalidate the dead session and surface
  the error to the caller. The retry is bounded to a single attempt. Issue
  #450 (audit finding M-13); builds on #449.

### Added

- Generated tool reference at [`docs/tools.md`](docs/tools.md): one section
  per advertised MCP tool with its title, description, minimum posture,
  parameter table, and response fields, rendered from the live catalog. A
  hidden `dump-tool-doc` subcommand emits the per-tool data (including the
  minimum posture from `rimap-core`'s matrix); `just gen-tools-doc` renders
  it and a `tools-doc drift` CI job (plus `just ci`) fails if the committed
  doc falls out of sync — the same guarantee as the tool-schema drift check.
  `AGENTS.md` now states it is a contributor guide and points operators at
  `docs/tools.md`; `docs/INDEX.md` links the reference. Issue #413.
- `search` gains an opt-in `thread_of_uid` parameter: given a UID, returns
  the whole conversation (the target message, every ancestor named in its
  own `References`/`In-Reply-To` chain, and every descendant whose
  `References`/`In-Reply-To` names the target's `Message-ID`) instead of a
  filtered search. Built as a Message-ID chain-walk over a single `SEARCH`
  command with nested `OR` clauses — `async-imap` has no client support
  for the IMAP THREAD extension (RFC 5256), so that path is out of scope.
  Available at every posture: the header values compared are drawn from
  the target message itself, not caller-supplied text, so `thread_of_uid`
  cannot probe arbitrary header/value pairs across the mailbox the way
  `headers`/`body`/`text` can — it stays at the low-posture `Search` seat
  rather than promoting to `SearchAdvanced`. Mutually exclusive with
  `advanced_query`. Issue #435 (deferred option (c) from #410).
- `tools/list` now honors MCP cursor pagination. Large multi-account
  catalogs are served one page at a time (25 tools/page) instead of a single
  response; the cursor is an opaque catalog offset and a client walks
  `nextCursor` to completion. Single- and few-account deployments fit in one
  page and are unchanged. For a 3-account full-posture config the initial
  response drops from ~616 KB (59 entries) to ~267 KB (25 entries). A
  non-numeric cursor is rejected with `-32602`. Issue #411.
- Two static MCP resources, `rimap://docs/postures` and
  `rimap://docs/workflows`, advertised by `resources/list` regardless of
  account count. `rimap://docs/postures` is `docs/postures.md` verbatim;
  `rimap://docs/workflows` is a new `docs/mcp-workflows.md` covering the
  search→fetch→act pattern, UIDVALIDITY pinning, attachment retrieval, the
  draft lifecycle, and the `export_messages` opt-in, with a numeric-limits
  table pinned by a test against the Rust constants that enforce each
  limit. Both `ServerInfo.instructions` constants now point agents at these
  URIs. Issue #407.
- `search` gains an opt-in `body_preview_bytes` parameter: when set, each
  result carries a sanitized plain-text `body_preview` (first N bytes, capped
  at 1024) plus a `body_preview_truncated` flag, for the first 50 results of a
  page. Collapses "summarize my inbox" from one `search` + K `fetch_message`
  calls to a single call. Previews reuse the `fetch_message` body pipeline
  (same Unicode sanitization); per-message fetch/parse failures are isolated,
  and the parameter adds no posture gate (a truncated body of an
  already-matched message, like `fetch_message`, not a content filter).
  Rationale in `docs/superpowers/specs/2026-07-03-issue-410-body-preview-design.md`.
  Issue #410.
- `fetch_message` gains an opt-in `include_headers` parameter: an allowlist
  of header names (≤ 16 per call) whose sanitized values are returned under
  `untrusted.headers` (name → array of values). Unblocks unsubscribe,
  mailing-list triage, and delivery/spam-header workflows without raising
  posture. Not gated as a sub-capability (rationale in
  `docs/superpowers/specs/2026-07-03-issue-409-include-headers-design.md`).
  Extraction runs on the same scrubbed message as body parsing, so
  CRLF-smuggled headers cannot reappear. Issue #409.
- Annotated `config.example.toml` (single-account) and
  `config.multi-account.example.toml` at the repo root — copyable,
  secrets-free starting points documenting the full config surface. A
  `rimap-config` integration test loads both through the real loader so
  the examples cannot drift from the schema. Issue #418.
- Per-protocol password env-var fallbacks
  `RUSTY_IMAP_MCP_IMAP_PASSWORD` / `RUSTY_IMAP_MCP_SMTP_PASSWORD`, consulted
  before the legacy shared `RUSTY_IMAP_MCP_PASSWORD` when
  `fallback = "keyring-then-env"`. Lets IMAP and SMTP resolve different
  credentials via the env-var fallback; a `tracing::warn!` fires when the
  legacy shared var supplies a credential while the protocol-scoped var is
  unset. `keyring-only` mode still consults no env var. Issue #260.
- MCP wire-shape conformance test
  (`crates/rimap-server/tests/mcp_wire_conformance.rs`) — spawns the
  binary, drives JSON-RPC over stdio, and validates every response
  against the vendored MCP spec schema. Permanent regression net for
  #261 (empty capabilities) and `fix/tool-input-schema-object-type`
  (empty inputSchema). Issue #263.
- `scripts/refresh-mcp-spec.sh` to refresh or drift-check the vendored
  MCP spec schema.
- `.github/workflows/mcp-spec-drift.yml` — weekly check that opens a
  tracking issue when the vendored MCP schema differs from upstream.
- `[defaults.credentials]` / `[[accounts.credentials]]` TOML section with a
  `fallback` knob (`keyring-only` vs `keyring-then-env`, default
  `keyring-then-env`). Setting `keyring-only` disables the
  `RUSTY_IMAP_MCP_PASSWORD` env-var fallback for multi-account deployments
  where a shared fallback would cross account boundaries (#78).
- Audit records of kind `auth` now include a `credential_source` field
  (`keyring` / `legacy_keyring` / `env_var`) for post-incident analysis.
- `rusty-imap-mcp migrate-keyring` CLI subcommand to migrate credentials
  from the legacy keyring key format to the new namespaced format.

#### Multi-account support

- Multiple IMAP/SMTP accounts in a single server process via `[[accounts]]`
  config array with per-account posture, rate limits, and SMTP settings.
- `use_account` tool to set the session-scoped default account.
- `list_accounts` tool to enumerate configured accounts with posture and
  SMTP status.
- MCP resource discovery: `rimap://accounts/<name>` exposes account
  metadata (host, posture, available tools) without credentials.
- Account resolution: explicit `account` parameter > session default >
  auto-select (single account) > error.
- Full backward compatibility: existing single-account `[imap]` configs
  work unchanged as a synthetic `"default"` account.

#### MCP tools

**Read operations (all postures):**

- `list_folders` -- IMAP folder listing with message counts
- `search` -- structured query builder (from, to, subject, date range)
- `fetch_message` -- message fetch with text body extraction
- `list_attachments` -- attachment metadata for a message
- `download_attachment` -- download attachment by part index
- `list_labels` -- list custom IMAP keyword flags on a message

`export_messages` (bulk raw mbox export of multiple UIDs to the download
sandbox) is denied in every posture by default and enabled only via an
`export_messages = "allow"` override in `[security.tools]`.

**Mutation operations (draft-safe and above):**

- `mark_read` / `mark_unread` -- set or clear `\Seen` flag
- `flag` / `unflag` -- set or clear `\Flagged` flag
- `add_label` / `remove_label` -- add or remove custom IMAP keyword flags
- `move_message` -- move message between folders
- `create_draft` -- append to Drafts with `$PendingReview` keyword

**Full posture operations:**

- `send_email` -- SMTP send with Sent folder copy
- `forward` -- re-send an existing message as a `message/rfc822` wrapper
- `delete_message` -- flag `\Deleted` and move to Trash
- `create_folder` / `rename_folder` -- IMAP folder management

Advanced IMAP `SEARCH` passthrough and sanitized HTML bodies are exposed
as full-posture sub-capabilities of `search`, `fetch_message`, and
`create_draft` (`advanced_query` / `include_html` / `body_html`), not as
standalone tools.

**Destructive posture operations:**

- `expunge` -- permanently remove `\Deleted` messages (folder allowlist)
- `delete_folder` -- permanently remove folder (folder allowlist +
  protected folder check)

**Infrastructure tools (always available):**

- `use_account` -- switch active account context
- `list_accounts` -- list configured accounts

#### Security postures

Four authorization tiers with per-tool overrides:

| Posture | Scope |
|---------|-------|
| `readonly` | Read-only: list, search, fetch, download |
| `draft-safe` | Read + safe mutations: flags, moves, drafts (default) |
| `full` | All above + send, delete, folder management, HTML, advanced search |
| `destructive` | All above + expunge, delete_folder |

Tools denied by the active posture are not advertised via `list_tools`.
Per-tool `"allow"` / `"deny"` overrides merge on top of the posture.

#### Content pipeline

- RFC 5322 / MIME parsing via `mail-parser`
- Charset decoding via `encoding_rs`
- NFKC Unicode normalization
- Invisible/ambiguous codepoint stripping (zero-width chars, bidi
  overrides, C0/C1 controls)
- HTML-to-text conversion with hidden-content stripping (CSS
  `display:none`, `visibility:hidden`, `opacity:0`, white-on-white)
- Sanitized HTML output via `ammonia` (conservative allowlist)
- Link text/href domain mismatch detection
- Look-alike detection: mixed-script, confusable skeleton matching,
  display-name spoofing, reply-to domain mismatch, filename bidi tricks
- Attachment filename sanitization (path separators, leading dots,
  Windows reserved names, length truncation)
- Structured response envelope: `meta` (trusted), `untrusted`
  (sanitized), `security_warnings` (server assessment)

#### SMTP sending

- `rimap-smtp` crate wrapping `lettre` with rustls TLS
- STARTTLS (port 587), implicit TLS (port 465), and plaintext modes
- Per-send connection lifecycle (no pooling)
- Automatic Sent folder copy via IMAP APPEND after send
- `sends_per_minute` rate limit (default 3)

#### Audit log

- Append-only JSONL audit log with exclusive OS advisory file lock
- Every tool call produces `tool_start` + `tool_end` records linked by
  sequence number
- Content provenance ring buffer: recently-read message IDs snapshotted
  into every `tool_end` record
- Account name tagged on every record in multi-account configs
- Size-based rotation with configurable count and time-based retention
- `audit merge` subcommand with `--account` filter and `--since` /
  `--until` time range
- `fail_open = false` default: audit write failures fail the tool call

#### Folder safety

- `protected_folders` list (default: INBOX, Sent, Drafts, Trash) --
  blocks rename and delete on protected folders
- `expunge_folders` allowlist (default empty = deny all) -- required for
  `expunge` and `delete_folder`
- `create_folder` rejects names colliding with protected folders

#### Rate limiting and circuit breaker

- Token-bucket rate limiter: `commands_per_second` (default 10) with
  burst of 20
- Separate `drafts_per_minute` (default 5) and `sends_per_minute`
  (default 3) limits
- Sliding-window circuit breaker: closed > open > half-open state
  machine
- Auth failures trip immediately (single failure opens for 60s)
- Exponential backoff cooldown (doubled per re-trip, capped at 5 min)

#### TLS fingerprint pinning

- SHA-256 certificate fingerprint pinning for self-signed certs (e.g.
  Proton Bridge)
- Verified before any application data flows
- Hard failure on mismatch -- no fallback to system trust store when
  pinning is configured

#### Labels

- IMAP keyword-based labels via `STORE +FLAGS` / `-FLAGS`
- `add_label`, `remove_label`, `list_labels` tools
- Label validation: max 256 bytes, IMAP atom charset, no system flag
  namespace (`\` prefix rejected)

#### Platform support

Pre-built binaries for five targets:

- `x86_64-unknown-linux-gnu` (native)
- `aarch64-unknown-linux-gnu` (QEMU emulation)
- `aarch64-apple-darwin` (native macOS)
- `powerpc64le-unknown-linux-gnu` (QEMU emulation)
- `s390x-unknown-linux-gnu` (QEMU emulation)

#### Development toolchain

- Cargo workspace with 8 member crates
- MSRV 1.88.0 (edition 2024), dev toolchain 1.94.0
- SHA-pinned GitHub Actions CI (fmt, clippy, test, MSRV, cargo-deny,
  zizmor, SonarQube)
- Release workflow triggered on `v*` tags with SHA256 checksums
- `prek` pre-commit hooks (fmt, clippy, shellcheck, actionlint, zizmor,
  typos)
- `cargo-deny` supply-chain audit (advisories, licenses, bans, sources)
- `cargo-nextest` test runner
- Property-based tests via `proptest`, snapshot tests via `insta`
- Adversarial email injection corpus
- `justfile` with `just ci` as the local-CI equivalent
- Dual MIT / Apache-2.0 license

### Changed

- Launching the server when no config file exists at the resolved path now
  prints actionable first-run guidance to stderr — naming the missing path
  and pointing at `config.example.toml`, the Gmail and Proton Bridge
  quickstarts, and the `--config` / `RUSTY_IMAP_MCP_CONFIG` overrides —
  instead of a raw `tracing::error!` "No such file or directory" line that
  GUI/stdio MCP clients discard. A new `ConfigError::NotFound` variant
  distinguishes an absent file from other read failures. stdout (the MCP
  transport) is untouched. Issue #469 (audit finding M-11).
- Added static remediation guidance for folder-policy and posture
  denials to the `expunge`, `create_folder`, `rename_folder`,
  `delete_folder`, and `send_email` descriptions. Runtime denial errors
  are deliberately scrubbed (`ProtectedFolder`/`ExpungeDenied` become
  "operation denied for this folder"), leaving an agent no way to act;
  the descriptions now name the stable `error_code` it will see
  (`ERR_PROTECTED_FOLDER`, `ERR_EXPUNGE_DENIED`, `ERR_POSTURE_DENIED`),
  the governing config key (`[security].protected_folders`,
  `[security].expunge_folders`), that the policy cannot be overridden
  through MCP, and the `rimap://docs/postures` resource. No runtime
  behavior or error message changed. Issue #417.
- Expanded the MCP tool descriptions from terse one-liners to 1-3
  sentences of workflow and constraint guidance an agent can act on:
  when to use each tool, the discovery tool that feeds it (`search` for
  UIDs, `list_attachments` for `part_id`), the batch limit (single `uid`
  or up to 100 `uids`), the two-step delete/expunge model, and plain-word
  posture/config gating. `create_draft` now documents the `$PendingReview`
  dead-end (the draft cannot be sent through the server; do not follow up
  with `send_email`). Issue #404.
- Stripped rustdoc artifacts from every published tool schema:
  unresolvable Rust doc-link syntax (`` [`...`] ``), internal
  function/constant names (`build_query`, `escape_wire_name`,
  `MAX_BATCH_UIDS`), the generic-parameter (`M`/`U`) implementation
  note on every tool's response envelope, `# Shape` design-rationale
  essays aimed at reviewers rather than callers, and boilerplate
  "Input for the `X` tool." schema roots that added nothing. Batch and
  export size limits now appear as literal numbers (100 UIDs, 100 MiB)
  where referenced. The `search` tool's posture-gated field
  descriptions use plain language instead of the internal
  "Content-oracle" / `SearchAdvanced` terms, pointing agents at
  `rimap://accounts/<name>` instead — this piece was originally slated
  for #406 but landed here. A new `dump-tool-catalog`-scanning test
  guards against regressions. Issue #405.
- The `rimap://accounts/<name>` resource now reports the account's
  `posture`, making the server instructions' claim true and giving an
  agent a self-service answer to a posture denial. The instructions now
  also name the four postures (`readonly` / `draft-safe` / `full` /
  `destructive`) and what each enables. `imap_host` stays in the
  resource but remains omitted from the leaner `list_accounts` summary
  (documented tiering). Issue #406.
- Tool-execution failures are now returned as a `CallToolResult` with
  `isError: true` instead of a JSON-RPC protocol error. Per the MCP
  spec, a tool that ran but failed should report the failure inside the
  result so the agent reliably sees the message and can self-correct.
  This covers `NotFound`, `UidValidityChanged`, `RateLimited`,
  `CircuitOpen`, `AttachmentTooLarge`, IMAP/SMTP/TLS/auth/connection/
  timeout failures, and posture / folder-policy denials. The stable
  `error_code` string and typed recovery `data` (`retry_after_ms`,
  expected/actual UIDVALIDITY, `kind`/`limit`) now ride
  `result.structuredContent` instead of `error.data`; the human-readable
  message is the result's text content. Genuine protocol errors (unknown
  tool, malformed params shape, account resolution, unsupported protocol
  version) are unchanged and still returned as JSON-RPC errors. This is
  an observable behavior change for existing clients that keyed on the
  JSON-RPC `error` envelope for tool failures. Issue #402.
- `rimap-config` now accepts configs with `accounts = []`. The server
  boots in infrastructure-only mode (only `list_accounts` /
  `use_account` are functionally useful). Unblocks the wire-conformance
  harness. Removes `ConfigError::NoAccounts`.
- `rimap_audit::reader::parse_line` now returns
  `AuditError::Parse(serde_json::Error)` instead of `AuditError::Read`
  with an empty path and a synthesized `io::Error`. The previous
  Display rendered with empty backticks (``failed to read audit file
  `` `` ``); the new variant renders as `failed to parse audit
  record: ...`. The `Read` variant remains in use for `stream_records`,
  which still has the real path and line number. `AuditError` is
  `#[non_exhaustive]` so adding the variant is source-compatible for
  downstream wildcard matches. Issue #255.
- Bumped workspace `rand` from `0.9` to `0.10`. `rand 0.10` renames
  the core trait `RngCore` → `Rng`; the only direct caller is
  `rimap-audit`'s `RedactionSalt::new_random` (`crates/rimap-audit/src/redact/mod.rs:18`).
  `governor 0.10`, `ulid 1.2`, and `proptest 1.11` still pin
  `rand = "0.9"` at their latest releases, so `deny.toml` carries a
  time-boxed `bans.skip` entry for `rand 0.9` / `rand_core 0.9` until
  those upstreams publish `rand 0.10`–compatible versions. Issue #256.
- **Breaking (keyring):** Credential keyring entries are now namespaced by
  account id (`<account-id>/<username>@<host>`) to prevent collisions in
  multi-account deployments (#77). Existing entries under the legacy
  `<username>@<host>` key continue to resolve via a transparent fallback
  that emits a `tracing::warn!` — run
  `rusty-imap-mcp migrate-keyring --account <id> --host <h> --username <u>`
  once per account to migrate.
- `rusty-imap-mcp login` gains a `--account <id>` argument (default
  `default`), so multi-account deployments can store credentials under
  the correct namespaced key. Single-account invocations remain
  unchanged.
- `ConfigError::NoCredential` and `ConfigError::Keychain` Display strings no
  longer include the username; they now show the host and a short
  `account_tag` hash for log correlation (#76).

### Fixed

- `list_folders` and `list_accounts` now advertise a proper
  `"type": "object"` `inputSchema` instead of a bare `{}`. Spec-strict
  MCP clients (e.g. `bobshell`'s Zod validator) reject any tool whose
  `inputSchema.type` is not the string `"object"` and surface
  `invalid_value` errors at tool-discovery time. `{}` is a valid JSON
  Schema (matches anything) but the wrong shape for MCP. New
  `every_tool_input_schema_declares_object_type` regression test
  guards every entry in `TOOL_DEFS`.
- `initialize` response now advertises the `tools` and `resources`
  capabilities. Previously `get_info()` returned
  `ServerCapabilities::default()` (all-`None` fields), so the wire
  payload was `"capabilities": {}` and spec-strict MCP clients (e.g.
  `bobshell`) refused to call `tools/list` with "No prompts or tools
  found on the server." Permissive clients (Claude Desktop, IBM Bob
  desktop) called `tools/list` anyway and were unaffected.

### Security

- Namespace MCP tool names per account (`<account>.<tool>`) in multi-account
  configs to prevent cross-account posture bypass. Single-account configs
  with the synthetic `"default"` account keep bare tool names.
- Emit `tool_start` and `tool_end` audit records for every dispatch with
  account attribution, redacted arguments, and duration metadata.
- Populate `account` field on `Auth` audit records for multi-account
  attribution of login events.
- Wrap resolved credentials in `secrecy::SecretString` to limit in-memory
  exposure of IMAP and SMTP passwords.
- Redact IMAP/SMTP usernames from `anyhow` error contexts so they no longer
  leak into tracing output.
- Reject IMAP/SMTP usernames containing CR, LF, or NUL bytes at config load.
- Rate-limit infrastructure tools (`use_account`, `list_accounts`) to
  prevent session-state flip-flap attacks.
- Validate account names via `AccountId::new` before echoing them in
  MCP error messages to prevent reflected-content amplification.
- Drop `posture` from `read_resource` body and `imap_host` from
  `list_accounts` response to reduce attack-surface fingerprinting.
- Require labels to be ASCII (RFC 3501 atom syntax) and reject `[`
  consistently at both validator layers to prevent homograph/bidi spoofing.
- Digest-pin the Rust Docker base image used for aarch64/ppc64le/s390x
  release builds to resist tag-repointing supply-chain attacks.
- Embed SBOMs in native release binaries via `cargo-auditable`.
- Add SLSA build provenance attestation to release artifacts and
  `SHA256SUMS.txt` via `actions/attest-build-provenance`.
- Extract per-tag release notes from `CHANGELOG.md` rather than attaching
  the entire changelog to every release.
- Document GitHub tag protection and release environment setup.
- Create per-process attachment tempdir with `0700` permissions on Unix
  to close a symlink/TOCTOU race on shared `/tmp`.
- Replace `Mutex<Option<AccountId>>` in the account registry with
  `ArcSwapOption` to eliminate async-refactor footguns and mutex poisoning.

[0.1.0]: https://github.com/randomparity/rusty-imap-mcp/releases/tag/v0.1.0
[0.2.0]: https://github.com/randomparity/rusty-imap-mcp/releases/tag/v0.2.0
