# Contain parser panics in the `--dry-run` preflight probe (#985)

## Problem

`imap-proto` 0.17 panics on some server bytes. PR #972 wrapped the `Connection` dispatch and
connect paths in `contain_parser_panic`, but `probe_preflight` drives `async_imap::Client`
directly. A panicking greeting or `CAPABILITY` reply unwinds through `dry_run::run` and loses
every account's report, though per-account errors must not abort the dry-run.

## Scope

- `preflight.rs`: rename the current body to a private `probe_preflight_inner(cfg)` and make
  `probe_preflight` run it through `contain_parser_panic("preflight", ..)`, mapping a caught
  panic with `parser_panic_error()`, exactly as `connect_inner` wraps `connect_with_bundle`.
  The wrap covers TCP connect through capability collection, so the plaintext STARTTLS
  greeting, `CAPABILITY` and `STARTTLS` replies (`handshake.rs`) are contained too.
- `dispatch.rs`: make both helpers `pub(crate)`; replace "The `preflight` probe is not
  covered" with the preflight caller. `connection/mod.rs` re-exports them, as it does
  `handshake`. No new error variant: #986 owns it and switches `parser_panic_error` alone.
- Unwind safety: the wrapped future borrows only `&ConnectionConfig`; the TLS bundle and
  client are its own locals, dropped (socket closed) on a panic, so nothing is left torn.

### Failure model

1. Actors and deployments: a local operator running `rimap-mcp --dry-run`; the untrusted
   party is the configured IMAP server (hostile or broken), from TCP accept onward.
2. Invariants and assets: the other accounts' report survives; the error text carries no
   panic payload and no server bytes; the probe still returns within its timeouts.
3. Accepted failure classes: under `panic = "abort"` (no workspace profile sets it) nothing
   is caught; the default panic hook still prints the message to stderr. Both as on dispatch.
4. Covered elsewhere: the dedicated error variant and wording, #986; the MCP dispatch and
   connect paths, PR #972.

Threat model. Boundary: server bytes (plaintext STARTTLS and post-TLS) into `imap-proto`.
Control: `catch_unwind` around the whole probe, fixed-text error, timeouts unchanged. Other
panics there (rustls) map to the same text, as accepted on dispatch.

## Success

1. `probe_preflight` against a fake server whose greeting panics `imap-proto` returns
   `Err(ImapError::Protocol(Bad("IMAP response parser panicked")))` within 5 s, and the call
   does not unwind its task; the same holds for a panicking `CAPABILITY` completion and,
   over STARTTLS, a panicking plaintext greeting.
2. A two-account `dry_run::run`, one account panicking, returns `Ok` and prints the healthy
   account's `Capabilities` rows and the other's `unavailable` line.
3. Both tests fail on `main` at 015f8376.

## Validation

- Contract: preflight panic containment (Success 1). Mode: focused-test.
  `crates/rimap-imap/tests/parser_panic_containment.rs`, new greeting and `CAPABILITY`
  cases spawning `probe_preflight` under a timeout; the STARTTLS case uses a plain
  `TcpListener` that writes the panicking greeting. Red on `main`: the `JoinError` is a panic.
  Green: `cargo nextest run -p rimap-imap --test parser_panic_containment`.
- Contract: dry-run continues past a panicking account (Success 2). Mode: focused-test.
  `crates/rimap-server/src/cli/dry_run.rs` test against two `FakeImapServer`s. Red on `main`:
  the test panics. Green: `cargo nextest run -p rimap-server dry_run_`.
- Contract: dispatch doc comment and visibility. Mode: task-test-not-applicable — a
  visibility and rustdoc change with no observable runtime behavior; the compiler proves reuse.
