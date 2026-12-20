# Report a contained parser panic as its own `ImapError` variant (#986)

## Problem

`contain_parser_panic` (PR #972, #985) turns an `imap-proto` panic into
`ImapError::Protocol(async_imap::error::Error::Bad("IMAP response parser panicked"))` for every
caller. Two defects follow:

- A mutating op (`STORE`, `MOVE`, `APPEND`, `delete_message`, `EXPUNGE`, folder
  create/rename/delete) can panic while parsing its tagged completion, after the server has
  committed the change. "Protocol error" reads as "nothing happened", so an agent that retries
  can append a duplicate or act on a folder state it believes unchanged.
- The synthetic `Error::Bad` is indistinguishable from a genuine server `BAD` to anything that
  matches on the error.

## Scope

- `error.rs`: add a public variant on the `#[non_exhaustive]` `ImapError`:

  ```rust
  /// A panic raised while parsing server bytes was contained (#951, #986).
  ParserPanic {
      /// Short tag identifying the operation, connect, or probe that panicked.
      op: &'static str,
      /// True when the op mutates server state, so the server may already
      /// have applied it.
      outcome_unknown: bool,
  }
  ```

  `Display` is `IMAP response parser panicked during {op}`; when `outcome_unknown` it appends
  `; the outcome is unknown: the server may have applied this change, so check its state before
  retrying`. Both texts are fixed apart from the static `op` tag: no panic payload, no server
  bytes. `code()` maps it to the existing `ErrorCode::ImapProtocol` (no existing outcome-unknown
  code fits; a new code is out of scope). `From<ImapError> for RimapError` needs no change: the
  generic `Imap` arm carries `code()` and the `Display` text.
- `dispatch.rs`: `contain_parser_panic(op, idempotency, fut) -> Result<T, ImapError>` builds the
  variant itself, with `outcome_unknown = idempotency == Idempotency::Mutating`. The
  `Option<ImapError>` return and `parser_panic_error()` are removed, so no caller can build the
  old `Protocol(Bad(..))` form. `Idempotency` becomes `pub(crate)`. `attempt` gains an
  `idempotency` parameter (passed through from `with_session`) and detects a panic with
  `matches!(outcome, Err(ImapError::ParserPanic { .. }))` instead of a captured flag; the body
  never yields that variant otherwise, because only `contain_parser_panic` constructs it. The log
  line becomes `IMAP response parser panicked; abandoning the connection`, with `op` and
  `outcome_unknown` fields (the "dropping the session" wording was wrong for preflight).
- `connection/mod.rs` (connect) and `preflight.rs` pass `Idempotency::ReadOnly`: neither mutates
  server state. `connection/mod.rs` re-exports `Idempotency` beside `contain_parser_panic`.
- Retry policy is unchanged: `should_reconnect` fires only on `ConnectionLost`, so a
  `ParserPanic` is never auto-retried, read-only or mutating.
- `CHANGELOG.md`: one `Unreleased` entry for the new variant and message.
- No ADR: the variant was approved with the issue, and the `ErrorCode` mapping keeps the
  existing code; both decisions are recorded here.

## Failure model

1. Actors and deployments: an MCP client agent calling tools against a configured account; a
   local operator running `--dry-run`. The untrusted party is the IMAP server.
2. Invariants and assets: for a contained panic in a `Connection` op marked
   `Idempotency::Mutating`, the `ImapError` and the MCP error message built from its `Display`
   state that the outcome is unknown; error text carries no panic payload or server bytes; the public `ErrorCode` set and
   each existing variant's mapping are unchanged; the poisoned session is still dropped.
3. Accepted failure classes: a panic outside the parser (op code, rustls callback) inside a
   mutating body also reports `outcome_unknown`; this is correct, since such a panic can also
   follow a sent command. A read-only op whose panic is contained says nothing about outcome,
   because it has none. Under `panic = "abort"` nothing is caught, as before.
   Readers that keep only `ErrorCode` see `ERR_IMAP_PROTOCOL` and lose the outcome-unknown
   text: the best-effort APPEND-to-Sent in `send_email`/`forward` (`SentCopyInfo.failure_code`)
   and the tool-call audit `error_code`. Carrying it there needs a new `ErrorCode` or a new
   public field, which the charter excludes (operator-owned; reported as a follow-up candidate).
4. Covered elsewhere: the default panic hook printing the payload to stderr, and escaping the
   dry-run `unavailable (...)` line — campaign follow-ups, not this change.

Threat model: no boundary is added or widened. The boundary (server bytes into `imap-proto`)
and its control (`catch_unwind`, fixed text) are unchanged; only the error shape and wording
change. The `op` tag is a compile-time literal.

## Success

1. A contained panic in `create_folder` (mutating) returns `ImapError::ParserPanic { op:
   "create_folder", outcome_unknown: true }`, whose `Display` contains `outcome is unknown`.
2. A contained panic in `list_folders` (read-only) returns `ParserPanic { op: "list",
   outcome_unknown: false }`, whose `Display` is exactly
   `IMAP response parser panicked during list`.
3. Connect-path and preflight panics return `ParserPanic` with `op` `"connect"` / `"preflight"`
   and `outcome_unknown: false`; the connect auth record still says `ERR_IMAP_PROTOCOL`.
4. `ParserPanic { .. }.code()` is `ErrorCode::ImapProtocol`; no code path constructs
   `Protocol(Error::Bad("IMAP response parser panicked"))`.
5. Tests for 1 and 2 fail on `main` at 1b772ade (the error there is `Protocol(Bad(..))`).

## Validation

- Success 1, 2, 3: `crates/rimap-imap/tests/parser_panic_containment.rs`, focused-test, via the
  fake IMAP server; `assert_contained` now matches `ParserPanic` and checks `op`,
  `outcome_unknown`, and the exact `Display`.
- Success 4: unit tests in `error.rs` for `code()` and both `Display` forms; the dry-run test in
  `crates/rimap-server/src/cli/dry_run.rs` still finds `IMAP response parser panicked`.
- Success 5: run the new containment tests against 1b772ade's source and observe the failure.
- Guardrail: `RIMAP_REQUIRE_DOCKER=1 just ci` (stable and MSRV), including `just semver-checks`.
