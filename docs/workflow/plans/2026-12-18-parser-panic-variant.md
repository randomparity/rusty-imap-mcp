# Plan: `ImapError::ParserPanic` with outcome-unknown wording (#986)

Goal: a contained parser panic surfaces as `ImapError::ParserPanic { op, outcome_unknown }`,
saying "outcome is unknown" for mutating ops. Spec:
`docs/workflow/specs/2026-12-18-parser-panic-variant-design.md`.

Architecture: `contain_parser_panic` builds the variant itself from the caller's
`Idempotency`; its three callers (`attempt`, `connect_inner`, `probe_preflight`) stop mapping
`Option<ImapError>`. `ErrorCode` mapping stays `ImapProtocol`.

Tech stack: Rust workspace, `thiserror` 2, `tokio`, `futures-util`, nextest, `just`.

Expected implementation size: 120–200 changed lines (M) — two source edits of ~40 lines each,
preflight/connect one-liners, ~60 test lines, changelog.

## Global Constraints

- MSRV 1.98.0; dev toolchain 1.100.1. No new dependency.
- Public `ErrorCode` set unchanged; new variant maps to `ErrorCode::ImapProtocol`.
- Error text: fixed apart from the `&'static str` op tag; no panic payload, no server bytes.
- Guardrail: `RIMAP_REQUIRE_DOCKER=1 just ci`; lints deny `print_stderr`, `expect_used`,
  `panic` outside `#[expect]`; 100-char lines.

## File map

| File | Today | After |
|---|---|---|
| `crates/rimap-imap/src/error.rs` | `ImapError` variants, `code()` | + `ParserPanic`, mapping, unit tests |
| `crates/rimap-imap/src/connection/dispatch.rs` | `contain_parser_panic -> Result<T, Option<ImapError>>`, `parser_panic_error()` | `contain_parser_panic(op, idempotency, fut) -> Result<T, ImapError>`; `parser_panic_error` removed; `Idempotency` `pub(crate)`; `attempt(op, idempotency, body)` |
| `crates/rimap-imap/src/connection/mod.rs` | re-exports `contain_parser_panic, parser_panic_error`; connect maps `Option` | re-exports `contain_parser_panic, Idempotency`; connect passes `ReadOnly` |
| `crates/rimap-imap/src/preflight.rs` | maps `Option` with `parser_panic_error` | passes `Idempotency::ReadOnly` |
| `crates/rimap-imap/tests/parser_panic_containment.rs` | asserts `Protocol(Bad(PANIC_TEXT))` | asserts `ParserPanic` per op; + mutating `create_folder` case |
| `CHANGELOG.md` | — | `Unreleased` entry |

Obsolete path removed: `parser_panic_error()` and `PARSER_PANIC_TEXT`. No compatibility path.

## Task 1: variant, containment, callers, tests

### Verification

- Contract: mutating panic reports outcome unknown. Mode: focused-test.
  `parser_panic_containment.rs::create_folder_tagged_reply_panic_reports_outcome_unknown`.
  Red: on 1b772ade the error is `Protocol(Bad(..))` (and `ParserPanic` does not exist).
  Green: `cargo nextest run -p rimap-imap --test parser_panic_containment`.
- Contract: read-only/connect/preflight panic is the plain `ParserPanic`. Mode: focused-test.
  Existing tests in the same file, with `assert_contained(&err, op, false)`. Same red/green.
- Contract: `code()` and `Display` of the variant. Mode: focused-test. `error.rs` unit tests
  `parser_panic_*`. Green: `cargo nextest run -p rimap-imap --lib parser_panic`.
- Contract: dry-run inline text. Mode: focused-test, existing
  `dry_run_reports_other_accounts_after_a_parser_panic` (substring `IMAP response parser
  panicked` still present). Green: `cargo nextest run -p rimap-server dry_run_reports_other`.

### Steps

1. In the test file, replace `PANIC_TEXT` and `assert_contained` with:

   ```rust
   /// The error is the dedicated variant with fixed text: no payload, no server bytes.
   fn assert_contained(err: &ImapError, expected_op: &str, expected_unknown: bool) {
       match err {
           ImapError::ParserPanic { op, outcome_unknown } => {
               assert_eq!(*op, expected_op);
               assert_eq!(*outcome_unknown, expected_unknown);
           }
           other => panic!("expected ImapError::ParserPanic, got {other:?}"),
       }
       let text = err.to_string();
       let plain = format!("IMAP response parser panicked during {expected_op}");
       if expected_unknown {
           assert!(text.starts_with(&plain) && text.contains("outcome is unknown"), "{text}");
       } else {
           assert_eq!(text, plain);
       }
   }
   ```

   Call sites: connect tests `"connect", false`; LIST tests `"list", false`; preflight tests
   `"preflight", false`. Add the mutating case (fake tags: preamble uses A0001–A0003):

   ```rust
   #[tokio::test]
   async fn create_folder_tagged_reply_panic_reports_outcome_unknown() {
       let mut steps = login_preamble("IMAP4rev1 UIDPLUS");
       steps.extend([
           Step::Expect { verb: "CREATE" },
           Step::Send(b"A0004 OK [ALERT]\xc3\xa9\r\n".to_vec()),
       ]);
       let server = FakeImapServer::start(steps).await;
       let conn = server.connection("user@example.com");
       let call = tokio::spawn(async move { conn.create_folder("Archive").await });
       let joined = tokio::time::timeout(DEADLINE, call).await.expect("returns in time");
       let err = joined
           .expect("a parser panic must not escape create_folder")
           .expect_err("a panicking CREATE reply fails the call");
       assert_contained(&err, "create_folder", true);
   }
   ```

2. Run the focused command; expect compile failure (`no variant named ParserPanic`).
3. `error.rs`: add the variant from the spec after `Protocol`, with
   `#[error("IMAP response parser panicked during {op}{}", outcome_note(*.outcome_unknown))]`
   and a private `fn outcome_note(outcome_unknown: bool) -> &'static str` returning the
   spec's suffix or `""`. Map `Self::ParserPanic { .. }` into the `ImapProtocol` arm. Add unit
   tests `parser_panic_maps_to_imap_protocol_code`, `parser_panic_read_only_display_is_plain`,
   `parser_panic_mutating_display_says_outcome_unknown`.
4. `dispatch.rs`: change `contain_parser_panic` to take `idempotency: Idempotency` and return
   `Result<T, ImapError>`, building
   `ImapError::ParserPanic { op, outcome_unknown: idempotency == Idempotency::Mutating }` and
   logging `tracing::error!(op, outcome_unknown, "IMAP response parser panicked; abandoning the
   connection")`. Delete `PARSER_PANIC_TEXT` and `parser_panic_error`. Make `Idempotency`
   `pub(crate)`. Give `attempt` an `idempotency` parameter, pass it from both `with_session`
   calls, drop the `panicked` flag, and keep the guard armed when
   `matches!(outcome, Err(ImapError::ParserPanic { .. }))`.
5. `connection/mod.rs`: re-export `pub(crate) use dispatch::{Idempotency, contain_parser_panic};`
   and in `connect_inner` call
   `dispatch::contain_parser_panic("connect", Idempotency::ReadOnly, ..)` with no
   `unwrap_or_else`. `preflight.rs`: same with `"preflight"`, drop `parser_panic_error` import,
   and update its doc comment to name the variant.
6. Run focused commands above; expect all green. Update doc comments that say "surfaces as
   `ImapError::Protocol`" (test module doc, `contain_parser_panic`, `connect_inner` comment).
7. `CHANGELOG.md` `### Changed`: one bullet describing the variant and message.
8. Prove the mutating test bites: temporarily set `outcome_unknown: false` in
   `contain_parser_panic`, observe the `create_folder` test fail, restore.
9. `just fmt`, `just lint`, commit `fix(imap): report contained parser panics as ParserPanic`.

Acceptance: spec Success 1–5 hold; `rg -n "parser_panic_error|PARSER_PANIC_TEXT" crates` is
empty. Rollback: revert the commit; no persisted state.
