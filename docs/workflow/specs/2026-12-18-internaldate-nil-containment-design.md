# Cover `INTERNALDATE NIL` with a parser-panic containment test (#975)

## Problem

`imap-proto` 0.17 parses `INTERNALDATE` as an nstring and unwraps it
(`rfc3501/mod.rs:892`). The issue inferred a panic from source; a probe run on this branch
confirmed it: `* 1 FETCH (UID 5 INTERNALDATE NIL)` panics with `Option::unwrap()` on `None`
(had it not, the run would have stopped and asked before choosing an assertion). `contain_parser_panic` (`connection/dispatch.rs`) should turn that into
`ImapError::ParserPanic`, but no test drives this trigger, so a regression in containment
on the FETCH path would go unnoticed.

## Scope

- Test-only. Add one fake-server case to `crates/rimap-imap/tests/parser_panic_containment.rs`:
  login preamble, `EXAMINE`, then the `UID FETCH` reply `* 1 FETCH (UID 5 INTERNALDATE NIL)`.
  The client does not request `INTERNALDATE`; the parser handles every item a server sends.
- Assert with the file's existing `assert_contained(&err, "fetch", false)` and
  `err.code() == ErrorCode::ImapProtocol`. FETCH is read-only, so `outcome_unknown` is false.
- No production change, no ADR, no ownership transition. Filing the upstream `imap-proto`
  report is the operator's; this change supplies the evidence only.

### Failure model

1. Actors and deployments: CI and developers running the rimap-imap test suite; the fake
   server stands in for a broken or hostile IMAP server.
2. Invariants and assets: the read-only FETCH path returns a contained error, never an
   unwound task, and the test stays deterministic with no container runtime.
3. Accepted failure classes: if a later `imap-proto` stops panicking on this input, the
   test fails and must be revisited; that is the intended signal, not a flake.
4. Covered elsewhere: containment itself and the variant shape, #951 and #986; the other
   known panic triggers, the existing cases in the same file.

## Success

1. The new test passes on this branch.
2. With containment bypassed (`contain_parser_panic` awaiting the future directly), the test
   fails because the `imap-proto` panic escapes `fetch` as a `JoinError` panic.

## Validation

- Contract: FETCH-path containment of `INTERNALDATE NIL` (Success 1). Mode: focused-test.
  `fetch_internaldate_nil_is_contained`. Green:
  `cargo nextest run -p rimap-imap --test parser_panic_containment`.
- Contract: the test bites (Success 2). Mode: focused-test. Temporarily make
  `contain_parser_panic` return `fut.await`, run the same command, observe the failure and
  the `imap-proto` panic at `rfc3501/mod.rs:892`, then restore.
- Contract: upstream-report evidence for the operator. Mode: task-test-not-applicable — a
  handoff deliverable, not code: the trigger bytes, the panic location and message from the
  bite run, and the `imap-proto` version from `Cargo.lock`, in the completion report.
