# Wire shutdown-timeout diagnostics — design (issue #971)

## Problem

`wire_e2e_destructive_delete_then_expunge` once missed `SHUTDOWN_TIMEOUT` (5 s) after stdin EOF
in CI. `shutdown_and_wait` panics with `Elapsed(())` and discards the server's stderr. Local
probes (0 failures): exit wait 4-8 ms in 31 unloaded runs, 21-415 ms in 40 runs under fsync I/O
pressure, almost all in the fsync'd `process_end` write: the leading candidate, unconfirmed.

The budget stays (Refs #971): the shutdown bound does not compose. rmcp's drain stops at 5 s
(rmcp 3.14.0 `service.rs:1889`), the dispatch drain at 2 s and the drainer join at 1 s
(`main.rs:134,142`), the `process_end` write at `write_deadline_seconds` (15 s, ADR-0022), but
`ValidatorSupervisor::drain` has no bound (`supervisor.rs:67-71`), and ADR-0015:79-85 says the
dispatch drain stops being bounded on a slow `audit.path`.

## Scope

1. `harness.rs`: pure `shutdown_timeout_report(waited, stderr, tempdir) -> String` naming
   `SHUTDOWN_TIMEOUT`, the elapsed wait and the captured stderr, with each occurrence of the
   tempdir path (raw and canonical, longest first) replaced by `<tempdir>`. On timeout `shutdown_and_wait`
   reads the stderr log before the child is reaped and panics with that report.
2. `main.rs` `emit_process_end`: one `tracing::info!` line, `writing process_end audit record`,
   before the write (after the supervisor drain and drainer join), per the dispatcher's second
   decision. With rmcp's `input stream terminated` and `serve finished` and the existing
   `process_end audit record written`, a stall lands in one window: rmcp never saw EOF; rmcp's
   drain; dispatch drain, validator drain or drainer join; or the `process_end` write.
3. Unchanged: `SHUTDOWN_TIMEOUT`, the audit fsync policy, the audit file location.

### Failure model

- Actors and deployments: CI `test (stable)` and coverage jobs; local `just ci`. Operators see
  the new line at `info`.
- Invariants and assets: CI logs are public, so the report carries no tempdir path and no test
  password. The success path is unchanged.
- Accepted: a panic inside a dependency prints `~/.cargo/registry` paths (`/home/runner` on CI,
  no identity). `ValidatorSupervisor::drain` staying unbounded is a follow-up candidate.
- Covered elsewhere: the password never reaches server stderr (`canary::assert_absent` over the
  tempdir in this test).

## Success

- A shutdown timeout panics with the budget, elapsed time and redacted server stderr.
- On the clean-EOF exit of this test, server stderr has `writing process_end audit record`
  before `process_end audit record written`.
- Stress: the target test passes N >= 100 iterations, `--retries 0`, Docker required.

## Validation

- Report content, redaction and log read. Mode: focused-test. `harness.rs` unit tests
  `shutdown_timeout_report_*`, `redact_tempdir_*`, `read_stderr_for_report_*`; red: helper
  absent (compile error); green: same binary, `-E 'test(shutdown_timeout_report) |
  test(redact_tempdir) | test(read_stderr_for_report)'`.
- Line order. Mode: focused-test. `wire_e2e_destructive_delete_then_expunge` spawns with
  `RIMAP_LOG=info` and asserts the order in the returned tempdir's stderr log; red: line absent;
  green: `RIMAP_REQUIRE_DOCKER=1 cargo nextest run -p rimap-server --test e2e_wire_destructive
  -E 'test(delete_then_expunge)'`.
- Stress. Mode: focused-test. Same filter plus `--stress-count 100 --retries 0`, with
  `RIMAP_REQUIRE_DOCKER=1` so a missing daemon fails instead of skipping.
- Panic call site. Mode: task-test-not-applicable: reaching it needs a server that never exits,
  which no fixture provides; the report helper is the tested unit.
