# Lookalike per-label IDNA fallback — design (issue #984)

## Problem

`classify_domain` (`crates/rimap-content/src/lookalike.rs`) returns `None` when
`idna::domain_to_ascii` rejects the whole host, and `emit_classification` then emits nothing.
One invalid label hides every other label: `pаypal.com.xn--a` (Cyrillic а; `xn--a` decodes
to a control code point) raises no warning. A whole-domain rule fails the same way: in a host
with a right-to-left label, `1pаypal.א.com` breaks the bidi rule (idna 1.1.0, probed), though
each label alone is valid.

## Scope

1. `classify_domain` keeps `None` for empty, whitespace-only and dot-less input.
2. When `domain_to_ascii` fails on the whole host, split it on `.` and convert each label
   alone: `domain_to_ascii(label)`, then `domain_to_unicode` of that result. A label that
   still fails becomes U+FFFD in both the `ascii` and `unicode` forms, the marker idna itself
   uses for an error. Join the forms with `.` and compute `was_punycode`, `mixed_script` and
   `skeleton` from them as today. Converting the unicode form per label stops the bidi rule
   from re-marking a valid label.
3. Unchanged: warning codes (`LookalikeMixedScript`, `LookalikeIdnPunycode`), detail format
   (`domain=…,unicode=…` / `domain=…,ulabel=…`), locations, and the whole-host path for
   hosts `domain_to_ascii` accepts. No new public interface.

### Failure model

- Actors and deployments: a remote mail sender controls bodies, hrefs and header addresses;
  the MCP client reads `security_warnings`.
- Invariants and assets: a mixed-script or `xn--` label raises its existing warning whatever
  the validity of the other labels; detail strings carry no raw bytes of an invalid label.
- Accepted: a host whose every label is invalid still raises nothing; no label holds a
  readable lookalike, and a new "unparsable host" warning would be a new public code.
- Covered elsewhere: raw control characters that `domain_to_ascii` accepts (e.g. NUL) reach
  the detail on the existing whole-host path; out of this change, reported as a follow-up.

## Success

- `https://pаypal.com.xn--a/a` in a plain-text body and in an anchor href each raise
  `LookalikeMixedScript` with detail `domain=xn--pypal-4ve.com.\u{FFFD},unicode=pаypal.com.\u{FFFD}`.
- `classify_domain("1pаypal.א.com")` reports `mixed_script`.
- `classify_domain("xn--mnchen-3ya.de.xn--a")` reports `was_punycode` and unicode
  `münchen.de.\u{FFFD}`.
- `classify_domain` returns `None` for `""`, `"nodot"`, `"   "` (existing test).

## Validation

- Per-label fallback. Mode: focused-test. `lookalike.rs` unit tests
  `classify_invalid_trailing_label_keeps_mixed_script`, `classify_bidi_rule_failure_keeps_mixed_script`,
  `classify_invalid_label_keeps_punycode` and `audit_flags_mixed_script_next_to_invalid_label`
  (body and href); red on `main`: `classify_domain` returns `None` (unwrap panics / no
  warning); green: `cargo nextest run -p rimap-content -E 'test(invalid_label) | test(invalid_trailing) | test(bidi_rule)'`.
- End-to-end. Mode: focused-test. Corpus fixture `tests/injection-corpus/lookalike-idna-invalid-label`
  (body URL and HTML href) requires `lookalike_mixed_script`; red on `main`: code missing;
  green: `just test-injection`. Registered in `crates/rimap-content/tests/snapshots.rs` with
  its `.snap`.
- `None` contract. Mode: focused-test. Existing `classify_invalid_domain_returns_none`.
