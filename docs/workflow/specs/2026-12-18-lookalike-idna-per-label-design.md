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
2. When `domain_to_ascii` fails on the whole host, split it on the UTS 46 label separators
   (`.`, U+3002, U+FF0E, U+FF61) and convert each label alone: `domain_to_ascii(label)`, then
   `domain_to_unicode` of that result. A label that still fails becomes U+FFFD in both forms,
   idna's own error marker. Join with `.`; compute `was_punycode` and `skeleton` from the
   joined forms. Per-label unicode stops the bidi rule re-marking a valid label.
3. `mixed_script` is true if the joined unicode form mixes scripts, or if a failed label does
   as written or once `domain_to_unicode(label)` maps it (`pаy<ZWJ>pal` is itself invalid).
   That text feeds only this boolean.
4. Unchanged: warning codes (`LookalikeMixedScript`, `LookalikeIdnPunycode`), detail format,
   locations, and the whole-host path. No new public interface.

### Failure model

- Actors and deployments: a remote mail sender controls bodies, hrefs and header addresses;
  the MCP client reads `security_warnings`.
- Invariants and assets: a label whose own characters mix scripts, or a valid `xn--` label,
  raises its existing warning whatever the validity of the other labels; detail strings carry
  no raw bytes of a failed label.
- Accepted: a host whose every label is invalid and single-script raises nothing; no label
  holds a readable lookalike, and an "unparsable host" warning would be a new public code.
- Accepted: an absolute IDNA-invalid href never reaches the audit, because ammonia drops an
  href `url::Url::parse` rejects (ammonia 4.2.6, url 2.5.9, probed); a scheme-less one does
  and takes this fallback. The href arm is unit-tested through `audit` only.
- Covered elsewhere: none.

## Success

- `https://pаypal.com.xn--a/a` in a plain-text body raises `LookalikeMixedScript` with detail
  `domain=xn--pypal-4ve.com.\u{FFFD},unicode=pаypal.com.\u{FFFD}`; given directly to `audit`
  as an anchor href, it raises the same.
- `classify_domain` reports `mixed_script` for `1pаypal.א.com`, `pаypal\u{3002}xn--a.com` and
  `pаy\u{200D}pal.com`.
- `classify_domain("xn--mnchen-3ya.de.xn--a")` reports `was_punycode`, unicode `münchen.de.\u{FFFD}`.
- `classify_domain` returns `None` for `""`, `"nodot"`, `"   "` (existing test).

## Validation

- Per-label fallback. Mode: focused-test. `lookalike.rs` unit tests named `*invalid_label*`
  (classify and audit cases above); red on `main`: `classify_domain` returns `None`; green:
  `cargo nextest run -p rimap-content -E 'test(invalid_label)'`.
- End-to-end. Mode: focused-test. Corpus fixture
  `tests/injection-corpus/lookalike-idna-invalid-label` (plain-text body URL) requires
  `lookalike_mixed_script`; red on `main`: code missing; green: `just test-injection`.
  Registered in `crates/rimap-content/tests/snapshots.rs` with its `.snap`, listed in the
  corpus README.
- `None` contract. Mode: focused-test. Existing `classify_invalid_domain_returns_none`.
