# Link-mismatch: compare every anchor-text URL (#968)

## Problem

`detect_mismatches` (`crates/rimap-content/src/html/mismatch.rs`) compares an anchor's
`href` domain with only the first resolved text URL domain (`find_map`). For
`<a href="https://evil.example/">https://evil.example https://paypal.com</a>` no
`html_link_text_href_mismatch` fires (finding F3 of #950 / PR #966).

## Scope

Replace the `find_map` with a search over the anchor's linkify URL links (after the
existing `MAX_ANCHOR_TEXT_SCAN` cap and `link_scan_view`) for the first resolved text
domain that differs, ASCII case-insensitively, from the href domain. That domain becomes
the anchor's single `MismatchHit`; an anchor with no differing domain records nothing.
One hit per anchor keeps `MAX_MISMATCH_HITS`, the overflow count and the warning shape
unchanged. The unparsable-href branch is untouched. Clean extension of the existing
owner; no ownership transition, no public API change. Rejected: one hit per differing
domain. judgment: it changes per-anchor counts, which the issue keeps fixed.

### Failure model

- Actors and deployments: a remote email sender controls the HTML; the local MCP
  server parses it for an agent operator.
- Invariants and assets: a resolved text domain within the scanned text that differs
  from the href domain raises the warning; hit cap and overflow semantics are unchanged.
- Accepted failure classes: URLs past `MAX_ANCHOR_TEXT_SCAN` are not scanned (existing
  bounded cap); the hit names only the first differing domain (one warning per anchor).
- Covered elsewhere: bracket groups in body-text lookalike scanning — #969.
- Threat model: the one boundary is sender HTML entering `detect_mismatches` (existing,
  not widened); its control is this comparison plus the existing text cap. Per-anchor
  work stays linear in the capped text. Out of scope: non-URL visual spoofing of text.

## Success

1. The issue's trigger anchor yields exactly one hit `(paypal.com, evil.example)`.
2. An anchor whose resolved text domains all equal the href domain yields no hit.
3. `https://paypal.com https://bank.example` under an `evil.example` href yields
   exactly one hit, `(paypal.com, evil.example)`, so `MAX_MISMATCH_HITS` and overflow
   count anchors as before.
4. A new injection-corpus fixture with the multi-URL anchor requires
   `html_link_text_href_mismatch`.
5. Existing `.snap` files are unchanged.

## Validation

Unit tests live in `mismatch.rs`, named `detect_mismatches_*`; green command
`cargo nextest run -p rimap-content detect_mismatches`.

- (1) Mode: focused-test; the trigger anchor; red on base (no hit).
- (2) Mode: focused-test; two `evil.example` URLs expect no hit.
- (3) Mode: focused-test; the two-differing-domain anchor expects one hit naming the
  first; the existing cap/overflow test still passes.
- (4) Mode: focused-test; new `tests/injection-corpus/html-text-href-mismatch-multi-url/`
  with a README row and a registered snapshot; red on base (missing warning code);
  green `just test-injection`.
- (5) Mode: focused-test; `cargo nextest run -p rimap-content --test snapshots` passes,
  and `git diff --name-status <base> -- crates/rimap-content/tests/snapshots/` lists
  only the new fixture's `.snap` as `A`.
