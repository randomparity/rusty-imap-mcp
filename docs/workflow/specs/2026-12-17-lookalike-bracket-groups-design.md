# Lookalike scan: remove every bracket group from a URL host (#969)

## Problem

`extract_domain_from_url` (`crates/rimap-content/src/lookalike.rs`) skips one leading
`[...]` group, then cuts the host at the first `:` or `[`. A host with stacked groups
(`https://[::1][::2]pаypal.com/a`) or an interior group (`https://a[::1]pаypal.com/a`;
`а` is Cyrillic U+0430) reduces to an empty or single-label host, so the body-text
lookalike pass never classifies the mixed-script domain.

## Scope

Fix the scan rather than accept the class (the issue allows both; the campaign prefers
the fix). After the userinfo split, a new private helper `strip_bracket_groups` removes
every bracket group from the host. It tracks nesting depth, drops `[`, `]` and every
character inside a group, drops an unmatched `]`, and drops everything after an
unmatched `[`. Remaining characters are joined in order: `a[::1]pаypal.com` becomes
`apаypal.com`; `[::1][::2]pаypal.com` becomes `pаypal.com`. The host is then cut at
the first `:` and `www.` is stripped, as today. The helper replaces the leading-group
case and the `[` cut. Rejected: keep only the text after the last group. judgment: it
drops a Latin segment that may carry the mixed label. Clean extension of the existing
owner; `html/mismatch.rs` is unchanged. The anchor-href pass shares the function, but
ammonia already drops such hrefs (`url` rejects bracketed hosts), so that gain is defensive.

### Failure model

- Actors and deployments: a remote email sender controls body text and anchor hrefs;
  the local MCP server parses them for an agent operator.
- Invariants and assets: a mixed-script host label split by bracket groups, within the
  scanned body, raises `lookalike_mixed_script`; plain hosts and
  bracketed IPv6 literals reduce as before.
- Accepted failure classes: joining segments can create a mixed label no single
  segment had (a bracketed host is not a valid URL host, so the warning is tolerated);
  a `:` before a group (`a:1[x]b.com`) still ends the host (not in the issue);
  `MAX_LINKIFY_SCAN_BYTES` still bounds the body scan.
- Covered elsewhere: link-text/href comparison in `html/mismatch.rs` — #968.
- Threat model: the one boundary is sender text entering `extract_domain_from_url`
  (existing, not widened); its control is this reduction plus `classify_domain`. The
  helper is one linear pass. Out of scope: homographs without mixed script.

## Success

1. `https://[::1][::2]pаypal.com/a` in the body raises one mixed-script warning for it.
2. `https://a[::1]pаypal.com/a` in the body raises `lookalike_mixed_script`.
3. Both triggers fail on the base commit.
4. `pаypal.com[1]` and `[::1]pаypal.com` still yield `pаypal.com`;
   `http://[2001:db8::1]:8080/x` still yields `None`.
5. Nested (`[[x]]`), unmatched `]` and unmatched `[` reduce as stated in Scope.
6. An injection-corpus fixture with both triggers requires `lookalike_mixed_script`.

## Validation

Unit tests in `lookalike.rs`; green `cargo nextest run -p rimap-content lookalike`.

- (1, 2, 3) Mode: focused-test; `audit_body_url_with_stacked_or_interior_brackets_flagged`
  and `extract_domain_from_url_removes_every_bracket_group`; red on base.
- (4, 5) Mode: focused-test; existing `extract_domain_from_url_*` bracket tests
  unchanged, and `strip_bracket_groups_handles_nested_and_unmatched`; (5) fails to build on base.
- (6) Mode: focused-test; new `tests/injection-corpus/lookalike-bracket-groups/` with a
  README row and registered snapshot; red on base; green `just test-injection`.
