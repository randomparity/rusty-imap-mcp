# mail-parser 1.0 port — implementation plan (issue #926)

Goal: build the workspace and `html-oracle` against `mail-parser` 1.0.6 with
`rimap-content` output unchanged for the existing corpus.

Architecture: `rimap-content/src/parse/` stays the only production owner of
`mail_parser` types. Each 0.11 accessor is replaced by its 1.0 view
equivalent, with a parity shim wherever 1.0 changed an observable result
(spec table and decisions 1–2). Task 3 makes the parser's own limits fail
closed (decision 3). Test-only call sites in `rimap-server` and the
oracle's corpus loader follow the same API.

Tech stack: Rust 2024, `cargo nextest`, `insta`, `just`.

Spec: `docs/workflow/specs/2026-12-18-mail-parser-1.0-design.md`.

Expected implementation size: 1,000–1,150 changed lines (L) — the working
diff of the 15 source files plus 4 lockfiles, measured with `git diff --stat`.

## Global Constraints

- MSRV 1.98.0 (`[workspace.package] rust-version`); dev toolchain 1.100.1.
  `mail-parser` 1.0.6 declares `rust-version = "1.98"`.
- `mail-parser = "1.0"` in the root `[workspace.dependencies]` and in
  `html-oracle/Cargo.toml`; the root lock resolves 1.0.6, `hashify` 0.3.2,
  `encodify` 1.0.3 (unchanged).
- No new dependency, feature flag, or `MessageParser` configuration; the
  parser's default limits are enforced through its part flags (Task 3).
- Repo lints: no `unwrap` outside tests, no `#[allow]`, no `matches!` in new
  code, no wildcard match arms, 100-character lines.
- No `.snap` file changes; never `cargo insta accept`.
- Commands that touch Docker use `DOCKER_CONTEXT=desktop-linux`; all commands
  use the campaign `TMPDIR`.

## File map

| File | Owns | Change |
|---|---|---|
| `Cargo.toml` | workspace deps, audit notes | `mail-parser = "1.0"`; dated hashify and mail-parser re-audit |
| `Cargo.lock`, `fuzz/Cargo.lock`, `crates/rimap-server/fuzz/Cargo.lock` | resolution | `cargo update -p mail-parser --precise 1.0.6`; `just realign-fuzz-locks` |
| `html-oracle/Cargo.toml`, `html-oracle/Cargo.lock` | oracle deps | `mail-parser = "1.0"`; `just realign-oracle-lock` |
| `crates/rimap-content/src/parse/headers.rs` | header helpers | `AddressList`/`Mailbox`/`TextList` signatures |
| `.../parse/meta.rs` | `ContentMeta` | mailbox formatting, blank-subject shim |
| `.../parse/threading.rs` | `ThreadingHeaders` | single-id In-Reply-To shim |
| `.../parse/bodies.rs` | body walk, limits | `PartKind` walk, root-only part count |
| `.../parse/attachments.rs` | `AttachmentMeta` | attachments ∪ media-body set |
| `.../parse/raw_parts.rs` | IMAP part walk | `MessagePart` recursion, `part_contents` |
| `.../parse/filename.rs` | filename params | drop `MimeHeaders` import |
| `.../parse/pipeline.rs` | `parse_message` | calls `enforce_parser_limits`; tests |
| `.../parse/safe_parser.rs` | panic-safe parse | `enforce_parser_limits`, `parse_within_limits` |
| `crates/rimap-content/src/lib.rs` | `extract_message_id`, `extract_subject` | parse through `parse_within_limits`; blank subject → `None` |
| `crates/rimap-server/src/tools/compose/message_builder.rs` | tests | 1.0 accessors |
| `crates/rimap-server/tests/e2e/e2e_smtp{,_real}.rs` | tests | 1.0 accessors |
| `html-oracle/src/corpus.rs` | oracle loader | `html_body()` + `part_contents` |

`download_attachment.rs` is unchanged: it consumes `walk_attachment_parts`.

## Task 1 — Characterization tests on 0.11

Pins the five behaviors the port must shim. They pass on the base (0.11.9),
and each fails against the naive 1.0 port, so they guard the port.

### Verification

- Contract: blank Subject reports no subject. `Mode: focused-test` —
  `pipeline.rs::tests::parse_blank_subject_is_none`; red on a 1.0 port without
  the filter (`Some("")`); green:
  `cargo nextest run -p rimap-content -E 'test(blank_subject)'` → 1 passed.
- Contract: a multi-id In-Reply-To yields no threading `in_reply_to`.
  `Mode: focused-test` — `threading.rs::tests::multi_id_in_reply_to_yields_none`;
  red without the `len() == 1` filter; green:
  `cargo nextest run -p rimap-content -E 'test(multi_id_in_reply)'` → 1 passed.
- Contract: parts inside a nested message do not count toward
  `MAX_MIME_PARTS`. `Mode: focused-test` —
  `pipeline.rs::tests::parse_nested_message_parts_not_counted`; red with
  `message.parts().count()`; green:
  `cargo nextest run -p rimap-content -E 'test(nested_message_parts)'` → 1 passed.
- Contract: `extract_subject` reports no subject for a blank one.
  `Mode: focused-test` — `lib.rs::extract_message_id_tests::extract_subject_blank_is_none`;
  red without the filter; green: `-E 'test(extract_subject_blank)'` → 1 passed.
- Contract: a `multipart/related` `cid:` image without a disposition is not
  inline. `Mode: focused-test` —
  `attachments_tests::related_cid_image_without_disposition_is_not_inline`;
  red with `is_inline` reading `PartKind::InlineBinary`; green:
  `-E 'test(related_cid)'` → 1 passed.

### Steps

1. In `crates/rimap-content/src/parse/pipeline.rs` `mod tests`, before
   `parse_rejects_oversize_message`, add:

```rust
    #[test]
    fn parse_blank_subject_is_none() {
        let raw = b"From: a@example\r\nSubject:\r\n\r\nbody";
        let content = parse_message(raw).unwrap();
        assert_eq!(content.meta.subject, None, "a blank Subject reports no subject");
    }

    #[test]
    fn parse_nested_message_parts_not_counted() {
        use std::fmt::Write as _;
        let mut raw = String::from(
            "From: a@example\r\nContent-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n\
             --OUT\r\nContent-Type: text/plain\r\n\r\nouter\r\n\
             --OUT\r\nContent-Type: message/rfc822\r\n\r\n\
             From: b@example\r\nContent-Type: multipart/mixed; boundary=\"IN\"\r\n\r\n",
        );
        for i in 0..MAX_MIME_PARTS + 50 {
            write!(raw, "--IN\r\nContent-Type: text/plain\r\n\r\nleaf{i}\r\n").unwrap();
        }
        raw.push_str("--IN--\r\n--OUT--\r\n");
        let content = parse_message(raw.as_bytes())
            .expect("parts inside a nested message do not count toward MAX_MIME_PARTS");
        assert_eq!(content.untrusted.body_text.trim(), "outer");
    }
```

2. In `crates/rimap-content/src/parse/threading.rs` `mod tests`, before
   `missing_headers_yield_empty`, add:

```rust
    #[test]
    fn multi_id_in_reply_to_yields_none() {
        let raw = b"From: a@b\r\n\
                    In-Reply-To: <one@example.com> <two@example.com>\r\n\
                    \r\n\
                    body\r\n";
        let h = extract_threading_headers(raw);
        assert_eq!(h.in_reply_to, None, "only a single-id In-Reply-To is reported");
    }
```

3. In `crates/rimap-content/src/lib.rs` `mod extract_message_id_tests`, add:

```rust
    #[test]
    fn extract_subject_blank_is_none() {
        assert_eq!(super::extract_subject(b"From: a@example\r\nSubject:\r\n\r\nbody"), None);
        assert_eq!(
            super::extract_subject(b"From: a@example\r\nSubject: hi\r\n\r\nbody").as_deref(),
            Some("hi"),
        );
    }
```

4. In `crates/rimap-content/src/parse/attachments.rs` `mod attachments_tests`,
   add `related_cid_image_without_disposition_is_not_inline`: a
   `multipart/related` message with a `text/html` part and an `image/png`
   part carrying `Content-ID: <logo>` and no Content-Disposition; assert the
   `image/` entry in `content.meta.attachments` has `is_inline == false`.
5. Run `cargo nextest run -p rimap-content -E 'test(blank_subject) |
   test(multi_id_in_reply) | test(nested_message_parts) |
   test(extract_subject_blank) | test(related_cid)'` → 5 passed on 0.11.9.
6. `just lint`, then commit `test(content): pin parse behavior before mail-parser 1.0`.

## Task 2 — Port to mail-parser 1.0.6

One atomic unit: the bump breaks compilation of `rimap-content`,
`rimap-server` tests and `html-oracle` together, and the oracle lock must move
with the root lock, so no intermediate commit is green.

Interfaces (crate-private, `rimap-content::parse`):

```rust
// headers.rs
pub(super) fn push_domains_from(list: Option<AddressList<'_>>, label: &str,
    out: &mut Vec<(String, String)>);
pub(super) fn text_list_first(list: Option<TextList<'_>>, location: &str,
    warnings: &mut Vec<SecurityWarning>) -> Option<String>;
pub(super) fn text_list_all(list: Option<TextList<'_>>, location: &str,
    warnings: &mut Vec<SecurityWarning>) -> Vec<String>;
pub(super) fn sanitize_header_value(value: Option<HeaderValue<'_>>, location: &str,
    warnings: &mut Vec<SecurityWarning>) -> Option<String>;
pub(super) fn audit_mailbox_domain_bidi(mailbox: &Mailbox<'_>, location: &str,
    warnings: &mut Vec<SecurityWarning>);
// meta.rs
pub(super) fn format_mailbox(mailbox: &Mailbox<'_>) -> String;
fn format_addr(name: Option<&str>, address: Option<&str>) -> String;
pub(super) fn mailbox_domain(mailbox: &Mailbox<'_>) -> Option<String>;
// raw_parts.rs / html-oracle corpus.rs
fn part_contents<'m>(part: &MessagePart<'m>) -> Cow<'m, [u8]>; // oracle: -> Vec<u8>
```

Grounded 1.0.6 API (from the crate source): `Message::{root, parts,
headers, attachments, text_body, html_body, from, to, cc, reply_to, subject,
date, message_id, in_reply_to, references}`; `MessageRef::{root_part, parts,
raw}`; `MessagePart::{id, kind, children, text, decoded, raw, content_type,
content_disposition, content_id, attachment_name, is_multipart,
is_attachment, role}`; `PartKind::{Text, Html, Binary, InlineBinary,
Multipart, Message(MessageRef)}`; `PartRole::MediaBody`;
`AddressList::{mailboxes, first, has_groups}`; `Mailbox::{name, address}`;
`TextList::{len, first, iter}`; `Headers::value`; `Header::{name, value,
offset_start, offset_end}`; `HeaderName::{ListId, ListUnsubscribe, ListPost,
as_str}`; `DateTime` is `Copy`.

### Verification

- Contract: workspace compiles and lints on 1.0.6. `Mode: focused-test` —
  `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`;
  red before the port (63 errors in `rimap-content`); green: exit 0.
- Contract: headerless input is `Malformed` (decision 2). `Mode: focused-test`
  — `pipeline.rs::tests::parse_headerless_input_is_malformed`; red on 0.11.9
  (returns `Ok`); green: `cargo nextest run -p rimap-content -E
  'test(headerless)'` → 1 passed.
- Contract: inline media stays in `meta.attachments` (decision 1).
  `Mode: focused-test` — existing
  `attachments_tests::parse_marks_inline_image_attachment`; red with a bare
  `message.attachments()` (empty list); green: `-E 'test(inline_image)'`.
- Contract: Task 1's five shims. `Mode: focused-test` — the Task 1 tests,
  green on 1.0.6; each red when its shim is removed.
- Contract: `rimap-content` output unchanged. `Mode: focused-test` —
  `cargo nextest run -p rimap-content --all-features` → 367 passed, no
  `.snap.new` in `git status`.
- Contract: outbound snapshots and compose tests. `Mode: focused-test` —
  `cargo nextest run -p rimap-server -E 'test(message_builder)'` → all pass,
  no `.snap` change.
- Contract: lockfile alignment. `Mode: focused-test` —
  `just check-fuzz-lock-parity` → `ok: 2 fuzz lockfile(s) in parity`;
  `just check-compiler-probe-locks` → `verified`;
  `cargo check --locked --all-targets --manifest-path html-oracle/Cargo.toml`
  → exit 0.
- Contract: oracle unchanged. `Mode: focused-test` — `just oracle-checks` →
  green; the corpus run below reports 0 HARD and a `report.json` equal to the
  base run's.
- Contract: `Cargo.toml` audit notes. `Mode: task-test-not-applicable` — prose
  comments with no executable consumer.

### Steps

1. Root `Cargo.toml`: `mail-parser = "1.0"`; append the dated hashify note to
   the SC-PROC-01 block and replace the 0.11.9 note with the 1.0.6 re-audit
   (spec Scope, Supply chain). Run `cargo update -p mail-parser --precise 1.0.6`
   → `Updating hashify v0.2.9 -> v0.3.2`, `Updating mail-parser v0.11.9 -> v1.0.6`.
2. Add the headerless test to `pipeline.rs` `mod tests`:

```rust
    #[test]
    fn parse_headerless_input_is_malformed() {
        let err = parse_message(b"plain text with no header block").unwrap_err();
        let ContentError::Malformed { .. } = err else {
            panic!("expected Malformed for headerless input, got {err:?}");
        };
    }
```

3. `headers.rs`: import `{AddressList, Header, HeaderName, HeaderValue,
   Mailbox, Message, TextList}`. `push_domains_from` iterates
   `list.mailboxes()` and calls `mailbox_domain`. Replace
   `header_value_first_text`/`header_value_all_text` with:

```rust
pub(super) fn text_list_first(
    list: Option<TextList<'_>>,
    location: &str,
    warnings: &mut Vec<SecurityWarning>,
) -> Option<String> {
    let raw = list?.first()?;
    let (text, mut new_warnings) =
        unicode::sanitize(raw.as_bytes(), Some("utf-8"), MAX_HEADER_BYTES, location);
    warnings.append(&mut new_warnings);
    Some(text)
}

pub(super) fn text_list_all(
    list: Option<TextList<'_>>,
    location: &str,
    warnings: &mut Vec<SecurityWarning>,
) -> Vec<String> {
    let Some(list) = list else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(list.len());
    for raw in list.iter() {
        let (text, mut new_warnings) =
            unicode::sanitize(raw.as_bytes(), Some("utf-8"), MAX_HEADER_BYTES, location);
        warnings.append(&mut new_warnings);
        out.push(text);
    }
    out
}
```

   In `extract_selected_headers` match with
   `header.name().as_str().eq_ignore_ascii_case(name)` and pass `&header`;
   `coerce_header_value` passes `Some(header.value())`. `extract_mailing_list`
   reads `message.headers().value(HeaderName::ListId)` (and `ListUnsubscribe`,
   `ListPost`). `sanitize_header_value` takes `Option<HeaderValue<'_>>`, uses
   `match value? {`, renders `Text(s)` as `s.to_string()`, `TextList(list)` as
   `list.iter().collect::<Vec<_>>().join(", ")`, and `Address(list)` by
   mapping `list.mailboxes()` through `audit_mailbox_domain_bidi` and
   `format_mailbox`. `audit_mailbox_domain_bidi` reads `mailbox.address()`.
   Rename the two test comments to `text_list_first` / `text_list_all`.
4. `meta.rs`: import `{AddressList, Mailbox, Message}`; subject becomes

```rust
    let subject = sanitize_opt_str(
        message.subject().filter(|subject| !subject.is_empty()),
        "header:subject",
        warnings,
    );
```

   `address_strings` / `first_address_string` take `Option<AddressList<'_>>`
   and use `mailboxes()` / `first()`. Add:

```rust
pub(super) fn format_mailbox(mailbox: &Mailbox<'_>) -> String {
    format_addr(mailbox.name(), mailbox.address())
}

fn format_addr(name: Option<&str>, address: Option<&str>) -> String {
    let email = address.unwrap_or("");
    match name {
        Some(name) if !name.is_empty() => format!("{name} <{email}>"),
        Some(_) | None => email.to_string(),
    }
}
```

   `mailbox_domain` reads `mailbox.address()?`; `convert_datetime` takes
   `mail_parser::DateTime` by value. The two `format_addr` tests call
   `format_addr(Some(""), Some("only@example"))` and
   `format_addr(Some("Alice"), Some("alice@example"))`.
5. `threading.rs`:

```rust
    let in_reply_to = parsed
        .in_reply_to()
        .filter(|list| list.len() == 1)
        .and_then(|list| list.first())
        .map(|id| sanitize_msg_id(id, "header:in_reply_to"));

    let mut references = Vec::new();
    if let Some(list) = parsed.references() {
        for id in list.iter() {
            references.push(sanitize_msg_id(id, "header:references"));
        }
    }
```

6. `bodies.rs`: import `{Message, MessagePart, PartId, PartKind}`. Part count
   is `message.root().parts().count()`. The walk is
   `for (idx, part) in message.text_body().enumerate()` matching
   `part.kind()`: `Text` → `decode_text_part(&part, part.text()
   .unwrap_or_default().as_bytes(), ...)`; `Html` → only when
   `Some(part.id()) == primary_html_part_id`, through `sanitize_html_part`
   with `part.text()` bytes; other kinds `continue`. The primary HTML part is
   `message.html_body().next()`, passed whole to `surface_alternative_html`.
   Depth:

```rust
fn compute_max_depth(message: &Message<'_>) -> usize {
    depth_recursive(&message.root().root_part(), 1)
}

fn depth_recursive(part: &MessagePart<'_>, current: usize) -> usize {
    if current > MAX_MIME_DEPTH {
        return current;
    }
    match part.kind() {
        PartKind::Multipart => part
            .children()
            .map(|child| depth_recursive(&child, current + 1))
            .max()
            .unwrap_or(current),
        PartKind::Message(_) => current + 1,
        PartKind::Text | PartKind::Html | PartKind::Binary | PartKind::InlineBinary => current,
    }
}
```

7. `attachments.rs`:

```rust
pub(super) fn extract_attachments(
    message: &Message<'_>,
    warnings: &mut Vec<SecurityWarning>,
) -> Vec<AttachmentMeta> {
    let mut out = Vec::new();
    for part in message.root().parts() {
        if part.is_attachment() || part.role() == PartRole::MediaBody {
            let idx = out.len();
            out.push(build_attachment_meta(&part, idx, warnings));
        }
    }
    out
}
```

   `size_bytes` is `part.raw().len() as u64`; `part_bytes` returns
   `Cow<'m, [u8]>` (text bytes for `Text`/`Html`, `decoded()` for binaries,
   empty for `Message`/`Multipart`). `is_inline` is
   `part.role() == PartRole::MediaBody`, otherwise the Content-Disposition's
   `is_inline()`, otherwise `false` (1.0 marks a `multipart/related` child
   without a disposition `InlineBinary`, which 0.11 did not).
8. `raw_parts.rs`: root is `parsed.root().root_part()`; `walk(part, prefix,
   out, depth)` recurses over `part.children()` when `part.is_multipart()`,
   keeping the two cargo-mutants comments; `part_to_raw(part, id)` returns
   `RawPart` with `part_contents(part).into_owned()`:

```rust
fn part_contents<'m>(part: &MessagePart<'m>) -> Cow<'m, [u8]> {
    match part.kind() {
        PartKind::Text | PartKind::Html => match part.text() {
            Some(Cow::Borrowed(text)) => Cow::Borrowed(text.as_bytes()),
            Some(Cow::Owned(text)) => Cow::Owned(text.into_bytes()),
            None => Cow::Borrowed(&[]),
        },
        PartKind::Binary | PartKind::InlineBinary => part.decoded(),
        PartKind::Message(nested) => Cow::Borrowed(nested.raw()),
        PartKind::Multipart => Cow::Borrowed(&[]),
    }
}
```

9. `filename.rs`: delete `use mail_parser::MimeHeaders;`. In `lib.rs`,
   `extract_subject` filters `subject()` with `!subject.is_empty()`.
10. `message_builder.rs` tests: references via
    `if let Some(list) = parsed_original.references() { for r in list.iter() }`;
    `parsed_reply.in_reply_to().unwrap().first().unwrap()`; references as
    `parsed_reply.references().unwrap().iter().collect::<Vec<&str>>()`;
    multiple-To via `assert!(!to.has_groups())` and
    `to.mailboxes().collect::<Vec<_>>()`; drop both `MimeHeaders` imports;
    `.iter()` over `to()` becomes `.mailboxes()`.
11. `e2e_smtp.rs` / `e2e_smtp_real.rs`: import `{AddressList, MessageParser,
    PartKind}`; `fn first_address(header: Option<AddressList<'_>>) -> &str`;
    `attachment_count()` → `attachments().len()`; To/Cc via
    `flat_map(|list| list.mailboxes())`;

```rust
fn message_body_contains(msg: &mail_parser::Message<'_>, needle: &str) -> bool {
    msg.parts().any(|part| match part.kind() {
        PartKind::Text => part.text().is_some_and(|text| text.contains(needle)),
        PartKind::Html
        | PartKind::Binary
        | PartKind::InlineBinary
        | PartKind::Multipart
        | PartKind::Message(_) => false,
    })
}
```

12. `html-oracle`: `mail-parser = "1.0"`; `corpus.rs` imports
    `{MessageParser, MessagePart, PartKind}`, iterates `msg.html_body()`, and
    reads bytes with a `part_contents(&part) -> Vec<u8>` of the same shape as
    step 8 (`into_owned()` / `to_vec()`); update the two test comments that
    name `contents()`. Run `just realign-oracle-lock` → `Finished`.
13. `just realign-fuzz-locks` → `ok: 2 fuzz lockfile(s) in parity`.
14. `cargo fmt --all`; run every Verification command above; run the oracle
    corpus check:
    `cargo run --locked --manifest-path html-oracle/Cargo.toml -- --repo-root .
    --corpus-root <corpus checkout at d90cafe> --corpus-min-compared 517` →
    `0 hard`, exit 0.
15. Commit `build(deps): upgrade mail-parser to 1.0`.

Rollback: revert the Task 2 commit; Task 1's tests stay valid on 0.11.

## Task 3 — Fail closed on mail-parser's own limits

Past its header or part limits, 1.0 drops header fields or later parts and
flags the part instead of failing (spec decision 3). This task turns those
flags into `ContentError::LimitExceeded` for every reader.

Interfaces (`rimap-content::parse::safe_parser`):

```rust
pub(crate) fn enforce_parser_limits(message: &Message<'_>,
    warnings: &mut Vec<SecurityWarning>) -> Result<(), ContentError>;
pub(crate) fn parse_within_limits(raw: &[u8]) -> Option<Message<'_>>;
```

Grounded 1.0.6 API: `MessagePart::flags() -> PartFlags`;
`PartFlags::{HEADER_LIMIT, LIMIT_REACHED}` with `contains`; existing
`WarningCode::{ParseHeaderCountExceeded, ParseMimePartCountExceeded}`,
`SecurityWarning::at`, `ContentError::LimitExceeded { kind, limit }`.

### Verification

- Contract: a header block over 1 MiB, 301 headers of 6 KB, 70,000 headers in
  one MIME part, and a nested message of 10,050 parts each fail with
  `LimitExceeded`. `Mode: focused-test` — `pipeline.rs::tests::{
  parse_rejects_header_block_over_parser_limit,
  parse_rejects_truncated_header_block_over_parser_limit,
  parse_rejects_part_header_count_over_parser_limit,
  parse_rejects_nested_parts_over_parser_limit,
  walk_attachment_parts_rejects_parser_limit,
  threading_headers_empty_on_parser_limit}`; red after Task 2 (the inputs
  parse `Ok` with dropped data); green: `cargo nextest run -p rimap-content
  -E 'test(parser_limit) | test(parser_depth)'` → 7 passed.

### Steps

1. Add the seven tests to `pipeline.rs` `mod tests` with helpers
   `assert_parser_limit(raw, kind)` (asserts `LimitExceeded { kind }`) and
   `nested_parts_message(leaves)` (a root multipart holding a
   `message/rfc822` part with `leaves` text parts, then a root text part).
   Run the focused command → 7 failed.
2. In `safe_parser.rs` add `PARSER_MAX_HEADERS = 65_536`,
   `PARSER_MAX_PARTS = 10_000`, `PARSER_MAX_DEPTH = 64` and:

```rust
pub(crate) fn enforce_parser_limits(
    message: &Message<'_>,
    warnings: &mut Vec<SecurityWarning>,
) -> Result<(), ContentError> {
    for part in message.parts() {
        let flags = part.flags();
        if flags.contains(PartFlags::HEADER_LIMIT) {
            warnings.push(SecurityWarning::at(
                WarningCode::ParseHeaderCountExceeded,
                format!("reason=parser_header_limit limit={PARSER_MAX_HEADERS}"),
                "headers",
            ));
            return Err(ContentError::LimitExceeded {
                kind: "parser_header_limit",
                limit: PARSER_MAX_HEADERS,
            });
        }
        if flags.contains(PartFlags::LIMIT_REACHED) {
            return Err(structure_limit_exceeded(message, warnings));
        }
    }
    Ok(())
}

// LIMIT_REACHED marks both the part and the depth limit; the part limit
// stops the parser at exactly PARSER_MAX_PARTS parts.
fn structure_limit_exceeded(
    message: &Message<'_>,
    warnings: &mut Vec<SecurityWarning>,
) -> ContentError {
    let (code, kind, limit) = if message.parts().count() >= PARSER_MAX_PARTS {
        (WarningCode::ParseMimePartCountExceeded, "parser_part_limit", PARSER_MAX_PARTS)
    } else {
        (WarningCode::ParseMimeDepthExceeded, "parser_depth_limit", PARSER_MAX_DEPTH)
    };
    warnings.push(SecurityWarning::at(code, format!("reason={kind} limit={limit}"), "mime"));
    ContentError::LimitExceeded { kind, limit }
}

pub(crate) fn parse_within_limits(raw: &[u8]) -> Option<Message<'_>> {
    let message = safe_parse(raw).ok().flatten()?;
    enforce_parser_limits(&message, &mut Vec::new()).ok()?;
    Some(message)
}
```

3. Call `safe_parser::enforce_parser_limits(&message, &mut warnings)?` in
   `parse_message_inner` before `enforce_header_count`, and
   `enforce_parser_limits(&parsed, &mut Vec::new())?` in
   `walk_attachment_parts` before reading the root part. Parse through
   `parse_within_limits` in `extract_threading_headers`,
   `extract_message_id` and `extract_subject`.
Review addendum (branch review): `enforce_parser_limits` also rejects a
part whose Content-Type or Content-Disposition field holds more than 500
`=` bytes (`may_exceed_param_budget`, `PARSER_MAX_PARAMS = 1_000`), as
`parser_param_limit`. Tests `parse_rejects_disposition_over_parser_param_limit`,
`parse_rejects_boundary_after_parser_param_limit`,
`parse_rejects_quote_separated_params_over_parser_param_limit`,
`parse_rejects_fold_separated_params_over_parser_param_limit` (red without
the check, the last two also red with a `;` count) and
`parse_keeps_filename_below_parser_param_limit`;
`-E 'test(param_limit)'` → 5 passed. `safe_parser::guard_parser_panic`
runs `parse_message_inner`'s extraction (`extract_content`) and
`walk_attachment_parts`' walk inside `catch_unwind`; its unit test
`catch_unwind_error_arm_produces_parser_panic` drives it with a panicking
closure.

4. Focused command → 7 passed; full `rimap-content` suite green; update the
   `Cargo.toml` mail-parser note to say the limits fail closed.
5. Commit `fix(content): fail closed on mail-parser limit flags`.

## Evidence runs (outside the repository)

- Differential: build a harness binary twice (path dependency on the base
  worktree at `a3d1ade9` and on the branch) that prints, per input,
  `parse_message_with_headers`, `walk_attachment_parts`,
  `extract_threading_headers`, `extract_message_id` and `extract_subject`;
  run both over the 784-input list (corpus `d90cafe`, injection corpus,
  fixtures, `fuzz/corpus/content_*`) and diff → only the 35 headerless seeds.
- Oracle: run the corpus command from Task 2 step 14 on the base worktree and
  on the branch; compare the two `report.json` files byte for byte.

## Final verification

`RIMAP_REQUIRE_DOCKER=1 DOCKER_CONTEXT=desktop-linux just ci` → exit 0 on
1.100.1 with `test-msrv` on 1.98.0.
