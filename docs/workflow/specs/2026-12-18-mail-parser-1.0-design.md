# mail-parser 1.0 port — design (issue #926)

## Problem

`rimap-content` parses every fetched message with `mail-parser` 0.11. Version
1.0 is a rewrite with a read-only view API: `PartType`, `MimeHeaders` and `Addr`
are gone, the `parts`/`text_body`/`html_body`/`attachments` fields became
methods, address and message-id getters return `Option<AddressList>` and
`Option<TextList>` by value, and bodies decode on access. The workspace does not
compile against it (63 errors in `crates/rimap-content/src/parse/`). The port
sits on the crate's most security-critical input path, so the contract is that
`rimap-content` output stays the same for the existing corpus.

## Scope

Version: `mail-parser` 1.0.6 (released 2026-12-15, inside the 7-day
cooldown). The newest release outside the cooldown is 1.0.4 (2026-12-03, the
version Dependabot #961 proposes). 1.0.6 is taken for a reviewed reason: 1.0.5
and 1.0.6 fix untrusted-input handling this crate depends on. 1.0.6 bounds
parse-time allocation for messages with very many header fields or addresses
(new `max_headers`/`max_header_size`/`max_header_values` defaults). 1.0.5 stops
a `"` inside an unquoted parameter from truncating a `boundary`, and keeps
control characters (bare CR, NUL) out of parsed addresses. The diff from 1.0.4
adds no `unsafe`, no build script and no dependency. The exception to the
cooldown was reported to the campaign orchestrator on 2026-12-18.

Port, file by file, preserving 0.11's observable result:

| 0.11 use | 1.0 replacement | Parity rule |
|---|---|---|
| `Address::iter()` / `first()`, `Addr` | `AddressList::mailboxes()` / `first()`, `Mailbox` | groups flattened, same order |
| `HeaderValue::Text` or `TextList` from `in_reply_to()` / `references()` | `Option<TextList>` | `ContentMeta`: first item / all items |
| threading `in_reply_to` | `TextList` with `len() == 1` | 0.11 gave `Text` only for one id; a multi-id In-Reply-To stays `None` |
| `subject()` blank → `None` | `Some("")` | filter empty to `None` (`ContentMeta` and `extract_subject`) |
| `list_id()` etc. as `&HeaderValue` | `headers().value(HeaderName::ListId)` | keeps non-address values |
| `header.name()` (`&str`) | `header.name().as_str()` | case-insensitive match |
| `message.parts.len()` (root message only) | `message.root().parts().count()` | `MAX_MIME_PARTS` counts the root message's parts |
| depth walk over `PartType` | walk over `PartKind` from `root().root_part()` | a nested message counts one level, not descended |
| `PartType::Text(s)` / `Html(s)` bytes | `part.text()` | charset-decoded UTF-8, as before |
| `part.contents()` | match on `kind()`: `text()`, `decoded()`, `nested().raw()` | same bytes |
| `part.raw_len()` | `part.raw().len()` | |
| `message.attachments` | root parts with `is_attachment() \|\| role() == MediaBody` | see decision 1 |
| `PartType::InlineBinary` → `is_inline` | `role() == MediaBody`, else Content-Disposition `inline` | a `multipart/related` `cid:` image without a disposition stays `false` |

Also ported: the `mail_parser` call sites in `rimap-server` tests
(`message_builder.rs`, `e2e_smtp.rs`, `e2e_smtp_real.rs`) and
`html-oracle/src/corpus.rs` (`html_bodies()` parts become `html_body()`).
`download_attachment.rs` needs no change: it uses `walk_attachment_parts`.
`html-oracle/Cargo.toml` moves to `mail-parser = "1.0"`. The root, fuzz,
`rimap-server/fuzz` and oracle lockfiles are realigned with the repository
recipes. The compiler-probe locks do not contain `mail-parser` and verify
unchanged.

Decisions:

1. **Inline media stays in `meta.attachments`.** 1.0 follows RFC 8621 and
   drops media shown in both body lists from `attachments()`. 0.11 listed it,
   and the attachment metadata is where such a part's bytes are sniffed
   (`ParseMimeTypeMismatch`, `ParseAttachmentPolyglot`). Dropping it would hide
   those warnings. The union `is_attachment() || role() == MediaBody` over the
   root message's parts, in document order, restores the 0.11 set.
2. **Headerless input is `Malformed`.** 1.0 `parse()` returns `None` for input
   with no header field and no blank line. 0.11 already returned `None` for
   such input when it ended in a newline; when the last line was unterminated
   it returned an empty message, and `parse_message` produced `Ok` with
   `body_text: ""`, dropping the text silently. The port keeps the existing
   `None → ContentError::Malformed` mapping for both (fail closed), so
   `fetch_message` and `download_attachment` return `ERR_INVALID_INPUT`, and
   `search` with `thread_of_uid` fails when the target message is such
   input. `extract_threading_headers`, `extract_message_id` and
   `extract_subject` return empty, as before; search `body_preview` is
   `None` for such a message, and compose helpers using the `extract_*`
   functions see empty values. The error reason is a fixed string
   ("mail-parser rejected byte stream", or "failed to parse RFC 5322
   message" from the attachment walk) and never echoes input. In the
   784-input 0.11-vs-1.0 differential only the 35 headerless fuzz seeds
   differ; every real message is byte-identical. Reviewed behavior change,
   approved by the operator through the campaign orchestrator on
   2026-12-18; the rejected alternative was synthesizing 0.11's empty
   `Content`. Pinned by `parse_headerless_input_is_malformed`, which fails
   on 0.11.
3. **Parser limits fail closed.** 1.0's built-in limits do not error: past
   `max_headers` (65,536) or `max_header_size` (1 MiB) the parser stops
   reading a header block and sets `PartFlags::HEADER_LIMIT`; past
   `max_parts` (10,000, counted across nested messages) or `max_depth` (64
   containers, multiparts and messages together) it stops adding parts and
   sets `PartFlags::LIMIT_REACHED`; past 1,000 parameters in one
   Content-Type or Content-Disposition field it drops the rest (`boundary`,
   `filename`, `charset`) with no flag. Each would silently drop headers,
   parameters or root parts that 0.11 surfaced, and a truncated header block can slip under
   `MAX_HEADER_COUNT`. `safe_parser::enforce_parser_limits` checks every
   part's flags right after the parse and returns
   `ContentError::LimitExceeded` (`parser_header_limit`,
   `parser_param_limit`, `parser_part_limit` or `parser_depth_limit`) with a
   `ParseHeaderCountExceeded`,
   `ParseMimePartCountExceeded` or `ParseMimeDepthExceeded` warning. The part
   limit stops the parser at exactly 10,000 parts, so `LIMIT_REACHED` with
   fewer parts is the depth limit. The parser spends at most two parameter
   budget units (an RFC 2231 language and a value) per `=` that opens a
   value, and parameters may be separated by `;`, a closing quote or a fold,
   so a Content-Type or Content-Disposition field with more than 500 `=`
   bytes is rejected as `parser_param_limit`; no other silent cap was found
   in the 1.0.6 field parsers. This is a reviewed fail-closed change: no
   message in the 784-input differential reaches 500 `=` bytes in one
   field. Every limit kind reaches `fetch_message`, `download_attachment`
   and a `search` thread seed as `ERR_ATTACHMENT_TOO_LARGE` with `kind` and
   `limit` (1,000 for `parser_param_limit`) in its data; a `search`
   `body_preview` is `None`, and the compose `extract_*` helpers return
   empty. `NESTING_LIMIT` (an encoded nested message
   more than three deep, kept opaque as in 0.11) is not enforced, because
   nothing reads inside nested messages. `parse_message_inner` and
   `walk_attachment_parts` call it; `extract_threading_headers`,
   `extract_message_id` and `extract_subject` parse through
   `safe_parser::parse_within_limits` and return empty;
   `attachment_filename_from_params` (the `list_attachments` BODYSTRUCTURE
   path) withholds the name with a `ParseAttachmentFilenameRewritten`
   warning (`reason=param_limit`), so a padded disposition cannot swap in
   the type `name` as a decoy. These six are every production parse in
   `rimap-content`; rimap-server reaches mail-parser only through them.
   The `parse_callers_enforce_parser_limits` test fails when production code
   outside `safe_parser` constructs a `MessageParser` or calls `safe_parse`
   without `enforce_parser_limits`. Left on bare `MessageParser` on purpose:
   test code that parses our own built output (`message_builder.rs`, the
   e2e SMTP tests, `bodies.rs` tests) and `html-oracle`'s corpus loader, a
   developer tool over a pinned, curated corpus whose limit behavior the
   oracle does not test. `MessageParser`
   keeps its defaults, and the `MAX_*` limits still apply after the parse.

Supply chain: `hashify` 0.2.9 → 0.3.2 (Stalwart Labs, Apache-2.0 OR MIT): no
build script, no `unsafe`, no fs/net/process/env use; it drops `indexmap` and
moves to `syn` 3, which the lockfile already carries. `mail-parser` 1.0.6
adds `encodify`, `memchr` and `simdutf8` edges, all already in the root graph
through `mail-builder` 2.0 and `encoding_rs`. `encodify` stays 1.0.3 with
the same `default` feature set #952 audited. What changes is its exposure:
#952 reached it only through the outbound encoders, while `mail-parser` 1.0
decodes untrusted base64, quoted-printable and RFC 2047 bodies through
`encodify::base64` and `encodify::rfc2047`, whose decoders use `unsafe`
(uninitialised-buffer writes and `from_utf8_unchecked` after validation). The
re-verification reads those decode paths and records them in `Cargo.toml`. `mail-parser` 1.0 uses `unsafe` in its SIMD scanners
(`scan/{simd,neon,x86}.rs`) and in `store/str.rs`; the rest of the crate denies
it. The `Cargo.toml` audit comment records this with today's date.

### Failure model

1. **Actors and deployments**
   - Remote sender: controls every byte of a message fetched over IMAP.
   - IMAP server: can return a message with arbitrary structure.
   - Deployments: the stdio MCP server on a local operator's host; CI.
2. **Invariants and assets at stake**
   - Every string `rimap-content` emits still passes `unicode::sanitize`;
     every HTML body still passes `html::sanitize`.
   - `MAX_*` limits in `parse/pipeline.rs` still reject what they rejected.
   - No silent drop: text 0.11 surfaced is still surfaced.
   - No panic escapes `safe_parse`.
3. **Accepted failure classes**
   - Upstream parse-semantics changes on inputs outside the tested corpus
     (RFC 8621 body lists, strict header-name matching, RFC 2047 whitespace,
     base64/QP edge decoding, RFC 2231 joining, part end offsets). Accepted:
     they are upstream fixes, and their output still passes the sanitizers.
     The differential run shows no instance over the 749 of its 784 inputs
     that 1.0 parses as a message.
   - Headerless input fails closed as `Malformed` (decision 2).
   - Nested-message parts do not count toward `MAX_MIME_PARTS`, as in 0.11;
     1.0's 10,000-part limit bounds them and fails closed (decision 3).
   - A chain of 62 or more plain `message/rfc822` parts, which 0.11 parsed,
     now fails as `parser_depth_limit`; multipart nesting 64 or more deep
     reports `parser_depth_limit` where 0.11 reported `mime_depth`. Accepted:
     both fail closed, and legitimate mail does not nest that deep.
   - A Content-Type or Content-Disposition field with more than 500 `=`
     bytes fails as `parser_param_limit` even when no parameter was dropped
     (for example a very long Q-encoded filename). Accepted: fail closed,
     and such fields are rare.
4. **Covered elsewhere**
   - Bypass of the HTML sanitizer: `html-oracle` nightly (HARD gate).
   - `encodify` `unsafe` audit: #952 note in `Cargo.toml`.

### Threat model

- **Boundary inventory:** the existing IMAP-bytes → `safe_parse` boundary is
  widened to the 1.0 parser; no boundary is added. The supply-chain boundary
  gains no crate; `hashify` changes version.
- **Actor model:** the remote sender and the IMAP server, as above. Trust is
  placed in the memory safety of `mail-parser`'s `unsafe` SIMD scanners and of
  `encodify`'s `unsafe` decoders, both now reached by untrusted bytes, and in
  `hashify` as a build-time proc-macro.
- **Control per boundary:** `MAX_MESSAGE_BYTES` before parsing;
  `scrub_header_smuggling` before parsing; `safe_parse` catches panics,
  and `guard_parser_panic` extends that to the extraction and attachment
  walk, where 1.0 decodes bodies lazily;
  `enforce_parser_limits` on the parser's limit flags (decision 3);
  `MAX_HEADER_COUNT`, `MAX_MIME_PARTS`, `MAX_MIME_DEPTH`, body byte limits
  after parsing; every string through the sanitizers.
- **Out of scope:** a line-by-line audit of the 24k-line rewrite (accepted;
  upstream review, the `content_mime` fuzz target under AddressSanitizer, and
  corpus coverage), and `mail-builder`'s encode path (owned by #952).

## Success

- `RIMAP_REQUIRE_DOCKER=1 just ci` passes on 1.100.1 and MSRV 1.98.0.
- The existing `rimap-content` snapshots (33 in `tests/snapshots/`),
  `injection_corpus.rs`, `parser_panic_safety.rs`, the proptests and
  `epvme_integration.rs` pass with no `.snap` change.
- The differential run (below) shows no output difference for any of its 784
  inputs that 1.0 parses as a message.
- `html-oracle` over the nightly corpus (`d90cafe`, floor 517) reports 0 HARD
  and a report identical to the base.
- `just check-fuzz-lock-parity`, `just check-compiler-probe-locks` and
  `cargo check --locked` for the oracle pass.

## Validation

- `focused-test`: inline media in `meta.attachments` —
  `parse_marks_inline_image_attachment` (red on a bare `attachments()` port:
  empty list); `cargo nextest run -p rimap-content -E 'test(inline_image)'`.
- `focused-test`: blank Subject stays `None` — new
  `parse_blank_subject_is_none`; red without the filter (`Some("")`).
- `focused-test`: multi-id In-Reply-To stays `None` in threading — new
  `multi_id_in_reply_to_yields_none`; red without the length check.
- `focused-test`: headerless input is `Malformed` — new
  `parse_headerless_input_is_malformed` (pins decision 2).
- `focused-test`: nested-message parts do not count toward `MAX_MIME_PARTS` —
  new `parse_nested_message_parts_not_counted`; red with
  `message.parts().count()`.
- `focused-test`: parser limits fail closed (decision 3) — new
  `parse_rejects_header_block_over_parser_limit` (1.1 MB header),
  `parse_rejects_truncated_header_block_over_parser_limit`
  (301 × 6 KB headers), `parse_rejects_part_header_count_over_parser_limit`
  (70,000 headers in one part), `parse_rejects_nested_parts_over_parser_limit`
  (10,050 nested parts), `walk_attachment_parts_rejects_parser_limit` and
  `threading_headers_empty_on_parser_limit`; all red with
  `enforce_parser_limits` returning `Ok(())`.
- `focused-test`: `is_inline` parity — new
  `related_cid_image_without_disposition_is_not_inline`; red when a part
  without a disposition reports inline.
- `focused-test`: `extract_subject` blank → `None` — new
  `extract_subject_blank_is_none`; red without the filter.
- `focused-test`: everything else — the existing suites in Success, unchanged.
- Differential run (evidence, not a repository test; harness kept outside
  the repository): base `a3d1ade9`
  (0.11.9) and the branch (1.0.6) each dump `parse_message_with_headers`,
  `walk_attachment_parts`, `extract_threading_headers`,
  `extract_message_id` and `extract_subject` over 784 inputs (nightly corpus
  654, injection corpus 36, fuzz seeds, fixtures). Recorded on 2026-12-18: the
  only differences are 35 headerless fuzz seeds (decision 2).
- Oracle (evidence): `html-oracle` over corpus `d90cafe` on the base and on
  the branch; the two `report.json` files are compared byte for byte.
- Fuzzing (evidence): `content_mime` under AddressSanitizer on the branch,
  seeded from `fuzz/corpus/content_mime`, 300 s: 239,326 runs, no crash
  (2026-12-18, 1.100.1 with `RUSTC_BOOTSTRAP=1`; the installed nightly is older
  than the fuzz crate's `rust-version`).
- `task-test-not-applicable`: `Cargo.toml` audit comment — prose, no consumer.
