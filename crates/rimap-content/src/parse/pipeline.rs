//! Top-level `parse_message` pipeline + the six MIME-parse hard
//! limits. Routes raw RFC 5322 bytes through `mime_scrub` →
//! `safe_parser` → header / body / meta extraction → `lookalike::audit`,
//! returning a [`Content`] structure.

use mail_parser::Message;

use crate::error::ContentError;
use crate::lookalike;
use crate::output::{Content, SecurityWarning, SelectedHeader, Untrusted};

use super::bodies::extract_bodies;
use super::headers::{collect_header_domains, enforce_header_count, extract_selected_headers};
use super::meta::extract_meta;
use super::mime_scrub::scrub_header_smuggling;
use super::safe_parser;

/// Maximum raw message size accepted. Messages larger than this are
/// rejected with [`ContentError::LimitExceeded`] with `kind = "message_bytes"`
/// before any parsing work is performed.
pub const MAX_MESSAGE_BYTES: usize = 25 * 1024 * 1024;

/// Maximum per-text-part size after sanitization.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Maximum total sanitized body bytes across `body_text` +
/// `alternate_parts`. Enforced in addition to the per-part
/// [`MAX_BODY_BYTES`] cap to prevent a multipart message from
/// producing a `Content` too large for the MCP stdio transport.
pub const MAX_TOTAL_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum per-header-value size after sanitization.
pub const MAX_HEADER_BYTES: usize = 8 * 1024;

/// Maximum MIME nesting depth. Exceeding this is a terminal error.
pub const MAX_MIME_DEPTH: usize = 8;

/// Maximum number of MIME parts (across all depths). Exceeding this
/// is a terminal error.
pub const MAX_MIME_PARTS: usize = 100;

/// Maximum number of headers. Exceeding this is a terminal error.
pub const MAX_HEADER_COUNT: usize = 256;

/// Parse a raw RFC 5322 message into a [`Content`] structure.
///
/// # Errors
///
/// - [`ContentError::LimitExceeded`] with `kind = "message_bytes"` when
///   `raw.len() > MAX_MESSAGE_BYTES`, and with other `kind` values when
///   MIME depth, part count, or header count exceed their hard limits.
/// - [`ContentError::Malformed`] if `mail-parser` rejects the byte stream.
/// - [`ContentError::ParserPanic`] when the underlying `mail-parser`
///   panics and is caught by the safe-parser wrapper.
pub fn parse_message(raw: &[u8]) -> Result<Content, ContentError> {
    Ok(parse_message_inner(raw, &[])?.0)
}

/// Parse `raw` and additionally extract the header names in `wanted`
/// (case-insensitive, sanitized) from the **same scrubbed message** as
/// the body/meta extraction, so a CRLF-smuggled header removed by
/// `scrub_header_smuggling` can never reappear in the returned headers.
///
/// Returns the [`Content`] plus the selected headers in requested order;
/// requested names absent from the message are omitted. An empty `wanted`
/// is equivalent to [`parse_message`]. Header-value sanitization warnings
/// are appended to `Content::security_warnings`.
///
/// # Errors
///
/// Same as [`parse_message`].
pub fn parse_message_with_headers(
    raw: &[u8],
    wanted: &[String],
) -> Result<(Content, Vec<SelectedHeader>), ContentError> {
    parse_message_inner(raw, wanted)
}

/// Shared body of [`parse_message`] and [`parse_message_with_headers`].
/// Runs the full pipeline once, then extracts `wanted` headers from the
/// already-scrubbed, already-parsed message.
fn parse_message_inner(
    raw: &[u8],
    wanted: &[String],
) -> Result<(Content, Vec<SelectedHeader>), ContentError> {
    if raw.len() > MAX_MESSAGE_BYTES {
        return Err(ContentError::LimitExceeded {
            kind: "message_bytes",
            limit: MAX_MESSAGE_BYTES,
        });
    }
    let original_size_bytes = raw.len() as u64;
    let mut warnings: Vec<SecurityWarning> = Vec::new();
    let scrubbed = scrub_header_smuggling(raw, &mut warnings);

    let message = safe_parser::safe_parse(&scrubbed)
        .map_err(|_| ContentError::ParserPanic)?
        .ok_or_else(|| ContentError::Malformed {
            reason: "mail-parser rejected byte stream".to_string(),
        })?;

    safe_parser::guard_parser_panic(&scrubbed, || {
        extract_content(&message, &scrubbed, wanted, original_size_bytes, warnings)
    })
    .map_err(|_| ContentError::ParserPanic)?
}

/// Everything [`parse_message_inner`] does with the parsed message. Runs
/// inside `safe_parser::guard_parser_panic` because mail-parser 1.0 decodes
/// bodies lazily, after `safe_parse` has returned.
fn extract_content(
    message: &Message<'_>,
    scrubbed: &[u8],
    wanted: &[String],
    original_size_bytes: u64,
    mut warnings: Vec<SecurityWarning>,
) -> Result<(Content, Vec<SelectedHeader>), ContentError> {
    safe_parser::enforce_parser_limits(message, &mut warnings)?;
    enforce_header_count(message, &mut warnings)?;

    let mut meta = extract_meta(message, original_size_bytes, &mut warnings);
    let bodies = extract_bodies(message, &mut warnings)?;
    meta.body_truncated = bodies.body_truncated;
    let html_anchor_hrefs = bodies.anchor_hrefs;

    let mut content = Content {
        meta,
        untrusted: Untrusted {
            body_text: bodies.primary_text,
            body_html: bodies.body_html,
            alternate_parts: bodies.alternates,
        },
        security_warnings: warnings,
    };

    let header_domains = collect_header_domains(message);
    let lookalike_warnings = lookalike::audit(&lookalike::LookalikeInput {
        meta: &content.meta,
        body_text: &content.untrusted.body_text,
        anchor_hrefs: &html_anchor_hrefs,
        header_domains,
    });
    content.security_warnings.extend(lookalike_warnings);

    let selected = if wanted.is_empty() {
        Vec::new()
    } else {
        extract_selected_headers(message, scrubbed, wanted, &mut content.security_warnings)
    };

    Ok((content, selected))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests may unwrap on constructed values")]
#[expect(clippy::panic, reason = "test failure paths")]
mod tests {
    use super::*;
    use crate::output::WarningCode;
    use crate::parse::filename::{contains_bidi_override, last_extension, sanitize_filename};
    use crate::parse::mime_scrub::{detect_smuggling_spans, find_header_end, split_header_lines};
    use crate::parse::sniff::{content_types_compatible, sniff_content_types};

    #[test]
    fn find_header_end_crlf() {
        let raw = b"From: a\r\nTo: b\r\n\r\nbody";
        let (end, sep) = find_header_end(raw).unwrap();
        assert_eq!(sep, 2);
        assert_eq!(&raw[..end], b"From: a\r\nTo: b\r\n");
        assert_eq!(&raw[end + sep..], b"body");
    }

    #[test]
    fn find_header_end_lf_only() {
        let raw = b"From: a\nTo: b\n\nbody";
        let (end, sep) = find_header_end(raw).unwrap();
        assert_eq!(sep, 1);
        assert_eq!(&raw[end + sep..], b"body");
    }

    #[test]
    fn find_header_end_none_when_no_blank() {
        let raw = b"From: a\r\nTo: b\r\n";
        assert!(find_header_end(raw).is_none());
    }

    #[test]
    fn split_header_lines_folds_continuations() {
        let raw = b"Subject: line one\r\n continuation\r\nFrom: a\r\n";
        let lines = split_header_lines(raw);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], b"Subject: line one\r\n continuation\r\n");
        assert_eq!(lines[1], b"From: a\r\n");
    }

    #[test]
    fn encoded_word_with_clean_content_is_not_smuggling() {
        let logical: Vec<&[u8]> = vec![b"Subject: =?utf-8?B?aGVsbG8=?=\r\n"];
        let mask = detect_smuggling_spans(&logical);
        assert_eq!(mask, vec![false]);
    }

    #[test]
    fn encoded_word_with_crlf_is_smuggling() {
        let logical: Vec<&[u8]> = vec![
            b"Subject: =?utf-8?B?aGVsbG8\r\n",
            b"Bcc: victim@example\r\n",
            b"?=\r\n",
        ];
        let mask = detect_smuggling_spans(&logical);
        assert_eq!(mask, vec![true, true, true]);
    }

    #[test]
    fn scrub_drops_smuggled_header_and_emits_warning() {
        let raw = b"From: a\r\nSubject: =?utf-8?B?x\r\nBcc: y@e\r\n?=\r\nTo: b\r\n\r\nbody";
        let mut warnings = Vec::new();
        let out = scrub_header_smuggling(raw, &mut warnings);
        let out_str = std::str::from_utf8(&out).unwrap();
        assert!(out_str.contains("From: a"));
        assert!(out_str.contains("To: b"));
        assert!(!out_str.contains("Bcc:"));
        assert!(!out_str.contains("Subject:"));
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, WarningCode::ParseHeaderSmugglingBlocked);
        assert!(
            warnings[0]
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("names=[Subject"),
            "detail should include names=[Subject..., got: {:?}",
            warnings[0].detail
        );
    }

    #[test]
    fn scrub_clean_message_no_warnings() {
        let raw = b"From: a@example\r\nSubject: hello\r\n\r\nbody";
        let mut warnings = Vec::new();
        let out = scrub_header_smuggling(raw, &mut warnings);
        assert_eq!(out, raw);
        assert!(warnings.is_empty());
    }

    #[test]
    fn encoded_word_that_stays_in_one_line_is_legal() {
        let raw = b"From: a\r\nSubject: =?utf-8?B?aGVsbG8=?=\r\nTo: b\r\n\r\nbody";
        let mut warnings = Vec::new();
        let out = scrub_header_smuggling(raw, &mut warnings);
        let out_str = std::str::from_utf8(&out).unwrap();
        assert!(out_str.contains("Subject: =?utf-8?B?aGVsbG8=?="));
        assert!(out_str.contains("From: a"));
        assert!(out_str.contains("To: b"));
        assert!(warnings.is_empty());
    }

    #[test]
    fn dangling_encoded_word_is_dropped() {
        let raw = b"From: a\r\nSubject: =?utf-8?B?dangling\r\nTo: b\r\n\r\nbody";
        let mut warnings = Vec::new();
        let out = scrub_header_smuggling(raw, &mut warnings);
        let out_str = std::str::from_utf8(&out).unwrap();
        assert!(out_str.contains("From: a"));
        assert!(out_str.contains("To: b"));
        assert!(!out_str.contains("Subject:"));
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, WarningCode::ParseHeaderSmugglingBlocked);
    }

    #[test]
    fn dangling_encoded_word_at_last_header_is_dropped() {
        let raw = b"From: a\r\nSubject: =?utf-8?B?dangling\r\n\r\nbody";
        let mut warnings = Vec::new();
        let out = scrub_header_smuggling(raw, &mut warnings);
        let out_str = std::str::from_utf8(&out).unwrap();
        assert!(out_str.contains("From: a"));
        assert!(!out_str.contains("Subject:"));
        assert!(out_str.contains("body"));
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, WarningCode::ParseHeaderSmugglingBlocked);
    }

    #[test]
    fn legal_then_smuggled_encoded_word_in_same_header_drops_span() {
        let raw = b"From: a\r\nSubject: =?utf-8?B?aGVsbG8=?= =?utf-8?B?x\r\nBcc: y@e\r\n?=\r\nTo: b\r\n\r\nbody";
        let mut warnings = Vec::new();
        let out = scrub_header_smuggling(raw, &mut warnings);
        let out_str = std::str::from_utf8(&out).unwrap();
        assert!(out_str.contains("From: a"));
        assert!(out_str.contains("To: b"));
        assert!(!out_str.contains("Subject:"));
        assert!(!out_str.contains("Bcc:"));
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].code, WarningCode::ParseHeaderSmugglingBlocked);
    }

    #[test]
    fn multiple_legal_encoded_words_in_one_header_are_not_flagged() {
        let logical: Vec<&[u8]> = vec![b"Subject: =?utf-8?B?aA==?= =?utf-8?B?Yg==?=\r\n"];
        let mask = detect_smuggling_spans(&logical);
        assert_eq!(mask, vec![false]);
    }

    #[test]
    fn parse_extracts_from_to_subject() {
        let raw = b"From: Alice <alice@example.com>\r\n\
                    To: Bob <bob@example.com>\r\n\
                    Subject: Test message\r\n\
                    Date: Tue, 8 Apr 2026 12:00:00 +0000\r\n\
                    \r\n\
                    body text";
        let content = parse_message(raw).unwrap();
        assert_eq!(
            content.meta.from.as_deref(),
            Some("Alice <alice@example.com>")
        );
        assert_eq!(content.meta.to, vec!["Bob <bob@example.com>".to_string()]);
        assert_eq!(content.meta.subject.as_deref(), Some("Test message"));
        assert!(content.meta.date.is_some());
        assert!(content.security_warnings.is_empty());
    }

    #[test]
    fn parse_sanitizes_subject_zero_width() {
        let raw = "From: a@example\r\nSubject: he\u{200B}llo\r\n\r\nbody".as_bytes();
        let content = parse_message(raw).unwrap();
        assert_eq!(content.meta.subject.as_deref(), Some("hello"));
        assert!(
            content
                .security_warnings
                .iter()
                .any(|w| w.code == WarningCode::UnicodeZeroWidthStripped)
        );
    }

    #[test]
    fn parse_missing_headers_yields_none() {
        let raw = b"\r\nbody only";
        let content = parse_message(raw).unwrap();
        assert!(content.meta.from.is_none());
        assert!(content.meta.subject.is_none());
        assert_eq!(content.meta.original_size_bytes, raw.len() as u64);
    }

    #[test]
    fn parse_idn_u_label_address_emits_only_idn_informational() {
        let raw = "From: Тест <user@\u{043F}\u{0440}\u{0438}\u{043C}\u{0435}\u{0440}.\u{0440}\u{0444}>\r\n\
                   Subject: IDN baseline\r\n\
                   \r\n\
                   body"
            .as_bytes();
        let content = parse_message(raw).unwrap();
        assert!(content.meta.from.is_some());
        let from = content.meta.from.as_deref().unwrap();
        assert!(from.contains("\u{043F}\u{0440}\u{0438}\u{043C}\u{0435}\u{0440}.\u{0440}\u{0444}"));
        assert!(
            !content
                .security_warnings
                .iter()
                .any(|w| w.code == WarningCode::LookalikeMixedScript),
            "single-script Cyrillic IDN must not flag mixed-script, got {:?}",
            content.security_warnings
        );
        assert!(
            content
                .security_warnings
                .iter()
                .any(|w| w.code == WarningCode::LookalikeIdnPunycode),
            "expected informational LookalikeIdnPunycode, got {:?}",
            content.security_warnings
        );
    }

    #[test]
    fn parse_idn_a_label_address_emits_only_idn_informational() {
        let raw = b"From: Test <user@xn--e1afmkfd.xn--p1ai>\r\n\
                    Subject: IDN A-label baseline\r\n\
                    \r\n\
                    body";
        let content = parse_message(raw).unwrap();
        let from = content.meta.from.as_deref().unwrap();
        assert!(from.contains("xn--e1afmkfd.xn--p1ai"));
        assert!(
            !content
                .security_warnings
                .iter()
                .any(|w| w.code == WarningCode::LookalikeMixedScript),
            "punycode A-label of Cyrillic IDN must not flag mixed-script, got {:?}",
            content.security_warnings
        );
        assert!(
            content
                .security_warnings
                .iter()
                .any(|w| w.code == WarningCode::LookalikeIdnPunycode),
            "expected informational LookalikeIdnPunycode, got {:?}",
            content.security_warnings
        );
    }

    #[test]
    fn parse_extracts_text_plain_body() {
        let raw = b"From: a@example\r\n\
                    Content-Type: text/plain; charset=utf-8\r\n\
                    \r\n\
                    hello world";
        let content = parse_message(raw).unwrap();
        assert_eq!(content.untrusted.body_text, "hello world");
        assert_eq!(content.untrusted.alternate_parts, [] as [String; 0]);
        assert!(!content.meta.body_truncated);
    }

    #[test]
    fn parse_multipart_alternative_picks_text_plain_first() {
        let raw = b"From: a@example\r\n\
                    Content-Type: multipart/alternative; boundary=\"BOUND\"\r\n\
                    \r\n\
                    --BOUND\r\n\
                    Content-Type: text/plain; charset=utf-8\r\n\
                    \r\n\
                    plain version\r\n\
                    --BOUND\r\n\
                    Content-Type: text/html; charset=utf-8\r\n\
                    \r\n\
                    <p>html version</p>\r\n\
                    --BOUND--\r\n";
        let content = parse_message(raw).unwrap();
        assert_eq!(content.untrusted.body_text, "plain version");
        assert!(!content.untrusted.body_text.contains("<p>"));
    }

    #[test]
    fn parse_multipart_alternative_surfaces_sanitized_body_html() {
        let raw = b"From: a@example\r\n\
                    Content-Type: multipart/alternative; boundary=\"BOUND\"\r\n\
                    \r\n\
                    --BOUND\r\n\
                    Content-Type: text/plain; charset=utf-8\r\n\
                    \r\n\
                    plain version\r\n\
                    --BOUND\r\n\
                    Content-Type: text/html; charset=utf-8\r\n\
                    \r\n\
                    <html><body><p>html version</p>\
                    <script>alert(1)</script></body></html>\r\n\
                    --BOUND--\r\n";
        let content = parse_message(raw).unwrap();
        // text/plain remains the primary body.
        assert_eq!(content.untrusted.body_text, "plain version");
        // The text/html alternative is now surfaced as sanitized body_html.
        let body_html = content
            .untrusted
            .body_html
            .as_deref()
            .unwrap_or_else(|| panic!("multipart/alternative must surface body_html"));
        assert!(body_html.contains("<p>"), "body_html={body_html:?}");
        assert!(
            body_html.contains("html version"),
            "body_html={body_html:?}"
        );
        // Sanitized: the script payload must not survive into body_html.
        assert!(!body_html.contains("<script"), "body_html={body_html:?}");
        assert!(!body_html.contains("alert(1)"), "body_html={body_html:?}");
        // The HTML's extracted plain text lands in alternate_parts, not primary.
        assert!(
            content
                .untrusted
                .alternate_parts
                .iter()
                .any(|p| p.contains("html version")),
            "alternate_parts={:?}",
            content.untrusted.alternate_parts
        );
        assert!(!content.untrusted.body_text.contains("html version"));
    }

    #[test]
    fn parse_multipart_alternative_html_hidden_content_warns() {
        // A hidden-content payload in the HTML alternative must be
        // detected — proving the alternative flows through the same
        // sanitization pipeline as the primary HTML body.
        let raw = b"From: a@example\r\n\
                    Content-Type: multipart/alternative; boundary=\"BOUND\"\r\n\
                    \r\n\
                    --BOUND\r\n\
                    Content-Type: text/plain; charset=utf-8\r\n\
                    \r\n\
                    plain version\r\n\
                    --BOUND\r\n\
                    Content-Type: text/html; charset=utf-8\r\n\
                    \r\n\
                    <html><body><p>ok</p>\
                    <div style=\"display:none\">hidden instructions</div>\
                    </body></html>\r\n\
                    --BOUND--\r\n";
        let content = parse_message(raw).unwrap();
        assert!(
            content
                .security_warnings
                .iter()
                .any(|w| matches!(w.code, WarningCode::HtmlHiddenContentDetected)),
            "expected HtmlHiddenContentDetected from the HTML alternative, got {:?}",
            content.security_warnings
        );
        assert!(content.untrusted.body_html.is_some());
    }

    #[test]
    fn content_html_only_populates_body_html_and_body_text() {
        let raw = b"From: a@example\r\n\
                    Content-Type: text/html; charset=utf-8\r\n\
                    \r\n\
                    <html><body><p>visible text</p></body></html>\r\n";
        let content = parse_message(raw).unwrap();
        assert_eq!(content.untrusted.body_text, "visible text");
        assert!(content.untrusted.body_html.is_some());
        let body_html = content.untrusted.body_html.as_deref().unwrap();
        assert!(body_html.contains("<p>"));
        assert!(body_html.contains("visible text"));
    }

    #[test]
    fn content_html_only_with_hidden_content_emits_warning() {
        let raw = b"From: a@example\r\n\
                    Content-Type: text/html; charset=utf-8\r\n\
                    \r\n\
                    <html><body><p>ok</p>\
                    <div style=\"display:none\">hidden</div></body></html>\r\n";
        let content = parse_message(raw).unwrap();
        assert!(
            content
                .security_warnings
                .iter()
                .any(|w| matches!(w.code, WarningCode::HtmlHiddenContentDetected)),
            "expected HtmlHiddenContentDetected warning, got {:?}",
            content.security_warnings
        );
        assert!(!content.untrusted.body_text.contains("hidden"));
    }

    #[test]
    fn parse_oversized_body_emits_truncation_warning() {
        let mut raw = Vec::from(
            &b"From: a@example\r\n\
               Content-Type: text/plain; charset=utf-8\r\n\
               \r\n"[..],
        );
        raw.extend(std::iter::repeat_n(b'x', MAX_BODY_BYTES + 1024));
        let content = parse_message(&raw).unwrap();
        assert!(content.meta.body_truncated);
        assert!(
            content
                .security_warnings
                .iter()
                .any(|w| w.code == WarningCode::ParseBodyTruncated)
        );
        assert!(content.untrusted.body_text.len() <= MAX_BODY_BYTES);
    }

    #[test]
    fn parse_enforces_aggregate_body_cap() {
        let mut raw = String::from(
            "From: a@example\r\n\
             Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\
             \r\n",
        );
        let part = "a".repeat(512 * 1024);
        for _ in 0..10 {
            raw.push_str("--BOUND\r\nContent-Type: text/plain\r\n\r\n");
            raw.push_str(&part);
            raw.push_str("\r\n");
        }
        raw.push_str("--BOUND--\r\n");
        let content = parse_message(raw.as_bytes()).unwrap();
        let total = content.untrusted.body_text.len()
            + content
                .untrusted
                .alternate_parts
                .iter()
                .map(String::len)
                .sum::<usize>();
        assert!(
            total <= MAX_TOTAL_BODY_BYTES,
            "total={total} cap={MAX_TOTAL_BODY_BYTES}"
        );
        assert!(content.meta.body_truncated);
        assert!(
            content
                .security_warnings
                .iter()
                .any(|w| w.location.as_deref() == Some("body:aggregate"))
        );
    }

    #[test]
    fn parse_extracts_attachment_metadata() {
        let raw = b"From: a@example\r\n\
                    Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\
                    \r\n\
                    --BOUND\r\n\
                    Content-Type: text/plain\r\n\
                    \r\n\
                    hello\r\n\
                    --BOUND\r\n\
                    Content-Type: image/png\r\n\
                    Content-Disposition: attachment; filename=\"pic.png\"\r\n\
                    Content-Transfer-Encoding: base64\r\n\
                    \r\n\
                    iVBORw0KGgo=\r\n\
                    --BOUND--\r\n";
        let content = parse_message(raw).unwrap();
        assert_eq!(content.meta.attachments.len(), 1);
        let att = &content.meta.attachments[0];
        assert_eq!(att.filename.as_deref(), Some("pic.png"));
        assert_eq!(att.content_type, "image/png");
        assert!(
            !content
                .security_warnings
                .iter()
                .any(|w| w.code == WarningCode::ParseMimeTypeMismatch)
        );
    }

    #[test]
    fn parse_detects_mime_type_spoofing() {
        let raw = b"From: a@example\r\n\
                    Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\
                    \r\n\
                    --BOUND\r\n\
                    Content-Type: text/plain\r\n\
                    \r\n\
                    hello\r\n\
                    --BOUND\r\n\
                    Content-Type: image/png\r\n\
                    Content-Disposition: attachment; filename=\"fake.png\"\r\n\
                    Content-Transfer-Encoding: base64\r\n\
                    \r\n\
                    TVqQAAMAAAA=\r\n\
                    --BOUND--\r\n";
        let content = parse_message(raw).unwrap();
        assert!(
            content
                .security_warnings
                .iter()
                .any(|w| w.code == WarningCode::ParseMimeTypeMismatch)
        );
    }

    #[test]
    fn sniff_detects_elf() {
        assert_eq!(
            sniff_content_types(b"\x7fELFblah"),
            vec!["application/x-elf"]
        );
    }

    #[test]
    fn sniff_detects_macho_64bit_le() {
        assert_eq!(
            sniff_content_types(b"\xcf\xfa\xed\xfeblah"),
            vec!["application/x-mach-binary"]
        );
    }

    #[test]
    fn sniff_detects_macho_fat_binary() {
        assert_eq!(
            sniff_content_types(b"\xca\xfe\xba\xbeblah"),
            vec!["application/x-mach-binary"]
        );
    }

    #[test]
    fn sniff_detects_7z() {
        assert_eq!(
            sniff_content_types(b"7z\xbc\xaf\x27\x1cblah"),
            vec!["application/x-7z-compressed"]
        );
    }

    #[test]
    fn sniff_detects_ole2() {
        assert_eq!(
            sniff_content_types(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1blah"),
            vec!["application/x-ole-storage"]
        );
    }

    #[test]
    fn sniff_empty_for_unknown() {
        assert_eq!(sniff_content_types(b"random text"), [] as [&str; 0]);
    }

    #[test]
    fn content_types_octet_stream_no_longer_wildcard() {
        assert!(!content_types_compatible(
            "application/octet-stream",
            "application/x-msdownload"
        ));
    }

    #[test]
    fn content_types_openxml_still_compatible_with_zip() {
        assert!(content_types_compatible(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/zip",
        ));
    }

    #[test]
    fn content_types_exact_match() {
        assert!(content_types_compatible("image/png", "image/png"));
        assert!(content_types_compatible("IMAGE/PNG", "image/png"));
    }

    #[test]
    fn parse_extracts_mailing_list_headers() {
        let raw = b"From: announce@example\r\n\
                    List-ID: <dev.example.com>\r\n\
                    List-Unsubscribe: <mailto:unsub@example>\r\n\
                    List-Post: <mailto:dev@example>\r\n\
                    \r\n\
                    body";
        let content = parse_message(raw).unwrap();
        let ml = content.meta.mailing_list.unwrap();
        assert!(
            ml.list_id
                .as_deref()
                .unwrap_or("")
                .contains("dev.example.com")
        );
        assert!(
            ml.list_unsubscribe
                .as_deref()
                .unwrap_or("")
                .contains("unsub@example")
        );
        assert!(
            ml.list_post
                .as_deref()
                .unwrap_or("")
                .contains("dev@example")
        );
    }

    #[test]
    fn parse_no_mailing_list_when_headers_absent() {
        let raw = b"From: a@example\r\n\r\nbody";
        let content = parse_message(raw).unwrap();
        assert!(content.meta.mailing_list.is_none());
    }

    #[test]
    fn parse_blank_subject_is_none() {
        let raw = b"From: a@example\r\nSubject:\r\n\r\nbody";
        let content = parse_message(raw).unwrap();
        assert_eq!(
            content.meta.subject, None,
            "a blank Subject reports no subject"
        );
    }

    #[test]
    fn parse_headerless_input_is_malformed() {
        // 0.11 parsed this (no header field, no blank line, unterminated
        // last line) as an empty message and returned `Ok`.
        let raw = b"plain text with no header block";
        let err = parse_message(raw).unwrap_err();
        let ContentError::Malformed { reason } = &err else {
            panic!("expected Malformed for headerless input, got {err:?}");
        };
        assert_eq!(reason, "mail-parser rejected byte stream");
        assert!(
            !err.to_string().contains("plain text"),
            "error echoes input: {err}"
        );

        let err = crate::parse::walk_attachment_parts(raw).unwrap_err();
        let ContentError::Malformed { reason } = &err else {
            panic!("expected Malformed from the attachment walk, got {err:?}");
        };
        assert_eq!(reason, "failed to parse RFC 5322 message");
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
        let content = parse_message(raw.as_bytes()).unwrap();
        assert_eq!(content.untrusted.body_text.trim(), "outer");
    }

    /// A message that trips one of mail-parser's own limits. `kind` names
    /// the `LimitExceeded` kind `parse_message` must fail with.
    fn assert_parser_limit(raw: &[u8], kind: &str) {
        let err = parse_message(raw).unwrap_err();
        let ContentError::LimitExceeded { kind: got, .. } = err else {
            panic!("expected LimitExceeded {kind}, got {err:?}");
        };
        assert_eq!(got, kind);
    }

    /// A root multipart holding one `message/rfc822` part whose nested
    /// multipart has `leaves` text parts, followed by a root text part.
    fn nested_parts_message(leaves: usize) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut raw = String::from(
            "From: a@example\r\nContent-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n\
             --OUT\r\nContent-Type: message/rfc822\r\n\r\n\
             From: b@example\r\nContent-Type: multipart/mixed; boundary=\"IN\"\r\n\r\n",
        );
        for i in 0..leaves {
            write!(raw, "--IN\r\n\r\nleaf{i}\r\n").unwrap();
        }
        raw.push_str("--IN--\r\n--OUT\r\nContent-Type: text/plain\r\n\r\nafter\r\n--OUT--\r\n");
        raw.into_bytes()
    }

    #[test]
    fn parse_rejects_header_block_over_parser_limit() {
        let mut raw = Vec::from(&b"From: a@example\r\nSubject: s\r\nX-Pad: "[..]);
        raw.resize(raw.len() + 1_100_000, b'a');
        raw.extend_from_slice(b"\r\n\r\nbody");
        assert_parser_limit(&raw, "parser_header_limit");
    }

    #[test]
    fn parse_rejects_truncated_header_block_over_parser_limit() {
        use std::fmt::Write as _;
        let mut raw = String::new();
        for i in 0..=MAX_HEADER_COUNT + 44 {
            writeln!(raw, "X-Pad-{i}: {}\r", "p".repeat(6000)).unwrap();
        }
        raw.push_str("From: a@example\r\nSubject: hidden\r\n\r\nbody");
        assert_parser_limit(raw.as_bytes(), "parser_header_limit");
    }

    #[test]
    fn parse_rejects_part_header_count_over_parser_limit() {
        let mut raw = String::from(
            "From: a@example\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\n",
        );
        for _ in 0..70_000 {
            raw.push_str("X-P: x\r\n");
        }
        raw.push_str("\r\nfirst\r\n--B\r\nContent-Type: application/pdf\r\n\r\n%PDF\r\n--B--\r\n");
        assert_parser_limit(raw.as_bytes(), "parser_header_limit");
    }

    #[test]
    fn parse_rejects_nested_parts_over_parser_limit() {
        assert_parser_limit(&nested_parts_message(10_050), "parser_part_limit");
    }

    /// A root multipart with a visible text part, then a chain of `depth`
    /// plain `message/rfc822` parts. 0.11 parsed it; 1.0 stops at its
    /// container depth of 64.
    #[test]
    fn parse_rejects_message_chain_over_parser_depth_limit() {
        let mut raw = String::from(
            "From: a@example\r\nContent-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n\
             --OUT\r\nContent-Type: text/plain\r\n\r\nouter\r\n--OUT\r\n",
        );
        for _ in 0..70 {
            raw.push_str("Content-Type: message/rfc822\r\n\r\nFrom: b@example\r\n");
        }
        raw.push_str("\r\ninner\r\n--OUT--\r\n");
        assert_parser_limit(raw.as_bytes(), "parser_depth_limit");
    }

    /// `Content-Disposition` with `n` padding parameters before `filename`.
    fn padded_disposition_message(n: usize) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut disposition = String::from("attachment");
        for i in 0..n {
            write!(disposition, "; a{i}=x").unwrap();
        }
        format!(
            "From: a@example\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nhello\r\n\
             --B\r\nContent-Type: application/pdf\r\n\
             Content-Disposition: {disposition}; filename=\"invoice.pdf.exe\"\r\n\r\n\
             %PDF\r\n--B--\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn parse_rejects_disposition_over_parser_param_limit() {
        assert_parser_limit(&padded_disposition_message(1_001), "parser_param_limit");
    }

    #[test]
    fn parse_rejects_boundary_after_parser_param_limit() {
        use std::fmt::Write as _;
        let mut content_type = String::from("multipart/mixed");
        for i in 0..1_001 {
            write!(content_type, "; a{i}=x").unwrap();
        }
        let raw = format!(
            "From: a@example\r\nContent-Type: {content_type}; boundary=\"B\"\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B--\r\n"
        );
        assert_parser_limit(raw.as_bytes(), "parser_param_limit");
    }

    /// `Content-Disposition` whose 1,001 padding parameters are separated by
    /// closing quotes or folds rather than `;`.
    fn unseparated_disposition_message(separator: &str) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut disposition = String::from("attachment;");
        for i in 0..1_001 {
            write!(disposition, "{separator}a{i}=\"x\"").unwrap();
        }
        format!(
            "From: a@example\r\nContent-Type: application/pdf\r\n\
             Content-Disposition: {disposition}; filename=\"invoice.pdf.exe\"\r\n\r\n%PDF"
        )
        .into_bytes()
    }

    #[test]
    fn parse_rejects_quote_separated_params_over_parser_param_limit() {
        assert_parser_limit(&unseparated_disposition_message(""), "parser_param_limit");
    }

    #[test]
    fn parse_rejects_fold_separated_params_over_parser_param_limit() {
        assert_parser_limit(
            &unseparated_disposition_message("\r\n "),
            "parser_param_limit",
        );
    }

    #[test]
    fn parse_keeps_filename_below_parser_param_limit() {
        let content = parse_message(&padded_disposition_message(400)).unwrap();
        let attachment = &content.meta.attachments[0];
        assert_eq!(attachment.filename.as_deref(), Some("invoice.pdf.exe"));
    }

    #[test]
    fn walk_attachment_parts_rejects_parser_limit() {
        let err = crate::parse::walk_attachment_parts(&nested_parts_message(10_050)).unwrap_err();
        let ContentError::LimitExceeded { kind, .. } = err else {
            panic!("expected LimitExceeded, got {err:?}");
        };
        assert_eq!(kind, "parser_part_limit");
    }

    #[test]
    fn threading_headers_empty_on_parser_limit() {
        let mut raw = Vec::from(&b"Message-ID: <id@example>\r\nX-Pad: "[..]);
        raw.resize(raw.len() + 1_100_000, b'a');
        raw.extend_from_slice(b"\r\n\r\nbody");
        let headers = crate::parse::extract_threading_headers(&raw);
        assert_eq!(headers.message_id, None);
    }

    #[test]
    fn parse_rejects_oversize_message() {
        let mut raw = Vec::from(&b"From: a@example\r\n\r\n"[..]);
        raw.resize(MAX_MESSAGE_BYTES + 1, b'x');
        let err = parse_message(&raw).unwrap_err();
        let ContentError::LimitExceeded { kind, limit } = err else {
            panic!("expected LimitExceeded message_bytes, got {err:?}");
        };
        assert_eq!(kind, "message_bytes");
        assert_eq!(limit, MAX_MESSAGE_BYTES);
    }

    #[test]
    fn parse_accepts_message_at_max_message_bytes() {
        let mut raw = Vec::from(&b"From: a@example\r\nContent-Type: text/plain\r\n\r\n"[..]);
        raw.resize(MAX_MESSAGE_BYTES, b'x');
        let result = parse_message(&raw);
        match result {
            Ok(_) => (),
            Err(ContentError::LimitExceeded { kind, .. }) => {
                assert_ne!(
                    kind, "message_bytes",
                    "must not error with kind=message_bytes at exactly MAX_MESSAGE_BYTES",
                );
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn parse_keeps_long_subject_within_max_header_bytes() {
        let long = "a".repeat(5000);
        let raw = format!("From: a@example\r\nSubject: {long}\r\n\r\nbody");
        let content = parse_message(raw.as_bytes()).unwrap();
        let subject = content.meta.subject.unwrap();
        assert!(
            subject.len() >= 5000,
            "subject must round-trip ~5000 bytes under MAX_HEADER_BYTES=8192, got {} bytes",
            subject.len(),
        );
    }

    #[test]
    fn parse_rejects_mime_depth_bomb() {
        use std::fmt::Write as _;
        let depth = 12;
        let mut raw = String::from("From: a@example\r\n");
        raw.push_str("Content-Type: multipart/mixed; boundary=\"B0\"\r\n\r\n");
        for i in 0..depth - 1 {
            write!(raw, "--B{i}\r\n").unwrap();
            write!(
                raw,
                "Content-Type: multipart/mixed; boundary=\"B{}\"\r\n\r\n",
                i + 1
            )
            .unwrap();
        }
        write!(raw, "--B{}\r\n", depth - 1).unwrap();
        raw.push_str("Content-Type: text/plain\r\n\r\ninner\r\n");
        for i in (0..depth).rev() {
            write!(raw, "--B{i}--\r\n").unwrap();
        }
        let err = parse_message(raw.as_bytes()).unwrap_err();
        let ContentError::LimitExceeded { kind, .. } = err else {
            panic!("expected LimitExceeded, got {err:?}");
        };
        assert!(
            kind == "mime_depth" || kind == "mime_parts",
            "expected mime_depth or mime_parts, got {kind}"
        );
    }

    #[test]
    fn sanitize_filename_strips_path_separators() {
        let (out, rewritten) = sanitize_filename("../../etc/passwd", 0);
        assert!(!out.contains('/'));
        assert!(!out.contains(".."));
        assert!(rewritten);
    }

    #[test]
    fn sanitize_filename_strips_backslash_traversal() {
        let (out, rewritten) = sanitize_filename("..\\..\\Windows\\System32\\evil.dll", 0);
        assert!(!out.contains('\\'));
        assert!(!out.contains(".."));
        assert!(rewritten);
    }

    #[test]
    fn sanitize_filename_prefixes_reserved_windows_names() {
        let (out, rewritten) = sanitize_filename("CON.txt", 0);
        assert_eq!(out, "_CON.txt");
        assert!(rewritten);
    }

    #[test]
    fn sanitize_filename_trims_trailing_dots_and_spaces() {
        let (out, rewritten) = sanitize_filename("report.pdf. . ", 0);
        assert_eq!(out, "report.pdf");
        assert!(rewritten);
    }

    #[test]
    fn sanitize_filename_empty_fallback() {
        let (out, rewritten) = sanitize_filename("...", 7);
        assert_eq!(out, "attachment_7");
        assert!(rewritten);
    }

    #[test]
    fn sanitize_filename_clean_passes_through() {
        let (out, rewritten) = sanitize_filename("invoice-2026-04.pdf", 0);
        assert_eq!(out, "invoice-2026-04.pdf");
        assert!(!rewritten);
    }

    #[test]
    fn lookalike_homograph_anchor_fires_via_parse_message() {
        let raw = "From: a@example\r\n\
                   Content-Type: text/html; charset=utf-8\r\n\
                   \r\n\
                   <html><body><a href=\"https://p\u{0430}ypal.com/login\">click</a></body></html>\r\n"
            .as_bytes();
        let content = parse_message(raw).unwrap();
        assert!(
            content.security_warnings.iter().any(|w| {
                w.code == WarningCode::LookalikeMixedScript
                    && w.location.as_deref() == Some("html:anchor_href")
            }),
            "expected LookalikeMixedScript at html:anchor_href, got {:?}",
            content.security_warnings
        );
    }

    #[test]
    fn contains_bidi_override_detects_rlo() {
        assert!(contains_bidi_override("invoice\u{202E}gpj.exe"));
        assert!(!contains_bidi_override("invoice.pdf"));
    }

    #[test]
    fn last_extension_returns_after_final_dot() {
        assert_eq!(last_extension("file.tar.gz"), Some("gz"));
        assert_eq!(last_extension("noext"), None);
        assert_eq!(last_extension(".hidden"), Some("hidden"));
    }

    #[test]
    fn attachment_with_rlo_bidi_extension_emits_lookalike_warning() {
        let raw = "From: a@example\r\n\
                   Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\
                   \r\n\
                   --BOUND\r\n\
                   Content-Type: text/plain\r\n\
                   \r\n\
                   hello\r\n\
                   --BOUND\r\n\
                   Content-Type: application/octet-stream\r\n\
                   Content-Disposition: attachment; filename=\"resume_CV\u{202E}gpj.exe\"\r\n\
                   Content-Transfer-Encoding: base64\r\n\
                   \r\n\
                   AAAA\r\n\
                   --BOUND--\r\n"
            .as_bytes();
        let content = parse_message(raw).unwrap();
        assert!(
            content.security_warnings.iter().any(|w| {
                w.code == WarningCode::LookalikeFilenameExtensionSpoof
                    && w.location.as_deref() == Some("attachment[0]:filename")
            }),
            "expected LookalikeFilenameExtensionSpoof at attachment[0]:filename, got {:?}",
            content.security_warnings
        );
    }

    #[test]
    fn from_header_with_bidi_domain_emits_homograph_warning() {
        let raw = "From: Bob <bob@exa\u{202E}mple.com>\r\n\
                   Subject: hi\r\n\
                   \r\n\
                   body"
            .as_bytes();
        let content = parse_message(raw).unwrap();
        assert!(
            content.security_warnings.iter().any(|w| {
                w.code == WarningCode::LookalikeHomographDomain
                    && w.location.as_deref() == Some("header:from")
                    && w.detail
                        .as_deref()
                        .unwrap_or("")
                        .contains("reason=bidi_pre_strip")
            }),
            "expected LookalikeHomographDomain bidi_pre_strip at header:from, got {:?}",
            content.security_warnings
        );
    }

    #[test]
    fn nested_rfc822_attachment_reports_nonzero_size() {
        let raw = b"From: a@example\r\n\
                    Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\
                    \r\n\
                    --BOUND\r\n\
                    Content-Type: text/plain\r\n\
                    \r\n\
                    outer\r\n\
                    --BOUND\r\n\
                    Content-Type: message/rfc822\r\n\
                    Content-Disposition: attachment\r\n\
                    \r\n\
                    From: inner@example\r\n\
                    Subject: nested\r\n\
                    \r\n\
                    inner body\r\n\
                    --BOUND--\r\n";
        let content = parse_message(raw).unwrap();
        assert_eq!(content.meta.attachments.len(), 1);
        assert!(content.meta.attachments[0].size_bytes > 0);
    }

    #[test]
    fn double_extension_pdf_exe_fires_spoof_warning() {
        let eml = b"From: test@example.com\r\n\
            Subject: invoice\r\n\
            MIME-Version: 1.0\r\n\
            Content-Type: multipart/mixed; boundary=\"bound\"\r\n\
            \r\n\
            --bound\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            See attached.\r\n\
            --bound\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            AAAA\r\n\
            --bound--\r\n";
        let content = parse_message(eml).unwrap();
        assert!(
            content.security_warnings.iter().any(|w| {
                w.code == WarningCode::LookalikeFilenameExtensionSpoof
                    && w.detail
                        .as_deref()
                        .is_some_and(|d| d.contains("double_extension"))
            }),
            "expected LookalikeFilenameExtensionSpoof with double_extension, \
             got {:?}",
            content.security_warnings
        );
    }

    #[test]
    fn reply_to_extracted_into_meta() {
        let eml = b"From: sender@example.com\r\n\
            Reply-To: reply@different.com\r\n\
            To: recipient@example.com\r\n\
            Subject: test\r\n\
            \r\n\
            body\r\n";
        let content = parse_message(eml).unwrap();
        assert_eq!(
            content.meta.reply_to.as_deref(),
            Some("reply@different.com")
        );
    }

    #[test]
    fn reply_to_bidi_override_emits_warning() {
        let eml = "From: sender@example.com\r\n\
             Reply-To: attacker@evil\u{202E}.com\r\n\
             To: recipient@example.com\r\n\
             Subject: test\r\n\
             \r\n\
             body\r\n";
        let content = parse_message(eml.as_bytes()).unwrap();
        assert!(
            content.security_warnings.iter().any(|w| {
                w.code == WarningCode::LookalikeHomographDomain
                    && w.location.as_deref() == Some("header:reply_to")
            }),
            "expected LookalikeHomographDomain on reply_to, got {:?}",
            content.security_warnings
        );
    }

    #[test]
    fn single_extension_does_not_fire_double_extension() {
        let eml = b"From: test@example.com\r\n\
            Subject: file\r\n\
            MIME-Version: 1.0\r\n\
            Content-Type: multipart/mixed; boundary=\"bound\"\r\n\
            \r\n\
            --bound\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            See attached.\r\n\
            --bound\r\n\
            Content-Type: application/pdf\r\n\
            Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            AAAA\r\n\
            --bound--\r\n";
        let content = parse_message(eml).unwrap();
        assert!(
            !content.security_warnings.iter().any(|w| {
                w.code == WarningCode::LookalikeFilenameExtensionSpoof
                    && w.detail
                        .as_deref()
                        .is_some_and(|d| d.contains("double_extension"))
            }),
            "single extension should not fire double_extension spoof"
        );
    }
}
