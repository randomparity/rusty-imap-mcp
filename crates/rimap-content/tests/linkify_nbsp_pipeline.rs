//! End-to-end `parse_message` behaviour for URLs next to U+00A0 (issue #950).
//!
//! The body-text lookalike scan sees U+00A0 only after the unicode pipeline has
//! run, so its warnings must match those of the same body with an ASCII space.
//! Anchor text reaches link-mismatch detection without that normalisation.

#![expect(clippy::unwrap_used, reason = "test code unwraps constructed messages")]

use rimap_content::{WarningCode, parse_message};

fn warnings_of(
    content_type: &str,
    body: &str,
) -> Vec<(WarningCode, Option<String>, Option<String>)> {
    let raw = format!(
        "From: a@example.com\r\nContent-Type: {content_type}; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\n{body}\r\n"
    );
    let content = parse_message(raw.as_bytes()).unwrap();
    let mut warnings = Vec::new();
    for warning in content.security_warnings {
        warnings.push((warning.code, warning.detail, warning.location));
    }
    warnings
}

fn assert_nbsp_matches_space(content_type: &str, template: &str) {
    let with_nbsp = warnings_of(content_type, &template.replace('_', "\u{a0}"));
    let with_space = warnings_of(content_type, &template.replace('_', " "));
    assert!(
        with_space
            .iter()
            .any(|(code, _, _)| *code == WarningCode::LookalikeMixedScript),
        "baseline must flag the mixed-script URL, got {with_space:?}"
    );
    assert_eq!(with_nbsp, with_space);
}

#[test]
fn plain_body_url_next_to_nbsp_warns_like_space() {
    assert_nbsp_matches_space("text/plain", "visit_https://p\u{0430}ypal.com/a_now");
}

#[test]
fn html_body_url_next_to_nbsp_warns_like_space() {
    assert_nbsp_matches_space(
        "text/html",
        "<html><body><p>visit_https://p\u{0430}ypal.com/a_now</p></body></html>",
    );
}

#[test]
fn html_anchor_text_with_nbsp_before_domain_reports_mismatch() {
    let warnings = warnings_of(
        "text/html",
        "<html><body><a href=\"https://evil.example/\">&nbsp;paypal.com</a></body></html>",
    );
    assert!(
        warnings.iter().any(|(code, detail, _)| {
            *code == WarningCode::HtmlLinkTextHrefMismatch
                && detail.as_deref() == Some("text_domain=paypal.com,href_domain=evil.example")
        }),
        "got {warnings:?}"
    );
}
