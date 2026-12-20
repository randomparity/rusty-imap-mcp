//! Structured-metadata extraction (`ContentMeta`).
//!
//! Reads the RFC 5322 address / subject / date / message-id headers
//! off a parsed `mail_parser::Message` and funnels every resulting
//! string through [`crate::unicode::sanitize`]. Address helpers
//! (`format_mailbox`, `mailbox_domain`) are shared with `headers.rs`.

use mail_parser::{AddressList, Mailbox, Message};
use time::OffsetDateTime;

use crate::output::{ContentMeta, SecurityWarning};
use crate::parse::MAX_HEADER_BYTES;
use crate::parse::attachments::extract_attachments;
use crate::parse::headers::{
    audit_mailbox_domain_bidi, extract_mailing_list, text_list_all, text_list_first,
};
use crate::unicode;

pub(super) fn extract_meta(
    message: &Message<'_>,
    original_size_bytes: u64,
    warnings: &mut Vec<SecurityWarning>,
) -> ContentMeta {
    let from = first_address_string(message.from(), "header:from", warnings);
    let to = address_strings(message.to(), "header:to", warnings);
    let cc = address_strings(message.cc(), "header:cc", warnings);
    let reply_to = first_address_string(message.reply_to(), "header:reply_to", warnings);
    // mail-parser 1.0 reports a blank Subject as `Some("")`; 0.11 reported
    // `None`, and `ContentMeta::subject` keeps that contract.
    let subject = sanitize_opt_str(
        message.subject().filter(|subject| !subject.is_empty()),
        "header:subject",
        warnings,
    );
    let date = message.date().and_then(convert_datetime);
    let message_id = sanitize_opt_str(message.message_id(), "header:message_id", warnings);
    let in_reply_to = text_list_first(message.in_reply_to(), "header:in_reply_to", warnings);
    let references = text_list_all(message.references(), "header:references", warnings);
    let mailing_list = extract_mailing_list(message, warnings);
    let attachments = extract_attachments(message, warnings);

    ContentMeta {
        from,
        to,
        cc,
        reply_to,
        subject,
        date,
        message_id,
        in_reply_to,
        references,
        mailing_list,
        attachments,
        original_size_bytes,
        body_truncated: false,
    }
}

/// Sanitize an optional header string, appending any warnings.
fn sanitize_opt_str(
    value: Option<&str>,
    location: &str,
    warnings: &mut Vec<SecurityWarning>,
) -> Option<String> {
    let value = value?;
    let (text, mut new_warnings) =
        unicode::sanitize(value.as_bytes(), Some("utf-8"), MAX_HEADER_BYTES, location);
    warnings.append(&mut new_warnings);
    Some(text)
}

/// Flatten an `AddressList` (groups flattened) into a sequence of
/// display strings and sanitize each one.
fn address_strings(
    list: Option<AddressList<'_>>,
    location: &str,
    warnings: &mut Vec<SecurityWarning>,
) -> Vec<String> {
    let Some(list) = list else {
        return Vec::new();
    };
    list.mailboxes()
        .map(|mailbox| {
            audit_mailbox_domain_bidi(&mailbox, location, warnings);
            let raw = format_mailbox(&mailbox);
            let (text, mut new_warnings) =
                unicode::sanitize(raw.as_bytes(), Some("utf-8"), MAX_HEADER_BYTES, location);
            warnings.append(&mut new_warnings);
            text
        })
        .collect()
}

/// Sanitize the first mailbox in an `AddressList` (if any).
fn first_address_string(
    list: Option<AddressList<'_>>,
    location: &str,
    warnings: &mut Vec<SecurityWarning>,
) -> Option<String> {
    let mailbox = list?.first()?;
    audit_mailbox_domain_bidi(&mailbox, location, warnings);
    let raw = format_mailbox(&mailbox);
    let (text, mut new_warnings) =
        unicode::sanitize(raw.as_bytes(), Some("utf-8"), MAX_HEADER_BYTES, location);
    warnings.append(&mut new_warnings);
    Some(text)
}

/// Render a single `Mailbox` with [`format_addr`].
pub(super) fn format_mailbox(mailbox: &Mailbox<'_>) -> String {
    format_addr(mailbox.name(), mailbox.address())
}

/// Render a display name and address as `"Name <email@host>"`, or just
/// `"email@host"` if the display name is absent or empty.
fn format_addr(name: Option<&str>, address: Option<&str>) -> String {
    let email = address.unwrap_or("");
    match name {
        Some(name) if !name.is_empty() => format!("{name} <{email}>"),
        Some(_) | None => email.to_string(),
    }
}

/// Extract the domain portion from a structured `mail_parser::Mailbox`.
pub(super) fn mailbox_domain(mailbox: &Mailbox<'_>) -> Option<String> {
    let email = mailbox.address()?;
    let (_local, domain) = email.rsplit_once('@')?;
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_string())
}

/// Convert a `mail_parser::DateTime` into a UTC `OffsetDateTime`,
/// returning `None` for invalid or out-of-range values.
fn convert_datetime(dt: mail_parser::DateTime) -> Option<OffsetDateTime> {
    if !dt.is_valid() {
        return None;
    }
    OffsetDateTime::from_unix_timestamp(dt.to_timestamp()).ok()
}

#[cfg(test)]
mod meta_tests {
    use super::format_addr;

    #[test]
    fn format_addr_falls_back_to_email_when_name_is_empty_string() {
        // Kills the match-guard mutation `!name.is_empty() -> true`. With
        // `true`, a mailbox with `name = Some("")` would print as " <email>"
        // (leading space + angle-bracketed email) instead of falling
        // through to the bare-email arm.
        assert_eq!(format_addr(Some(""), Some("only@example")), "only@example");
    }

    #[test]
    fn format_addr_uses_name_when_present_and_non_empty() {
        // Anchor: ensures the original arm with the guard still fires
        // for non-empty names. (The `Some(_) | None` arm is the
        // fall-through and is exercised by the empty-name test above.)
        assert_eq!(
            format_addr(Some("Alice"), Some("alice@example")),
            "Alice <alice@example>"
        );
    }
}
