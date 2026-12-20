//! Attachment metadata extraction: filenames, content types, magic-byte
//! sniffing, and inline-disposition detection.

use std::borrow::Cow;

use mail_parser::{Message, MessagePart, PartKind, PartRole};

use crate::output::{AttachmentMeta, SecurityWarning, WarningCode};
use crate::parse::MAX_HEADER_BYTES;
use crate::parse::filename::sanitize_attachment_filename;
use crate::parse::sniff::{content_types_compatible, sniff_content_types};
use crate::unicode;

/// Walk the root message's attachments and build an `AttachmentMeta`
/// for each, emitting `ParseMimeTypeMismatch` when magic-byte sniffing
/// disagrees with the declared Content-Type.
///
/// The set is RFC 8621 `attachments` plus inline media shown in the body
/// lists: mail-parser 1.0 drops media shown in both bodies from
/// `attachments()`, but such a part still carries bytes the agent should
/// see described and sniffed, as mail-parser 0.11 listed it.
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

/// Construct a single `AttachmentMeta` from a part, performing magic-byte
/// sniffing and sanitizing all extracted strings.
fn build_attachment_meta(
    part: &MessagePart<'_>,
    idx: usize,
    warnings: &mut Vec<SecurityWarning>,
) -> AttachmentMeta {
    let declared_ct = match part.content_type() {
        Some(ct) => content_type_string(&ct),
        None => "application/octet-stream".to_string(),
    };

    let body = part_bytes(part);
    let sniffed = sniff_content_types(&body);
    if sniffed.len() > 1 {
        warnings.push(SecurityWarning::at(
            WarningCode::ParseAttachmentPolyglot,
            format!("declared={declared_ct} sniffed={}", sniffed.join(",")),
            format!("attachment[{idx}]"),
        ));
    }
    if !sniffed.is_empty() {
        let mismatch = !sniffed
            .iter()
            .any(|s| content_types_compatible(&declared_ct, s));
        if mismatch {
            warnings.push(SecurityWarning::at(
                WarningCode::ParseMimeTypeMismatch,
                format!("declared={declared_ct} sniffed={}", sniffed.join(",")),
                format!("attachment[{idx}]"),
            ));
        }
    }

    let filename = part
        .attachment_name()
        .map(|name| sanitize_attachment_filename(name, idx, warnings));

    let content_id = part.content_id().map(|id| {
        let (text, mut ws) = unicode::sanitize(
            id.as_bytes(),
            Some("utf-8"),
            MAX_HEADER_BYTES,
            &format!("attachment[{idx}]:content_id"),
        );
        warnings.append(&mut ws);
        text
    });

    let (sanitized_ct, mut ct_ws) = unicode::sanitize(
        declared_ct.as_bytes(),
        Some("utf-8"),
        MAX_HEADER_BYTES,
        &format!("attachment[{idx}]:content_type"),
    );
    warnings.append(&mut ct_ws);

    AttachmentMeta {
        filename,
        content_type: sanitized_ct,
        size_bytes: part.raw().len() as u64,
        content_id,
        is_inline: is_inline(part),
    }
}

/// Return the decoded payload of a part: charset-decoded text for text
/// and HTML parts, transfer-decoded bytes for binary parts, and an empty
/// slice for container parts (nested message / multipart).
fn part_bytes<'m>(part: &MessagePart<'m>) -> Cow<'m, [u8]> {
    match part.kind() {
        PartKind::Text | PartKind::Html => match part.text() {
            Some(Cow::Borrowed(text)) => Cow::Borrowed(text.as_bytes()),
            Some(Cow::Owned(text)) => Cow::Owned(text.into_bytes()),
            None => Cow::Borrowed(&[]),
        },
        PartKind::Binary | PartKind::InlineBinary => part.decoded(),
        PartKind::Message(_) | PartKind::Multipart => Cow::Borrowed(&[]),
    }
}

/// `true` if the part is media shown in the body lists or carries an
/// explicit `Content-Disposition: inline` header.
///
/// mail-parser 0.11 marked body-list media as `InlineBinary`; 1.0 instead
/// derives `InlineBinary` from the disposition and also marks a
/// `multipart/related` child without one (a `cid:` target). The body-list
/// role keeps the 0.11 meaning of the field.
fn is_inline(part: &MessagePart<'_>) -> bool {
    if part.role() == PartRole::MediaBody {
        return true;
    }
    match part.content_disposition() {
        Some(cd) => cd.is_inline(),
        None => false,
    }
}

/// Render a `ContentType` as a `"type/subtype"` string, falling back to
/// just the type when the subtype is absent.
fn content_type_string(ct: &mail_parser::ContentType<'_>) -> String {
    match ct.subtype() {
        Some(sub) => format!("{}/{}", ct.ctype(), sub),
        None => ct.ctype().to_string(),
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests may unwrap on constructed values")]
#[expect(clippy::expect_used, reason = "tests may expect on constructed values")]
mod attachments_tests {
    use crate::parse::parse_message;

    #[test]
    fn parse_marks_inline_image_attachment() {
        // Kills `is_inline -> bool with false`. Construct a multipart/mixed
        // with an image/png attachment whose Content-Disposition is
        // `inline`; mail-parser parses it as PartType::InlineBinary, which
        // is_inline must report as true. The `false` mutant flips the bit.
        let raw = b"From: a@example\r\n\
                    Content-Type: multipart/mixed; boundary=\"B\"\r\n\
                    \r\n\
                    --B\r\n\
                    Content-Type: text/plain\r\n\
                    \r\n\
                    body text\r\n\
                    --B\r\n\
                    Content-Type: image/png\r\n\
                    Content-Disposition: inline\r\n\
                    Content-Transfer-Encoding: base64\r\n\
                    \r\n\
                    iVBORw0KGgo=\r\n\
                    --B--\r\n";
        let content = parse_message(raw).unwrap();
        let attachments = &content.meta.attachments;
        assert!(
            !attachments.is_empty(),
            "expected at least one attachment, got {attachments:?}",
        );
        let inline = attachments
            .iter()
            .find(|a| a.content_type.starts_with("image/"))
            .expect("image/png attachment must be present");
        assert!(
            inline.is_inline,
            "image/png with Content-Disposition: inline must report is_inline=true, got {inline:?}",
        );
    }

    /// `multipart/related` with a `cid:` image and no Content-Disposition:
    /// the image is a related resource, not an inline attachment.
    #[test]
    fn related_cid_image_without_disposition_is_not_inline() {
        let raw = b"From: a@example\r\n\
                    Content-Type: multipart/related; boundary=\"R\"\r\n\
                    \r\n\
                    --R\r\n\
                    Content-Type: text/html\r\n\
                    \r\n\
                    <img src=\"cid:logo\">\r\n\
                    --R\r\n\
                    Content-Type: image/png\r\n\
                    Content-ID: <logo>\r\n\
                    Content-Transfer-Encoding: base64\r\n\
                    \r\n\
                    iVBORw0KGgo=\r\n\
                    --R--\r\n";
        let content = parse_message(raw).unwrap();
        let image = content
            .meta
            .attachments
            .iter()
            .find(|a| a.content_type.starts_with("image/"))
            .expect("related image must be listed");
        assert!(!image.is_inline, "related cid image without CD: {image:?}");
    }
}
