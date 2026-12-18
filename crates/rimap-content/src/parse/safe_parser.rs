//! Panic-safe wrapper around `mail_parser::MessageParser::parse`.
//!
//! Every `MessageParser::parse` call in `rimap-content` routes through
//! [`safe_parse`] so a panic in upstream parser code becomes a typed
//! [`ParserPanic`] sentinel instead of aborting the process. See
//! `docs/superpowers/specs/2026-05-01-issue-201-mail-parser-panic-design.md`
//! for the threat model and rationale (issue #201).

use std::panic::{AssertUnwindSafe, catch_unwind};

use mail_parser::{HeaderValue, Message, MessageParser, MessagePart, PartFlags};
use sha2::{Digest, Sha256};

use crate::error::ContentError;
use crate::output::{SecurityWarning, WarningCode};

/// `mail-parser` 1.0's default header-field limit for a whole message.
/// The header limit also trips on a header block over 1 MiB or on more
/// than 262,144 addresses, identifiers and parameters.
const PARSER_MAX_HEADERS: usize = 65_536;

/// `mail-parser` 1.0's default part limit for a whole message, nested
/// messages included.
const PARSER_MAX_PARTS: usize = 10_000;

/// `mail-parser` 1.0's default container depth, counting multiparts and
/// nested messages together.
const PARSER_MAX_DEPTH: usize = 64;

/// `mail-parser` 1.0's per-field parameter budget for Content-Type and
/// Content-Disposition. Past it the parser drops parameters (`boundary`,
/// `filename`, `charset`) without setting any part flag.
pub(crate) const PARSER_MAX_PARAMS: usize = 1_000;

/// Sentinel returned when `mail-parser` panics on the input. Distinct
/// from `Option::None`, which means the parser cleanly rejected the
/// bytes. The two `Result`-returning callers map this to
/// `ContentError::ParserPanic`; the two infallible-shaped callers
/// collapse it into their existing default/None fallback.
#[derive(Debug)]
pub(crate) struct ParserPanic;

/// Run `MessageParser::default().parse(raw)` inside `catch_unwind`.
///
/// mail-parser 1.0 drops headers, parameters and parts past its own limits
/// without failing, so a caller must run [`enforce_parser_limits`] on the
/// result before reading it, or use [`parse_within_limits`]. The
/// `parse_callers_enforce_parser_limits` test checks this for every source
/// file in the crate.
///
/// On a caught panic, emit a structured `tracing::error!` carrying the
/// input length and the first 16 hex chars of `sha256(raw)` (never the
/// raw bytes), then return `Err(ParserPanic)`. On normal return, pass
/// through the parser's own `Option<Message<'_>>` as `Ok(_)`.
///
/// `AssertUnwindSafe` is justified: on a caught panic the parser and
/// any partial `Message` are dropped immediately and never observed by
/// our code, so logical-invariant violations the parser may have left
/// behind cannot leak across the boundary.
pub(crate) fn safe_parse(raw: &[u8]) -> Result<Option<Message<'_>>, ParserPanic> {
    guard_parser_panic(raw, || MessageParser::default().parse(raw))
}

/// Run `work` over a message parsed from `raw` inside `catch_unwind`, with
/// the same logging and `ParserPanic` result as [`safe_parse`].
///
/// mail-parser 1.0 decodes bodies lazily: `text()` and `decoded()` run the
/// charset and transfer decoders when called, after `parse` has returned.
/// Callers that read bodies therefore run that work through this guard.
pub(crate) fn guard_parser_panic<T>(
    raw: &[u8],
    work: impl FnOnce() -> T,
) -> Result<T, ParserPanic> {
    let outcome = catch_unwind(AssertUnwindSafe(work));
    if let Ok(value) = outcome {
        Ok(value)
    } else {
        // Deliberately ignore the panic payload — we never want to
        // format attacker-controlled debug strings into logs.
        log_parser_panic(raw);
        Err(ParserPanic)
    }
}

/// Reject a message on which `mail-parser` hit one of its own limits.
///
/// Past a header, part or depth limit, mail-parser 1.0 skips the excess
/// header fields or leaves the rest of the input unparsed, flags the part
/// (`HEADER_LIMIT`, `LIMIT_REACHED`) and still returns the message; past
/// its parameter budget it drops parameters with no flag at all. Reading
/// such a message would drop sender, subject, attachments, filenames or
/// later body parts without a trace, so every caller that reads it fails
/// closed here.
///
/// `PartFlags::NESTING_LIMIT` is not checked: it marks a transfer-encoded
/// `message/rfc822` nested more than three deep, which the parser keeps as
/// an opaque part (0.11 had the same three-level cap), and rimap-content
/// never reads inside nested messages.
///
/// # Errors
///
/// [`ContentError::LimitExceeded`] with kind `parser_header_limit`,
/// `parser_param_limit`, `parser_part_limit` or `parser_depth_limit`,
/// after pushing the matching warning to `warnings`.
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
        if may_exceed_param_budget(&part) {
            warnings.push(SecurityWarning::at(
                WarningCode::ParseHeaderCountExceeded,
                format!("reason=parser_param_limit limit={PARSER_MAX_PARAMS}"),
                "headers",
            ));
            return Err(ContentError::LimitExceeded {
                kind: "parser_param_limit",
                limit: PARSER_MAX_PARAMS,
            });
        }
        if flags.contains(PartFlags::LIMIT_REACHED) {
            return Err(structure_limit_exceeded(message, warnings));
        }
    }
    Ok(())
}

/// Whether a Content-Type or Content-Disposition field of `part` could
/// have used up the parser's parameter budget. The parser spends a budget
/// unit only on a parameter value or an RFC 2231 language, at most one of
/// each per value, and it enters a value only on an `=`. So a field with at
/// most `PARSER_MAX_PARAMS / 2` `=` bytes cannot reach the budget, however
/// its parameters are separated (`;`, a closing quote or a fold). `=` bytes
/// inside values (RFC 2047 encoded words, quoted text) also count, which
/// only rejects more.
fn may_exceed_param_budget(part: &MessagePart<'_>) -> bool {
    part.headers().iter().any(|header| {
        let HeaderValue::ContentType(_) = header.value() else {
            return false;
        };
        let equals_signs = header.raw_value().split(|&byte| byte == b'=').count() - 1;
        equals_signs > PARSER_MAX_PARAMS / 2
    })
}

/// `LIMIT_REACHED` marks both the part limit and the depth limit. The part
/// limit stops the parser with exactly `PARSER_MAX_PARTS` parts; any
/// smaller count means the depth limit fired.
fn structure_limit_exceeded(
    message: &Message<'_>,
    warnings: &mut Vec<SecurityWarning>,
) -> ContentError {
    let (code, kind, limit) = if message.parts().count() >= PARSER_MAX_PARTS {
        (
            WarningCode::ParseMimePartCountExceeded,
            "parser_part_limit",
            PARSER_MAX_PARTS,
        )
    } else {
        (
            WarningCode::ParseMimeDepthExceeded,
            "parser_depth_limit",
            PARSER_MAX_DEPTH,
        )
    };
    warnings.push(SecurityWarning::at(
        code,
        format!("reason={kind} limit={limit}"),
        "mime",
    ));
    ContentError::LimitExceeded { kind, limit }
}

/// [`safe_parse`] for the infallible-shaped callers: `None` when the
/// parser panicked, rejected the input, or hit one of its own limits
/// ([`enforce_parser_limits`]).
pub(crate) fn parse_within_limits(raw: &[u8]) -> Option<Message<'_>> {
    let message = safe_parse(raw).ok().flatten()?;
    enforce_parser_limits(&message, &mut Vec::new()).ok()?;
    Some(message)
}

/// Emit the structured panic record. Factored out so unit tests can
/// exercise the hash-and-log path independently of `mail_parser`.
fn log_parser_panic(raw: &[u8]) {
    let mut hasher = Sha256::new();
    hasher.update(raw);
    let digest = hasher.finalize();
    // 16 hex chars = 8 bytes of sha256, enough for audit-log correlation
    // without giving an attacker a usable length-extension primitive.
    let hash_prefix = hex::encode(&digest[..8]);
    tracing::error!(
        target: "rimap_content::parser_panic",
        input_len = raw.len(),
        input_sha256_prefix = %hash_prefix,
        "mail-parser panicked on input"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Install a permissive `Registry` as the global default subscriber on
    /// the first call (#239). Without this, the *first* test thread to fire
    /// the `tracing::error!` macro at `log_parser_panic` registers the
    /// callsite against the still-default `NoSubscriber`, caching
    /// `Interest::never` for the lifetime of the test process. Any later
    /// test that installs a thread-local capture layer via `with_default`
    /// then sees the macro short-circuit before its layer is consulted.
    /// Calling this from every test that fires the macro guarantees the
    /// callsite is registered against a permissive subscriber the first
    /// time, regardless of test ordering.
    fn install_permissive_global_default() {
        use std::sync::OnceLock;
        use tracing_subscriber::registry::Registry;
        static INIT: OnceLock<()> = OnceLock::new();
        INIT.get_or_init(|| {
            let subscriber = Registry::default();
            let _ = tracing::dispatcher::set_global_default(tracing::Dispatch::new(subscriber));
        });
    }

    #[test]
    #[expect(
        clippy::expect_used,
        reason = "test asserts Ok path; panic on Err is the desired failure mode"
    )]
    fn safe_parse_passes_through_clean_input() {
        // mail_parser accepts a minimal RFC 5322 message; safe_parse
        // must return Ok(Some(_)) on the happy path.
        let raw = b"From: a@example\r\nSubject: hi\r\n\r\nbody";
        let parsed = safe_parse(raw).expect("safe_parse must not Err on valid input");
        assert!(parsed.is_some(), "expected Some(Message) for valid input");
    }

    #[test]
    #[expect(
        clippy::panic,
        reason = "test exercises the catch_unwind error arm with a synthetic panic"
    )]
    fn catch_unwind_error_arm_produces_parser_panic() {
        install_permissive_global_default();
        // We cannot synthesize a panic from inside mail_parser without
        // hitting the actual upstream bug, so we drive the shared guard
        // that safe_parse and the lazy-decoding callers use with a closure
        // that explicitly panics. This proves the guard produces
        // ParserPanic and that log_parser_panic does not itself panic.
        let result: Result<(), ParserPanic> = guard_parser_panic(b"any-bytes", || {
            panic!("synthetic panic for test");
        });
        assert!(result.is_err(), "synthetic panic must collapse to Err");
    }

    #[test]
    fn log_parser_panic_handles_empty_input() {
        install_permissive_global_default();
        // Boundary: zero-byte input still produces a valid sha256 and
        // does not panic the logger. `Sha256::new()` + finalize on no
        // updates is a well-defined hash of the empty string.
        log_parser_panic(b"");
    }

    #[test]
    #[expect(
        clippy::unwrap_used,
        reason = "Mutex::lock() poison-propagation in test-only event-capture layer"
    )]
    fn log_parser_panic_emits_structured_tracing_event() {
        use std::fmt::Write as _;
        use std::sync::{Arc, Mutex};
        use tracing::Subscriber;
        use tracing::field::{Field, Visit};
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::{Context, SubscriberExt};
        use tracing_subscriber::registry::Registry;

        // Kills `replace log_parser_panic with ()` mutation. The function
        // is pure side-effect: its only observable behavior is the
        // structured tracing event. Install a thread-local Layer that
        // records every event's target and field values, then assert the
        // expected target and required fields appear.
        struct Capture {
            events: Arc<Mutex<Vec<String>>>,
        }
        struct V<'a>(&'a mut String);
        impl Visit for V<'_> {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                write!(self.0, " {}={value:?}", field.name()).ok();
            }
            fn record_u64(&mut self, field: &Field, value: u64) {
                write!(self.0, " {}={value}", field.name()).ok();
            }
            fn record_str(&mut self, field: &Field, value: &str) {
                write!(self.0, " {}={value}", field.name()).ok();
            }
        }
        impl<S: Subscriber> Layer<S> for Capture {
            fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
                let mut record = format!("target={}", event.metadata().target());
                event.record(&mut V(&mut record));
                self.events.lock().unwrap().push(record);
            }
        }

        install_permissive_global_default();
        let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let layer = Capture {
            events: Arc::clone(&events),
        };
        let subscriber = Registry::default().with(layer);
        let dispatch = tracing::Dispatch::new(subscriber);

        tracing::dispatcher::with_default(&dispatch, || {
            log_parser_panic(b"abc");
        });

        let captured = events.lock().unwrap();
        assert_eq!(
            captured.len(),
            1,
            "expected exactly one event, got {captured:?}"
        );
        let record = &captured[0];
        assert!(
            record.contains("target=rimap_content::parser_panic"),
            "expected target in event record, got: {record:?}",
        );
        assert!(
            record.contains("input_len=3"),
            "expected input_len=3 field, got: {record:?}",
        );
        assert!(
            record.contains("input_sha256_prefix="),
            "expected input_sha256_prefix field, got: {record:?}",
        );
    }

    #[expect(clippy::unwrap_used, reason = "test walks its own crate sources")]
    fn non_test_sources(dir: &std::path::Path, out: &mut Vec<(std::path::PathBuf, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                non_test_sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let production = text.split("#[cfg(test)]").next().unwrap_or("").to_string();
                out.push((path, production));
            }
        }
    }

    /// Guards against a new caller reading a parse result whose parts the
    /// parser silently dropped past one of its limits.
    #[test]
    fn parse_callers_enforce_parser_limits() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        non_test_sources(&src, &mut files);
        assert!(
            files.len() > 10,
            "source walk found too few files: {}",
            files.len()
        );
        for (path, text) in files {
            if path.ends_with("parse/safe_parser.rs") {
                continue;
            }
            assert!(
                !text.contains("MessageParser"),
                "{} constructs MessageParser outside safe_parser",
                path.display()
            );
            if text.contains("safe_parse(") {
                assert!(
                    text.contains("enforce_parser_limits("),
                    "{} calls safe_parse without enforce_parser_limits",
                    path.display()
                );
            }
        }
    }
}
