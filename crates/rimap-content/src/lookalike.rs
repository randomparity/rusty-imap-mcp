//! Lookalike / homograph detection for rimap-content.
//!
//! Audits domains (extracted from headers, anchor hrefs, and body text
//! URL tokens) and attachment filenames for TR39 mixed-script violations,
//! homograph confusables, and punycode/IDN round-trips. The only consumer
//! of `idna`, `addr`, `unicode-script`, and the compiled confusables map in
//! the workspace.
//!
//! The single public (crate-visible) entrypoint is [`audit`].

use std::collections::HashSet;

use linkify::{LinkFinder, LinkKind};

use unicode_script::{Script, UnicodeScript};

use crate::confusables::CONFUSABLES;
use crate::output::{ContentMeta, SecurityWarning, WarningCode};

/// Input bundle for [`audit`]. Built by `parse::parse_message` after
/// body extraction completes.
#[derive(Debug)]
pub(crate) struct LookalikeInput<'a> {
    /// Header-derived metadata (from, subject, list-id, …).
    #[expect(dead_code, reason = "retained for future homograph comparison passes")]
    pub meta: &'a ContentMeta,
    /// Sanitized plain-text body, used for body-URL scanning.
    pub body_text: &'a str,
    /// Anchor hrefs collected from the sanitized HTML body.
    pub anchor_hrefs: &'a [String],
    /// Pre-extracted header address domains with their locations.
    /// Built at the `parse_message` boundary using structured
    /// `Addr.address` data rather than re-parsing rendered strings.
    pub header_domains: Vec<(String, String)>,
}

/// Maximum `body_text` bytes scanned for URL tokens via linkify.
pub(crate) const MAX_LINKIFY_SCAN_BYTES: usize = 64 * 1024;

/// Per-domain classification result produced by `classify_domain`.
#[derive(Debug, Clone, Default)]
struct DomainClassification {
    /// ASCII / A-label form, always non-empty on valid input. A label
    /// IDNA rejects reads as [`INVALID_LABEL`].
    ascii: String,
    /// Unicode / U-label form (may equal `ascii` if pure ASCII). A label
    /// IDNA rejects reads as [`INVALID_LABEL`].
    unicode: String,
    /// True if the input contained an `xn--` label (punycode round-trip).
    was_punycode: bool,
    /// True if any label mixes scripts outside TR39 Highly Restrictive.
    mixed_script: bool,
    /// TR39 confusable skeleton of the unicode form.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "consumed by homograph comparison in Sprint 4b Task 16"
        )
    )]
    skeleton: String,
}

/// The UTS 46 label separators; `idna::domain_to_ascii` maps each to `.`.
const LABEL_SEPARATORS: [char; 4] = ['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'];

/// Stands in for a label IDNA rejects: the marker idna itself uses for
/// an error, and never the label's raw, attacker-chosen text.
const INVALID_LABEL: &str = "\u{FFFD}";

/// Classify a domain string per TR39 + punycode heuristics.
///
/// Returns `None` for unparsable input (empty, whitespace-only, no dot).
/// A host IDNA rejects as a whole is converted label by label, so one
/// invalid label cannot hide a lookalike label beside it.
/// Never emits warnings — emission happens in [`audit`].
fn classify_domain(raw: &str) -> Option<DomainClassification> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.contains('.') {
        return None;
    }
    let (ascii, unicode, invalid_label_mixes_scripts) = match idna::domain_to_ascii(trimmed) {
        Ok(ascii) => {
            let (unicode, _result) = idna::domain_to_unicode(&ascii);
            (ascii, unicode, false)
        }
        Err(_) => convert_each_label(trimmed),
    };
    let was_punycode = ascii.split('.').any(|label| label.starts_with("xn--"));
    let mixed_script = invalid_label_mixes_scripts || labels_mix_scripts(&unicode);
    let skeleton = compute_skeleton(&unicode);
    Some(DomainClassification {
        ascii,
        unicode,
        was_punycode,
        mixed_script,
        skeleton,
    })
}

/// Convert each label of `domain` on its own, returning the joined ASCII
/// and Unicode forms and whether a label IDNA rejects mixes scripts as
/// written or once UTS 46 maps it. Both readings are needed: mapping turns
/// math-bold letters into Latin, but a failed punycode decode maps the
/// whole label to the script-neutral U+FFFD. Converting the Unicode form
/// per label keeps a whole-domain rule (the bidi rule) from re-marking a
/// valid label.
fn convert_each_label(domain: &str) -> (String, String, bool) {
    let mut ascii = Vec::new();
    let mut unicode = Vec::new();
    let mut invalid_label_mixes_scripts = false;
    for label in domain.split(LABEL_SEPARATORS) {
        if let Ok(ascii_label) = idna::domain_to_ascii(label) {
            let (unicode_label, _result) = idna::domain_to_unicode(&ascii_label);
            ascii.push(ascii_label);
            unicode.push(unicode_label);
        } else {
            let (mapped_label, _result) = idna::domain_to_unicode(label);
            invalid_label_mixes_scripts |=
                label_mixes_scripts(label) || label_mixes_scripts(&mapped_label);
            ascii.push(INVALID_LABEL.to_owned());
            unicode.push(INVALID_LABEL.to_owned());
        }
    }
    (
        ascii.join("."),
        unicode.join("."),
        invalid_label_mixes_scripts,
    )
}

/// Returns true if any label in `domain` violates TR39 Highly
/// Restrictive: single-script labels are always allowed; Latin combined
/// with one of {Han, Hiragana, Katakana, Hangul, Bopomofo} is allowed;
/// every other multi-script combination is a violation.
fn labels_mix_scripts(domain: &str) -> bool {
    for label in domain.split('.') {
        if label_mixes_scripts(label) {
            return true;
        }
    }
    false
}

/// Per-label TR39 Highly Restrictive check (extracted to keep
/// `labels_mix_scripts` under the complexity cap).
fn label_mixes_scripts(label: &str) -> bool {
    let mut scripts: HashSet<Script> = HashSet::new();
    for c in label.chars() {
        // cargo-mutants: known-equivalent — `||` vs `&&` on either of the
        // two `||` operators produces the same observable behaviour.
        // Each char that the original `continue`s past — ASCII digits,
        // `-`, `_` — has `Script::Common`, which the match below treats
        // as a no-op (Common/Inherited/Unknown are not inserted into the
        // `scripts` set). Whether the loop short-circuits or runs
        // through, the set membership is unchanged.
        if c.is_ascii_digit() || c == '-' || c == '_' {
            continue;
        }
        let s = c.script();
        // `Script` is a large external enum (>150 variants) from `unicode_script`;
        // enumerating every non-ignored variant is impractical and would couple
        // us to upstream library changes. Explicitly bind the three
        // script-neutral variants as no-ops; insert everything else.
        match s {
            Script::Common | Script::Inherited | Script::Unknown => {}
            other => {
                scripts.insert(other);
            }
        }
    }
    if scripts.len() <= 1 {
        return false;
    }
    let allowed_latin_pairs = [
        Script::Han,
        Script::Hiragana,
        Script::Katakana,
        Script::Hangul,
        Script::Bopomofo,
    ];
    !(scripts.contains(&Script::Latin)
        && scripts.len() == 2
        && scripts.iter().any(|s| allowed_latin_pairs.contains(s)))
}

/// Compute the TR39 skeleton of `domain` by mapping each char through
/// the compiled confusables table. Operates on the unicode form.
fn compute_skeleton(domain: &str) -> String {
    let mut out = String::with_capacity(domain.len());
    for c in domain.chars() {
        match CONFUSABLES.get(&c) {
            Some(target) => out.push_str(target),
            None => out.push(c),
        }
    }
    out
}

/// Top-level entrypoint. Runs three lookalike passes (header address
/// domains, anchor hrefs, body URL tokens) and returns a flat `Vec`
/// of warnings.
pub(crate) fn audit(input: &LookalikeInput<'_>) -> Vec<SecurityWarning> {
    let mut out: Vec<SecurityWarning> = Vec::new();
    scan_header_domains(input, &mut out);
    scan_anchor_hrefs(input.anchor_hrefs, &mut out);
    scan_body_urls(input.body_text, &mut out);
    out
}

/// Pass 1: classify pre-extracted header address domains from
/// `LookalikeInput::header_domains` (built at the parse boundary
/// using structured `Addr.address` data).
fn scan_header_domains(input: &LookalikeInput<'_>, out: &mut Vec<SecurityWarning>) {
    for (domain, location) in &input.header_domains {
        emit_classification(domain, location, out);
    }
}

/// Pass 2: classify anchor hrefs collected by the HTML sanitizer.
fn scan_anchor_hrefs(hrefs: &[String], out: &mut Vec<SecurityWarning>) {
    for href in hrefs {
        if let Some(domain) = extract_domain_from_url(href) {
            emit_classification(&domain, "html:anchor_href", out);
        }
    }
}

/// Pass 3: linkify the first `MAX_LINKIFY_SCAN_BYTES` of `body_text`
/// (cut at a grapheme-cluster boundary) and classify each URL.
fn scan_body_urls(body_text: &str, out: &mut Vec<SecurityWarning>) {
    let cut = crate::unicode::grapheme_cut(body_text, MAX_LINKIFY_SCAN_BYTES);
    let scan_slice = &body_text[..cut];
    let finder = LinkFinder::new();
    for link in finder.links(scan_slice) {
        if link.kind() != &LinkKind::Url {
            continue;
        }
        if let Some(domain) = extract_domain_from_url(link.as_str()) {
            emit_classification(&domain, "body:text", out);
        }
    }
}

/// Pull the domain from a header address. Handles `Name <user@host>`
/// and bare `user@host` forms. Returns `None` if no `@` is present
/// or the right-hand side is empty.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "used by test helper; retained for future audit passes"
    )
)]
fn extract_domain_from_address(addr: &str) -> Option<String> {
    let trimmed = addr.trim();
    // cargo-mutants: known-equivalent — `< with <=` on `lt < gt` is
    // observably identical: `lt == gt` is unreachable when both `rfind`
    // results are `Some`, since `<` and `>` are different characters
    // and a single byte cannot be both. Distinct positions exercise
    // the same arm under either operator.
    let inner = if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>'))
        && lt < gt
    {
        // cargo-mutants: known-equivalent — `+ with *` on `lt + 1` is
        // observably identical for any reachable `lt`. `lt * 1 == lt`
        // shifts the slice start by one byte to include the `<`
        // delimiter; `rsplit_once('@')` then yields the same `(local,
        // domain)` split because the leading `<` lands in the discarded
        // local part, not the domain on the right of `@`.
        &trimmed[lt + 1..gt]
    } else {
        trimmed
    };
    let (_local, domain) = inner.rsplit_once('@')?;
    let domain = domain.trim();
    if domain.is_empty() {
        return None;
    }
    Some(domain.to_string())
}

/// Pull the host portion of a URL string. Strips scheme, userinfo,
/// port, path, query, and fragment, then drops a leading `www.`.
/// Returns `None` for hosts without a `.` (single-label, IPs are
/// fine in shape but rejected by `classify_domain` later anyway).
fn extract_domain_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let after_scheme = match trimmed.find("://") {
        Some(idx) => &trimmed[idx + 3..],
        None => trimmed,
    };
    let host_with_userinfo = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host = match host_with_userinfo.rsplit_once('@') {
        Some((_user, h)) => h,
        None => host_with_userinfo,
    };
    // `[.]` is the defang spelling of a dot; the reader still sees a dot.
    let host = strip_bracket_groups(&host.replace("[.]", "."));
    let host = host.split(':').next().unwrap_or(&host);
    let host = host.strip_prefix("www.").unwrap_or(host);
    // cargo-mutants: known-equivalent — `||` vs `&&` here is observably
    // identical: `host.is_empty()` implies `!host.contains('.')`, so
    // the only case the operators differ on is `is_empty=false &&
    // !contains('.')=true` (a non-empty single-label host). Both
    // branches hand control to `Some(host.to_string())` for `||` or
    // skip the early return for `&&`; either way, single-label hosts
    // are filtered downstream by `classify_domain` (which requires a
    // registrable PSL match).
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some(host.to_string())
}

/// Remove every `[...]` group from `host` and join what remains, so
/// `a[::1]b.com` becomes `ab.com`. linkify 0.12 keeps such groups glued
/// to a host, stacked or between labels. Groups nest; an unmatched `]`
/// is dropped, and an unmatched `[` drops the rest of the host.
fn strip_bracket_groups(host: &str) -> String {
    let mut kept = String::with_capacity(host.len());
    let mut depth = 0usize;
    for ch in host.chars() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => kept.push(ch),
            _ => {}
        }
    }
    kept
}

/// Classify `domain` and push any warnings produced. Emits at most
/// one [`WarningCode::LookalikeMixedScript`] and one
/// [`WarningCode::LookalikeIdnPunycode`] per call. Homograph emission
/// is deliberately NOT performed here — TR39 confusables.txt has
/// identity-looking maps (e.g. `m → rn`) that fire on every Latin
/// domain, so the only safe homograph signal is the bidi-pre-strip
/// detection in `parse::sanitize_filename` (Sprint 4b Task 16).
fn emit_classification(domain: &str, location: &str, out: &mut Vec<SecurityWarning>) {
    let Some(c) = classify_domain(domain) else {
        return;
    };
    if c.mixed_script {
        out.push(SecurityWarning::at(
            WarningCode::LookalikeMixedScript,
            format!("domain={},unicode={}", c.ascii, c.unicode),
            location,
        ));
    }
    if c.was_punycode {
        out.push(SecurityWarning::at(
            WarningCode::LookalikeIdnPunycode,
            format!("domain={},ulabel={}", c.ascii, c.unicode),
            location,
        ));
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "tests unwrap on constructed values")]
mod tests {
    use super::*;

    #[test]
    fn classify_pure_latin_domain() {
        let c = classify_domain("example.com").unwrap();
        assert_eq!(c.ascii, "example.com");
        assert_eq!(c.unicode, "example.com");
        assert!(!c.was_punycode);
        assert!(!c.mixed_script);
        // TR39 confusables map `m → rn`, so the skeleton differs from
        // the input even for pure ASCII. The point of the test is that
        // classification succeeds and yields a non-empty skeleton.
        assert_ne!(c.skeleton, "");
    }

    #[test]
    fn classify_pure_cyrillic_domain_not_mixed() {
        let c = classify_domain("пример.рф").unwrap();
        assert!(!c.mixed_script, "pure Cyrillic is single-script");
    }

    #[test]
    fn classify_latin_plus_cyrillic_is_mixed() {
        let c = classify_domain("p\u{0430}ypal.com").unwrap();
        assert!(c.mixed_script);
    }

    #[test]
    fn classify_latin_plus_han_allowed() {
        let c = classify_domain("汉a.com").unwrap();
        assert!(!c.mixed_script);
    }

    #[test]
    fn classify_latin_plus_hiragana_allowed() {
        let c = classify_domain("あa.com").unwrap();
        assert!(!c.mixed_script);
    }

    #[test]
    fn classify_punycode_round_trip() {
        let c = classify_domain("xn--mnchen-3ya.de").unwrap();
        assert!(c.was_punycode);
        assert_eq!(c.unicode, "münchen.de");
    }

    #[test]
    fn classify_invalid_domain_returns_none() {
        assert!(classify_domain("").is_none());
        assert!(classify_domain("nodot").is_none());
        assert!(classify_domain("   ").is_none());
    }

    #[test]
    fn classify_invalid_label_keeps_mixed_script_of_valid_label() {
        // `xn--a` decodes to a control code point, so the whole host is
        // IDNA-invalid; the Cyrillic-а label beside it must still count.
        let c = classify_domain("p\u{0430}ypal.com.xn--a").unwrap();
        assert!(c.mixed_script);
        assert!(c.was_punycode);
        assert_eq!(c.ascii, "xn--pypal-4ve.com.\u{FFFD}");
        assert_eq!(c.unicode, "p\u{0430}ypal.com.\u{FFFD}");
    }

    #[test]
    fn classify_invalid_label_bidi_rule_failure_keeps_mixed_script() {
        // Each label is valid alone; the right-to-left label makes the
        // digit-led Latin label break the whole-domain bidi rule.
        let c = classify_domain("1p\u{0430}ypal.\u{05D0}.com").unwrap();
        assert!(c.mixed_script);
        assert_eq!(c.unicode, "1p\u{0430}ypal.\u{05D0}.com");
    }

    #[test]
    fn classify_invalid_label_splits_on_ideographic_full_stop() {
        let c = classify_domain("p\u{0430}ypal\u{3002}xn--a.com").unwrap();
        assert!(c.mixed_script);
        assert_eq!(c.unicode, "p\u{0430}ypal.\u{FFFD}.com");
    }

    #[test]
    fn classify_invalid_label_checks_zero_width_joiner_label_scripts() {
        // A zero-width joiner makes the lookalike label itself invalid.
        let c = classify_domain("p\u{0430}y\u{200D}pal.com").unwrap();
        assert!(c.mixed_script);
        assert_eq!(c.ascii, "\u{FFFD}.com");
    }

    #[test]
    fn classify_invalid_label_checks_its_mapped_scripts() {
        // Mathematical bold letters are Common script until UTS 46 maps
        // them to Latin; the zero-width joiner makes the label invalid.
        let c =
            classify_domain("\u{1D429}\u{0430}\u{1D432}\u{1D429}\u{1D41A}\u{1D425}\u{200D}.com")
                .unwrap();
        assert!(c.mixed_script);
        assert_eq!(c.unicode, "\u{FFFD}.com");
    }

    #[test]
    fn classify_invalid_label_checks_undecodable_punycode_label_scripts() {
        let c = classify_domain("xn--p\u{0430}ypal.com").unwrap();
        assert!(c.mixed_script);
        assert_eq!(c.ascii, "\u{FFFD}.com");
    }

    #[test]
    fn classify_invalid_label_keeps_punycode_of_valid_label() {
        let c = classify_domain("xn--mnchen-3ya.de.xn--a").unwrap();
        assert!(c.was_punycode);
        assert!(!c.mixed_script);
        assert_eq!(c.unicode, "m\u{00FC}nchen.de.\u{FFFD}");
    }

    #[test]
    fn classify_invalid_label_single_script_raises_nothing() {
        let c = classify_domain("xn--a.com").unwrap();
        assert!(!c.mixed_script);
        assert!(!c.was_punycode);
    }

    #[test]
    fn skeleton_maps_cyrillic_a_to_latin_a() {
        // Cyrillic 'а' (U+0430) maps to ASCII 'a' (U+0061), so the
        // skeleton of "pаypal.com" matches the skeleton of "paypal.com".
        let lookalike_skel = compute_skeleton("p\u{0430}ypal.com");
        let real_skel = compute_skeleton("paypal.com");
        assert_eq!(lookalike_skel, real_skel);
    }

    #[test]
    fn skeleton_is_deterministic_for_pure_latin() {
        // Pure ASCII Latin still goes through TR39 mapping (e.g. m→rn),
        // but the result is stable across calls.
        let a = compute_skeleton("example.com");
        let b = compute_skeleton("example.com");
        assert_eq!(a, b);
        assert_ne!(a, "");
    }

    /// Pins absolute skeleton outputs so a mutant that replaces
    /// [`compute_skeleton`] with a constant (e.g. `"xyzzy"`) can no
    /// longer survive on equality-of-two-calls assertions alone.
    #[test]
    fn skeleton_maps_known_confusables_to_expected_ascii() {
        // Cyrillic 'а' (U+0430) → Latin 'a' (U+0061); keep the ASCII dot.
        assert_eq!(compute_skeleton("\u{0430}"), "a");
        // Latin 'm' maps to "rn" under TR39 skeleton.
        let m = compute_skeleton("m");
        assert_eq!(m, "rn");
        // TR39 skeleton maps digit '1' to Latin 'l' (both are visually
        // similar lowercase glyphs).
        assert_eq!(compute_skeleton("1"), "l");
        // Different inputs must produce different skeletons (would fail
        // under a constant-return mutant).
        assert_ne!(compute_skeleton("abc"), compute_skeleton("xyz"));
    }

    fn empty_meta() -> ContentMeta {
        ContentMeta::default()
    }

    fn run_audit(
        meta: &ContentMeta,
        body_text: &str,
        anchor_hrefs: &[String],
    ) -> Vec<SecurityWarning> {
        let mut header_domains = Vec::new();
        if let Some(from) = meta.from.as_deref()
            && let Some(domain) = extract_domain_from_address(from)
        {
            header_domains.push((domain, "header:from".to_string()));
        }
        for addr in &meta.to {
            if let Some(domain) = extract_domain_from_address(addr) {
                header_domains.push((domain, "header:to".to_string()));
            }
        }
        for addr in &meta.cc {
            if let Some(domain) = extract_domain_from_address(addr) {
                header_domains.push((domain, "header:cc".to_string()));
            }
        }
        if let Some(reply_to) = meta.reply_to.as_deref()
            && let Some(domain) = extract_domain_from_address(reply_to)
        {
            header_domains.push((domain, "header:reply_to".to_string()));
        }
        audit(&LookalikeInput {
            meta,
            body_text,
            anchor_hrefs,
            header_domains,
        })
    }

    #[test]
    fn audit_flags_mixed_script_header_domain() {
        // Cyrillic 'а' (U+0430) inside a Latin label.
        let mut meta = empty_meta();
        meta.from = Some("Bank Support <support@p\u{0430}ypal.com>".to_string());
        let warnings = run_audit(&meta, "", &[]);
        assert!(
            warnings
                .iter()
                .any(|w| w.code == WarningCode::LookalikeMixedScript),
            "expected LookalikeMixedScript, got {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .all(|w| w.location.as_deref() == Some("header:from")),
            "all emitted warnings should be located on header:from"
        );
    }

    #[test]
    fn audit_flags_mixed_script_reply_to_domain() {
        let mut meta = empty_meta();
        meta.from = Some("legit@example.com".to_string());
        meta.reply_to = Some("support@p\u{0430}ypal.com".to_string());
        let warnings = run_audit(&meta, "", &[]);
        let reply_to_warnings: Vec<_> = warnings
            .iter()
            .filter(|w| {
                w.code == WarningCode::LookalikeMixedScript
                    && w.location.as_deref() == Some("header:reply_to")
            })
            .collect();
        assert_eq!(
            reply_to_warnings.len(),
            1,
            "expected one mixed-script hit on reply_to, \
             got {warnings:?}"
        );
    }

    #[test]
    fn audit_flags_mixed_script_body_url() {
        let body = "Please visit https://p\u{0430}ypal.com/account today.";
        let warnings = run_audit(&empty_meta(), body, &[]);
        let mixed: Vec<_> = warnings
            .iter()
            .filter(|w| w.code == WarningCode::LookalikeMixedScript)
            .collect();
        assert_eq!(
            mixed.len(),
            1,
            "expected one mixed-script hit, got {warnings:?}"
        );
        assert_eq!(mixed[0].location.as_deref(), Some("body:text"));
    }

    #[test]
    fn audit_flags_mixed_script_next_to_invalid_label() {
        let url = "https://p\u{0430}ypal.com.xn--a/a";
        let expected = Some("domain=xn--pypal-4ve.com.\u{FFFD},unicode=p\u{0430}ypal.com.\u{FFFD}");
        let body = format!("Please visit {url} today.");
        let hrefs = vec![url.to_string()];
        for (warnings, location) in [
            (run_audit(&empty_meta(), &body, &[]), "body:text"),
            (run_audit(&empty_meta(), "", &hrefs), "html:anchor_href"),
        ] {
            let mixed: Vec<_> = warnings
                .iter()
                .filter(|w| w.code == WarningCode::LookalikeMixedScript)
                .map(|w| (w.detail.as_deref(), w.location.as_deref()))
                .collect();
            assert_eq!(mixed, vec![(expected, Some(location))], "got {warnings:?}");
        }
    }

    #[test]
    fn audit_informational_for_idn_punycode() {
        let hrefs = vec!["https://xn--mnchen-3ya.de/".to_string()];
        let warnings = run_audit(&empty_meta(), "", &hrefs);
        let punycode: Vec<_> = warnings
            .iter()
            .filter(|w| w.code == WarningCode::LookalikeIdnPunycode)
            .collect();
        assert_eq!(
            punycode.len(),
            1,
            "expected one IDN warning, got {warnings:?}"
        );
        assert_eq!(punycode[0].location.as_deref(), Some("html:anchor_href"));
        assert!(
            !warnings
                .iter()
                .any(|w| w.code == WarningCode::LookalikeMixedScript),
            "münchen.de is single-script Latin, must not flag mixed_script"
        );
    }

    #[test]
    fn audit_pure_ascii_latin_emits_no_warnings() {
        // Regression: TR39 confusables.txt has identity-looking maps
        // (e.g. m→rn) so naive skeleton-difference checks would fire on
        // every Latin domain. Audit must NOT emit anything for clean
        // pure-ASCII inputs.
        let mut meta = empty_meta();
        meta.from = Some("alice@example.com".to_string());
        meta.to = vec!["bob@google.com".to_string()];
        let hrefs = vec![
            "https://paypal.com/login".to_string(),
            "https://www.google.com/search".to_string(),
            "https://example.com/".to_string(),
        ];
        let warnings = run_audit(&meta, "Visit https://example.com/", &hrefs);
        assert!(
            warnings.is_empty(),
            "pure-ASCII inputs must not produce warnings, got {warnings:?}"
        );
    }

    #[test]
    fn audit_clean_multilingual_input_no_warnings() {
        let mut meta = empty_meta();
        meta.from = Some("Alice <alice@example.com>".to_string());
        meta.subject = Some("こんにちは / 你好".to_string());
        let body = "ご挨拶 — 你好世界。Visit https://example.com/ when you can.";
        let hrefs = vec!["https://example.com/".to_string()];
        let warnings = run_audit(&meta, body, &hrefs);
        assert!(
            warnings.is_empty(),
            "clean multilingual input must not flag warnings, got {warnings:?}"
        );
    }

    #[test]
    fn audit_respects_body_scan_cap() {
        // 200 KiB of clean filler followed by a mixed-script URL well
        // past MAX_LINKIFY_SCAN_BYTES. The cap means the URL is never
        // scanned, so no warning fires.
        let filler = "clean text. ".repeat(20_000);
        assert!(filler.len() > MAX_LINKIFY_SCAN_BYTES);
        let body = format!("{filler}https://p\u{0430}ypal.com/account");
        let warnings = run_audit(&empty_meta(), &body, &[]);
        assert!(
            warnings.is_empty(),
            "URL past the scan cap must be ignored, got {warnings:?}"
        );
    }

    #[test]
    fn scan_body_urls_handles_multi_byte_char_at_scan_boundary() {
        // Regression: `scan_body_urls` truncates `body_text` at
        // MAX_LINKIFY_SCAN_BYTES via `unicode::truncate_graphemes`. A
        // body whose only grapheme boundary near the cap straddles the
        // cap byte must not panic when we slice and pass to linkify.
        //
        // Construction: 65535 ASCII bytes + a 2-byte non-ASCII char
        // straddling MAX_LINKIFY_SCAN_BYTES (=65536). `truncate_graphemes`
        // must drop the straddling cluster cleanly.
        let mut body = String::with_capacity(MAX_LINKIFY_SCAN_BYTES + 16);
        body.push_str(&"a".repeat(MAX_LINKIFY_SCAN_BYTES - 1));
        body.push('é');
        body.push_str("trailing");
        let mut warnings: Vec<SecurityWarning> = Vec::new();
        super::scan_body_urls(&body, &mut warnings);
        assert!(
            warnings.is_empty(),
            "no URLs in this body, got {warnings:?}"
        );
    }

    #[test]
    fn audit_scans_url_at_byte_offset_2000() {
        // Kills `* with +` on `MAX_LINKIFY_SCAN_BYTES = 64 * 1024`. The
        // mutant flips the constant to 64 + 1024 = 1088, well below
        // 64 KiB. A mixed-script URL placed at byte offset ~2000
        // round-trips a warning under the original cap and is silently
        // dropped under the mutant.
        let prefix = "x".repeat(2000);
        let body = format!("{prefix}https://p\u{0430}ypal.com/account");
        let warnings = run_audit(&empty_meta(), &body, &[]);
        assert!(
            warnings
                .iter()
                .any(|w| w.code == WarningCode::LookalikeMixedScript),
            "expected a mixed-script warning for URL at byte ~2000, got {warnings:?}",
        );
    }

    #[test]
    fn extract_domain_from_address_strips_angle_brackets_at_position_zero() {
        // Kills `+ with -` on `&trimmed[lt + 1..gt]` in
        // extract_domain_from_address. With `-`, an input whose `<`
        // sits at position 0 (e.g. "<a@b.com>") evaluates `lt - 1`
        // and underflows usize → panics on slicing.
        let result = super::extract_domain_from_address("<a@b.com>");
        assert_eq!(result, Some("b.com".to_string()));
    }

    #[test]
    fn extract_domain_from_address_handles_quoted_brackets() {
        // Kills `< with ==` and `< with >` on the `lt < gt` guard.
        // Original: "Name <a@b.com>" → inner = "a@b.com" → domain "b.com".
        // Mut `==`: 5 == 13 false → inner = trimmed → domain "b.com>".
        // Mut `>`:  5 > 13 false → same as `==`.
        // The original-vs-mutated outputs differ on the trailing `>`.
        let result = super::extract_domain_from_address("Name <a@b.com>");
        assert_eq!(result, Some("b.com".to_string()));
    }

    #[test]
    fn extract_domain_from_url_stops_at_bracket_after_host() {
        assert_eq!(
            extract_domain_from_url("https://p\u{0430}ypal.com[1]/login"),
            Some("p\u{0430}ypal.com".to_string())
        );
    }

    #[test]
    fn extract_domain_from_url_skips_bracket_group_before_host() {
        assert_eq!(
            extract_domain_from_url("https://[::1]p\u{0430}ypal.com/a"),
            Some("p\u{0430}ypal.com".to_string())
        );
        assert_eq!(extract_domain_from_url("http://[2001:db8::1]:8080/x"), None);
    }

    #[test]
    fn extract_domain_from_url_removes_every_bracket_group() {
        assert_eq!(
            extract_domain_from_url("https://[::1][::2]p\u{0430}ypal.com/a"),
            Some("p\u{0430}ypal.com".to_string())
        );
        assert_eq!(
            extract_domain_from_url("https://a[::1]p\u{0430}ypal.com/a"),
            Some("ap\u{0430}ypal.com".to_string())
        );
        assert_eq!(
            extract_domain_from_url("https://www.[::1]p\u{0430}ypal.com[2]:8080/a"),
            Some("p\u{0430}ypal.com".to_string())
        );
    }

    #[test]
    fn extract_domain_from_url_reads_defanged_dot_as_dot() {
        assert_eq!(
            extract_domain_from_url("https://p\u{0430}ypal[.]com/a"),
            Some("p\u{0430}ypal.com".to_string())
        );
    }

    #[test]
    fn strip_bracket_groups_handles_nested_and_unmatched() {
        assert_eq!(super::strip_bracket_groups("[[x]]p.com"), "p.com");
        assert_eq!(super::strip_bracket_groups("a[x[y]z]b.com"), "ab.com");
        assert_eq!(super::strip_bracket_groups("p]a.com"), "pa.com");
        assert_eq!(super::strip_bracket_groups("p.com[1"), "p.com");
        assert_eq!(super::strip_bracket_groups("[::1]"), "");
        assert_eq!(super::strip_bracket_groups("plain.com"), "plain.com");
    }

    #[test]
    fn audit_body_url_with_stacked_or_interior_brackets_flagged() {
        for (url, ascii, unicode) in [
            (
                "https://[::1][::2]p\u{0430}ypal.com/a",
                "xn--pypal-4ve.com",
                "p\u{0430}ypal.com",
            ),
            (
                "https://a[::1]p\u{0430}ypal.com/a",
                "xn--apypal-4nf.com",
                "ap\u{0430}ypal.com",
            ),
        ] {
            let body = format!("see {url} now");
            let warnings = run_audit(&empty_meta(), &body, &[]);
            let mixed: Vec<_> = warnings
                .iter()
                .filter(|w| w.code == WarningCode::LookalikeMixedScript)
                .map(|w| (w.detail.clone(), w.location.as_deref()))
                .collect();
            assert_eq!(
                mixed,
                vec![(
                    Some(format!("domain={ascii},unicode={unicode}")),
                    Some("body:text")
                )],
                "{url}: got {warnings:?}"
            );
        }
    }

    #[test]
    fn audit_body_url_after_bracketed_ipv6_url_still_flagged() {
        let body = "see http://[2001:db8::1]/x then https://p\u{0430}ypal.com/a";
        let warnings = run_audit(&empty_meta(), body, &[]);
        let mixed: Vec<_> = warnings
            .iter()
            .filter(|w| w.code == WarningCode::LookalikeMixedScript)
            .map(|w| (w.detail.as_deref(), w.location.as_deref()))
            .collect();
        assert_eq!(
            mixed,
            vec![(
                Some("domain=xn--pypal-4ve.com,unicode=p\u{0430}ypal.com"),
                Some("body:text")
            )],
            "got {warnings:?}"
        );
    }
}
