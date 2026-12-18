//! `rimap_imap::ImapError` and conversion into `rimap_core::RimapError`.

use rimap_core::{ErrorCode, RimapError, TlsFingerprint};
use thiserror::Error;

/// Errors produced by `rimap-imap`. Each variant maps to a stable
/// `ErrorCode` via `From<ImapError> for RimapError`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ImapError {
    /// TLS leaf-cert fingerprint did not match the configured pin.
    #[error("fingerprint mismatch (observed={observed}, expected={expected})")]
    Tls {
        /// The fingerprint the server presented.
        observed: TlsFingerprint,
        /// The fingerprint configured in `imap.tls_fingerprint_sha256`.
        expected: TlsFingerprint,
    },
    /// TLS handshake failed for a reason other than fingerprint mismatch
    /// (signature algorithm, protocol version, webpki path error in unpinned mode).
    #[error("handshake failed")]
    TlsHandshake(#[source] rustls::Error),
    /// STARTTLS negotiation failed before TLS could be established.
    #[error("STARTTLS failed: {reason}")]
    Starttls {
        /// Specific failure mode.
        reason: StarttlsFailure,
    },
    /// TCP connect failed.
    #[error("connect failed")]
    Connect(#[source] std::io::Error),
    /// `tokio::time::timeout` fired around an IMAP command.
    #[error("{op} exceeded deadline")]
    Timeout {
        /// Short tag identifying the operation that timed out.
        op: &'static str,
    },
    /// Authentication-layer failure (LOGIN rejected, LOGIN disabled, BYE greeting).
    #[error("auth failed: {reason}")]
    Auth {
        /// Specific failure mode.
        reason: AuthFailure,
    },
    /// Body fetch exceeded the configured size cap; connection was dropped.
    #[error("body size exceeded limit of {limit} bytes")]
    SizeLimit {
        /// The configured `max_fetch_body_bytes`.
        limit: u64,
    },
    /// Underlying `async-imap` protocol error.
    #[error("IMAP protocol error: {0}")]
    Protocol(#[source] async_imap::error::Error),
    /// A panic raised while parsing server bytes was contained (#951, #986).
    ///
    /// Distinct from [`Self::Protocol`] so a contained panic is never mistaken
    /// for a genuine server `BAD`. The text is fixed apart from the static
    /// `op` tag: it carries no panic payload and no server bytes.
    #[error("IMAP response parser panicked during {op}{}", outcome_note(*.outcome_unknown))]
    ParserPanic {
        /// Short tag identifying the operation, connect, or probe that panicked.
        op: &'static str,
        /// True when the op mutates server state, so the server may already
        /// have applied it before the reply that panicked the parser. An upper
        /// bound: a multi-step op that panics on a reply before its mutating
        /// command was sent still reports true.
        outcome_unknown: bool,
    },
    /// The post-login `CAPABILITY` probe returned nothing this client can read
    /// as an advertisement, so the server's MOVE (RFC 6851) and UIDPLUS
    /// (RFC 4315) support is *unknown* — not known-absent.
    ///
    /// Returned by the operations whose fallback path can issue a folder-wide
    /// RFC 3501 `EXPUNGE`, which removes every `\Deleted` message in the
    /// mailbox rather than the requested UIDs. Guessing "absent" selects that
    /// path, so those operations refuse instead (#649). See
    /// [`crate::connection::ServerCapabilities`].
    ///
    /// Recoverable: the advertisement is re-read on the next login, so
    /// reconnecting (any transport failure, or
    /// [`crate::Connection::poison`]) and retrying can resolve it.
    #[error(
        "server capabilities unknown: the post-login CAPABILITY probe returned \
         no usable advertisement, so {op} is refused rather than fall back to a \
         folder-wide EXPUNGE that would remove every \\Deleted message in the \
         mailbox"
    )]
    CapabilitiesUnknown {
        /// Short tag identifying the operation that was refused.
        op: &'static str,
    },
    /// A `SELECT` / `EXAMINE` was answered with a tagged `NO` because the
    /// mailbox does not exist or cannot be accessed (RFC 3501 §6.3.1 /
    /// §6.3.2). Distinct from [`Self::Protocol`]: this is a client / input
    /// error (wrong folder name), not a malformed-server fault, so it maps
    /// to the `NotFound` family (`ERR_NOT_FOUND`) — the same code as the
    /// sibling "no such UID" case — giving the agent an actionable
    /// "check the folder name" affordance rather than "protocol error".
    #[error("mailbox does not exist: {name}")]
    FolderNotFound {
        /// The mailbox name the caller tried to `SELECT` / `EXAMINE`.
        name: String,
    },
    /// TCP half-open: detected dead connection during a command.
    #[error("connection torn down mid-command")]
    ConnectionLost,
    /// Caller supplied invalid input (e.g. control bytes in a search string).
    #[error("invalid input: {field}: {reason}")]
    InvalidInput {
        /// Short name identifying the field or parameter that is invalid.
        field: &'static str,
        /// Human-readable explanation of the validation failure.
        reason: &'static str,
    },
    /// Caller passed more UIDs than the per-command batch limit.
    #[error("batch too large: {count} UIDs exceeds limit of {limit}")]
    BatchTooLarge {
        /// Number of UIDs the caller provided.
        count: usize,
        /// Maximum UIDs allowed per command.
        limit: usize,
    },
    /// UIDVALIDITY observed by the server differs from the value the
    /// caller expected (recorded at its prior SELECT). The target UID may
    /// now refer to a different message than the caller intended.
    #[error("UIDVALIDITY changed for `{folder}`: expected {expected}, server reports {actual}")]
    UidValidityChanged {
        /// The folder that was selected.
        folder: String,
        /// The UIDVALIDITY value the caller expected.
        expected: u32,
        /// The UIDVALIDITY value the server reported.
        actual: u32,
    },
    /// A guarded fetch required UIDVALIDITY but the server omitted it.
    /// Distinct from `UidValidityChanged` (which carries a concrete
    /// mismatch); here the guard simply could not be verified.
    #[error("server omitted UIDVALIDITY for folder {folder} on a guarded fetch")]
    UidValidityUnavailable {
        /// The folder that was selected.
        folder: String,
    },
    /// Audit-subsystem failure during a tool call. The IMAP transport may
    /// be healthy; this variant exists so audit-write failures stay
    /// distinguishable from network failures in metrics and observability.
    #[error("audit failure: {message}")]
    Audit {
        /// Short identifier of the audit operation that failed
        /// (e.g. `"emit_auth"`).
        op: &'static str,
        /// Human-readable failure summary captured at construction.
        message: String,
        /// Underlying error from the audit subsystem.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
}

/// The suffix `ImapError::ParserPanic` appends when the outcome is unknown.
fn outcome_note(outcome_unknown: bool) -> &'static str {
    if outcome_unknown {
        "; the outcome is unknown: the server may have applied this change, so check its \
         state before retrying"
    } else {
        ""
    }
}

/// Specific authentication failure mode for `ImapError::Auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthFailure {
    /// LOGIN command rejected by the server.
    LoginRejected,
    /// Server advertised `LOGINDISABLED` in CAPABILITY.
    CapabilityMissing {
        /// The capability that was required but missing.
        needed: &'static str,
    },
    /// Server sent `BYE` as its greeting.
    ServerRejected,
    /// The credential store had no entry for this `<user>@<host>` and the
    /// `RUSTY_IMAP_MCP_PASSWORD` env var fallback was empty or absent.
    /// The inner string is the operator-actionable reason from
    /// the injected [`rimap_core::CredentialResolver`] (production
    /// implementation: `rimap_config::credential::KeyringCredentialResolver`).
    CredentialUnavailable(String),
}

/// Server-side STARTTLS refusal status. Tagged IMAP response classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StarttlsRefusal {
    /// Server tagged NO response.
    No,
    /// Server tagged BAD response.
    Bad,
}

impl std::fmt::Display for StarttlsRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::No => f.write_str("NO"),
            Self::Bad => f.write_str("BAD"),
        }
    }
}

/// Specific STARTTLS negotiation failure mode for `ImapError::Starttls`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StarttlsFailure {
    /// Server's CAPABILITY response did not advertise STARTTLS.
    CapabilityMissing,
    /// Server returned a tagged NO or BAD in response to STARTTLS.
    ServerRefused {
        /// The tagged response status.
        tagged_status: StarttlsRefusal,
    },
    /// Server greeted with BYE instead of OK.
    UnexpectedBye,
    /// Server greeted with PREAUTH. RFC 3501 §6.2.1 requires STARTTLS
    /// before authentication; a PREAUTH greeting means the server
    /// considers us authenticated already, which is incompatible with
    /// our STARTTLS-then-LOGIN flow.
    UnexpectedPreauth,
}

impl std::fmt::Display for StarttlsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CapabilityMissing => f.write_str("server did not advertise STARTTLS capability"),
            Self::ServerRefused { tagged_status } => {
                write!(f, "server refused STARTTLS with tagged {tagged_status}")
            }
            Self::UnexpectedBye => f.write_str("server sent BYE greeting"),
            Self::UnexpectedPreauth => {
                f.write_str("server sent PREAUTH greeting; STARTTLS requires pre-auth state")
            }
        }
    }
}

impl std::fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoginRejected => f.write_str("LOGIN rejected"),
            Self::CapabilityMissing { needed } => write!(f, "missing capability `{needed}`"),
            Self::ServerRejected => f.write_str("server BYE greeting"),
            Self::CredentialUnavailable(reason) => write!(f, "credential unavailable: {reason}"),
        }
    }
}

impl ImapError {
    /// Map this error to the canonical [`ErrorCode`] used in audit
    /// records and the top-level [`RimapError`] envelope. Audit code
    /// strings flow through [`ErrorCode::as_str`] so they match the
    /// taxonomy instead of drifting as ad-hoc literals.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Tls { .. } | Self::TlsHandshake(_) | Self::Starttls { .. } => ErrorCode::Tls,
            Self::Connect(_) | Self::ConnectionLost => ErrorCode::ConnectionLost,
            Self::Timeout { .. } => ErrorCode::Timeout,
            Self::Auth { .. } => ErrorCode::Auth,
            Self::SizeLimit { .. } => ErrorCode::AttachmentTooLarge,
            // The server answered CAPABILITY with something that is not a
            // capability listing, which is a server-side protocol fault even
            // though the refusal is ours.
            // A contained parser panic keeps the protocol code: no existing
            // code means "outcome unknown", so the message carries that (#986).
            Self::Protocol(_) | Self::CapabilitiesUnknown { .. } | Self::ParserPanic { .. } => {
                ErrorCode::ImapProtocol
            }
            Self::FolderNotFound { .. } => ErrorCode::NotFound,
            Self::InvalidInput { .. } | Self::BatchTooLarge { .. } => ErrorCode::InvalidInput,
            Self::UidValidityChanged { .. } | Self::UidValidityUnavailable { .. } => {
                ErrorCode::UidValidityChanged
            }
            Self::Audit { .. } => ErrorCode::Internal,
        }
    }
}

impl From<ImapError> for RimapError {
    fn from(err: ImapError) -> Self {
        // UIDVALIDITY-change errors get a dedicated RimapError variant
        // so MCP clients receive the typed `folder`/`expected`/`actual`
        // fields via structured `data`. SizeLimit likewise gets the dedicated
        // AttachmentTooLarge variant so its typed `limit` reaches structured
        // `data` (#303). Every other ImapError flattens through the generic
        // `Imap` arm, which preserves the original `ImapError` as a `#[source]`
        // so reporters that walk `error.source().chain()` see consistent depth.
        // SizeLimit is the documented exception: it is a leaf whose payload is
        // now the typed `limit`, so it keeps no source.
        // UidValidityUnavailable has no concrete mismatch to surface, so it
        // intentionally flows through the generic Imap arm below — same
        // client-visible code() (UidValidityChanged) but no structured
        // expected/actual fields.
        if let ImapError::UidValidityChanged {
            folder,
            expected,
            actual,
        } = &err
        {
            RimapError::UidValidityChanged {
                folder: folder.clone(),
                expected: *expected,
                actual: *actual,
                source: Box::new(err),
            }
        } else if let ImapError::SizeLimit { limit } = &err {
            // SizeLimit routes to the dedicated AttachmentTooLarge variant so
            // its typed `limit` reaches structured MCP `data` (#303). It is a
            // leaf, so no source is kept — the documented exception on
            // RimapError::AttachmentTooLarge.
            RimapError::AttachmentTooLarge {
                kind: "fetch_body_bytes".to_string(),
                limit: *limit,
            }
        } else {
            let code = err.code();
            let message = err.to_string();
            RimapError::Imap {
                code,
                message,
                source: Some(Box::new(err)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ImapError;
    use super::{StarttlsFailure, StarttlsRefusal};

    #[test]
    fn uid_validity_changed_display_includes_numbers_and_folder() {
        let err = ImapError::UidValidityChanged {
            folder: "INBOX".to_string(),
            expected: 100,
            actual: 101,
        };
        let display = format!("{err}");
        assert!(display.contains("INBOX"));
        assert!(display.contains("100"));
        assert!(display.contains("101"));
    }

    #[test]
    fn starttls_capability_missing_display_mentions_starttls() {
        let err = ImapError::Starttls {
            reason: StarttlsFailure::CapabilityMissing,
        };
        let s = format!("{err}");
        assert!(s.contains("STARTTLS"));
        assert!(s.to_lowercase().contains("capability"));
    }

    #[test]
    fn starttls_server_refused_display_includes_status() {
        let err = ImapError::Starttls {
            reason: StarttlsFailure::ServerRefused {
                tagged_status: StarttlsRefusal::No,
            },
        };
        let s = format!("{err}");
        assert!(s.contains("NO"));
    }

    #[test]
    fn starttls_unexpected_bye_display() {
        let err = ImapError::Starttls {
            reason: StarttlsFailure::UnexpectedBye,
        };
        let s = format!("{err}");
        assert!(s.to_lowercase().contains("bye"));
    }

    #[test]
    fn starttls_unexpected_preauth_display() {
        let err = ImapError::Starttls {
            reason: StarttlsFailure::UnexpectedPreauth,
        };
        let s = format!("{err}");
        assert!(s.to_uppercase().contains("PREAUTH"));
    }

    #[test]
    fn starttls_maps_to_tls_error_code() {
        use rimap_core::ErrorCode;
        let err = ImapError::Starttls {
            reason: StarttlsFailure::CapabilityMissing,
        };
        assert_eq!(err.code(), ErrorCode::Tls);
    }

    #[test]
    fn uid_validity_changed_routes_to_dedicated_rimap_variant() {
        use rimap_core::RimapError;

        let imap_err = ImapError::UidValidityChanged {
            folder: "INBOX".to_string(),
            expected: 100,
            actual: 101,
        };
        let rimap_err: RimapError = imap_err.into();
        match rimap_err {
            RimapError::UidValidityChanged {
                folder,
                expected,
                actual,
                source,
            } => {
                assert_eq!(folder, "INBOX");
                assert_eq!(expected, 100);
                assert_eq!(actual, 101);
                assert!(
                    source
                        .downcast_ref::<ImapError>()
                        .is_some_and(|ie| { matches!(ie, ImapError::UidValidityChanged { .. }) }),
                    "source must wrap the original ImapError::UidValidityChanged",
                );
            }
            #[expect(clippy::panic, reason = "intentional test assertion failure path")]
            other => panic!("expected RimapError::UidValidityChanged, got {other:?}"),
        }
    }

    #[test]
    fn folder_not_found_maps_to_not_found_code() {
        use rimap_core::ErrorCode;
        let err = ImapError::FolderNotFound {
            name: "Missing".to_string(),
        };
        assert_eq!(err.code(), ErrorCode::NotFound);
    }

    #[test]
    fn folder_not_found_routes_through_generic_imap_arm_as_not_found() {
        use rimap_core::{ErrorCode, RimapError};

        let imap_err = ImapError::FolderNotFound {
            name: "Missing".to_string(),
        };
        let rimap_err: RimapError = imap_err.into();
        // FolderNotFound has no typed recovery payload, so it flows through
        // the generic `Imap` arm — same client-visible NotFound code, no
        // dedicated variant.
        match rimap_err {
            RimapError::Imap { code, .. } => assert_eq!(code, ErrorCode::NotFound),
            #[expect(clippy::panic, reason = "intentional test assertion failure path")]
            other => panic!("expected RimapError::Imap {{ code: NotFound }}, got {other:?}"),
        }
    }

    #[test]
    fn folder_not_found_display_includes_name() {
        let err = ImapError::FolderNotFound {
            name: "[Gmail]/Nope".to_string(),
        };
        assert!(format!("{err}").contains("[Gmail]/Nope"));
    }

    #[test]
    fn capabilities_unknown_names_the_op_and_the_branch_it_refused() {
        // The message is what an operator or agent sees on the wire, so it has
        // to say which operation stopped and why stopping was the safe answer
        // — otherwise "capabilities unknown" reads as a transient blip and the
        // caller retries into the same refusal without learning anything.
        let err = ImapError::CapabilitiesUnknown { op: "move" };
        let display = format!("{err}");
        assert!(display.contains("move"), "{display}");
        assert!(display.contains("CAPABILITY"), "{display}");
        assert!(display.to_uppercase().contains("EXPUNGE"), "{display}");
    }

    #[test]
    fn capabilities_unknown_maps_to_imap_protocol_code() {
        use rimap_core::ErrorCode;
        // A CAPABILITY reply that is not a capability listing is a server
        // fault, not a client-input error and not an auth failure.
        assert_eq!(
            ImapError::CapabilitiesUnknown {
                op: "delete_message"
            }
            .code(),
            ErrorCode::ImapProtocol,
        );
    }

    #[test]
    fn parser_panic_maps_to_imap_protocol_code() {
        use rimap_core::ErrorCode;
        for outcome_unknown in [false, true] {
            let err = ImapError::ParserPanic {
                op: "append",
                outcome_unknown,
            };
            assert_eq!(err.code(), ErrorCode::ImapProtocol);
        }
    }

    #[test]
    fn parser_panic_read_only_display_is_plain() {
        let err = ImapError::ParserPanic {
            op: "list",
            outcome_unknown: false,
        };
        assert_eq!(err.to_string(), "IMAP response parser panicked during list");
    }

    #[test]
    fn parser_panic_mutating_display_says_outcome_unknown() {
        let err = ImapError::ParserPanic {
            op: "append",
            outcome_unknown: true,
        };
        assert_eq!(
            err.to_string(),
            "IMAP response parser panicked during append; the outcome is unknown: the server \
             may have applied this change, so check its state before retrying"
        );
    }

    #[test]
    fn size_limit_routes_to_attachment_too_large() {
        use rimap_core::RimapError;
        let imap_err = ImapError::SizeLimit { limit: 26_214_400 };
        let mapped: RimapError = imap_err.into();
        match mapped {
            RimapError::AttachmentTooLarge { kind, limit } => {
                assert_eq!(kind, "fetch_body_bytes");
                assert_eq!(limit, 26_214_400);
            }
            #[expect(clippy::panic, reason = "intentional test assertion failure path")]
            other => panic!("expected RimapError::AttachmentTooLarge, got {other:?}"),
        }
    }
}
