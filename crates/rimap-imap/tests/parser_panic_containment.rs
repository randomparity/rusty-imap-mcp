//! A panic inside the IMAP response parser is contained by the connection's
//! dispatch and surfaces as `ImapError::ParserPanic` (issues #951, #986). A
//! mutating op reports its outcome as unknown, since the server may already
//! have applied it.
//!
//! `imap-proto` 0.17 can panic on server bytes: `Outcome::parse` slices off
//! the first byte of the text after a response code (`&s[1..]`), which is not
//! a char boundary when that text starts with a multi-byte character,
//! `rfc5464::slice_to_str` unwraps `from_utf8` on a METADATA mailbox, and
//! `msg_att_internal_date` unwraps an `INTERNALDATE NIL` (issue #975). Without
//! containment the panic unwinds the caller's task, so an MCP request never
//! gets a response. Each scenario asserts the returned error inside a timeout,
//! and covers both call paths: the connect (greeting, LOGIN reply) and a
//! command body, read-only (LIST, FETCH) and mutating (CREATE).
//!
//! The `--dry-run` preflight probe gets the same containment (issue #985):
//! its greeting and pre-auth `CAPABILITY` reads, over implicit TLS and over
//! the plaintext STARTTLS exchange.
//!
//! Fake, no container runtime — runs on every PR.
#![expect(clippy::expect_used, clippy::panic, reason = "tests")]

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rimap_core::account::AccountId;
use rimap_core::auth_event::{AuthEvent, AuthResult};
use rimap_core::auth_sink::{AuthEventSink, AuthSinkError};
use rimap_core::{ErrorCode, TlsFingerprint};
use rimap_fake_imap::fake_imap::{FakeImapServer, StaticResolver, Step, login_preamble};
use rimap_imap::error::ImapError;
use rimap_imap::preflight::probe_preflight;
use rimap_imap::types::{FetchSpec, Uid};
use rimap_imap::{ConnectionConfig, ImapEncryption};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

/// Upper bound on each call: a contained panic returns immediately.
const DEADLINE: Duration = Duration::from_secs(5);

/// Run `list_folders` against `steps` and return its error. A panic that
/// escapes the dispatch fails the spawned task, and so this test.
async fn list_error(steps: Vec<Step>) -> (ImapError, FakeImapServer) {
    let server = FakeImapServer::start(steps).await;
    let conn = server.connection("user@example.com");
    let call = tokio::spawn(async move { conn.list_folders("*").await });
    let joined = tokio::time::timeout(DEADLINE, call)
        .await
        .expect("list_folders must return within the deadline");
    let result = joined.expect("a parser panic must not escape list_folders");
    match result {
        Err(err) => (err, server),
        Ok(folders) => panic!("expected a protocol error, got {folders:?}"),
    }
}

/// The error is the dedicated variant with fixed text: no panic payload, no
/// server bytes. A mutating op says its outcome is unknown; any other op's
/// message is exactly the plain text.
fn assert_contained(err: &ImapError, expected_op: &str, expected_unknown: bool) {
    match err {
        ImapError::ParserPanic {
            op,
            outcome_unknown,
        } => {
            assert_eq!(*op, expected_op);
            assert_eq!(*outcome_unknown, expected_unknown);
        }
        other => panic!("expected ImapError::ParserPanic, got {other:?}"),
    }
    let text = err.to_string();
    let plain = format!("IMAP response parser panicked during {expected_op}");
    if expected_unknown {
        assert!(
            text.starts_with(&plain) && text.contains("outcome is unknown"),
            "{text}"
        );
    } else {
        assert_eq!(text, plain);
    }
}

/// Records every auth event so a test can read the connect's verdict.
#[derive(Debug, Default)]
struct RecordingSink {
    events: Mutex<Vec<AuthEvent>>,
}

impl AuthEventSink for RecordingSink {
    fn emit_auth(&self, event: AuthEvent) -> Result<(), AuthSinkError> {
        match self.events.lock() {
            Ok(mut events) => {
                events.push(event);
                Ok(())
            }
            Err(poisoned) => Err(AuthSinkError::new(
                ErrorCode::Internal,
                "recording sink lock poisoned",
                Box::new(std::io::Error::other(poisoned.to_string())),
            )),
        }
    }
}

fn login_count(server: &FakeImapServer) -> usize {
    server
        .recorded()
        .iter()
        .filter(|line| line.contains(" LOGIN "))
        .count()
}

/// Connect path: the greeting itself panics the parser.
#[tokio::test]
async fn greeting_alert_with_non_ascii_text_is_contained() {
    let (err, server) = list_error(vec![Step::Send(b"* OK [ALERT]\xc3\xa9\r\n".to_vec())]).await;
    assert_contained(&err, "connect", false);
    assert_eq!(login_count(&server), 0, "no LOGIN after a failed greeting");
}

/// Connect path after the credential is sent: the tagged LOGIN reply panics
/// the parser. The auth record names the real outcome, `ERR_IMAP_PROTOCOL`,
/// not the `ERR_CANCELLED` a cut connect would write.
#[tokio::test]
async fn login_reply_panic_is_contained_and_audited_as_protocol() {
    let server = FakeImapServer::start(vec![
        Step::Send(b"* OK fake ready\r\n".to_vec()),
        Step::Expect { verb: "CAPABILITY" },
        Step::Send(b"* CAPABILITY IMAP4rev1 UIDPLUS\r\n".to_vec()),
        Step::Reply {
            text: "OK CAPABILITY completed",
        },
        Step::Expect { verb: "LOGIN" },
        Step::Send(b"A0002 OK [ALERT]\xc3\xa9\r\n".to_vec()),
    ])
    .await;
    let sink = Arc::new(RecordingSink::default());
    let conn = server.connection_with(
        "user@example.com",
        Arc::new(StaticResolver),
        sink.clone(),
        Duration::from_secs(1),
    );
    let call = tokio::spawn(async move { conn.list_folders("*").await });
    let joined = tokio::time::timeout(DEADLINE, call)
        .await
        .expect("list_folders must return within the deadline");
    let err = joined
        .expect("a parser panic must not escape list_folders")
        .expect_err("a panicking LOGIN reply fails the connect");
    assert_contained(&err, "connect", false);

    let events = sink.events.lock().expect("recording sink mutex").clone();
    assert_eq!(events.len(), 1, "one auth record per connect: {events:?}");
    assert_eq!(events[0].result, AuthResult::Failure);
    assert_eq!(events[0].error_code, Some(ErrorCode::ImapProtocol));
}

/// Command path: the tagged completion of LIST panics the parser. The fake
/// tags commands `A0001`.. in order, so LIST after the login preamble's three
/// commands is `A0004`.
#[tokio::test]
async fn tagged_read_write_with_invalid_byte_is_contained() {
    let mut steps = login_preamble("IMAP4rev1 UIDPLUS");
    steps.extend([
        Step::Expect { verb: "LIST" },
        Step::Send(b"A0004 OK [READ-WRITE]\xff\r\n".to_vec()),
    ]);
    let (err, server) = list_error(steps).await;
    assert_contained(&err, "list", false);
    assert_eq!(login_count(&server), 1);
}

/// Command path: an unsolicited METADATA line with a non-UTF-8 mailbox.
#[tokio::test]
async fn unsolicited_metadata_with_invalid_mailbox_is_contained() {
    let mut steps = login_preamble("IMAP4rev1 UIDPLUS");
    steps.extend([
        Step::Expect { verb: "LIST" },
        Step::Send(b"* METADATA \"\xff\" (/shared/comment \"x\")\r\n".to_vec()),
        Step::Reply {
            text: "OK LIST completed",
        },
    ]);
    let (err, _server) = list_error(steps).await;
    assert_contained(&err, "list", false);
}

/// Command path: a FETCH item with `INTERNALDATE NIL` (issue #975). The
/// grammar allows only a quoted date-time there, but `imap-proto` parses it as
/// an nstring and unwraps the result, so NIL panics the parser whatever items
/// were requested. FETCH is read-only: the outcome is known.
#[tokio::test]
async fn fetch_internaldate_nil_is_contained() {
    let mut steps = login_preamble("IMAP4rev1 UIDPLUS");
    steps.extend([
        Step::Expect { verb: "EXAMINE" },
        Step::Send(b"* 1 EXISTS\r\n* OK [UIDVALIDITY 1] .\r\n".to_vec()),
        Step::Reply {
            text: "OK [READ-ONLY] EXAMINE completed",
        },
        Step::Expect { verb: "UID FETCH" },
        Step::Send(b"* 1 FETCH (UID 5 INTERNALDATE NIL)\r\n".to_vec()),
        Step::Reply {
            text: "OK FETCH completed",
        },
    ]);
    let server = FakeImapServer::start(steps).await;
    let conn = server.connection("user@example.com");
    let mut spec = FetchSpec::default();
    spec.uid = true;
    let uid = Uid::from(NonZeroU32::new(5).expect("nonzero"));
    let call = tokio::spawn(async move { conn.fetch("INBOX", &[uid], spec, None).await });
    let joined = tokio::time::timeout(DEADLINE, call)
        .await
        .expect("fetch must return within the deadline");
    let err = joined
        .expect("a parser panic must not escape fetch")
        .expect_err("a panicking FETCH item fails the call");
    assert_contained(&err, "fetch", false);
    assert_eq!(err.code(), ErrorCode::ImapProtocol);
}

/// Mutating command path: the tagged completion of CREATE panics the parser.
/// The server may already have created the folder, so the error must say the
/// outcome is unknown rather than read as a plain failure, and the op must not
/// be re-sent: exactly one CREATE reaches the server.
#[tokio::test]
async fn create_folder_tagged_reply_panic_reports_outcome_unknown() {
    let mut steps = login_preamble("IMAP4rev1 UIDPLUS");
    steps.extend([
        Step::Expect { verb: "CREATE" },
        Step::Send(b"A0004 OK [ALERT]\xc3\xa9\r\n".to_vec()),
    ]);
    let server = FakeImapServer::start(steps).await;
    let conn = server.connection("user@example.com");
    let call = tokio::spawn(async move { conn.create_folder("Archive").await });
    let joined = tokio::time::timeout(DEADLINE, call)
        .await
        .expect("create_folder must return within the deadline");
    let err = joined
        .expect("a parser panic must not escape create_folder")
        .expect_err("a panicking CREATE reply fails the call");
    assert_contained(&err, "create_folder", true);
    let creates = server
        .recorded()
        .iter()
        .filter(|line| line.contains(" CREATE "))
        .count();
    assert_eq!(creates, 1, "a mutating op is never retried");
}

/// After a contained panic in a command body the session is poisoned, so the
/// next call reconnects (a second LOGIN) instead of reusing the old session.
///
/// A reused session fails differently: it sends LIST into the first
/// connection, which stalls for 1.5s after the panicking line (longer than the
/// fake's 1s command timeout), and never logs in a second time. The fake
/// accepts connections one at a time, so the reconnect itself waits out that
/// stall: about 1.5s of the second call's 5s connect timeout and deadline.
#[tokio::test]
async fn contained_panic_poisons_the_session() {
    let mut steps = login_preamble("IMAP4rev1 UIDPLUS");
    steps.extend([
        Step::Expect { verb: "LIST" },
        Step::Send(b"A0004 OK [READ-WRITE]\xff\r\n".to_vec()),
        Step::Stall(Duration::from_millis(1500)),
    ]);
    let server = FakeImapServer::start(steps).await;
    let conn = server.connection("user@example.com");

    let first = tokio::time::timeout(DEADLINE, conn.list_folders("*"))
        .await
        .expect("first call returns");
    assert_contained(&first.expect_err("first call fails"), "list", false);

    let second = tokio::time::timeout(DEADLINE, conn.list_folders("*"))
        .await
        .expect("second call returns");
    assert_contained(&second.expect_err("second call fails"), "list", false);
    assert_eq!(
        login_count(&server),
        2,
        "the poisoned session must be replaced by a fresh login"
    );
}

/// A `--dry-run` probe config for `port`: implicit TLS pinned to `pin`, or
/// STARTTLS with no pin (the capture-only verifier).
fn probe_config(
    port: u16,
    encryption: ImapEncryption,
    pin: Option<TlsFingerprint>,
) -> ConnectionConfig {
    let mut config = ConnectionConfig::new(
        AccountId::default_account(),
        "127.0.0.1".to_string(),
        port,
        encryption,
        "user@example.com".to_string(),
        DEADLINE,
        Duration::from_secs(1),
        1024 * 1024,
        1024 * 1024,
    );
    config.pinned_fingerprint = pin;
    config
}

/// Run `probe_preflight` against `config` and return its error. A panic that
/// escapes the probe fails the spawned task, and so this test.
async fn probe_error(config: ConnectionConfig) -> ImapError {
    let call = tokio::spawn(async move { probe_preflight(&config).await });
    let joined = tokio::time::timeout(DEADLINE, call)
        .await
        .expect("probe_preflight must return within the deadline");
    match joined.expect("a parser panic must not escape probe_preflight") {
        Err(err) => err,
        Ok(info) => panic!("expected a protocol error, got {info:?}"),
    }
}

/// Preflight (#985): the implicit-TLS greeting panics the parser.
#[tokio::test]
async fn preflight_greeting_panic_is_contained() {
    let server =
        FakeImapServer::start(vec![Step::Send(b"* OK [ALERT]\xc3\xa9\r\n".to_vec())]).await;
    let config = probe_config(server.port(), ImapEncryption::Tls, Some(server.pin()));
    assert_contained(&probe_error(config).await, "preflight", false);
}

/// Preflight (#985): the tagged completion of the pre-auth `CAPABILITY`
/// panics the parser. It is the probe's first command, so its tag is `A0001`.
#[tokio::test]
async fn preflight_capability_reply_panic_is_contained() {
    let server = FakeImapServer::start(vec![
        Step::Send(b"* OK fake ready\r\n".to_vec()),
        Step::Expect { verb: "CAPABILITY" },
        Step::Send(b"* CAPABILITY IMAP4rev1\r\n".to_vec()),
        Step::Send(b"A0001 OK [ALERT]\xc3\xa9\r\n".to_vec()),
    ])
    .await;
    let config = probe_config(server.port(), ImapEncryption::Tls, Some(server.pin()));
    assert_contained(&probe_error(config).await, "preflight", false);
}

/// Preflight (#985): over STARTTLS the greeting is read in plaintext, before
/// any TLS, so a plain listener can send the panicking bytes.
#[tokio::test]
async fn preflight_starttls_plaintext_greeting_panic_is_contained() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept the probe");
        stream
            .write_all(b"* OK [ALERT]\xc3\xa9\r\n")
            .await
            .expect("write the greeting");
        // Hold the socket open until the client hangs up.
        let mut sink = [0u8; 64];
        while stream.read(&mut sink).await.is_ok_and(|n| n > 0) {}
    });
    let config = probe_config(port, ImapEncryption::Starttls, None);
    assert_contained(&probe_error(config).await, "preflight", false);
    server.abort();
}
