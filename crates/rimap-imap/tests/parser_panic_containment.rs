//! A panic inside the IMAP response parser is contained by the connection's
//! dispatch and surfaces as `ImapError::Protocol` (issue #951).
//!
//! `imap-proto` 0.17 can panic on server bytes: `Outcome::parse` slices off
//! the first byte of the text after a response code (`&s[1..]`), which is not
//! a char boundary when that text starts with a multi-byte character, and
//! `rfc5464::slice_to_str` unwraps `from_utf8` on a METADATA mailbox. Without
//! containment the panic unwinds the caller's task, so an MCP request never
//! gets a response. Each scenario asserts the returned error inside a timeout,
//! and covers both call paths: the connect (greeting, LOGIN reply) and a
//! command body.
//!
//! Fake, no container runtime — runs on every PR.
#![expect(clippy::expect_used, clippy::panic, reason = "tests")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rimap_core::ErrorCode;
use rimap_core::auth_event::{AuthEvent, AuthResult};
use rimap_core::auth_sink::{AuthEventSink, AuthSinkError};
use rimap_fake_imap::fake_imap::{FakeImapServer, StaticResolver, Step, login_preamble};
use rimap_imap::error::ImapError;

/// Upper bound on each call: a contained panic returns immediately.
const DEADLINE: Duration = Duration::from_secs(5);

/// The message a contained parser panic carries. Fixed text: no server bytes.
const PANIC_TEXT: &str = "IMAP response parser panicked";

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

/// The error is exactly the fixed text: no panic payload, no server bytes.
fn assert_contained(err: &ImapError) {
    match err {
        ImapError::Protocol(async_imap::error::Error::Bad(text)) => assert_eq!(text, PANIC_TEXT),
        other => panic!("expected ImapError::Protocol(Bad(..)), got {other:?}"),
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
    assert_contained(&err);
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
    assert_contained(&err);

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
    assert_contained(&err);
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
    assert_contained(&err);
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
    assert_contained(&first.expect_err("first call fails"));

    let second = tokio::time::timeout(DEADLINE, conn.list_folders("*"))
        .await
        .expect("second call returns");
    assert_contained(&second.expect_err("second call fails"));
    assert_eq!(
        login_count(&server),
        2,
        "the poisoned session must be replaced by a fresh login"
    );
}
