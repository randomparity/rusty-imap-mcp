//! Wire behaviour that changed with `async-imap` 0.12 / `imap-proto` 0.17
//! (issue #951), driven against the in-process fake.
//!
//! `imap-proto` 0.17 widened its `CHAR` rule from 7-bit ASCII to any non-NUL
//! byte and decodes quoted strings, literals, atoms and response text with
//! `String::from_utf8_lossy`. Before, a server line carrying a byte `>= 0x80`
//! failed to parse and the command failed with `ImapError::Protocol`. These
//! scenarios pin what this crate now does with such lines.
//!
//! Fake, no container runtime — runs on every PR.
#![expect(clippy::expect_used, reason = "tests")]

use rimap_fake_imap::fake_imap::{FakeImapServer, Step, login_preamble};

/// A greeting whose text carries UTF-8 outside ASCII (an en dash) now parses,
/// so connect and the first command succeed. Under `imap-proto` 0.16 the
/// greeting failed to parse and connect failed.
#[tokio::test]
async fn greeting_with_utf8_text_connects() {
    let mut steps = login_preamble("IMAP4rev1 UIDPLUS");
    steps[0] = Step::Send(b"* OK fake \xe2\x80\x93 ready\r\n".to_vec());
    steps.extend([
        Step::Expect { verb: "LIST" },
        Step::Send(b"* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n".to_vec()),
        Step::Reply {
            text: "OK LIST completed",
        },
    ]);
    let server = FakeImapServer::start(steps).await;

    let conn = server.connection("user@example.com");
    let folders = conn.list_folders("*").await.expect("list should succeed");
    assert_eq!(
        folders.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["INBOX"]
    );
}

/// A LIST entry whose name is not valid UTF-8 is dropped: the lossy decode
/// replaces the bad byte with U+FFFD, and that name no longer addresses the
/// server's mailbox, so a later SELECT would open a different (or no) folder.
/// Valid UTF-8 names, including non-ASCII ones, are kept.
#[tokio::test]
async fn list_drops_names_that_are_not_valid_utf8() {
    let mut steps = login_preamble("IMAP4rev1 UIDPLUS");
    steps.extend([
        Step::Expect { verb: "LIST" },
        Step::Send(b"* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n".to_vec()),
        Step::Send(b"* LIST (\\HasNoChildren) \"/\" \"Bad\xff\"\r\n".to_vec()),
        Step::Send(b"* LIST (\\HasNoChildren) \"/\" Atom\xfe\r\n".to_vec()),
        Step::Send(b"* LIST (\\HasNoChildren) \"/\" {4}\r\nLit\xfd\r\n".to_vec()),
        Step::Send(b"* LIST (\\HasNoChildren) \"/\" \"Caf\xc3\xa9\"\r\n".to_vec()),
        Step::Reply {
            text: "OK LIST completed",
        },
    ]);
    let server = FakeImapServer::start(steps).await;

    let conn = server.connection("user@example.com");
    let folders = conn.list_folders("*").await.expect("list should succeed");
    assert_eq!(
        folders.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["INBOX", "Caf\u{e9}"]
    );
}
