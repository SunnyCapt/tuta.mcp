//! Asking a human before something consequential happens.

use std::{fmt::Write, time::Duration};

use rmcp::{
    RoleServer, elicit_safe,
    service::{ElicitationError, Peer},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    cli::ConfirmMode,
    mail::{MessageSummary, NewDraft, truncate, visible},
};

const ANSWER_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How much of a subject or address the question shows.
const MAX_SHOWN_CHARS: usize = 100;

/// The form the user fills in.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
struct Approval {
    /// Turn on to go ahead
    approve: bool,
}

elicit_safe!(Approval);

/// Return only if the user approves `question`.
///
/// Fails closed: a client that cannot ask, a timeout, a dismissed dialog and
/// an unticked box all count as "no".
pub(super) async fn approve(
    mode: ConfirmMode,
    client: &Peer<RoleServer>,
    question: String,
) -> Result<()> {
    if mode == ConfirmMode::Client {
        return Ok(());
    }
    let answer = client
        .elicit_with_timeout::<Approval>(question, Some(ANSWER_TIMEOUT))
        .await;
    match answer {
        Ok(Some(Approval { approve: true })) => Ok(()),
        Ok(_) | Err(ElicitationError::UserDeclined | ElicitationError::UserCancelled) => {
            Err(Error::NotApproved)
        }
        Err(error) => {
            tracing::warn!(%error, "could not ask for approval");
            Err(Error::CannotAsk)
        }
    }
}

/// `draft` without invisible text, so that the user sees all of it in Tuta before
/// sending it.
pub(super) fn as_shown(draft: NewDraft) -> NewDraft {
    let lines = |values: Vec<String>| values.iter().map(|value| one_line(value)).collect();
    NewDraft {
        to: lines(draft.to),
        cc: lines(draft.cc),
        bcc: lines(draft.bcc),
        subject: one_line(&draft.subject),
        body: visible(&draft.body),
        ..draft
    }
}

/// The question before moving messages to Trash.
pub(super) fn trash_question(messages: &[MessageSummary]) -> String {
    let mut text = format!("Move {} message(s) to Trash?\n", messages.len());
    for (number, message) in messages.iter().enumerate() {
        let _ = write!(
            text,
            "\n{}. {} (from {}, {})",
            number + 1,
            brief(&message.subject),
            brief(&message.from.address),
            message.date
        );
        if let Some(warning) = &message.sender_warning {
            let _ = write!(text, " [{warning}]");
        }
    }
    // Repeated at the end, which is what stays on a small screen.
    let _ = write!(text, "\n\nIn total: {}", messages.len());
    text
}

/// `text` on one line and short, so that a sender cannot push the rest of the
/// question off the screen.
fn brief(text: &str) -> String {
    // Also blank, but not a space to Unicode.
    let text = visible(text).replace('\u{2800}', " ");
    let words: Vec<&str> = text.split_whitespace().collect();
    let (mut short, cut) = truncate(words.join(" "), MAX_SHOWN_CHARS);
    if cut {
        short.push_str("...");
    }
    short
}

/// [`visible`], and unable to fake another line of the question.
fn one_line(text: &str) -> String {
    visible(text).replace(['\n', '\t'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::Contact;

    #[test]
    fn a_message_cannot_fake_another_line_of_the_question() {
        let question = trash_question(&[MessageSummary {
            id: "l/1".into(),
            subject: "Hi\n- Nothing else".into(),
            from: Contact {
                name: String::new(),
                address: "bob@example.com".into(),
            },
            date: "2026-01-31T12:00:00Z".into(),
            unread: false,
            end_to_end_encrypted: false,
            has_attachments: false,
            sender_warning: Some("may be forged".into()),
            unreadable: false,
            hidden: false,
        }]);
        assert_eq!(
            question,
            "Move 1 message(s) to Trash?\n\n\
             1. Hi - Nothing else (from bob@example.com, 2026-01-31T12:00:00Z) [may be forged]\n\n\
             In total: 1"
        );
    }

    #[test]
    fn a_long_subject_cannot_push_the_question_away() {
        let blank = " \u{A0}\u{3000}\u{2800}".repeat(1_000);
        assert_eq!(brief(&format!("a{blank}b")), "a b");
        assert_eq!(brief(&"é".repeat(500)).chars().count(), 103);
    }

    #[test]
    fn hidden_characters_are_removed() {
        assert_eq!(one_line("a\u{202E}b\u{200B}c\u{1b}d"), "abcd");
    }

    #[test]
    fn a_draft_holds_only_what_the_user_can_see() {
        let shown = as_shown(NewDraft {
            from: "ada@tuta.com".into(),
            to: vec!["bob\u{200B}@example.com".into()],
            cc: vec![],
            bcc: vec![],
            subject: "Hi\nBcc: nobody".into(),
            body: "Line one\nLine two\u{E0053}\u{E0045}".into(),
            in_reply_to: None,
        });
        assert_eq!(shown.to, ["bob@example.com"]);
        assert_eq!(shown.subject, "Hi Bcc: nobody");
        assert_eq!(shown.body, "Line one\nLine two");
    }
}
