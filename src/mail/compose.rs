//! Pure helpers for writing mail.

use super::{Contact, Message};

/// The subject of a reply: one `Re:`, however long the thread.
#[must_use]
pub fn reply_subject(subject: &str) -> String {
    let has_prefix = subject
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("re:"));
    if has_prefix {
        subject.to_owned()
    } else {
        format!("Re: {subject}")
    }
}

/// The To and Cc addresses of a reply to `message`, sent from `own`.
///
/// With `everyone`, the original recipients are copied. `own` is left out and
/// nobody is addressed twice. Answering a mail that `own` sent continues the
/// conversation with its recipients.
#[must_use]
pub fn reply_recipients(
    message: &Message,
    own: &str,
    everyone: bool,
) -> (Vec<String>, Vec<String>) {
    let sender = &message.summary.from.address;
    let mut to = if sender.eq_ignore_ascii_case(own) {
        let recipients = if message.to.is_empty() {
            &message.cc
        } else {
            &message.to
        };
        let mut others = addresses(recipients);
        others.retain(|address| !address.eq_ignore_ascii_case(own));
        others
    } else {
        addresses(&message.reply_to)
    };
    if to.is_empty() {
        to.push(sender.clone());
    }
    let mut cc: Vec<String> = Vec::new();
    if everyone {
        for address in addresses(&message.to)
            .into_iter()
            .chain(addresses(&message.cc))
        {
            let known = to
                .iter()
                .chain(&cc)
                .map(String::as_str)
                .chain([own])
                .any(|seen| seen.eq_ignore_ascii_case(&address));
            if !known {
                cc.push(address);
            }
        }
    }
    (to, cc)
}

/// Each address once.
fn addresses(contacts: &[Contact]) -> Vec<String> {
    let mut addresses: Vec<String> = Vec::new();
    for contact in contacts {
        let address = &contact.address;
        if !addresses.iter().any(|a| a.eq_ignore_ascii_case(address)) {
            addresses.push(address.clone());
        }
    }
    addresses
}

/// Plain text as the HTML body Tuta expects.
///
/// HTML collapses spaces, so indentation and runs of spaces use no-break spaces.
/// The last space of a run stays normal, to let long lines wrap.
pub(super) fn text_to_html(text: &str) -> String {
    let mut html = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut line_start = true;
    while let Some(c) = chars.next() {
        match c {
            ' ' if line_start || chars.peek() == Some(&' ') => html.push_str("&nbsp;"),
            '\t' => html.push_str("&nbsp;&nbsp;&nbsp; "),
            '&' => html.push_str("&amp;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            '"' => html.push_str("&quot;"),
            '\n' => html.push_str("<br>"),
            '\r' => {}
            c => html.push(c),
        }
        line_start = c == '\n' || (line_start && matches!(c, ' ' | '\r'));
    }
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::MessageSummary;

    fn contact(address: &str) -> Contact {
        Contact {
            name: String::new(),
            address: address.to_owned(),
        }
    }

    fn message() -> Message {
        Message {
            summary: MessageSummary {
                id: "l/e".into(),
                subject: "Lunch".into(),
                from: contact("bob@example.com"),
                date: String::new(),
                unread: false,
                end_to_end_encrypted: false,
                has_attachments: false,
                sender_warning: None,
                unreadable: false,
                hidden: false,
            },
            to: vec![contact("Ada@tuta.com"), contact("eve@example.com")],
            cc: vec![contact("EVE@example.com"), contact("bob@example.com")],
            reply_to: vec![],
            body: String::new(),
            body_truncated: false,
            attachments: vec![],
            more_recipients: 0,
            more_attachments: 0,
            message_id: None,
        }
    }

    #[test]
    fn a_reply_subject_gets_one_prefix() {
        assert_eq!(reply_subject("Lunch"), "Re: Lunch");
        assert_eq!(reply_subject("RE: Lunch"), "RE: Lunch");
        assert_eq!(reply_subject("日本"), "Re: 日本");
    }

    #[test]
    fn a_reply_goes_to_the_sender_only() {
        let (to, cc) = reply_recipients(&message(), "ada@tuta.com", false);
        assert_eq!(to, ["bob@example.com"]);
        assert!(cc.is_empty());
    }

    #[test]
    fn a_reply_honours_reply_to() {
        let mut message = message();
        message.reply_to = vec![contact("list@example.com")];
        let (to, _) = reply_recipients(&message, "ada@tuta.com", false);
        assert_eq!(to, ["list@example.com"]);
    }

    #[test]
    fn a_reply_to_all_skips_self_and_duplicates() {
        let (to, cc) = reply_recipients(&message(), "ada@tuta.com", true);
        assert_eq!(to, ["bob@example.com"]);
        assert_eq!(cc, ["eve@example.com"]);
    }

    #[test]
    fn a_reply_to_own_mail_goes_to_its_recipients() {
        let mut message = message();
        message.summary.from = contact("ada@tuta.com");
        let (to, cc) = reply_recipients(&message, "ada@tuta.com", false);
        assert_eq!(to, ["eve@example.com"]);
        assert!(cc.is_empty());
        let (to, cc) = reply_recipients(&message, "ada@tuta.com", true);
        assert_eq!(to, ["eve@example.com"]);
        assert_eq!(cc, ["bob@example.com"]);
    }

    #[test]
    fn a_reply_to_own_mail_without_to_goes_to_its_cc() {
        let mut message = message();
        message.summary.from = contact("ada@tuta.com");
        message.to = vec![];
        let (to, _) = reply_recipients(&message, "ada@tuta.com", false);
        assert_eq!(to, ["EVE@example.com", "bob@example.com"]);
    }

    #[test]
    fn nobody_is_addressed_twice() {
        let mut message = message();
        message.reply_to = vec![contact("a@example.com"), contact("A@example.com")];
        let (to, _) = reply_recipients(&message, "ada@tuta.com", false);
        assert_eq!(to, ["a@example.com"]);
    }

    #[test]
    fn a_reply_to_a_note_to_self_goes_to_self() {
        let mut message = message();
        message.summary.from = contact("ada@tuta.com");
        message.to = vec![contact("ada@tuta.com")];
        let (to, _) = reply_recipients(&message, "ada@tuta.com", false);
        assert_eq!(to, ["ada@tuta.com"]);
    }

    #[test]
    fn text_is_escaped() {
        assert_eq!(
            text_to_html("a < b\r\n<script>"),
            "a &lt; b<br>&lt;script&gt;"
        );
    }

    #[test]
    fn spacing_is_kept() {
        assert_eq!(text_to_html("a b"), "a b");
        assert_eq!(text_to_html("a   b"), "a&nbsp;&nbsp; b");
        assert_eq!(text_to_html("if:\n  x"), "if:<br>&nbsp;&nbsp;x");
        assert_eq!(text_to_html("\tx"), "&nbsp;&nbsp;&nbsp; x");
    }
}
