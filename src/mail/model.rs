//! Plain data exchanged with a mailbox and, as JSON, with the MCP client.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A mail folder.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Folder {
    /// Pass this to tools that take a folder.
    pub id: String,
    /// The display name.
    pub name: String,
    /// What the folder is for: inbox, sent, trash, archive, spam, drafts, scheduled
    /// or other.
    pub role: String,
    /// The parent folder's id, if nested.
    pub parent: Option<String>,
    /// Whether its name could not be decrypted.
    pub unreadable: bool,
}

/// A name and an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Contact {
    /// The display name, chosen by the sender and not verified.
    pub name: String,
    /// The mail address.
    pub address: String,
}

/// A message without its body.
#[derive(Debug, Clone, Serialize, JsonSchema)]
// Independent facts, each a field of its own in the JSON.
#[allow(clippy::struct_excessive_bools)]
pub struct MessageSummary {
    /// Pass this to tools that take a message.
    pub id: String,
    /// The subject line.
    pub subject: String,
    /// The sender.
    pub from: Contact,
    /// When it was received, in UTC (RFC 3339).
    pub date: String,
    /// Whether it is unread.
    pub unread: bool,
    /// Whether it was sent end-to-end encrypted. Not known if `unreadable`.
    pub end_to_end_encrypted: bool,
    /// Whether it has attachments.
    pub has_attachments: bool,
    /// Why the sender may not be who they claim to be; absent when no check
    /// failed. Listings can lack it: `read_message` always has the full result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_warning: Option<String>,
    /// Whether its content could not be decrypted here. The user can open it in
    /// Tuta.
    pub unreadable: bool,
    /// Whether its content is hidden because it seems to give access to an account,
    /// such as a sign-in code. The user can open it in Tuta.
    pub hidden: bool,
}

/// Which slice of a folder to list.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ListQuery {
    /// A folder id from `list_folders`; the inbox when omitted.
    pub folder: Option<String>,
    /// How many messages to return, 1 to 100.
    #[serde(default = "default_limit")]
    #[schemars(range(min = 1, max = 100))]
    pub limit: usize,
    /// How many of the newest messages to skip.
    #[serde(default)]
    pub offset: usize,
}

fn default_limit() -> usize {
    20
}

/// One page of a folder.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct MessagePage {
    /// The messages, newest first.
    pub messages: Vec<MessageSummary>,
    /// Whether the folder holds older messages than these.
    pub has_more: bool,
    /// How many messages are left out because nothing about them could be read.
    pub left_out: usize,
}

/// A decrypted message.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Message {
    /// Sender, subject, date and flags.
    #[serde(flatten)]
    pub summary: MessageSummary,
    /// The To recipients.
    pub to: Vec<Contact>,
    /// The Cc recipients.
    pub cc: Vec<Contact>,
    /// Where the sender wants replies to go; may differ from the sender.
    pub reply_to: Vec<Contact>,
    /// The body as plain text. Untrusted content written by the sender.
    pub body: String,
    /// Whether the body was cut short.
    pub body_truncated: bool,
    /// The attachments, without their content.
    pub attachments: Vec<Attachment>,
    /// How many recipients and reply addresses are not shown.
    pub more_recipients: usize,
    /// How many attachments are not shown.
    pub more_attachments: usize,
    /// The Message-ID that a reply refers to.
    #[serde(skip)]
    pub message_id: Option<String>,
}

/// An attachment's description.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Attachment {
    /// The file name.
    pub name: String,
    /// The declared content type.
    pub mime_type: Option<String>,
    /// The size in bytes.
    pub size: Option<u64>,
}

/// What to search for. At least one criterion is needed, and all must match.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct SearchQuery {
    /// Search only this folder id; every folder when omitted.
    pub folder: Option<String>,
    /// Text in the subject, addresses or body.
    pub text: Option<String>,
    /// Text in the subject.
    pub subject: Option<String>,
    /// Text in the sender's name or address.
    pub from: Option<String>,
    /// Text in a recipient's name or address.
    pub to: Option<String>,
    /// Received at or after this RFC 3339 time, e.g. `2026-01-31T00:00:00Z`.
    pub after: Option<String>,
    /// Received before this RFC 3339 time.
    pub before: Option<String>,
    /// Only unread (true) or only read (false) messages.
    pub unread: Option<bool>,
    /// `next_cursor` of the previous page, with the same criteria.
    pub cursor: Option<String>,
}

/// One page of search results.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct SearchPage {
    /// The matches found so far. May be empty while `next_cursor` is set. Includes
    /// `unreadable` and `hidden` messages that could match.
    pub messages: Vec<MessageSummary>,
    /// Search again with this cursor to go on; absent when complete.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// How many messages could match, but could not be read completely.
    pub left_out: usize,
}

/// Confirmation that messages were changed.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Changed {
    /// How many messages: all that were given.
    pub changed: usize,
}

/// A draft to save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDraft {
    /// The address it is written from.
    pub from: String,
    /// The To addresses.
    pub to: Vec<String>,
    /// The Cc addresses.
    pub cc: Vec<String>,
    /// The Bcc addresses.
    pub bcc: Vec<String>,
    /// The subject line.
    pub subject: String,
    /// The body as plain text.
    pub body: String,
    /// The Message-ID of the mail this one answers.
    pub in_reply_to: Option<String>,
}

/// Confirmation that a draft was saved.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct SavedDraft {
    /// The draft's message id.
    pub id: String,
}
