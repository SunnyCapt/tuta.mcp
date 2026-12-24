//! The mailbox: what can be done with it, and the Tuta implementation.

mod compose;
mod model;
mod secrets;
mod text;
mod tuta;

use async_trait::async_trait;

pub use compose::{reply_recipients, reply_subject};
pub use model::{
    Attachment, Changed, Contact, Folder, ListQuery, Message, MessagePage, MessageSummary,
    NewDraft, SavedDraft, SearchPage, SearchQuery,
};
pub(crate) use text::{truncate, visible};
pub use tuta::TutaMailbox;

use crate::Result;

/// The most messages one batch operation accepts.
pub const MAX_BATCH: usize = 50;

/// Everything the server can do with a mailbox.
///
/// There is deliberately no sending and no permanent delete. Implementations do not ask for
/// approval; that is [`crate::server`]'s job.
#[async_trait]
pub trait Mailbox: Send + Sync + 'static {
    /// The signed-in address.
    async fn account(&self) -> Result<String>;

    /// All folders.
    async fn folders(&self) -> Result<Vec<Folder>>;

    /// One page of a folder, newest first.
    async fn list(&self, query: ListQuery) -> Result<MessagePage>;

    /// One decrypted message.
    async fn read(&self, id: &str) -> Result<Message>;

    /// The summaries of `ids`, in the same order.
    async fn summaries(&self, ids: &[String]) -> Result<Vec<MessageSummary>>;

    /// Messages matching every given criterion.
    async fn search(&self, query: SearchQuery) -> Result<SearchPage>;

    /// Mark messages as read or unread.
    async fn mark_read(&self, ids: &[String], read: bool) -> Result<Changed>;

    /// Move messages to Trash.
    async fn trash(&self, ids: &[String]) -> Result<Changed>;

    /// Move messages from Trash to the inbox. Refused if any is not in Trash.
    async fn restore(&self, ids: &[String]) -> Result<Changed>;

    /// Save a new draft. Refused unless `draft.from` is still the signed-in address.
    async fn save_draft(&self, draft: NewDraft) -> Result<SavedDraft>;
}
