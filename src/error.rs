//! The library's error type.

use crate::tuta::TutaError;

/// A result with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong while serving a mailbox.
///
/// Messages are shown to the model, so they say what to do next and never
/// contain secrets or mail content.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No session is stored.
    #[error("not signed in; ask the user to run `tutamcp login` in a terminal")]
    NotSignedIn,

    /// The server no longer accepts the stored session.
    #[error(
        "the Tuta session has expired or was revoked; ask the user to run \
         `tutamcp logout` and then `tutamcp login` in a terminal, or to restart the \
         server if it runs with `--in-memory`"
    )]
    SessionExpired,

    /// The system credential store failed.
    #[error("the system credential store is unavailable: {0}")]
    CredentialStore(#[from] keyring::Error),

    /// The stored session cannot be decoded.
    #[error("the stored session is corrupt; run `tutamcp logout --local`, then `tutamcp login`")]
    CorruptSession,

    /// The caller passed something unusable.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Another account signed in while the draft was written.
    #[error("not saved: the signed-in account changed; try again")]
    AccountChanged,

    /// The user said no, or dismissed the question.
    #[error("the user did not approve this action; do not retry it unless they ask")]
    NotApproved,

    /// The MCP client cannot ask the user.
    #[error(
        "this action needs the user's approval, but the MCP client could not ask for it; \
         see `--confirm` in the tutamcp README"
    )]
    CannotAsk,

    /// Any other Tuta failure.
    #[error("Tuta request failed: {0}")]
    Tuta(TutaError),

    /// A background task failed, or something that must exist does not.
    #[error("internal error")]
    Internal,
}

impl From<TutaError> for Error {
    fn from(error: TutaError) -> Self {
        match error {
            TutaError::SessionClosed => Self::SessionExpired,
            TutaError::InvalidSession => Self::CorruptSession,
            other => Self::Tuta(other),
        }
    }
}
