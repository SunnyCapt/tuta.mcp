//! Access to Tuta through its own Rust SDK, used unmodified.
//!
//! The SDK does all cryptography and most requests. This module adds what it
//! lacks: signing in with a second factor, loading mail bodies, and drafts.
//! See `docs/ARCHITECTURE.md` for why there is no sending.

#[cfg(test)]
pub(crate) mod fake;
mod login;
mod rest;
mod session;

use std::sync::{Arc, Mutex, PoisonError};

use tutasdk::{
    ApiCallError, Sdk,
    bindings::rest_client::{RestClient, RestClientError},
    login::LoginError,
    net::native_rest_client::NativeRestClient,
    rest_error::HttpError,
};

pub use login::{PendingSignIn, SavedSession, SignIn};
use rest::{Rest, Types, TypesFile};
pub(crate) use session::{DraftContent, OpenMail, Session, entries_until, is_id};

const TUTA: &str = "https://app.tuta.com";

/// A result with [`TutaError`].
pub type TutaResult<T> = Result<T, TutaError>;

/// Why a request to Tuta failed. Never contains mail content or secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TutaError {
    /// The server could not be reached.
    #[error("no connection to the server")]
    Offline,
    /// The server took too long.
    #[error("the server did not answer in time")]
    Timeout,
    /// The session was closed or has expired.
    #[error("the session was closed or has expired")]
    SessionClosed,
    /// The stored session is not one.
    #[error("the session data is invalid")]
    InvalidSession,
    /// Signing in was refused.
    #[error("the address, password or code is wrong")]
    WrongCredentials,
    /// The account's password is protected in a way the SDK does not know.
    #[error(
        "the account still uses Tuta's old password format; sign in once with the Tuta app, \
         which upgrades it"
    )]
    OldPasswordFormat,
    /// The account has a second factor, but no authenticator code.
    #[error("the account has only a hardware key as second factor, which is not supported yet")]
    HardwareKeyOnly,
    /// There is no such thing on the server.
    #[error("not found")]
    NotFound,
    /// The server asks to slow down.
    #[error("too many requests, or temporarily unavailable; try again later")]
    Busy,
    /// The server no longer accepts this version of the SDK.
    #[error("the server no longer accepts this version; update tutamcp")]
    Outdated,
    /// The server refused the request.
    #[error("the server refused the request")]
    Refused,
    /// The content could not be decrypted.
    #[error(
        "could not be decrypted; it may use Tuta's newer encryption, which the official SDK \
         cannot read yet. Tell the user to open it in Tuta"
    )]
    Undecryptable,
    /// Something this program does not understand.
    #[error("unexpected answer from the server")]
    Unexpected,
}

impl From<HttpError> for TutaError {
    fn from(error: HttpError) -> Self {
        match error {
            HttpError::NotAuthenticatedError | HttpError::SessionExpiredError => {
                Self::SessionClosed
            }
            HttpError::NotFoundError => Self::NotFound,
            HttpError::ConnectionError => Self::Offline,
            HttpError::RequestTimeoutError => Self::Timeout,
            HttpError::InvalidSoftwareVersionError => Self::Outdated,
            HttpError::TooManyRequestsError { .. }
            | HttpError::ServiceUnavailableError { .. }
            | HttpError::BadGatewayError
            | HttpError::LockedError => Self::Busy,
            _ => Self::Refused,
        }
    }
}

impl From<RestClientError> for TutaError {
    fn from(error: RestClientError) -> Self {
        match error {
            RestClientError::Suspended => Self::Busy,
            RestClientError::InvalidResponse => Self::Unexpected,
            _ => Self::Offline,
        }
    }
}

/// The SDK's own messages are dropped on purpose: they can quote mail.
impl From<ApiCallError> for TutaError {
    fn from(error: ApiCallError) -> Self {
        match error {
            ApiCallError::RestClient { source } => source.into(),
            ApiCallError::ServerResponseError { source } => source.into(),
            ApiCallError::InternalSdkError { .. } => Self::Unexpected,
        }
    }
}

impl From<LoginError> for TutaError {
    fn from(error: LoginError) -> Self {
        match error {
            LoginError::ApiCall { source } => match source.into() {
                // The session is deleted once it is closed.
                Self::NotFound => Self::SessionClosed,
                other => other,
            },
            _ => Self::InvalidSession,
        }
    }
}

/// A connection to Tuta, without an account.
pub struct Client {
    base: String,
    http: Arc<dyn RestClient>,
    types: Mutex<Option<Arc<Types>>>,
}

impl Client {
    /// A client for Tuta's servers.
    ///
    /// # Errors
    /// When the system has no usable certificates.
    pub fn new() -> std::io::Result<Self> {
        Ok(Self::with(TUTA, Arc::new(NativeRestClient::try_new()?)))
    }

    /// A client for another server, reached through `http`.
    pub(crate) fn with(base: &str, http: Arc<dyn RestClient>) -> Self {
        Self {
            base: base.to_owned(),
            http,
            types: Mutex::new(None),
        }
    }

    /// Open a stored session.
    ///
    /// # Errors
    /// When the server cannot be reached or refuses the session.
    pub(crate) async fn open(&self, saved: &SavedSession) -> TutaResult<Session> {
        // Otherwise the SDK would load the types itself. Earlier releases printed a
        // line to stdout then, which belongs to MCP.
        let types = self.types().await?;
        let rest = Arc::new(Rest::new(&self.base, Arc::clone(&self.http), &types));
        let sdk = Sdk::new(
            self.base.clone(),
            Arc::clone(&rest) as Arc<dyn RestClient>,
            Arc::new(TypesFile(types)),
        );
        let account = sdk.login(saved.credentials()).await?;
        Ok(Session::new(account, rest, saved.login()))
    }

    /// Check that a stored session works.
    ///
    /// # Errors
    /// When it does not.
    pub async fn check(&self, saved: &SavedSession) -> TutaResult<()> {
        self.open(saved).await.map(drop)
    }

    async fn types(&self) -> TutaResult<Arc<Types>> {
        let known = self.lock_types().clone();
        if let Some(types) = known {
            return Ok(types);
        }
        let types = Arc::new(Types::load(&*self.http, &self.base).await?);
        *self.lock_types() = Some(Arc::clone(&types));
        Ok(types)
    }

    /// Load the types again for the next session.
    pub(crate) fn forget_types(&self) {
        *self.lock_types() = None;
    }

    fn lock_types(&self) -> std::sync::MutexGuard<'_, Option<Arc<Types>>> {
        self.types.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
