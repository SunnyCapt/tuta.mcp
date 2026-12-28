//! Where the signed-in session, and the HTTP token, live between runs.
//!
//! Only the session is stored: an access token and the wrapped passphrase key.
//! The password and the second-factor code never reach this module.

use std::sync::{Mutex, PoisonError};

use zeroize::Zeroizing;

use crate::{Error, Result, token::Token, tuta::SavedSession};

const SERVICE: &str = "tutamcp";
const ENTRY: &str = "session";
const TOKEN_ENTRY: &str = "http-token";

/// A place to keep one session.
///
/// Calls may block, for example while the system asks to unlock the store.
pub trait SessionStore: Send + Sync {
    /// The stored session, or `None` when there is none.
    ///
    /// # Errors
    /// When the store is unavailable or its content is corrupt.
    fn load(&self) -> Result<Option<SavedSession>>;

    /// Store `session`, replacing any previous one.
    ///
    /// # Errors
    /// When the store is unavailable.
    fn save(&self, session: &SavedSession) -> Result<()>;

    /// Forget the stored session. Succeeds when there is none.
    ///
    /// # Errors
    /// When the store is unavailable.
    fn delete(&self) -> Result<()>;
}

/// The operating system's credential store: Keychain on macOS, Credential
/// Manager on Windows, the Secret Service on Linux.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemStore;

impl SystemStore {
    fn entry() -> Result<keyring::Entry> {
        Ok(keyring::Entry::new(SERVICE, ENTRY)?)
    }

    fn token_entry() -> Result<keyring::Entry> {
        Ok(keyring::Entry::new(SERVICE, TOKEN_ENTRY)?)
    }

    /// The token for the HTTP server, or `None` when there is no usable one.
    ///
    /// # Errors
    /// When the store is unavailable.
    pub fn load_token(&self) -> Result<Option<Token>> {
        match Self::token_entry()?.get_secret() {
            Ok(bytes) => Ok(Token::decode(&Zeroizing::new(bytes))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Store `token`, replacing any previous one.
    ///
    /// # Errors
    /// When the store is unavailable.
    pub fn save_token(&self, token: &Token) -> Result<()> {
        Ok(Self::token_entry()?.set_secret(token.expose().as_bytes())?)
    }
}

impl SessionStore for SystemStore {
    fn load(&self) -> Result<Option<SavedSession>> {
        match Self::entry()?.get_secret() {
            Ok(bytes) => decode(&Zeroizing::new(bytes)).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn save(&self, session: &SavedSession) -> Result<()> {
        Ok(Self::entry()?.set_secret(&encode(session)?)?)
    }

    fn delete(&self) -> Result<()> {
        match Self::entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// Keeps the session in this process only. It is wiped from memory when
/// dropped.
#[derive(Default)]
pub struct MemoryStore(Mutex<Option<SavedSession>>);

impl MemoryStore {
    fn replace(&self, session: Option<SavedSession>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = session;
    }
}

impl SessionStore for MemoryStore {
    fn load(&self) -> Result<Option<SavedSession>> {
        let session = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(session.clone())
    }

    fn save(&self, session: &SavedSession) -> Result<()> {
        self.replace(Some(session.clone()));
        Ok(())
    }

    fn delete(&self) -> Result<()> {
        self.replace(None);
        Ok(())
    }
}

pub(crate) fn encode(session: &SavedSession) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(session)
        .map(Zeroizing::new)
        .map_err(|_| Error::CorruptSession)
}

/// The JSON error is dropped on purpose: it could quote part of the secret.
pub(crate) fn decode(bytes: &[u8]) -> Result<SavedSession> {
    serde_json::from_slice(bytes).map_err(|_| Error::CorruptSession)
}

/// What tests of other modules need to work without a system store or network.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::Arc;

    use tutasdk::net::native_rest_client::NativeRestClient;

    use super::{SavedSession, decode};
    use crate::tuta::Client;

    /// A client whose every request fails: nothing listens on port 1.
    pub(crate) fn offline_client() -> Client {
        let http = NativeRestClient::try_new().expect("certificates");
        Client::with("http://127.0.0.1:1", Arc::new(http))
    }

    /// A well-formed session that no server knows. Its token has the shape of
    /// a real one, so that it gets as far as trying to connect.
    pub(crate) fn saved_session(login: &str) -> SavedSession {
        let json = serde_json::json!({
            "login": login,
            "user_id": "u1",
            "access_token": "A".repeat(43),
            "encrypted_passphrase_key": [1, 2, 3],
        });
        decode(json.to_string().as_bytes()).expect("valid session")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORED: &[u8] = br#"{"login":"ada@tuta.com","user_id":"u1","access_token":"secret-token","encrypted_passphrase_key":[1,2,3]}"#;

    #[test]
    fn a_session_survives_a_round_trip() {
        let session = decode(STORED).expect("valid session");
        assert_eq!(session.login(), "ada@tuta.com");
        assert_eq!(encode(&session).expect("encodes").as_slice(), STORED);
    }

    #[test]
    fn a_corrupt_session_is_reported_without_its_content() {
        let Err(error) = decode(br#"{"access_token":"secret-token"}"#) else {
            panic!("must not decode");
        };
        assert!(matches!(error, Error::CorruptSession));
        assert!(!error.to_string().contains("secret-token"));
    }
}
