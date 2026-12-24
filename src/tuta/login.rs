//! Signing in and out.
//!
//! The SDK's own sign-in knows no second factor, so the three requests before
//! there is a session are made here. The keys still come from the SDK.

use base64::{
    Engine,
    prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD},
};
use crypto_primitives::{
    aes::{Aes256Key, InitializationVector},
    key::GenericAesKey,
    randomizer_facade::RandomizerFacade,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tutasdk::{
    GeneratedId,
    bindings::rest_client::HttpMethod,
    crypto::{crypto_facade::create_auth_verifier, generate_key_from_passphrase, sha256},
    entities::{
        Entity,
        generated::sys::{
            Challenge, CreateSessionData, CreateSessionReturn, SaltData, SaltReturn,
            SecondFactorAuthData, SecondFactorAuthDeleteData,
        },
    },
    login::{CredentialType, Credentials},
    services::{
        Service,
        generated::sys::{SaltService, SecondFactorAuthService, SessionService},
    },
    type_model_provider::CLIENT_TYPE_MODEL,
    util::BASE64_EXT,
};
use zeroize::Zeroizing;

use super::{Client, TutaError, TutaResult, rest::request};

/// Tuta's number for Argon2id, the only password format the SDK has.
const ARGON2ID: &str = "1";
/// Tuta's number for authenticator codes.
const TOTP: &str = "1";

/// A session as it is stored: an access token and the wrapped passphrase key.
#[derive(Clone, Serialize, Deserialize)]
pub struct SavedSession {
    login: String,
    user_id: String,
    access_token: Zeroizing<String>,
    encrypted_passphrase_key: Zeroizing<Vec<u8>>,
}

impl SavedSession {
    /// The signed-in address.
    #[must_use]
    pub fn login(&self) -> &str {
        &self.login
    }

    pub(super) fn credentials(&self) -> Credentials {
        Credentials {
            login: self.login.clone(),
            user_id: GeneratedId(self.user_id.clone()),
            access_token: self.access_token.to_string(),
            encrypted_passphrase_key: self.encrypted_passphrase_key.to_vec(),
            credential_type: CredentialType::Internal,
        }
    }
}

/// What came of a password.
pub enum SignIn {
    /// Signed in.
    Done(SavedSession),
    /// An authenticator code is needed.
    NeedsCode(PendingSignIn),
}

/// A sign-in that waits for its authenticator code.
pub struct PendingSignIn {
    saved: SavedSession,
    /// The session's list and element id.
    id: (String, String),
}

impl Client {
    /// Sign in with a password. Tuta lists the session as `client_name`.
    ///
    /// # Errors
    /// When the server cannot be reached or refuses.
    pub async fn sign_in(
        &self,
        address: &str,
        password: &SecretString,
        client_name: &str,
    ) -> TutaResult<SignIn> {
        let address = address.trim().to_lowercase();
        let question = encode::<SaltData>(&[("mailAddress", json!(address))])?;
        let salt = self
            .call::<SaltService>(HttpMethod::GET, &question)
            .await
            .map_err(as_wrong_credentials)?;
        if field::<SaltReturn>(&salt, "kdfVersion")?.as_str() != Some(ARGON2ID) {
            return Err(TutaError::OldPasswordFormat);
        }
        let salt = text::<SaltReturn>(&salt, "salt")?;
        let salt = BASE64_STANDARD
            .decode(salt)
            .ok()
            .and_then(|salt| salt.try_into().ok())
            .ok_or(TutaError::Unexpected)?;

        // Argon2 keeps a core busy for a moment.
        let secret = password.clone();
        let passphrase_key = tokio::task::spawn_blocking(move || {
            generate_key_from_passphrase(secret.expose_secret(), salt)
        })
        .await
        .map_err(|_| TutaError::Unexpected)?;
        let random = RandomizerFacade::from_core(rand_core::OsRng);
        let access_key = Aes256Key::generate(&random);
        let request = encode::<CreateSessionData>(&[
            ("mailAddress", json!(address)),
            ("clientIdentifier", json!(client_name)),
            (
                "authVerifier",
                json!(create_auth_verifier(passphrase_key.clone())),
            ),
            (
                "accessKey",
                json!(BASE64_STANDARD.encode(access_key.as_bytes())),
            ),
        ])?;
        let created = self
            .call::<SessionService>(HttpMethod::POST, &request)
            .await
            .map_err(as_wrong_credentials)?;

        let wrapped = GenericAesKey::Aes256(access_key).encrypt_key(
            &GenericAesKey::Aes256(passphrase_key),
            InitializationVector::generate(&random),
        );
        let user = field::<CreateSessionReturn>(&created, "user")?;
        let saved = SavedSession {
            login: address,
            user_id: user[0].as_str().ok_or(TutaError::Unexpected)?.to_owned(),
            access_token: text::<CreateSessionReturn>(&created, "accessToken")?
                .to_owned()
                .into(),
            encrypted_passphrase_key: wrapped.into(),
        };
        let challenges = field::<CreateSessionReturn>(&created, "challenges")?
            .as_array()
            .ok_or(TutaError::Unexpected)?;
        if challenges.is_empty() {
            return Ok(SignIn::Done(saved));
        }
        let id = session_id(&saved.access_token).ok_or(TutaError::Unexpected)?;
        let pending = PendingSignIn { saved, id };
        let has_totp = challenges.iter().any(|challenge| {
            field::<Challenge>(challenge, "type").is_ok_and(|kind| kind.as_str() == Some(TOTP))
        });
        if !has_totp {
            self.cancel_sign_in(pending).await;
            return Err(TutaError::HardwareKeyOnly);
        }
        Ok(SignIn::NeedsCode(pending))
    }

    /// Finish a sign-in with an authenticator code. It can be tried again.
    ///
    /// # Errors
    /// When the server cannot be reached or refuses the code.
    pub async fn complete_sign_in(
        &self,
        pending: &PendingSignIn,
        code: &str,
    ) -> TutaResult<SavedSession> {
        // The server takes the code as a number, without leading zeros.
        let code: String = code.split_whitespace().collect();
        let code: u32 = code.parse().map_err(|_| TutaError::WrongCredentials)?;
        let request = encode::<SecondFactorAuthData>(&[
            ("type", json!(TOTP)),
            ("otpCode", json!(code.to_string())),
            ("session", json!([[pending.id.0, pending.id.1]])),
        ])?;
        self.call::<SecondFactorAuthService>(HttpMethod::POST, &request)
            .await
            .map_err(as_wrong_credentials)?;
        Ok(pending.saved.clone())
    }

    /// Give up a sign-in. Best effort: it also expires on the server.
    pub async fn cancel_sign_in(&self, pending: PendingSignIn) {
        let session = json!([[pending.id.0, pending.id.1]]);
        if let Ok(request) = encode::<SecondFactorAuthDeleteData>(&[("session", session)]) {
            let _ = self
                .call::<SecondFactorAuthService>(HttpMethod::DELETE, &request)
                .await;
        }
    }

    /// Close a session on the server. Succeeds if it is closed already.
    ///
    /// # Errors
    /// When the server cannot be reached or refuses.
    pub async fn close(&self, saved: &SavedSession) -> TutaResult<()> {
        let (list, element) = session_id(&saved.access_token).ok_or(TutaError::InvalidSession)?;
        let path = format!("/rest/sys/session/{list}/{element}");
        let token = Some(saved.access_token.as_str());
        let version = SessionService::VERSION;
        let closed = request(
            &*self.http,
            HttpMethod::DELETE,
            &self.base,
            &path,
            version,
            token,
            None,
        )
        .await;
        match closed {
            Ok(_) | Err(TutaError::SessionClosed | TutaError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn call<S: Service>(&self, method: HttpMethod, body: &Value) -> TutaResult<Value> {
        let path = format!("/rest/{}", S::PATH);
        let (http, base) = (&*self.http, &self.base);
        let answer = request(http, method, base, &path, S::VERSION, None, Some(body)).await?;
        if answer.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&answer).map_err(|_| TutaError::Unexpected)
    }
}

/// The description of an entity type. A macro, because the SDK does not let other
/// crates name what this returns.
macro_rules! model {
    ($kind:ty) => {{
        let kind = <$kind>::type_ref();
        CLIENT_TYPE_MODEL
            .apps
            .get(&kind.app)
            .and_then(|app| app.types.get(&kind.type_id))
            .ok_or(TutaError::Unexpected)?
    }};
}

/// Before there is a session, "not authenticated" is about the password or code.
fn as_wrong_credentials(error: TutaError) -> TutaError {
    match error {
        TutaError::SessionClosed | TutaError::NotFound => TutaError::WrongCredentials,
        other => other,
    }
}

/// The list and element id of the session that `access_token` belongs to.
fn session_id(access_token: &str) -> Option<(String, String)> {
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(access_token).ok()?;
    let (list, secret) = bytes.split_at_checked(9)?;
    Some((
        BASE64_EXT.encode(list),
        BASE64_URL_SAFE_NO_PAD.encode(sha256(secret)),
    ))
}

/// The JSON of an unencrypted `T`, whose attributes Tuta numbers. Whatever
/// `values` does not name stays empty.
fn encode<T: Entity>(values: &[(&str, Value)]) -> TutaResult<Value> {
    let model = model!(T);
    let mut json = Map::new();
    for (&id, value) in &model.values {
        let empty = if value.name == "_format" {
            json!("0")
        } else {
            Value::Null
        };
        json.insert(id.into(), empty);
    }
    for &id in model.associations.keys() {
        json.insert(id.into(), json!([]));
    }
    for (name, value) in values {
        json.insert(attribute::<T>(name)?, value.clone());
    }
    Ok(Value::Object(json))
}

fn field<'a, T: Entity>(json: &'a Value, name: &str) -> TutaResult<&'a Value> {
    json.get(attribute::<T>(name)?).ok_or(TutaError::Unexpected)
}

fn text<'a, T: Entity>(json: &'a Value, name: &str) -> TutaResult<&'a str> {
    field::<T>(json, name)?
        .as_str()
        .ok_or(TutaError::Unexpected)
}

fn attribute<T: Entity>(name: &str) -> TutaResult<String> {
    model!(T)
        .get_attribute_id_by_attribute_name(name)
        .map_err(|_| TutaError::Unexpected)
}
