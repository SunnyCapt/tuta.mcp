//! What sits between the SDK and the network.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine, prelude::BASE64_STANDARD};
use serde_json::Value;
use tutasdk::{
    CLIENT_VERSION,
    bindings::{
        file_client::{FileClient, FileClientError},
        rest_client::{
            HttpMethod, RestClient, RestClientError, RestClientOptions, RestResponse,
            encode_query_params,
        },
    },
    crypto::sha256,
    entities::entity_facade::EntityFacadeImpl,
    rest_error::HttpError,
    services::{Service, generated::base::ApplicationTypesService},
    type_model_provider::ApplicationTypesGetOut,
};

use super::{TutaError, TutaResult};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The header that names the server's current version of the types.
const TYPES_HASH: &str = "app-types-hash";
const BODY_TYPE: &str = "maildetailsblob";
/// Bodies can become 255 times as large when they are decompressed.
const MAX_BODY_RESPONSE: usize = 3 * 1024 * 1024;

/// The server's description of its data types.
pub(super) struct Types {
    json: Vec<u8>,
    /// As the SDK computes it for types that it reads from a file.
    hash: String,
}

impl Types {
    pub(super) async fn load(http: &dyn RestClient, base: &str) -> TutaResult<Self> {
        let path = format!("/rest/{}", ApplicationTypesService::PATH);
        let version = ApplicationTypesService::VERSION;
        let body = request(http, HttpMethod::GET, base, &path, version, None, None).await?;
        let json = EntityFacadeImpl::lz4_decompress_decrypted_bytes(&body)
            .map_err(|_| TutaError::Unexpected)?;
        let types: ApplicationTypesGetOut =
            serde_json::from_slice(&json).map_err(|_| TutaError::Unexpected)?;
        Ok(Self::new(types.application_types_json.into_bytes()))
    }

    pub(super) fn new(json: Vec<u8>) -> Self {
        let hash = BASE64_STANDARD.encode(&sha256(&json)[..5]);
        Self { json, hash }
    }
}

/// The only "file" the SDK reads.
pub(super) struct TypesFile(pub(super) Arc<Types>);

#[async_trait]
impl FileClient for TypesFile {
    async fn persist_content(&self, _: String, _: Vec<u8>) -> Result<(), FileClientError> {
        Ok(())
    }

    async fn read_content(&self, _: String) -> Result<Vec<u8>, FileClientError> {
        Ok(self.0.json.clone())
    }
}

/// One request outside the SDK, which offers none without a session.
pub(super) async fn request(
    http: &dyn RestClient,
    method: HttpMethod,
    base: &str,
    path: &str,
    version: u64,
    access_token: Option<&str>,
    body: Option<&Value>,
) -> TutaResult<Vec<u8>> {
    let mut headers = HashMap::from([
        ("cv".to_owned(), CLIENT_VERSION.to_owned()),
        ("v".to_owned(), version.to_string()),
    ]);
    if let Some(token) = access_token {
        headers.insert("accessToken".to_owned(), token.to_owned());
    }
    let mut url = format!("{base}{path}");
    let mut content = None;
    if let Some(body) = body {
        // A GET has no body of its own.
        if method == HttpMethod::GET {
            url += &encode_query_params([("_body", body.to_string())]);
        } else {
            headers.insert("Content-Type".to_owned(), "application/json".to_owned());
            content = Some(body.to_string().into_bytes());
        }
    }
    let options = RestClientOptions {
        headers,
        body: content,
        suspension_behavior: None,
    };
    let response = tokio::time::timeout(REQUEST_TIMEOUT, http.request_binary(url, method, options))
        .await
        .map_err(|_| TutaError::Timeout)??;
    if !(200..300).contains(&response.status) {
        return Err(HttpError::from_http_response(response.status, &response.headers)?.into());
    }
    Ok(response.body.unwrap_or_default())
}

/// Where the mail bodies of one archive can be loaded.
#[derive(Clone)]
pub(super) struct Route {
    pub(super) server: String,
    pub(super) token: String,
    pub(super) expires_ms: u64,
}

/// The SDK's way to the network, for one session.
///
/// The SDK would load everything from the main server, but mail bodies are kept
/// on others, so requests for them are sent there.
pub(super) struct Rest {
    base: String,
    http: Arc<dyn RestClient>,
    types_hash: String,
    outdated: AtomicBool,
    failures: AtomicUsize,
    routes: Mutex<HashMap<String, Route>>,
}

impl Rest {
    pub(super) fn new(base: &str, http: Arc<dyn RestClient>, types: &Types) -> Self {
        Self {
            base: base.to_owned(),
            http,
            types_hash: types.hash.clone(),
            outdated: AtomicBool::new(false),
            failures: AtomicUsize::new(0),
            routes: Mutex::default(),
        }
    }

    /// Whether the server's types changed since this session was opened.
    pub(super) fn is_outdated(&self) -> bool {
        self.outdated.load(Ordering::Relaxed)
    }

    /// How many requests failed for reasons that may pass. The SDK reports some
    /// of them as if a key were wrong.
    pub(super) fn failures(&self) -> usize {
        self.failures.load(Ordering::Relaxed)
    }

    pub(super) fn route(&self, archive: &str) -> Option<Route> {
        self.routes().get(archive).cloned()
    }

    pub(super) fn set_route(&self, archive: &str, route: Route) {
        self.routes().insert(archive.to_owned(), route);
    }

    /// Forget a route that did not work, unless another request replaced it.
    pub(super) fn forget_route(&self, archive: &str, token: &str) {
        let mut routes = self.routes();
        if routes
            .get(archive)
            .is_some_and(|known| known.token == token)
        {
            routes.remove(archive);
        }
    }

    fn routes(&self) -> MutexGuard<'_, HashMap<String, Route>> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The address of a mail body, if `url` asks for one. Like Tuta's own client,
    /// this sends the headers as parameters.
    fn body_url(
        &self,
        url: &str,
        headers: &HashMap<String, String>,
    ) -> Result<Option<String>, RestClientError> {
        let mut parts = url.rsplit('/');
        let (Some(id), Some(archive), Some(kind)) = (parts.next(), parts.next(), parts.next())
        else {
            return Ok(None);
        };
        if !kind.eq_ignore_ascii_case(BODY_TYPE) {
            return Ok(None);
        }
        let route = self.route(archive).ok_or(RestClientError::InvalidRequest)?;
        let mut query: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        query.push(("ids", id));
        query.push(("blobAccessToken", &route.token));
        Ok(Some(format!(
            "{}/rest/tutanota/{BODY_TYPE}/{archive}{}",
            route.server,
            encode_query_params(query)
        )))
    }
}

#[async_trait]
impl RestClient for Rest {
    async fn request_binary(
        &self,
        url: String,
        method: HttpMethod,
        mut options: RestClientOptions,
    ) -> Result<RestResponse, RestClientError> {
        let body_url = self.body_url(&url, &options.headers)?;
        let is_body = body_url.is_some();
        if is_body {
            options.headers.clear();
        }
        let url = body_url.unwrap_or(url);
        // The access token goes with every request. Only bodies are elsewhere.
        let is_allowed =
            url.starts_with(&format!("{}/", self.base)) || is_body && url.starts_with("https://");
        if !is_allowed {
            return Err(RestClientError::InvalidURL);
        }
        let request = self.http.request_binary(url, method, options);
        let response = tokio::time::timeout(REQUEST_TIMEOUT, request)
            .await
            .unwrap_or(Err(RestClientError::NetworkError));
        let may_pass = |status| matches!(status, 401 | 408 | 429 | 440 | 500..);
        if response.as_ref().map_or(true, |r| may_pass(r.status)) {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        let mut response = response?;

        // Only noted: given another hash, the SDK would load the types itself.
        let hash = response
            .headers
            .insert(TYPES_HASH.to_owned(), self.types_hash.clone());
        if hash.is_some_and(|hash| hash != self.types_hash) {
            self.outdated.store(true, Ordering::Relaxed);
        }
        if is_body && response.status == 200 {
            if response
                .body
                .as_ref()
                .is_some_and(|body| body.len() > MAX_BODY_RESPONSE)
            {
                return Err(RestClientError::InvalidResponse);
            }
            // These servers answer with a list, and the SDK expects one item.
            let list: Vec<Value> =
                serde_json::from_slice(response.body.as_deref().unwrap_or_default())
                    .map_err(|_| RestClientError::InvalidResponse)?;
            match list.into_iter().next() {
                Some(item) => response.body = Some(item.to_string().into_bytes()),
                None => response.status = 404,
            }
        }
        Ok(response)
    }
}
