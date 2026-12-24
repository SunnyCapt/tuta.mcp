//! A small imitation of Tuta's server with one account, for the tests.
//!
//! It encrypts its data like the real one, so the tests cover the whole way
//! through the SDK.
#![allow(clippy::unwrap_used, clippy::struct_excessive_bools)]

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use base64::{
    Engine,
    prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD},
};
use crypto_primitives::{
    aes::{Aes256Key, InitializationVector},
    key::GenericAesKey,
    randomizer_facade::RandomizerFacade,
};
use secrecy::SecretString;
use serde_json::{Map, Value, json};
use tutasdk::{
    bindings::rest_client::{
        HttpMethod, RestClient, RestClientError, RestClientOptions, RestResponse,
    },
    entities::{
        Entity,
        entity_facade::EntityFacadeImpl,
        generated::{
            storage::{BlobAccessTokenPostOut, BlobServerAccessInfo, BlobServerUrl},
            sys::{
                BucketKey, Challenge, CreateSessionData, CreateSessionReturn, Group, GroupInfo,
                GroupKeysRef, GroupMembership, SaltReturn, SecondFactorAuthData, Session, User,
            },
            tutanota::{
                Body, ConversationEntry, DraftCreateReturn, Mail, MailAddress, MailBox,
                MailDetails, MailDetailsBlob, MailSet, MailSetEntry, MailSetRef, MailboxGroupRoot,
                MoveMailPostOut, Recipients, SpamResults, TutanotaFile,
            },
        },
    },
    type_model_provider::CLIENT_TYPE_MODEL,
    util::BASE64_EXT,
};

use super::{Client, SignIn, TutaError, TutaResult};

const BASE: &str = "https://tuta.test";
pub(crate) const ADDRESS: &str = "ada@tuta.com";
pub(crate) const PASSWORD: &str = "correct horse";
const USER: &str = "OUser------0";
const USER_GROUP: &str = "OUserGroup-0";
const MAIL_GROUP: &str = "OMailGroup-0";
const FOLDERS: &str = "OFolders---0";
const MAILS: &str = "OMails-----0";
const ARCHIVE: &str = "OArchive---0";
const FILES: &str = "OFiles-----0";
const CONVERSATIONS: &str = "OTalks-----0";
const INFOS: &str = "OInfos-----0";
const SAVED_DRAFT: &str = "ODraft-----0";

/// The attribute number of `T::name`.
pub(crate) fn id<T: Entity>(name: &str) -> String {
    let kind = T::type_ref();
    let model = &CLIENT_TYPE_MODEL.apps[&kind.app].types[&kind.type_id];
    model.get_attribute_id_by_attribute_name(name).expect(name)
}

/// The attribute `name` of a `T` in the server's format.
pub(crate) fn get<'a, T: Entity>(json: &'a Value, name: &str) -> &'a Value {
    &json[id::<T>(name)]
}

#[derive(Default)]
struct State {
    /// By path.
    entities: HashMap<String, Value>,
    /// By path without the element id, and sorted by it.
    lists: HashMap<String, BTreeMap<Vec<u8>, Value>>,
    /// The path and body of requests that change something.
    changes: Vec<(String, Value)>,
    access_key: String,
    code_needed: bool,
    signed_in: bool,
    failure: Option<u32>,
    types_hash: String,
    hardware_key_only: bool,
    old_password: bool,
    /// Tokens of mail bodies that no longer work.
    blob_tokens: usize,
    /// Appears when the session is opened again.
    repaired: Option<(String, Value)>,
    blob_requests: usize,
    types_requests: usize,
}

/// The server.
pub(crate) struct FakeTuta {
    state: Mutex<State>,
    random: RandomizerFacade,
    access_token: String,
    user_key: GenericAesKey,
    mail_key: GenericAesKey,
}

/// One mail on the server.
pub(crate) struct FakeMail<'a> {
    pub(crate) number: u8,
    pub(crate) folder: i64,
    pub(crate) subject: &'a str,
    pub(crate) body: &'a str,
    pub(crate) received: u64,
}

impl FakeTuta {
    pub(crate) fn new() -> Arc<Self> {
        let random = RandomizerFacade::from_core(rand_core::OsRng);
        let key = || GenericAesKey::Aes256(Aes256Key::generate(&random));
        let fake = Self {
            state: Mutex::default(),
            access_token: BASE64_URL_SAFE_NO_PAD.encode([7; 25]),
            user_key: key(),
            mail_key: key(),
            random,
        };
        let types = serde_json::to_vec(&CLIENT_TYPE_MODEL.apps).unwrap();
        let hash = tutasdk::crypto::sha256(&types);
        fake.state().types_hash = BASE64_STANDARD.encode(&hash[..5]);
        fake.add_account();
        for (kind, name) in [
            (1, ""),
            (2, ""),
            (3, ""),
            (6, ""),
            (0, "Trips"),
            (8, "Label"),
            (10, ""),
        ] {
            fake.add_folder(kind, name);
        }
        Arc::new(fake)
    }

    pub(crate) fn client(self: &Arc<Self>) -> Client {
        Client::with(BASE, Arc::clone(self) as Arc<dyn RestClient>)
    }

    pub(crate) async fn signed_in(self: &Arc<Self>) -> super::SavedSession {
        let password = SecretString::from(PASSWORD.to_owned());
        match self.client().sign_in(ADDRESS, &password, "test").await {
            Ok(SignIn::Done(session)) => session,
            _ => panic!("must sign in"),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Ask for a code when signing in.
    pub(crate) fn need_code(&self) {
        self.state().code_needed = true;
    }

    pub(crate) fn need_hardware_key(&self) {
        self.state().code_needed = true;
        self.state().hardware_key_only = true;
    }

    pub(crate) fn use_old_password(&self) {
        self.state().old_password = true;
    }

    /// Let the current token for mail bodies expire early.
    pub(crate) fn expire_blob_token(&self) {
        self.state().blob_tokens += 1;
    }

    /// Answer everything with `status` from now on.
    pub(crate) fn fail(&self, status: Option<u32>) {
        self.state().failure = status;
    }

    /// Announce new types.
    pub(crate) fn change_types(&self) {
        self.state().types_hash = "new".to_owned();
    }

    pub(crate) fn changes(&self) -> Vec<(String, Value)> {
        self.state().changes.clone()
    }

    pub(crate) fn blob_requests(&self) -> usize {
        self.state().blob_requests
    }

    pub(crate) fn types_requests(&self) -> usize {
        self.state().types_requests
    }

    pub(crate) fn folder(kind: i64) -> String {
        element(100 + u8::try_from(kind).unwrap())
    }

    pub(crate) fn folder_id(kind: i64) -> String {
        format!("{FOLDERS}/{}", Self::folder(kind))
    }

    pub(crate) fn mail_id(number: u8) -> String {
        format!("{MAILS}/{}", element(number))
    }

    fn encrypt(&self, key: &GenericAesKey, data: &[u8]) -> String {
        let iv = InitializationVector::generate(&self.random);
        BASE64_STANDARD.encode(key.encrypt_data(data, iv).unwrap())
    }

    fn wrap(&self, key: &GenericAesKey, inner: &GenericAesKey) -> String {
        let iv = InitializationVector::generate(&self.random);
        BASE64_STANDARD.encode(key.encrypt_key(inner, iv))
    }

    /// The key and plain text of a value from a request.
    pub(crate) fn decrypt(&self, wrapped_key: &Value, value: &Value) -> Vec<u8> {
        let decode = |value: &Value| BASE64_STANDARD.decode(value.as_str().unwrap()).unwrap();
        let key = self.mail_key.decrypt_aes_key(&decode(wrapped_key)).unwrap();
        key.decrypt_data(&decode(value)).unwrap()
    }

    /// A `T` in the server's format. `values` are plain, and are encrypted with
    /// `key` where the type says so.
    fn make<T: Entity>(&self, key: &GenericAesKey, values: &[(&str, Value)]) -> Value {
        let kind = T::type_ref();
        let model = &CLIENT_TYPE_MODEL.apps[&kind.app].types[&kind.type_id];
        let mut values: HashMap<&str, Value> = values.iter().cloned().collect();
        let mut json = Map::new();
        for (&id, value) in &model.values {
            let name = |value: Value| value.as_str().unwrap().to_owned();
            let value_type = name(serde_json::to_value(&value.value_type).unwrap());
            let optional = serde_json::to_value(value.cardinality).unwrap() == "ZeroOrOne";
            let encoded = match values.remove(value.name.as_str()) {
                Some(plain) if value.encrypted => {
                    let plain = plain.as_str().unwrap().as_bytes();
                    let plain = if value_type == "CompressedString" {
                        EntityFacadeImpl::lz4_compress_plain_bytes(plain).unwrap()
                    } else {
                        plain.to_vec()
                    };
                    json!(self.encrypt(key, &plain))
                }
                Some(plain) => plain,
                None if optional => Value::Null,
                None if value.encrypted => json!(""),
                None => match value_type.as_str() {
                    "Number" | "Date" | "Boolean" => json!("0"),
                    "GeneratedId" => json!("------------"),
                    "CustomId" => json!("AAAAAA"),
                    _ => json!(""),
                },
            };
            json.insert(id.into(), encoded);
        }
        for (&id, association) in &model.associations {
            let value = values.remove(association.name.as_str());
            let empty = || {
                let required = serde_json::to_value(association.cardinality).unwrap() == "One";
                let kind = serde_json::to_value(&association.association_type).unwrap();
                match kind.as_str().unwrap() {
                    _ if !required => json!([]),
                    "ELEMENT_ASSOCIATION" | "LIST_ASSOCIATION" => json!(["------------"]),
                    "AGGREGATION" => panic!("{} is missing", association.name),
                    _ => json!([["------------", "------------"]]),
                }
            };
            json.insert(id.into(), value.unwrap_or_else(empty));
        }
        assert!(values.is_empty(), "unknown attributes: {values:?}");
        Value::Object(json)
    }

    /// An entity that has its own key, which the mail group's key opens.
    fn make_owned<T: Entity>(&self, key: &GenericAesKey, values: &[(&str, Value)]) -> Value {
        let mut values = values.to_vec();
        values.extend([
            ("_ownerGroup", json!(MAIL_GROUP)),
            ("_ownerKeyVersion", json!("0")),
            ("_ownerEncSessionKey", json!(self.wrap(&self.mail_key, key))),
        ]);
        self.make::<T>(key, &values)
    }

    fn new_key(&self) -> GenericAesKey {
        GenericAesKey::Aes256(Aes256Key::generate(&self.random))
    }

    fn put(&self, path: &str, entity: Value) {
        self.state().entities.insert(path.to_owned(), entity);
    }

    fn add_to_list(&self, list: &str, key: Vec<u8>, entity: Value) {
        let mut state = self.state();
        let list = state.lists.entry(list.to_owned()).or_default();
        list.insert(key, entity);
    }

    fn add_account(&self) {
        let none = &self.user_key;
        let former_keys = self.make::<GroupKeysRef>(none, &[]);
        self.put(
            &format!("sys/Group/{MAIL_GROUP}"),
            self.make::<Group>(
                none,
                &[
                    ("_id", json!(MAIL_GROUP)),
                    ("user", json!([USER])),
                    ("formerGroupKeys", json!([former_keys])),
                    ("groupInfo", json!([[INFOS, element(2)]])),
                ],
            ),
        );
        let key = self.new_key();
        let info = self.make::<GroupInfo>(
            &key,
            &[
                ("_id", json!([INFOS, element(1)])),
                ("_ownerGroup", json!(USER_GROUP)),
                ("_ownerKeyVersion", json!("0")),
                (
                    "_ownerEncSessionKey",
                    json!(self.wrap(&self.user_key, &key)),
                ),
                ("mailAddress", json!(ADDRESS)),
                ("group", json!([USER_GROUP])),
            ],
        );
        self.put(&format!("sys/GroupInfo/{INFOS}/{}", element(1)), info);
        self.put(
            &format!("tutanota/MailboxGroupRoot/{MAIL_GROUP}"),
            self.make::<MailboxGroupRoot>(
                none,
                &[
                    ("_id", json!(MAIL_GROUP)),
                    ("mailbox", json!(["OMailbox---0"])),
                ],
            ),
        );
        let key = self.new_key();
        let spam = self.make::<SpamResults>(&key, &[]);
        let sets = self.make::<MailSetRef>(&key, &[("mailSets", json!([FOLDERS]))]);
        self.put(
            "tutanota/MailBox/OMailbox---0",
            self.make_owned::<MailBox>(
                &key,
                &[
                    ("_id", json!("OMailbox---0")),
                    ("mailSets", json!([sets])),
                    ("spamResults", json!([spam])),
                ],
            ),
        );
    }

    fn add_folder(&self, kind: i64, name: &str) {
        let key = self.new_key();
        let element = Self::folder(kind);
        let mut values = vec![
            ("_id", json!([FOLDERS, element])),
            ("folderType", json!(kind.to_string())),
            ("entries", json!([element])),
        ];
        if !name.is_empty() {
            values.push(("name", json!(name)));
        }
        let folder = self.make_owned::<MailSet>(&key, &values);
        self.add_to_list(
            &format!("tutanota/MailSet/{FOLDERS}"),
            BASE64_EXT.decode(&element).unwrap(),
            folder,
        );
    }

    /// Give a mail a kind of key at which the SDK panics.
    pub(crate) fn use_unsupported_key(&self, number: u8) {
        let key = self.new_key();
        let bucket = self.make::<BucketKey>(
            &key,
            &[
                ("groupEncBucketKey", json!(self.wrap(&self.mail_key, &key))),
                ("keyGroup", json!([MAIL_GROUP])),
            ],
        );
        self.change_mail(number, "bucketKey", json!([bucket]));
    }

    /// Set an attribute as the server stores it.
    pub(crate) fn change_mail(&self, number: u8, name: &str, value: Value) {
        let path = format!("tutanota/Mail/{MAILS}/{}", element(number));
        self.state().entities.get_mut(&path).unwrap()[id::<Mail>(name)] = value;
    }

    /// A value that no key opens.
    pub(crate) fn garbage(&self) -> Value {
        json!(self.encrypt(&self.new_key(), b"Secret"))
    }

    /// Hide a mail's content until the session is opened again.
    pub(crate) fn needs_new_keys(&self, number: u8) {
        let path = format!("tutanota/Mail/{MAILS}/{}", element(number));
        let mail = self.state().entities[&path].clone();
        self.state().repaired = Some((path, mail));
        self.change_mail(number, "subject", self.garbage());
    }

    /// Encrypt a folder's name with a key that is lost.
    pub(crate) fn spoil_folder(&self, kind: i64) {
        let name = self.encrypt(&self.new_key(), b"Secret");
        let key = BASE64_EXT.decode(Self::folder(kind)).unwrap();
        let mut state = self.state();
        let folders = state.lists.get_mut(&format!("tutanota/MailSet/{FOLDERS}"));
        let folder = folders.unwrap().get_mut(&key).unwrap();
        folder[id::<MailSet>("name")] = json!(name);
        folder[id::<MailSet>("color")] = json!(name);
    }

    /// Add a mail from Bob to Ada with one attachment.
    pub(crate) fn add_mail(&self, mail: &FakeMail<'_>) {
        let key = self.new_key();
        self.add_mail_with_key(mail, &key, &key);
    }

    /// Add a mail that its key does not open.
    pub(crate) fn add_unreadable_mail(&self, mail: &FakeMail<'_>) {
        self.add_mail_with_key(mail, &self.new_key(), &self.new_key());
    }

    fn add_mail_with_key(&self, mail: &FakeMail<'_>, key: &GenericAesKey, used: &GenericAesKey) {
        let element = element(mail.number);
        let address = |name: &str, address: &str| {
            self.make::<MailAddress>(used, &[("name", json!(name)), ("address", json!(address))])
        };
        let entity = self.make_owned::<Mail>(
            key,
            &[
                ("_id", json!([MAILS, element])),
                ("state", json!("2")),
                ("unread", json!("1")),
                ("receivedDate", json!(mail.received.to_string())),
                ("sender", json!([address("Bob", "bob@example.com")])),
                ("mailDetails", json!([[ARCHIVE, element]])),
                ("attachments", json!([[FILES, element]])),
                ("conversationEntry", json!([[CONVERSATIONS, element]])),
                ("sets", json!([[FOLDERS, Self::folder(mail.folder)]])),
            ],
        );
        let mut entity = entity;
        entity[id::<Mail>("subject")] = json!(self.encrypt(used, mail.subject.as_bytes()));
        self.put(&format!("tutanota/Mail/{MAILS}/{element}"), entity);

        let body = self.make::<Body>(used, &[("compressedText", json!(mail.body))]);
        let recipients = self.make::<Recipients>(
            used,
            &[
                ("toRecipients", json!([address("Ada", ADDRESS)])),
                ("ccRecipients", json!([address("", "eve@example.com")])),
            ],
        );
        let details = self.make::<MailDetails>(
            used,
            &[
                ("authStatus", json!("1")),
                ("recipients", json!([recipients])),
                ("body", json!([body])),
            ],
        );
        let blob = self.make_owned::<MailDetailsBlob>(
            key,
            &[
                ("_id", json!([ARCHIVE, element])),
                ("details", json!([details])),
            ],
        );
        self.put(
            &format!("tutanota/maildetailsblob/{ARCHIVE}/{element}"),
            blob,
        );
        let file = self.new_key();
        let file = self.make_owned::<TutanotaFile>(
            &file,
            &[
                ("_id", json!([FILES, element])),
                ("name", json!("menu.pdf")),
                ("size", json!("1234")),
                ("mimeType", json!("application/pdf")),
            ],
        );
        self.put(&format!("tutanota/File/{FILES}/{element}"), file);
        let conversation = self.make::<ConversationEntry>(
            used,
            &[
                ("_id", json!([CONVERSATIONS, element])),
                ("messageId", json!(format!("<{}@example.com>", mail.number))),
            ],
        );
        self.put(
            &format!("tutanota/ConversationEntry/{CONVERSATIONS}/{element}"),
            conversation,
        );

        let time = u32::try_from(mail.received >> 10).unwrap();
        let mut entry_id = time.to_be_bytes().to_vec();
        entry_id.extend(BASE64_EXT.decode(&element).unwrap());
        let folder = Self::folder(mail.folder);
        let entry = self.make::<MailSetEntry>(
            used,
            &[
                (
                    "_id",
                    json!([folder, BASE64_URL_SAFE_NO_PAD.encode(&entry_id)]),
                ),
                ("mail", json!([[MAILS, element]])),
            ],
        );
        self.add_to_list(&format!("tutanota/MailSetEntry/{folder}"), entry_id, entry);
    }

    fn create_session(&self, request: &Value) -> Value {
        // The passphrase key is not sent, so it is derived from the password again.
        let key = tutasdk::crypto::generate_key_from_passphrase(PASSWORD, [5; 16]);
        let verifier = tutasdk::crypto::crypto_facade::create_auth_verifier(key.clone());
        if get::<CreateSessionData>(request, "authVerifier") != &json!(verifier) {
            return Value::Null;
        }
        let key = GenericAesKey::Aes256(key);
        let member = |group: &str, kind: &str, wrapped: String, info: u8| {
            self.make::<GroupMembership>(
                &key,
                &[
                    ("symEncGKey", json!(wrapped)),
                    ("groupType", json!(kind)),
                    ("group", json!([group])),
                    ("groupInfo", json!([[INFOS, element(info)]])),
                    ("groupMember", json!([[INFOS, element(9)]])),
                ],
            )
        };
        let user_group = member(USER_GROUP, "0", self.wrap(&key, &self.user_key), 1);
        let mail_group = member(
            MAIL_GROUP,
            "5",
            self.wrap(&self.user_key, &self.mail_key),
            2,
        );
        let user = self.make::<User>(
            &key,
            &[
                ("_id", json!(USER)),
                ("userGroup", json!([user_group])),
                ("memberships", json!([mail_group])),
            ],
        );
        self.put(&format!("sys/User/{USER}"), user);

        let code_needed = {
            let mut state = self.state();
            state.access_key = get::<CreateSessionData>(request, "accessKey")
                .as_str()
                .unwrap()
                .to_owned();
            state.signed_in = !state.code_needed;
            state.code_needed
        };
        let kind = if self.state().hardware_key_only {
            "2"
        } else {
            "1"
        };
        let challenge = self.make::<Challenge>(&key, &[("type", json!(kind))]);
        let challenges = if code_needed { vec![challenge] } else { vec![] };
        self.make::<CreateSessionReturn>(
            &key,
            &[
                ("accessToken", json!(self.access_token)),
                ("user", json!([USER])),
                ("challenges", json!(challenges)),
            ],
        )
    }

    fn service(&self, method: &HttpMethod, path: &str, body: &Value) -> Result<Value, u32> {
        let none = &self.user_key;
        Ok(match (method, path) {
            (HttpMethod::GET, "sys/saltservice") => self.make::<SaltReturn>(
                none,
                &[
                    ("salt", json!(BASE64_STANDARD.encode([5; 16]))),
                    (
                        "kdfVersion",
                        json!(if self.state().old_password { "0" } else { "1" }),
                    ),
                ],
            ),
            (HttpMethod::POST, "sys/sessionservice") => match self.create_session(body) {
                Value::Null => return Err(401),
                created => created,
            },
            (HttpMethod::POST, "sys/secondfactorauthservice") => {
                if get::<SecondFactorAuthData>(body, "otpCode") != &json!("12345") {
                    return Err(401);
                }
                self.state().signed_in = true;
                Value::Null
            }
            (HttpMethod::POST, "storage/blobaccesstokenservice") => {
                let server =
                    self.make::<BlobServerUrl>(none, &[("url", json!("https://blob.test"))]);
                let access = self.make::<BlobServerAccessInfo>(
                    none,
                    &[
                        (
                            "blobAccessToken",
                            json!(format!("blob-token{}", self.state().blob_tokens)),
                        ),
                        ("expires", json!("9999999999999")),
                        ("servers", json!([server])),
                    ],
                );
                self.make::<BlobAccessTokenPostOut>(none, &[("blobAccessInfo", json!([access]))])
            }
            (HttpMethod::POST, "tutanota/draftservice") => {
                self.make::<DraftCreateReturn>(none, &[("draft", json!([[MAILS, SAVED_DRAFT]]))])
            }
            (HttpMethod::POST, "tutanota/movemailservice" | "tutanota/simplemovemailservice") => {
                self.make::<MoveMailPostOut>(none, &[])
            }
            (HttpMethod::POST, "tutanota/unreadmailstateservice")
            | (HttpMethod::DELETE, "sys/secondfactorauthservice") => Value::Null,
            _ => return Err(404),
        })
    }

    fn range(&self, path: &str, query: &HashMap<String, String>) -> Value {
        let state = self.state();
        let decode = |id: &str| {
            if path.starts_with("tutanota/MailSetEntry/") {
                BASE64_URL_SAFE_NO_PAD.decode(id).unwrap()
            } else {
                BASE64_EXT.decode(id).unwrap()
            }
        };
        let start = decode(&query["start"]);
        let count = query["count"].parse().unwrap();
        let Some(list) = state.lists.get(path) else {
            return json!([]);
        };
        if query["reverse"] == "true" {
            let before = list.range(..start).rev();
            before.take(count).map(|(_, v)| v.clone()).collect()
        } else {
            let after = list.range(start..);
            after.take(count).map(|(_, v)| v.clone()).collect()
        }
    }

    fn answer(
        &self,
        method: &HttpMethod,
        url: &str,
        headers: &HashMap<String, String>,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, u32> {
        if let Some(status) = self.state().failure {
            return Err(status);
        }
        let (address, query) = url.split_once('?').unwrap_or((url, ""));
        let query: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        if let Some(rest) = address.strip_prefix("https://blob.test/rest/") {
            let mut state = self.state();
            let known = query["blobAccessToken"] == format!("blob-token{}", state.blob_tokens)
                && query["accessToken"] == self.access_token
                && headers.is_empty();
            state.blob_requests += 1;
            let blob = state.entities.get(&format!("{rest}/{}", query["ids"]));
            return match blob {
                Some(blob) if known => Ok(json!([blob]).to_string().into_bytes()),
                _ => Err(403),
            };
        }
        let path = address
            .strip_prefix(&format!("{BASE}/rest/"))
            .ok_or(400u32)?;
        if path == "base/applicationtypesservice" {
            self.state().types_requests += 1;
            let types = serde_json::to_string(&CLIENT_TYPE_MODEL.apps).unwrap();
            let answer = json!({ "applicationTypesHash": "x", "applicationTypesJson": types });
            let answer = answer.to_string();
            return Ok(EntityFacadeImpl::lz4_compress_plain_bytes(answer.as_bytes()).unwrap());
        }
        let is_sign_in = matches!(
            path,
            "sys/saltservice" | "sys/sessionservice" | "sys/secondfactorauthservice"
        );
        if !is_sign_in {
            let authenticated = headers.get("accessToken") == Some(&self.access_token);
            if !authenticated || !self.state().signed_in {
                return Err(401);
            }
        }
        if let Some(id) = path
            .strip_prefix("sys/session/")
            .or_else(|| path.strip_prefix("sys/Session/"))
        {
            return self.session(method, id);
        }
        let body = body.map_or_else(
            || {
                query
                    .get("_body")
                    .map(|body| serde_json::from_str(body).unwrap())
            },
            |body| Some(serde_json::from_slice(&body).unwrap()),
        );
        let body = body.unwrap_or(Value::Null);
        if path.ends_with("service") {
            let answer = self.service(method, path, &body)?;
            if !is_sign_in && !path.starts_with("storage/") {
                self.state().changes.push((path.to_owned(), body));
            }
            return Ok(if answer.is_null() {
                Vec::new()
            } else {
                answer.to_string().into_bytes()
            });
        }
        if path.starts_with("sys/User/") {
            let mut state = self.state();
            if let Some((path, mail)) = state.repaired.take() {
                state.entities.insert(path, mail);
            }
        }
        let found = if query.contains_key("start") {
            Some(self.range(path, &query))
        } else {
            self.state().entities.get(path).cloned()
        };
        found.map(|found| found.to_string().into_bytes()).ok_or(404)
    }

    fn session(&self, method: &HttpMethod, id: &str) -> Result<Vec<u8>, u32> {
        let mut state = self.state();
        if method == &HttpMethod::DELETE {
            state.signed_in = false;
            return Ok(Vec::new());
        }
        let access_key = state.access_key.clone();
        drop(state);
        let (list, element) = id.split_once('/').ok_or(404u32)?;
        let session = self.make::<Session>(
            &self.user_key,
            &[
                ("_id", json!([list, element])),
                ("accessKey", json!(access_key)),
                ("user", json!([USER])),
            ],
        );
        Ok(session.to_string().into_bytes())
    }
}

/// An element id.
fn element(number: u8) -> String {
    BASE64_EXT.encode([1, 1, 1, 1, 1, 1, 1, 1, number])
}

#[async_trait]
impl RestClient for FakeTuta {
    async fn request_binary(
        &self,
        url: String,
        method: HttpMethod,
        options: RestClientOptions,
    ) -> Result<RestResponse, RestClientError> {
        let answer = self.answer(&method, &url, &options.headers, options.body);
        let mut headers = HashMap::new();
        headers.insert("app-types-hash".to_owned(), self.state().types_hash.clone());
        let (status, body) = match answer {
            Ok(body) => (200, Some(body)),
            Err(status) => (status, None),
        };
        Ok(RestResponse {
            status,
            headers,
            body,
        })
    }
}

#[tokio::test]
async fn signing_in_needs_the_right_password() {
    let fake = FakeTuta::new();
    let client = fake.client();
    let wrong = SecretString::from("wrong".to_owned());
    let refused = client.sign_in(ADDRESS, &wrong, "test").await;
    assert!(matches!(refused, Err(TutaError::WrongCredentials)));

    let session = fake.signed_in().await;
    assert_eq!(session.login(), ADDRESS);
    client.check(&session).await.expect("works");
}

#[tokio::test]
async fn a_second_factor_is_asked_for() {
    let fake = FakeTuta::new();
    fake.need_code();
    let client = fake.client();
    let password = SecretString::from(PASSWORD.to_owned());
    let answer = client.sign_in(" Ada@tuta.com ", &password, "test").await;
    let Ok(SignIn::NeedsCode(pending)) = answer else {
        panic!("must ask for a code");
    };
    for wrong in ["000000", "none"] {
        let refused = client.complete_sign_in(&pending, wrong).await;
        assert!(matches!(refused, Err(TutaError::WrongCredentials)));
    }
    let session = client
        .complete_sign_in(&pending, "012 345\n")
        .await
        .expect("right");
    client.check(&session).await.expect("works");
}

#[tokio::test]
async fn accounts_that_cannot_be_used_are_refused() {
    let password = SecretString::from(PASSWORD.to_owned());
    let fake = FakeTuta::new();
    fake.need_hardware_key();
    let refused = fake.client().sign_in(ADDRESS, &password, "test").await;
    assert!(matches!(refused, Err(TutaError::HardwareKeyOnly)));
    let fake = FakeTuta::new();
    fake.use_old_password();
    let refused = fake.client().sign_in(ADDRESS, &password, "test").await;
    assert!(matches!(refused, Err(TutaError::OldPasswordFormat)));
}

#[tokio::test]
async fn a_closed_session_is_refused() -> TutaResult<()> {
    let fake = FakeTuta::new();
    let client = fake.client();
    let session = fake.signed_in().await;
    client.close(&session).await?;
    assert_eq!(client.check(&session).await, Err(TutaError::SessionClosed));
    // Closing it again is fine.
    client.close(&session).await
}
