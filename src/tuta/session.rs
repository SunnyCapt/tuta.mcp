//! A signed-in session: loading and changing mail.

use std::{
    panic::AssertUnwindSafe,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use crypto_primitives::{
    aes::{Aes256Key, InitializationVector},
    key::GenericAesKey,
    randomizer_facade::RandomizerFacade,
};
use futures_util::{FutureExt, StreamExt, stream};
use serde::de::DeserializeOwned;
use tutasdk::{
    CustomId, GeneratedId, IdTupleGenerated, ListLoadDirection, LoggedInSdk, TypeRef,
    crypto::crypto_facade::ResolvedSessionKey,
    entities::{
        // The type of any entity before it is mapped, under its only public name.
        Entity,
        Errors as RawEntity,
        entity_facade::{EntityFacade, EntityFacadeImpl},
        generated::{
            storage::{BlobAccessTokenPostIn, BlobReadData},
            tutanota::{
                BodyTransferAggregatedType, ConversationEntry, DraftCreateData, DraftData, Mail,
                MailAddress, MailAddressTransferAggregatedType, MailDetails, MailDetailsBlob,
                MailDetailsBlobTransferAggregatedType, MailDetailsDraft,
                MailDetailsTransferAggregatedType, MailSet, MailSetEntry,
                MailTransferAggregatedType, MoveMailData, RecipientsTransferAggregatedType,
                TutanotaFile,
            },
        },
    },
    services::{
        ExtraServiceParams,
        generated::{
            storage::BlobAccessTokenService,
            tutanota::{DraftService, MoveMailService},
        },
    },
    util::BASE64_EXT,
};

use super::{
    TutaError, TutaResult,
    rest::{Rest, Route},
};

/// How many messages are loaded at the same time.
const PARALLEL: usize = 8;
/// The most items Tuta returns at once.
const MAX_RANGE: usize = 1000;
/// Larger bodies are cut. The sender can compress them, so that a small mail
/// becomes hundreds of megabytes.
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Get a new token for mail bodies this long before the old one expires.
const TOKEN_MARGIN_MS: u64 = 60_000;
/// Tuta's numbers for the type of a conversation entry.
const NEW_MAIL: i64 = 0;
const REPLY: i64 = 1;

/// A mail's header, and the key to the rest of it.
pub(crate) struct OpenMail {
    /// Without a key, only what Tuta does not encrypt: the sender's address, the
    /// time and most flags. Everything else is empty.
    pub(crate) mail: Mail,
    key: Option<ResolvedSessionKey>,
    /// Set while the keys of the attachments are only in the mail: Tuta's own
    /// client moves them to the attachments when it first sees the mail.
    fresh: Option<RawEntity>,
}

impl OpenMail {
    pub(crate) fn is_readable(&self) -> bool {
        self.key.is_some()
    }
}

/// What a new draft contains.
pub(crate) struct DraftContent {
    pub(crate) from: String,
    pub(crate) to: Vec<String>,
    pub(crate) cc: Vec<String>,
    pub(crate) bcc: Vec<String>,
    pub(crate) subject: String,
    pub(crate) html: String,
    pub(crate) in_reply_to: Option<String>,
}

/// An open session.
pub(crate) struct Session {
    sdk: Arc<LoggedInSdk>,
    rest: Arc<Rest>,
    crypto: EntityFacadeImpl,
    random: RandomizerFacade,
    login: String,
    opened: Instant,
}

impl Session {
    pub(super) fn new(sdk: Arc<LoggedInSdk>, rest: Arc<Rest>, login: &str) -> Self {
        let random = RandomizerFacade::from_core(rand_core::OsRng);
        let crypto = EntityFacadeImpl::new(Arc::clone(&sdk.type_model_provider), random.clone());
        Self {
            sdk,
            rest,
            crypto,
            random,
            login: login.to_owned(),
            opened: Instant::now(),
        }
    }

    /// The signed-in address.
    pub(crate) fn login(&self) -> &str {
        &self.login
    }

    /// When the session was opened. The SDK never reloads the keys it has.
    pub(crate) fn opened(&self) -> Instant {
        self.opened
    }

    /// Whether the server's data types changed since then.
    pub(crate) fn is_outdated(&self) -> bool {
        self.rest.is_outdated()
    }

    /// All folders and labels. The name is empty if it cannot be decrypted.
    pub(crate) async fn mail_sets(&self) -> TutaResult<Vec<MailSet>> {
        let mailbox = self.sdk.mail_facade().load_user_mailbox().await?;
        let list = &mailbox.mailSets.mailSets;
        let raw = self
            .sdk
            .get_entity_client()
            .load_range(
                &MailSet::type_ref(),
                list,
                &GeneratedId::min_id(),
                MAX_RANGE,
                ListLoadDirection::ASC,
            )
            .await?;
        let mut sets = Vec::with_capacity(raw.len());
        for raw in raw {
            sets.push(self.decrypt_or_blank::<MailSet>(raw).await?.0);
        }
        Ok(sets)
    }

    /// The entries of a folder that come after `start`, newest first.
    pub(crate) async fn entries(
        &self,
        folder: &MailSet,
        start: &CustomId,
        count: usize,
    ) -> TutaResult<Vec<MailSetEntry>> {
        let entities = self.sdk.mail_facade().get_crypto_entity_client();
        Ok(entities
            .load_range(
                &folder.entries,
                start,
                count.min(MAX_RANGE),
                ListLoadDirection::DESC,
            )
            .await?)
    }

    /// The headers of `ids`, in the same order, each with its own result.
    pub(crate) async fn mails(&self, ids: Vec<IdTupleGenerated>) -> Vec<TutaResult<OpenMail>> {
        stream::iter(ids)
            .map(|id| async move { self.mail(&id).await })
            .buffered(PARALLEL)
            .collect()
            .await
    }

    /// One mail's header.
    pub(crate) async fn mail(&self, id: &IdTupleGenerated) -> TutaResult<OpenMail> {
        let entities = self.sdk.get_entity_client();
        let raw = entities.load(&Mail::type_ref(), id).await?;
        let (mail, key): (Mail, _) = self.decrypt_or_blank(raw.clone()).await?;
        let fresh = mail.bucketKey.is_some().then_some(raw);
        Ok(OpenMail { mail, key, fresh })
    }

    /// The result of the SDK's check whose key encrypted a mail.
    pub(crate) async fn sender_check(&self, id: &IdTupleGenerated) -> TutaResult<Option<i64>> {
        let entities = self.sdk.mail_facade().get_crypto_entity_client();
        let failures = self.rest.failures();
        let mail: Mail = entities.load(id).await?;
        // Otherwise the SDK would report a forged sender.
        if self.rest.failures() != failures {
            return Err(TutaError::Busy);
        }
        Ok(mail.encryptionAuthStatus)
    }

    /// A mail's body and recipients. They are encrypted with the mail's key.
    pub(crate) async fn details(&self, mail: &OpenMail) -> TutaResult<MailDetails> {
        let mut details = self.whole_details(mail).await?;
        let body = &mut details.body;
        for text in [&mut body.text, &mut body.compressedText]
            .into_iter()
            .flatten()
        {
            if text.len() > MAX_BODY_BYTES {
                let mut end = MAX_BODY_BYTES;
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                text.truncate(end);
                text.shrink_to_fit();
            }
        }
        Ok(details)
    }

    async fn whole_details(&self, mail: &OpenMail) -> TutaResult<MailDetails> {
        let key = Some(mail.key.clone().ok_or(TutaError::Undecryptable)?);
        if let Some(id) = &mail.mail.mailDetailsDraft {
            return Ok(self.load::<MailDetailsDraft>(id, key).await?.0.details);
        }
        let id = mail.mail.mailDetails.as_ref().ok_or(TutaError::NotFound)?;
        let archive = id.list_id.as_str();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_millis());
        let fresh =
            |route: &Route| u128::from(route.expires_ms) > now + u128::from(TOKEN_MARGIN_MS);
        if let Some(route) = self.rest.route(archive).filter(fresh) {
            match self.load::<MailDetailsBlob>(id, key.clone()).await {
                Ok((blob, _)) => return Ok(blob.details),
                Err(error @ (TutaError::Undecryptable | TutaError::SessionClosed)) => {
                    return Err(error);
                }
                // The token or the server may no longer be good.
                Err(_) => self.rest.forget_route(archive, &route.token),
            }
        }
        let mut failure = TutaError::Unexpected;
        let mut token = String::new();
        for route in self.routes(&id.list_id).await? {
            token.clone_from(&route.token);
            self.rest.set_route(archive, route);
            match self.load::<MailDetailsBlob>(id, key.clone()).await {
                Ok((blob, _)) => return Ok(blob.details),
                Err(error) => failure = error,
            }
        }
        self.rest.forget_route(archive, &token);
        Err(failure)
    }

    /// The servers that have an archive of mail bodies.
    async fn routes(&self, archive: &GeneratedId) -> TutaResult<Vec<Route>> {
        let request = BlobAccessTokenPostIn {
            _format: 0,
            archiveDataType: None,
            write: None,
            read: Some(BlobReadData {
                _id: Some(self.aggregate_id()),
                archiveId: archive.clone(),
                instanceListId: None,
                instanceIds: Vec::new(),
            }),
        };
        let access = self
            .sdk
            .get_service_executor()
            .post::<BlobAccessTokenService>(request, ExtraServiceParams::default())
            .await?
            .blobAccessInfo;
        let expires_ms = access.expires.as_millis();
        Ok(access
            .servers
            .into_iter()
            .map(|server| Route {
                server: server.url,
                token: access.blobAccessToken.clone(),
                expires_ms,
            })
            .collect())
    }

    /// The names and sizes of a mail's attachments, each with its own result.
    pub(crate) async fn attachments(&self, open: &OpenMail) -> Vec<TutaResult<TutanotaFile>> {
        stream::iter(open.mail.attachments.clone())
            .map(|id| async move {
                let key = match &open.fresh {
                    Some(raw) => self.attachment_key(raw.clone(), &id).await,
                    None => None,
                };
                Ok(self.load::<TutanotaFile>(&id, key).await?.0)
            })
            .buffered(PARALLEL)
            .collect()
            .await
    }

    /// The key of an attachment from the keys that came with its mail.
    async fn attachment_key(
        &self,
        mut mail: RawEntity,
        attachment: &IdTupleGenerated,
    ) -> Option<ResolvedSessionKey> {
        let provider = &self.sdk.type_model_provider;
        let model = provider.resolve_server_type_ref(&Mail::type_ref())?;
        // The SDK picks the key by the id of the entity that it is given.
        let id = model.get_attribute_id_by_attribute_name("_id").ok()?;
        mail.insert(id, attachment.clone().into());
        self.resolve_key(&mail, &Mail::type_ref()).await.ok()
    }

    /// The Message-ID of a mail.
    pub(crate) async fn message_id(&self, mail: &Mail) -> TutaResult<String> {
        let entities = self.sdk.mail_facade().get_crypto_entity_client();
        let entry: ConversationEntry = entities.load(&mail.conversationEntry).await?;
        Ok(entry.messageId)
    }

    pub(crate) async fn set_unread(
        &self,
        ids: Vec<IdTupleGenerated>,
        unread: bool,
    ) -> TutaResult<()> {
        let mail = self.sdk.mail_facade();
        Ok(mail.set_unread_status_for_mails(ids, unread).await?)
    }

    pub(crate) async fn trash(&self, ids: Vec<IdTupleGenerated>) -> TutaResult<()> {
        Ok(self.sdk.mail_facade().trash_mails(ids).await?)
    }

    /// Move mails to `folder`.
    pub(crate) async fn move_to(
        &self,
        folder: &IdTupleGenerated,
        ids: Vec<IdTupleGenerated>,
    ) -> TutaResult<()> {
        // The server wants one request for each list.
        let mut lists: Vec<Vec<IdTupleGenerated>> = Vec::new();
        for id in ids {
            match lists.iter_mut().find(|list| list[0].list_id == id.list_id) {
                Some(list) => list.push(id),
                None => lists.push(vec![id]),
            }
        }
        for mails in lists {
            let request = MoveMailData {
                _format: 0,
                moveReason: None,
                targetFolder: folder.clone(),
                mails,
                excludeMailSet: None,
            };
            self.sdk
                .get_service_executor()
                .post::<MoveMailService>(request, ExtraServiceParams::default())
                .await?;
        }
        Ok(())
    }

    /// Save a new draft, encrypted like Tuta's own client does it.
    pub(crate) async fn save_draft(&self, draft: DraftContent) -> TutaResult<IdTupleGenerated> {
        let group = self
            .sdk
            .mail_facade()
            .get_group_id_for_mail_address(&draft.from)
            .await?;
        let group_key = self.sdk.get_current_sym_group_key(&group).await?;
        let version = i64::try_from(group_key.version).map_err(|_| TutaError::Unexpected)?;
        let session_key = GenericAesKey::Aes256(Aes256Key::generate(&self.random));
        let wrapped = group_key
            .object
            .encrypt_key(&session_key, InitializationVector::generate(&self.random));
        let request = draft_request(draft, &wrapped, version);
        let params = ExtraServiceParams {
            session_key: Some(session_key),
            ..ExtraServiceParams::default()
        };
        let saved = self
            .sdk
            .get_service_executor()
            .post::<DraftService>(request, params)
            .await?;
        Ok(saved.draft)
    }

    async fn load<T: Entity + DeserializeOwned>(
        &self,
        id: &IdTupleGenerated,
        key: Option<ResolvedSessionKey>,
    ) -> TutaResult<(T, ResolvedSessionKey)> {
        let entities = self.sdk.get_entity_client();
        let raw = entities.load(&T::type_ref(), id).await?;
        self.decrypt(raw, key).await
    }

    /// Decrypt an entity, or else leave everything encrypted in it empty. Then
    /// there is no key.
    async fn decrypt_or_blank<T: Entity + DeserializeOwned>(
        &self,
        raw: RawEntity,
    ) -> TutaResult<(T, Option<ResolvedSessionKey>)> {
        match self.decrypt(raw.clone(), None).await {
            Ok((entity, key)) => return Ok((entity, Some(key))),
            Err(TutaError::Undecryptable | TutaError::Unexpected) => {}
            Err(error) => return Err(error),
        }
        tracing::warn!("something in the mailbox cannot be decrypted");
        let mut raw = raw;
        self.blank(&T::type_ref(), &mut raw)?;
        // Nothing is left for the key to decrypt.
        let unused = ResolvedSessionKey {
            session_key: GenericAesKey::Aes256(Aes256Key::generate(&self.random)),
            owner_enc_session_key: Vec::new(),
            owner_key_version: 0,
            sender_identity_pub_key: None,
        };
        Ok((self.decrypt(raw, Some(unused)).await?.0, None))
    }

    /// Remove everything encrypted from an entity.
    fn blank(&self, kind: &TypeRef, raw: &mut RawEntity) -> TutaResult<()> {
        let provider = &self.sdk.type_model_provider;
        let model = provider
            .resolve_server_type_ref(kind)
            .ok_or(TutaError::Unexpected)?;
        for (&id, value) in &model.values {
            if !value.encrypted {
                continue;
            }
            let id = String::from(id);
            let is_null = raw.get(&id).is_none_or(|value| *value == ().into());
            if is_null {
                continue;
            }
            // The SDK does not export the type of the cardinality.
            let cardinality = serde_json::to_value(value.cardinality);
            if cardinality.is_ok_and(|cardinality| cardinality == "ZeroOrOne") {
                raw.insert(id, ().into());
            } else {
                // Tuta's own way to write an empty encrypted value.
                raw.insert(id, String::new().into());
            }
        }
        for (&id, association) in &model.associations {
            let Some(value) = raw.get_mut(&String::from(id)) else {
                continue;
            };
            match association.name.as_str() {
                "sender" | "firstRecipient" => {
                    for address in value.assert_array_mut_ref() {
                        self.blank(&MailAddress::type_ref(), address.assert_dict_mut_ref())?;
                    }
                }
                "bucketKey" | "clientSpamClassifierResult" => value.assert_array_mut_ref().clear(),
                _ => {}
            }
        }
        Ok(())
    }

    /// Decrypt an entity with `key`, or else with its own.
    async fn decrypt<T: Entity + DeserializeOwned>(
        &self,
        raw: RawEntity,
        key: Option<ResolvedSessionKey>,
    ) -> TutaResult<(T, ResolvedSessionKey)> {
        let model = self
            .sdk
            .type_model_provider
            .resolve_server_type_ref(&T::type_ref())
            .ok_or(TutaError::Unexpected)?;
        let key = if let Some(key) = key {
            key
        } else {
            self.resolve_key(&raw, &T::type_ref()).await?
        };
        let plain = self
            .crypto
            .decrypt_and_map(&model, raw, key.clone())
            .map_err(|_| TutaError::Undecryptable)?;
        let entity = self
            .sdk
            .instance_mapper
            .parse_entity(plain)
            .map_err(|_| TutaError::Unexpected)?;
        Ok((entity, key))
    }

    async fn resolve_key(&self, raw: &RawEntity, kind: &TypeRef) -> TutaResult<ResolvedSessionKey> {
        let provider = &self.sdk.type_model_provider;
        let model = provider
            .resolve_server_type_ref(kind)
            .ok_or(TutaError::Unexpected)?;
        let entities = self.sdk.mail_facade().get_crypto_entity_client();
        let failures = self.rest.failures();
        let crypto = entities.get_crypto_facade();
        // The SDK panics on kinds of keys that it does not know yet. That must
        // only cost this one entity.
        let resolving = AssertUnwindSafe(crypto.resolve_session_key(raw, &model));
        match resolving.catch_unwind().await {
            Ok(Ok(Some(key))) => Ok(key),
            // Not about this entity: a request for a key failed.
            _ if self.rest.failures() != failures => Err(TutaError::Busy),
            _ => Err(TutaError::Undecryptable),
        }
    }

    fn aggregate_id(&self) -> CustomId {
        CustomId(BASE64_URL_SAFE_NO_PAD.encode(self.random.generate_random_array::<4>()))
    }
}

/// `wrapped_key` is the draft's key, encrypted with the mail group's key.
fn draft_request(draft: DraftContent, wrapped_key: &[u8], key_version: i64) -> DraftCreateData {
    let address = |address: &String| MailAddressTransferAggregatedType {
        _id: None,
        name: String::new(),
        address: address.clone(),
        contact: None,
        _errors: RawEntity::default(),
    };
    let all = |addresses: &[String]| addresses.iter().map(address).collect();
    let first = draft.to.iter().chain(&draft.cc).chain(&draft.bcc).next();
    let mail = MailTransferAggregatedType {
        _id: None,
        _ownerEncSessionKey: Some(wrapped_key.to_vec()),
        _ownerKeyVersion: Some(key_version),
        _kdfNonce: None,
        subject: draft.subject,
        // Whoever sends it decides in Tuta whether to drop the encryption.
        confidential: true,
        method: 0,
        sender: address(&draft.from),
        firstRecipient: first.map(address),
        _errors: RawEntity::default(),
    };
    let details = MailDetailsTransferAggregatedType {
        _id: None,
        replyTos: Vec::new(),
        recipients: RecipientsTransferAggregatedType {
            _id: None,
            toRecipients: all(&draft.to),
            ccRecipients: all(&draft.cc),
            bccRecipients: all(&draft.bcc),
        },
        body: BodyTransferAggregatedType {
            _id: None,
            text: Some(String::new()),
            compressedText: Some(draft.html),
            _errors: RawEntity::default(),
        },
    };
    DraftCreateData {
        _format: 0,
        conversationType: if draft.in_reply_to.is_some() {
            REPLY
        } else {
            NEW_MAIL
        },
        previousMessageId: draft.in_reply_to,
        draftData: DraftData {
            _id: None,
            mail: Some(mail),
            mailDetailsBlob: Some(MailDetailsBlobTransferAggregatedType {
                _id: None,
                _ownerEncSessionKey: Some(wrapped_key.to_vec()),
                _ownerKeyVersion: Some(key_version),
                _kdfNonce: None,
                details,
            }),
            addedAttachments: Vec::new(),
            removedAttachments: Vec::new(),
            // Replaced by `mail` and `mailDetailsBlob`.
            subject: None,
            bodyText: None,
            compressedBodyText: None,
            senderMailAddress: None,
            senderName: None,
            confidential: None,
            method: None,
            toRecipients: Vec::new(),
            ccRecipients: Vec::new(),
            bccRecipients: Vec::new(),
            replyTos: Vec::new(),
            _errors: RawEntity::default(),
        },
        // Replaced by the keys in `mail` and `mailDetailsBlob`.
        ownerEncSessionKey: None,
        ownerKeyVersion: None,
        _errors: RawEntity::default(),
    }
}

/// The id before which all folder entries up to `ms` come, newest first.
///
/// An entry's id is the time its mail was received, in steps of 1024 ms, and
/// then the mail's id.
pub(crate) fn entries_until(ms: u64) -> CustomId {
    let time = u32::try_from(ms >> 10).unwrap_or(u32::MAX);
    let mut id = [0xFF; 13];
    id[..4].copy_from_slice(&time.to_be_bytes());
    CustomId(BASE64_URL_SAFE_NO_PAD.encode(id))
}

/// Whether `id` can be the id of a mail.
pub(crate) fn is_id(id: &str) -> bool {
    BASE64_EXT.decode(id).is_ok_and(|bytes| bytes.len() == 9)
}
