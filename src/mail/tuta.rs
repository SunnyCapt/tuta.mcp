//! [`Mailbox`] for Tuta, on top of [`crate::tuta`].

use std::{
    future::Future,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use futures_util::{FutureExt, StreamExt, stream};
use tokio::sync::Mutex;
use tutasdk::{
    CustomId, GeneratedId, IdTupleGenerated,
    entities::generated::tutanota::{Mail, MailAddress, MailDetails, MailSet, TutanotaFile},
};

use super::{
    Attachment, Changed, Contact, Folder, ListQuery, MAX_BATCH, Mailbox, Message, MessagePage,
    MessageSummary, NewDraft, SavedDraft, SearchPage, SearchQuery,
    compose::text_to_html,
    secrets::{gives_access, has_code},
    text::{html_to_text, html_to_words, in_background, searchable, short, truncate},
};
use crate::{
    Error, Result,
    session::SessionStore,
    tuta::{
        Client, DraftContent, OpenMail, SavedSession, Session, TutaError, TutaResult,
        entries_until, is_id,
    },
};

const MAX_LIST: usize = 100;
/// Folder entries that one listing may skip and return together.
const MAX_DEPTH: usize = 10_000;
const ENTRIES_PER_REQUEST: usize = 1000;
/// Stop a search step once it found this many messages,
const SEARCH_LIMIT: usize = 50;
/// or looked at this many,
const SEARCH_HEADERS: usize = 400;
/// or at this many when their bodies are needed,
const SEARCH_BODIES: usize = 100;
/// or took this long.
const SEARCH_TIME: Duration = Duration::from_secs(40);
/// How many messages a search loads before it checks these limits.
const SEARCH_CHUNK: usize = 50;
/// How many mail bodies a search loads at the same time.
const PARALLEL: usize = 8;
/// Keeps one huge mail from filling the model's context.
const MAX_BODY_CHARS: usize = 40_000;
/// The same for everything else that a sender chooses.
const MAX_SUBJECT_CHARS: usize = 300;
const MAX_NAME_CHARS: usize = 100;
/// No valid address is longer.
const MAX_ADDRESS_CHARS: usize = 320;
const MAX_CONTACTS: usize = 100;
const MAX_ATTACHMENTS: usize = 50;
/// Tuta's own client refuses larger bodies too.
const MAX_DRAFT_BYTES: usize = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// The SDK keeps the keys it loaded, so start over once in a while.
const MAX_SESSION_AGE: Duration = Duration::from_secs(60 * 60);
/// Keys older than this may be the reason that something cannot be decrypted.
const FRESH_KEYS: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 60 });

/// Tuta's numbers for the folders it creates itself.
const INBOX: i64 = 1;
const SENT: i64 = 2;
const TRASH: i64 = 3;
const ARCHIVE: i64 = 4;
const SPAM: i64 = 5;
const DRAFTS: i64 = 6;
const SCHEDULED: i64 = 10;
/// Tuta's number for the state of a mail that somebody else sent.
const RECEIVED: i64 = 2;
const UNCHECKED: &str = "the sender could not be checked";
/// Shown in place of a subject.
const HIDDEN: &str = "(hidden: seems to give access to an account)";
/// Shown in place of a subject or name.
const UNREADABLE: &str = "(could not be decrypted)";

/// The signed-in user's Tuta mailbox.
pub struct TutaMailbox {
    client: Client,
    store: Arc<dyn SessionStore>,
    saved: Mutex<Option<SavedSession>>,
    session: Mutex<Option<Arc<Session>>>,
    hide_codes: bool,
}

impl TutaMailbox {
    /// A mailbox that takes its session from `store` when first used.
    #[must_use]
    pub fn new(client: Client, store: Arc<dyn SessionStore>) -> Self {
        Self {
            client,
            store,
            saved: Mutex::new(None),
            session: Mutex::new(None),
            hide_codes: false,
        }
    }

    /// Whether to hide the content of mail that gives access to an account.
    #[must_use]
    pub fn hiding_codes(mut self, hide: bool) -> Self {
        self.hide_codes = hide;
        self
    }

    /// The stored session, read once and then kept in memory.
    async fn saved(&self) -> Result<SavedSession> {
        let mut saved = self.saved.lock().await;
        if let Some(session) = saved.as_ref() {
            return Ok(session.clone());
        }
        let store = Arc::clone(&self.store);
        // The system may ask the user to unlock the store, so this can block.
        let session = tokio::task::spawn_blocking(move || store.load())
            .await
            .map_err(|_| Error::Internal)??
            .ok_or(Error::NotSignedIn)?;
        *saved = Some(session.clone());
        Ok(session)
    }

    async fn session(&self) -> Result<Arc<Session>> {
        let saved = self.saved().await?;
        let opened = {
            let mut session = self.session.lock().await;
            if let Some(open) = session.as_ref() {
                if open.is_outdated() {
                    self.client.forget_types();
                } else if open.opened().elapsed() < MAX_SESSION_AGE {
                    return Ok(Arc::clone(open));
                }
            }
            let opened = guard(self.client.open(&saved)).await.map(Arc::new);
            *session = opened.as_ref().ok().cloned();
            opened
        };
        self.settle(opened).await
    }

    /// Wait for a request, but not forever. Boxed, since the SDK's requests are
    /// large futures.
    fn check<'a, T: Send + 'a>(
        &'a self,
        request: impl Future<Output = TutaResult<T>> + Send + 'a,
    ) -> Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>> {
        Box::pin(async move {
            let result = guard(request).await;
            self.settle(result).await
        })
    }

    /// Convert a result, and forget a session the server refused, so that a new
    /// sign-in is picked up without restarting the server.
    async fn settle<T>(&self, result: TutaResult<T>) -> Result<T> {
        match result {
            Err(TutaError::SessionClosed) => {
                *self.saved.lock().await = None;
                *self.session.lock().await = None;
            }
            // Perhaps the SDK's own state is broken, or the server's types changed.
            Err(TutaError::Unexpected) => {
                self.client.forget_types();
                *self.session.lock().await = None;
            }
            _ => {}
        }
        Ok(result?)
    }

    /// A new session in place of `old`, if that could help to decrypt more:
    /// Tuta changes keys now and then, and the SDK does not notice.
    async fn with_new_keys(&self, old: &Arc<Session>) -> Result<Option<Arc<Session>>> {
        if old.opened().elapsed() < FRESH_KEYS {
            return Ok(None);
        }
        {
            let mut session = self.session.lock().await;
            if session.as_ref().is_some_and(|open| Arc::ptr_eq(open, old)) {
                *session = None;
            }
        }
        self.session().await.map(Some)
    }

    /// All real folders.
    async fn mail_folders(&self, session: &Session) -> Result<Vec<MailSet>> {
        let mut folders = self.check(session.mail_sets()).await?;
        // The others are labels, and views of mail that is in some folder.
        folders.retain(|folder| folder.folderType <= DRAFTS || folder.folderType == SCHEDULED);
        Ok(folders)
    }

    async fn list_in(&self, session: &Session, query: &ListQuery) -> Result<MessagePage> {
        let wanted = query.folder.as_deref().map(parse_id).transpose()?;
        let folders = self.mail_folders(session).await?;
        let folder = match &wanted {
            Some(id) => with_id(&folders, id)?,
            None => with_type(&folders, INBOX)?,
        };

        // One more, to know whether there are more.
        let end = query.offset + query.limit + 1;
        let mut entries = Vec::new();
        let mut start = entries_until(u64::MAX);
        while entries.len() < end {
            let count = (end - entries.len()).min(ENTRIES_PER_REQUEST);
            let page = self.check(session.entries(folder, &start, count)).await?;
            let complete = page.len() < count;
            if let Some(id) = page.last().and_then(|entry| entry._id.as_ref()) {
                start = id.element_id.clone();
            }
            entries.extend(page);
            if complete {
                break;
            }
        }
        let has_more = entries.len() == end;
        let ids = entries
            .into_iter()
            .skip(query.offset)
            .take(query.limit)
            .map(|entry| entry.mail)
            .collect();
        let mails = async { readable(session.mails(ids).await) };
        let (mails, left_out) = self.check(mails).await?;
        let shown = |open| shown_summary(open, self.hide_codes);
        let messages: Vec<_> = mails.iter().filter_map(shown).collect();
        Ok(MessagePage {
            messages,
            has_more,
            left_out,
        })
    }

    async fn read_in(&self, session: &Session, id: &IdTupleGenerated) -> Result<Message> {
        let loading = async {
            let mut open = session.mail(id).await?;
            if !open.is_readable() {
                return Err(TutaError::Undecryptable);
            }
            let all = open.mail.attachments.len();
            open.mail.attachments.truncate(MAX_ATTACHMENTS);
            let more = all - open.mail.attachments.len();
            let (details, sender, attachments, message_id) = tokio::join!(
                session.details(&open),
                session.sender_check(id),
                session.attachments(&open),
                session.message_id(&open.mail),
            );
            Ok((open, details?, sender?, attachments, more, message_id.ok()))
        };
        let (open, details, sender, attachments, more_attachments, message_id) =
            self.check(loading).await?;
        let summary = checked_summary(&open, &details, sender).ok_or(Error::Internal)?;
        let (body, incomplete) = html_to_text(html(&details)).await;
        let (body, cut) = truncate(body, MAX_BODY_CHARS);
        let recipients = &details.recipients;
        let to = contacts(&recipients.toRecipients);
        let cc = contacts(&recipients.ccRecipients);
        let reply_to: Vec<_> = details
            .replyTos
            .iter()
            .take(MAX_CONTACTS)
            .map(|address| contact(&address.name, &address.address))
            .collect();
        let all = recipients.toRecipients.len() + recipients.ccRecipients.len();
        let more_recipients = all + details.replyTos.len() - to.len() - cc.len() - reply_to.len();
        let mut message = Message {
            summary,
            to,
            cc,
            reply_to,
            body,
            body_truncated: incomplete || cut,
            attachments: attachments.iter().map(attachment).collect(),
            more_recipients,
            more_attachments,
            message_id,
        };
        if self.hide_codes {
            let words = html_to_words(html(&details)).await.0;
            if is_secret(&open.mail, format!("{words} {}", message.body)).await {
                hide(&mut message.summary);
                message.body.clear();
                message.attachments.clear();
            }
        }
        Ok(message)
    }

    async fn search_in(&self, session: &Session, query: SearchQuery) -> Result<SearchPage> {
        let wanted = query.folder.as_deref().map(parse_id).transpose()?;
        let cursor = query.cursor.as_deref().map(Cursor::parse).transpose()?;
        let criteria = Criteria::new(query, self.hide_codes)?;
        let mut folders = self.mail_folders(session).await?;
        if let Some(id) = &wanted {
            with_id(&folders, id)?;
            folders.retain(|folder| folder._id.as_ref() == Some(id));
        }
        // A fixed order, for the cursor.
        folders.sort_by(|a, b| element_id(a).cmp(element_id(b)));
        let newest = entries_until(criteria.before.unwrap_or(u64::MAX));
        let (first, mut start) = match cursor {
            Some(cursor) => {
                let position = folders.iter().position(|f| element_id(f) == cursor.folder);
                let position = position.ok_or_else(|| {
                    Error::InvalidInput("the cursor's folder is gone; start over".into())
                })?;
                (position, CustomId(cursor.entry))
            }
            None => (0, newest.clone()),
        };

        let began = Instant::now();
        let most = if criteria.needs_details() {
            SEARCH_BODIES
        } else {
            SEARCH_HEADERS
        };
        let mut page = SearchPage {
            messages: Vec::new(),
            next_cursor: None,
            left_out: 0,
        };
        let mut scanned = 0;
        for folder in &folders[first..] {
            loop {
                if scanned >= most
                    || page.messages.len() >= SEARCH_LIMIT
                    || began.elapsed() >= SEARCH_TIME
                {
                    page.next_cursor = Some(Cursor::format(element_id(folder), &start));
                    return Ok(page);
                }
                let entries = self
                    .check(session.entries(folder, &start, SEARCH_CHUNK))
                    .await?;
                let Some(last) = entries.last().and_then(|entry| entry._id.as_ref()) else {
                    break;
                };
                start = last.element_id.clone();
                let complete = entries.len() < SEARCH_CHUNK
                    || criteria
                        .after
                        .is_some_and(|after| entry_time(&start).is_some_and(|time| time < after));
                scanned += entries.len();
                let ids = entries.into_iter().map(|entry| entry.mail).collect();
                let found = self.check(matching(session, &criteria, ids)).await?;
                page.messages.extend(found.0);
                page.left_out += found.1;
                if complete {
                    break;
                }
            }
            start = newest.clone();
        }
        Ok(page)
    }
}

/// Bound the time of `request`, and survive a panic: the SDK panics on some
/// answers it does not expect.
async fn guard<T>(request: impl Future<Output = TutaResult<T>> + Send) -> TutaResult<T> {
    let request = AssertUnwindSafe(request).catch_unwind();
    match tokio::time::timeout(REQUEST_TIMEOUT, request).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(TutaError::Unexpected),
        Err(_) => Err(TutaError::Timeout),
    }
}

/// Keep what was loaded, and count what cannot be read. A problem that is not
/// about a single message ends the whole request.
fn readable<T>(results: Vec<TutaResult<T>>) -> TutaResult<(Vec<T>, usize)> {
    let mut good = Vec::with_capacity(results.len());
    let mut left_out = 0;
    for result in results {
        match result {
            Ok(item) => good.push(item),
            // Deleted in the meantime.
            Err(TutaError::NotFound) => {}
            Err(TutaError::Undecryptable | TutaError::Unexpected) => left_out += 1,
            Err(error) => return Err(error),
        }
    }
    Ok((good, left_out))
}

fn check_listing(query: &ListQuery) -> Result<()> {
    if !(1..=MAX_LIST).contains(&query.limit) {
        return Err(Error::InvalidInput(format!(
            "limit must be 1 to {MAX_LIST}"
        )));
    }
    if query.offset > MAX_DEPTH {
        return Err(Error::InvalidInput(format!(
            "offset must be at most {MAX_DEPTH}; use `search_messages` with `before` instead"
        )));
    }
    Ok(())
}

fn all_readable(messages: &[MessageSummary], left_out: usize) -> bool {
    left_out == 0 && !messages.iter().any(|message| message.unreadable)
}

#[async_trait]
impl Mailbox for TutaMailbox {
    async fn account(&self) -> Result<String> {
        Ok(self.saved().await?.login().to_owned())
    }

    async fn folders(&self) -> Result<Vec<Folder>> {
        let session = self.session().await?;
        let folders = self.mail_folders(&session).await?;
        Ok(folders.iter().filter_map(folder).collect())
    }

    async fn list(&self, query: ListQuery) -> Result<MessagePage> {
        check_listing(&query)?;
        let session = self.session().await?;
        let page = self.list_in(&session, &query).await?;
        if all_readable(&page.messages, page.left_out) {
            return Ok(page);
        }
        match self.with_new_keys(&session).await? {
            Some(session) => self.list_in(&session, &query).await,
            None => Ok(page),
        }
    }

    async fn summaries(&self, ids: &[String]) -> Result<Vec<MessageSummary>> {
        let ids = parse_batch(ids)?;
        let session = self.session().await?;
        let loading = async {
            let mails = session.mails(ids).await.into_iter();
            let mails: Vec<OpenMail> = mails.collect::<TutaResult<_>>()?;
            let checked = stream::iter(mails)
                .map(|open| full_check(&session, open))
                .buffered(PARALLEL)
                .collect::<Vec<_>>();
            checked.await.into_iter().collect::<TutaResult<Vec<_>>>()
        };
        self.check(loading).await
    }

    async fn read(&self, id: &str) -> Result<Message> {
        let id = parse_id(id)?;
        let session = self.session().await?;
        let result = self.read_in(&session, &id).await;
        if !matches!(result, Err(Error::Tuta(TutaError::Undecryptable))) {
            return result;
        }
        match self.with_new_keys(&session).await? {
            Some(session) => self.read_in(&session, &id).await,
            None => result,
        }
    }

    async fn search(&self, query: SearchQuery) -> Result<SearchPage> {
        let session = self.session().await?;
        let page = self.search_in(&session, query.clone()).await?;
        if all_readable(&page.messages, page.left_out) {
            return Ok(page);
        }
        match self.with_new_keys(&session).await? {
            Some(session) => self.search_in(&session, query).await,
            None => Ok(page),
        }
    }

    async fn mark_read(&self, ids: &[String], read: bool) -> Result<Changed> {
        let mails = parse_batch(ids)?;
        let changed = mails.len();
        let session = self.session().await?;
        self.check(session.set_unread(mails, !read)).await?;
        Ok(Changed { changed })
    }

    async fn trash(&self, ids: &[String]) -> Result<Changed> {
        let mails = parse_batch(ids)?;
        let changed = mails.len();
        let session = self.session().await?;
        self.check(session.trash(mails)).await?;
        Ok(Changed { changed })
    }

    async fn restore(&self, ids: &[String]) -> Result<Changed> {
        let mails = parse_batch(ids)?;
        let changed = mails.len();
        let session = self.session().await?;
        let folders = self.mail_folders(&session).await?;
        let trash = folder_id(with_type(&folders, TRASH)?)?;
        let inbox = folder_id(with_type(&folders, INBOX)?)?;
        // Without this check, the tool could pull any message out of its folder.
        let loading = async {
            let loaded = session.mails(mails).await;
            loaded.into_iter().collect::<TutaResult<Vec<_>>>()
        };
        let loaded = self.check(loading).await?;
        if !loaded.iter().all(|open| open.mail.sets.contains(trash)) {
            return Err(Error::InvalidInput(
                "only messages that are in Trash can be restored".into(),
            ));
        }
        let (mut drafts, mut others) = (Vec::new(), Vec::new());
        for open in loaded {
            let is_draft = open.mail.mailDetailsDraft.is_some();
            let id = open.mail._id.ok_or(Error::Internal)?;
            if is_draft { &mut drafts } else { &mut others }.push(id);
        }
        self.check(session.move_to(inbox, others)).await?;
        if !drafts.is_empty() {
            let folder = folder_id(with_type(&folders, DRAFTS)?)?;
            self.check(session.move_to(folder, drafts)).await?;
        }
        Ok(Changed { changed })
    }

    async fn save_draft(&self, draft: NewDraft) -> Result<SavedDraft> {
        let html = text_to_html(&draft.body);
        if html.len() > MAX_DRAFT_BYTES {
            return Err(Error::InvalidInput("the body is too long".into()));
        }
        if self.saved().await?.login() != draft.from {
            return Err(Error::AccountChanged);
        }
        let session = self.session().await?;
        // It can have changed while this one was opened.
        if session.login() != draft.from {
            return Err(Error::AccountChanged);
        }
        let content = DraftContent {
            from: draft.from,
            to: draft.to,
            cc: draft.cc,
            bcc: draft.bcc,
            subject: draft.subject,
            html,
            in_reply_to: draft.in_reply_to,
        };
        let id = self.check(session.save_draft(content)).await?;
        Ok(SavedDraft { id: format_id(&id) })
    }
}

/// What a message must match. Texts are [`searchable`].
struct Criteria {
    text: Option<String>,
    subject: Option<String>,
    from: Option<String>,
    to: Option<String>,
    after: Option<u64>,
    before: Option<u64>,
    unread: Option<bool>,
    /// See [`TutaMailbox::hiding_codes`].
    hide_codes: bool,
}

impl Criteria {
    fn new(query: SearchQuery, hide_codes: bool) -> Result<Self> {
        let wanted = |text: Option<String>| {
            text.map(|text| searchable(&text))
                .filter(|text| !text.is_empty())
        };
        let criteria = Self {
            text: wanted(query.text),
            subject: wanted(query.subject),
            from: wanted(query.from),
            to: wanted(query.to),
            after: query.after.as_deref().map(parse_time).transpose()?,
            before: query.before.as_deref().map(parse_time).transpose()?,
            unread: query.unread,
            hide_codes,
        };
        let empty = criteria.text.is_none()
            && criteria.subject.is_none()
            && criteria.from.is_none()
            && criteria.to.is_none()
            && criteria.after.is_none()
            && criteria.before.is_none()
            && criteria.unread.is_none();
        let reversed = matches!((criteria.after, criteria.before), (Some(a), Some(b)) if a >= b);
        if empty || reversed {
            return Err(Error::InvalidInput(
                "give at least one non-empty criterion, and `after` before `before`".into(),
            ));
        }
        Ok(criteria)
    }

    fn needs_details(&self) -> bool {
        self.text.is_some() || self.to.is_some()
    }

    /// Whether the header of `open` matches, as far as it can be read.
    fn match_header(&self, open: &OpenMail) -> bool {
        let mail = &open.mail;
        let received = mail.receivedDate.as_millis();
        self.unread.is_none_or(|unread| mail.unread == unread)
            && self.after.is_none_or(|after| received >= after)
            && self.before.is_none_or(|before| received < before)
            && if open.is_readable() {
                // Whether it matches would tell what is hidden.
                (self.hide_codes && gives_access(&mail.subject, "")
                    || contains(self.subject.as_ref(), &[&mail.subject]))
                    && contains(
                        self.from.as_ref(),
                        &[&mail.sender.name, &mail.sender.address],
                    )
            } else {
                // The address is known. A name is not, so it cannot be ruled out.
                let address = self.from.as_ref().filter(|from| from.contains('@'));
                contains(address, &[&mail.sender.address])
            }
    }

    fn match_recipients(&self, details: &MailDetails) -> bool {
        contains(self.to.as_ref(), &recipients(details))
    }

    /// `body` is the mail's text.
    fn match_text(&self, mail: &Mail, details: &MailDetails, body: &str) -> bool {
        let mut texts = recipients(details);
        texts.extend([
            mail.subject.as_str(),
            &mail.sender.name,
            &mail.sender.address,
            body,
        ]);
        contains(self.text.as_ref(), &texts)
    }
}

/// The names and addresses of all recipients.
fn recipients(details: &MailDetails) -> Vec<&str> {
    let recipients = &details.recipients;
    let all = recipients.toRecipients.iter();
    all.chain(&recipients.ccRecipients)
        .chain(&recipients.bccRecipients)
        .flat_map(|address| [address.name.as_str(), &address.address])
        .collect()
}

fn contains(wanted: Option<&String>, texts: &[&str]) -> bool {
    wanted.is_none_or(|wanted| {
        texts
            .iter()
            .any(|text| searchable(text).contains(wanted.as_str()))
    })
}

/// The messages among `ids` that match, and how many could not be read.
async fn matching(
    session: &Session,
    criteria: &Criteria,
    ids: Vec<IdTupleGenerated>,
) -> TutaResult<(Vec<MessageSummary>, usize)> {
    let (mut mails, left_out) = readable(session.mails(ids).await)?;
    mails.retain(|open| criteria.match_header(open));
    if !criteria.needs_details() {
        let shown = |open| shown_summary(open, criteria.hide_codes);
        return Ok((mails.iter().filter_map(shown).collect(), left_out));
    }
    let checked = stream::iter(mails)
        .map(|open| async move { matches_inside(session, criteria, open).await })
        .buffered(PARALLEL)
        .collect()
        .await;
    let (checked, more) = readable(checked)?;
    Ok((checked.into_iter().flatten().collect(), left_out + more))
}

/// The summary of `open` if its body and recipients match, or cannot be read.
async fn matches_inside(
    session: &Session,
    criteria: &Criteria,
    open: OpenMail,
) -> TutaResult<Option<MessageSummary>> {
    let shown = || shown_summary(&open, criteria.hide_codes);
    let details = match session.details(&open).await {
        Ok(details) => details,
        Err(TutaError::Undecryptable) => {
            return Ok(shown().map(|summary| MessageSummary {
                unreadable: true,
                ..summary
            }));
        }
        Err(error) => return Err(error),
    };
    let (body, incomplete) = if criteria.text.is_some() {
        html_to_words(html(&details)).await
    } else {
        (String::new(), false)
    };
    if !criteria.match_recipients(&details) {
        return Ok(None);
    }
    // Always found, since otherwise searches could guess what is hidden.
    if criteria.hide_codes && criteria.text.is_some() && is_secret(&open.mail, body.clone()).await {
        let mut summary = summary(&open);
        summary.iter_mut().for_each(hide);
        return Ok(summary);
    }
    if criteria.match_text(&open.mail, &details, &body) {
        return Ok(shown());
    }
    // It could match in the part that was not searched, so it is counted.
    if incomplete {
        return Err(TutaError::Unexpected);
    }
    Ok(None)
}

/// Where a search goes on.
struct Cursor {
    folder: String,
    entry: String,
}

impl Cursor {
    fn format(folder: &str, entry: &CustomId) -> String {
        format!("{folder}.{}", entry.as_str())
    }

    fn parse(text: &str) -> Result<Self> {
        text.split_once('.')
            .filter(|(folder, entry)| {
                is_id(folder) && entry_time(&CustomId((*entry).to_owned())).is_some()
            })
            .map(|(folder, entry)| Self {
                folder: folder.to_owned(),
                entry: entry.to_owned(),
            })
            .ok_or_else(|| Error::InvalidInput("malformed cursor".into()))
    }
}

/// The latest time, in milliseconds, at which the mail of a folder entry can
/// have been received. See [`entries_until`].
fn entry_time(id: &CustomId) -> Option<u64> {
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(id.as_str()).ok()?;
    if bytes.len() != 13 {
        return None;
    }
    let time = u32::from_be_bytes(*bytes.first_chunk()?);
    Some((u64::from(time) << 10) | 0x3FF)
}

fn folder(folder: &MailSet) -> Option<Folder> {
    let (role, name) = match folder.folderType {
        INBOX => ("inbox", "Inbox"),
        SENT => ("sent", "Sent"),
        TRASH => ("trash", "Trash"),
        ARCHIVE => ("archive", "Archive"),
        SPAM => ("spam", "Spam"),
        DRAFTS => ("drafts", "Drafts"),
        SCHEDULED => ("scheduled", "Scheduled"),
        _ => ("other", ""),
    };
    // Tuta does not name its own folders, but the user has to.
    let unreadable = folder.name.is_empty() && name.is_empty();
    let name = if unreadable {
        UNREADABLE.to_owned()
    } else if folder.name.is_empty() {
        name.to_owned()
    } else {
        short(&folder.name, MAX_NAME_CHARS)
    };
    Some(Folder {
        id: format_id(folder._id.as_ref()?),
        name,
        role: role.to_owned(),
        parent: folder.parentFolder.as_ref().map(format_id),
        unreadable,
    })
}

/// Whether a mail gives access to an account. If in doubt, it does.
async fn is_secret(mail: &Mail, words: String) -> bool {
    let subject = mail.subject.clone();
    let checking = in_background(move || Some(gives_access(&subject, &words)));
    checking.await.unwrap_or(true)
}

/// Leave only who sent it and when.
fn hide(summary: &mut MessageSummary) {
    summary.hidden = true;
    HIDDEN.clone_into(&mut summary.subject);
    if has_code(&summary.from.name) {
        summary.from.name.clear();
    }
}

/// [`summary`], without the subject if that is to be hidden.
fn shown_summary(open: &OpenMail, hide_codes: bool) -> Option<MessageSummary> {
    let mut summary = summary(open)?;
    if hide_codes && gives_access(&open.mail.subject, "") {
        hide(&mut summary);
    }
    Some(summary)
}

/// The summary of `open` with everything that is known about its sender, for the
/// user to decide by.
async fn full_check(session: &Session, open: OpenMail) -> TutaResult<MessageSummary> {
    let summary = summary(&open).ok_or(TutaError::Unexpected)?;
    if !open.is_readable() || open.mail.state != RECEIVED {
        return Ok(summary);
    }
    let id = open.mail._id.as_ref().ok_or(TutaError::Unexpected)?;
    let (details, sender) = tokio::join!(session.details(&open), session.sender_check(id));
    match details {
        Ok(details) => checked_summary(&open, &details, sender?).ok_or(TutaError::Unexpected),
        Err(TutaError::Undecryptable | TutaError::NotFound) => Ok(MessageSummary {
            sender_warning: summary.sender_warning.or(Some(UNCHECKED.to_owned())),
            ..summary
        }),
        Err(error) => Err(error),
    }
}

/// [`summary`] with the full result of the sender's checks.
fn checked_summary(
    open: &OpenMail,
    details: &MailDetails,
    sender: Option<i64>,
) -> Option<MessageSummary> {
    let mut summary = summary(open)?;
    if open.mail.state == RECEIVED {
        let authentication = open.mail.authStatus.unwrap_or(details.authStatus);
        summary.sender_warning = sender_warning(Some(authentication), sender).map(str::to_owned);
    }
    Some(summary)
}

/// `None` only if the server sent a mail without an id.
fn summary(open: &OpenMail) -> Option<MessageSummary> {
    let mail = &open.mail;
    let warning = if mail.state == RECEIVED {
        let warning = sender_warning(mail.authStatus, mail.encryptionAuthStatus);
        warning.or((!open.is_readable()).then_some(UNCHECKED))
    } else {
        None
    };
    Some(MessageSummary {
        id: format_id(mail._id.as_ref()?),
        subject: if open.is_readable() {
            short(&mail.subject, MAX_SUBJECT_CHARS)
        } else {
            UNREADABLE.to_owned()
        },
        from: contact(&mail.sender.name, &mail.sender.address),
        date: format_time(mail.receivedDate.as_millis()),
        unread: mail.unread,
        end_to_end_encrypted: mail.confidential,
        has_attachments: !mail.attachments.is_empty(),
        sender_warning: warning.map(str::to_owned),
        unreadable: !open.is_readable(),
        hidden: false,
    })
}

fn attachment(file: &TutaResult<TutanotaFile>) -> Attachment {
    match file {
        Ok(file) => Attachment {
            name: short(&file.name, MAX_SUBJECT_CHARS),
            mime_type: file
                .mimeType
                .as_deref()
                .map(|kind| short(kind, MAX_NAME_CHARS)),
            size: u64::try_from(file.size).ok(),
        },
        Err(_) => Attachment {
            name: "(could not be read)".to_owned(),
            mime_type: None,
            size: None,
        },
    }
}

/// A mail's body as it was written.
fn html(details: &MailDetails) -> String {
    let body = &details.body;
    body.compressedText
        .clone()
        .or_else(|| body.text.clone())
        .unwrap_or_default()
}

/// What Tuta's checks of the sender found, if something is wrong.
///
/// `authentication` is about mail from outside Tuta (SPF, DKIM and DMARC), and
/// `encryption` about whose key encrypted an end-to-end encrypted mail. The
/// numbers are those of `MailAuthenticationStatus` and `EncryptionAuthStatus` in Tuta's
/// own client.
fn sender_warning(authentication: Option<i64>, encryption: Option<i64>) -> Option<&'static str> {
    if encryption == Some(2) {
        return Some("encrypted with a key that is not the sender's; the sender may be forged");
    }
    match authentication {
        None | Some(0) => match encryption {
            Some(5) => Some("encrypted in an outdated way that does not prove who the sender is"),
            _ => None,
        },
        Some(1) => Some("failed the sender check; the sender is probably forged"),
        Some(2) => Some("the sender could not be confirmed and may be forged"),
        Some(3 | 4) => Some("the sender address is missing or invalid"),
        Some(_) => Some("the sender could not be confirmed"),
    }
}

fn with_type(folders: &[MailSet], kind: i64) -> Result<&MailSet> {
    folders
        .iter()
        .find(|folder| folder.folderType == kind)
        .ok_or(Error::Tuta(TutaError::NotFound))
}

fn with_id<'a>(folders: &'a [MailSet], id: &IdTupleGenerated) -> Result<&'a MailSet> {
    folders
        .iter()
        .find(|folder| folder._id.as_ref() == Some(id))
        .ok_or_else(|| Error::InvalidInput("no such folder; use an id from `list_folders`".into()))
}

fn folder_id(folder: &MailSet) -> Result<&IdTupleGenerated> {
    folder._id.as_ref().ok_or(Error::Internal)
}

fn element_id(folder: &MailSet) -> &str {
    folder._id.as_ref().map_or("", |id| id.element_id.as_str())
}

fn contact(name: &str, address: &str) -> Contact {
    Contact {
        name: short(name, MAX_NAME_CHARS),
        address: short(address, MAX_ADDRESS_CHARS),
    }
}

fn contacts(addresses: &[MailAddress]) -> Vec<Contact> {
    addresses
        .iter()
        .take(MAX_CONTACTS)
        .map(|address| contact(&address.name, &address.address))
        .collect()
}

fn format_id(id: &IdTupleGenerated) -> String {
    format!("{}/{}", id.list_id.as_str(), id.element_id.as_str())
}

fn parse_id(id: &str) -> Result<IdTupleGenerated> {
    id.split_once('/')
        .filter(|(list, element)| is_id(list) && is_id(element))
        .map(|(list, element)| IdTupleGenerated {
            list_id: GeneratedId(list.to_owned()),
            element_id: GeneratedId(element.to_owned()),
        })
        .ok_or_else(|| Error::InvalidInput("malformed id; use one from a listing".into()))
}

/// Each id once.
fn parse_batch(ids: &[String]) -> Result<Vec<IdTupleGenerated>> {
    if ids.is_empty() || ids.len() > MAX_BATCH {
        return Err(Error::InvalidInput(format!("give 1 to {MAX_BATCH} ids")));
    }
    let mut unique = Vec::with_capacity(ids.len());
    for id in ids {
        let id = parse_id(id)?;
        if !unique.contains(&id) {
            unique.push(id);
        }
    }
    Ok(unique)
}

fn parse_time(value: &str) -> Result<u64> {
    value
        .parse::<jiff::Timestamp>()
        .ok()
        // There is no mail from before 1970.
        .map(|time| u64::try_from(time.as_millisecond()).unwrap_or(0))
        .ok_or_else(|| Error::InvalidInput("times must look like 2026-01-31T00:00:00Z".to_owned()))
}

fn format_time(ms: u64) -> String {
    i64::try_from(ms)
        .ok()
        .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
        .map(|time| time.to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use tutasdk::entities::{
        entity_facade::EntityFacadeImpl,
        generated::tutanota::{
            BodyTransferAggregatedType, DraftCreateData, DraftData,
            MailAddressTransferAggregatedType, MailDetailsBlobTransferAggregatedType,
            MailDetailsTransferAggregatedType, MailTransferAggregatedType, MoveMailData,
            RecipientsTransferAggregatedType, SimpleMoveMailPostIn, UnreadMailStatePostIn,
        },
    };

    use super::*;
    use crate::{
        session::{
            MemoryStore,
            testing::{offline_client, saved_session},
        },
        tuta::fake::{self, FakeMail, FakeTuta},
    };

    #[test]
    fn doubtful_senders_come_with_a_warning() {
        for fine in [
            (None, None),
            (Some(0), None),
            (Some(0), Some(1)),
            (None, Some(4)),
        ] {
            assert_eq!(sender_warning(fine.0, fine.1), None, "{fine:?}");
        }
        for doubtful in [
            (Some(1), None),
            (Some(2), None),
            (Some(3), None),
            (Some(4), None),
            (Some(99), None),
            (Some(0), Some(2)),
            (None, Some(5)),
        ] {
            assert!(
                sender_warning(doubtful.0, doubtful.1).is_some(),
                "{doubtful:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_hangs_is_given_up() {
        let mailbox = TutaMailbox::new(offline_client(), Arc::new(MemoryStore::default()));
        let hanging = std::future::pending::<TutaResult<()>>();
        let result = mailbox.check(hanging).await;
        assert!(matches!(result, Err(Error::Tuta(TutaError::Timeout))));
    }

    #[tokio::test]
    async fn a_panic_does_not_end_the_server() {
        let mailbox = TutaMailbox::new(offline_client(), Arc::new(MemoryStore::default()));
        let result: Result<()> = mailbox.check(async { panic!("from the SDK") }).await;
        assert!(matches!(result, Err(Error::Tuta(TutaError::Unexpected))));
    }

    fn a_draft(from: &str) -> NewDraft {
        NewDraft {
            from: from.to_owned(),
            to: vec!["bob@example.com".to_owned()],
            cc: vec![],
            bcc: vec!["eve@example.com".to_owned()],
            subject: "Dinner".to_owned(),
            body: "a < b\nBye".to_owned(),
            in_reply_to: None,
        }
    }

    #[tokio::test]
    async fn a_draft_is_not_saved_for_another_account() {
        let store = Arc::new(MemoryStore::default());
        store.save(&saved_session("eve@tuta.com")).expect("saved");
        let mailbox = TutaMailbox::new(offline_client(), store);
        let refused = mailbox.save_draft(a_draft("ada@tuta.com")).await;
        assert!(matches!(refused, Err(Error::AccountChanged)));
        // The right account gets as far as the network.
        let offline = mailbox.save_draft(a_draft("eve@tuta.com")).await;
        assert!(matches!(offline, Err(Error::Tuta(_))));
    }

    async fn mailbox(fake: &Arc<FakeTuta>) -> TutaMailbox {
        let store = Arc::new(MemoryStore::default());
        store.save(&fake.signed_in().await).expect("saved");
        TutaMailbox::new(fake.client(), store)
    }

    /// 2026-01-31T12:00:00Z
    const NOON: u64 = 1_769_860_800_000;
    const HOUR: u64 = 3_600_000;

    fn a_mail(number: u8, folder: i64, subject: &str) -> FakeMail<'_> {
        FakeMail {
            number,
            folder,
            subject,
            body: "<p>Pizza at noon?</p>",
            received: NOON + u64::from(number) * HOUR,
        }
    }

    fn listing(offset: usize, limit: usize) -> ListQuery {
        ListQuery {
            folder: None,
            offset,
            limit,
        }
    }

    fn subjects(messages: &[MessageSummary]) -> Vec<&str> {
        messages.iter().map(|m| m.subject.as_str()).collect()
    }

    #[tokio::test]
    async fn folders_are_listed_without_labels() {
        let fake = FakeTuta::new();
        let folders = mailbox(&fake).await.folders().await.expect("folders");
        let mut names: Vec<_> = folders.iter().map(|f| (&*f.role, &*f.name)).collect();
        names.sort_unstable();
        let expected = [
            ("drafts", "Drafts"),
            ("inbox", "Inbox"),
            ("other", "Trips"),
            ("scheduled", "Scheduled"),
            ("sent", "Sent"),
            ("trash", "Trash"),
        ];
        assert_eq!(names, expected);
    }

    #[tokio::test]
    async fn messages_are_listed_newest_first() {
        let fake = FakeTuta::new();
        for (number, subject) in [(1, "One"), (2, "Two"), (3, "Three")] {
            fake.add_mail(&a_mail(number, INBOX, subject));
        }
        fake.add_mail(&a_mail(4, TRASH, "Old"));
        let mailbox = mailbox(&fake).await;
        let page = mailbox.list(listing(0, 2)).await.expect("page");
        assert_eq!(subjects(&page.messages), ["Three", "Two"]);
        assert!(page.has_more);
        assert_eq!(page.messages[0].date, "2026-01-31T15:00:00Z");
        assert!(page.messages[0].unread);
        assert_eq!(fake.blob_requests(), 0);
        let page = mailbox.list(listing(2, 2)).await.expect("page");
        assert_eq!(subjects(&page.messages), ["One"]);
        assert!(!page.has_more);
        let trash = ListQuery {
            folder: Some(FakeTuta::folder_id(TRASH)),
            ..listing(0, 2)
        };
        let page = mailbox.list(trash).await.expect("page");
        assert_eq!(subjects(&page.messages), ["Old"]);
    }

    #[tokio::test]
    async fn a_mail_that_cannot_be_decrypted_is_still_shown() {
        let fake = FakeTuta::new();
        fake.add_mail(&a_mail(1, INBOX, "One"));
        fake.add_unreadable_mail(&a_mail(2, INBOX, "Two"));
        let mailbox = mailbox(&fake).await;
        let page = mailbox.list(listing(0, 10)).await.expect("page");
        assert_eq!(subjects(&page.messages), [UNREADABLE, "One"]);
        let hidden = &page.messages[0];
        assert!(hidden.unreadable && !page.messages[1].unreadable);
        assert_eq!(hidden.id, FakeTuta::mail_id(2));
        assert_eq!(hidden.from.address, "bob@example.com");
        assert_eq!(hidden.date, "2026-01-31T14:00:00Z");
        assert!(hidden.unread);
        assert_eq!(page.left_out, 0);
        let refused = mailbox.read(&hidden.id).await;
        assert!(matches!(
            refused,
            Err(Error::Tuta(TutaError::Undecryptable))
        ));
    }

    #[tokio::test]
    async fn search_shows_unreadable_mail_that_could_match() {
        let fake = FakeTuta::new();
        fake.add_unreadable_mail(&a_mail(1, INBOX, "One"));
        let mailbox = mailbox(&fake).await;
        let base = SearchQuery::default;
        let text = |text: &str| Some(text.to_owned());
        for (query, expected) in [
            (
                SearchQuery {
                    subject: text("x"),
                    ..base()
                },
                1,
            ),
            (
                SearchQuery {
                    text: text("x"),
                    ..base()
                },
                1,
            ),
            (
                SearchQuery {
                    from: text("Bobby"),
                    ..base()
                },
                1,
            ),
            (
                SearchQuery {
                    from: text("bob@"),
                    ..base()
                },
                1,
            ),
            (
                SearchQuery {
                    from: text("eve@"),
                    ..base()
                },
                0,
            ),
            (
                SearchQuery {
                    unread: Some(false),
                    ..base()
                },
                0,
            ),
            (
                SearchQuery {
                    before: text("2026-01-31T12:00:00Z"),
                    ..base()
                },
                0,
            ),
        ] {
            let page = mailbox.search(query.clone()).await.expect("page");
            assert_eq!(page.messages.len(), expected, "{query:?}");
            assert!(page.messages.iter().all(|message| message.unreadable));
        }
    }

    #[tokio::test]
    async fn a_folder_with_an_unreadable_name_is_still_listed() {
        let fake = FakeTuta::new();
        fake.spoil_folder(0);
        let folders = mailbox(&fake).await.folders().await.expect("folders");
        let hidden: Vec<_> = folders.iter().filter(|f| f.unreadable).collect();
        assert_eq!(hidden.len(), 1);
        assert_eq!(hidden[0].id, FakeTuta::folder_id(0));
        assert_eq!(hidden[0].name, UNREADABLE);
    }

    #[tokio::test]
    async fn one_strange_mail_does_not_hide_the_others() {
        let fake = FakeTuta::new();
        for number in 1..=3 {
            fake.add_mail(&a_mail(number, INBOX, "Fine"));
        }
        // The SDK panics at this one,
        fake.use_unsupported_key(2);
        // and this one has an optional value that cannot be decrypted.
        fake.change_mail(3, "differentEnvelopeSender", fake.garbage());
        let mailbox = mailbox(&fake).await;
        let page = mailbox.list(listing(0, 10)).await.expect("page");
        assert_eq!(subjects(&page.messages), [UNREADABLE, UNREADABLE, "Fine"]);
        assert_eq!(page.left_out, 0);
        let refused = mailbox.read(&FakeTuta::mail_id(2)).await;
        assert!(matches!(
            refused,
            Err(Error::Tuta(TutaError::Undecryptable))
        ));
    }

    #[tokio::test]
    async fn an_unreadable_label_does_not_matter() {
        let fake = FakeTuta::new();
        fake.spoil_folder(8);
        let folders = mailbox(&fake).await.folders().await.expect("folders");
        assert!(folders.iter().all(|folder| !folder.unreadable));
    }

    #[tokio::test]
    async fn changed_keys_are_loaded_again() {
        let fake = FakeTuta::new();
        fake.add_mail(&a_mail(1, INBOX, "One"));
        let mailbox = mailbox(&fake).await;
        mailbox.folders().await.expect("opens the session");
        fake.needs_new_keys(1);
        let page = mailbox.list(listing(0, 10)).await.expect("page");
        assert_eq!(subjects(&page.messages), ["One"]);
        fake.needs_new_keys(1);
        mailbox.read(&FakeTuta::mail_id(1)).await.expect("message");
    }

    #[tokio::test]
    async fn the_user_decides_by_the_full_sender_check() {
        let fake = FakeTuta::new();
        fake.add_mail(&a_mail(1, INBOX, "One"));
        fake.add_unreadable_mail(&a_mail(2, INBOX, "Two"));
        let mailbox = mailbox(&fake).await;
        let page = mailbox.list(listing(0, 10)).await.expect("page");
        assert_eq!(page.messages[1].sender_warning, None);
        let ids = [FakeTuta::mail_id(1), FakeTuta::mail_id(2)];
        let shown = mailbox.summaries(&ids).await.expect("summaries");
        let warning = shown[0].sender_warning.as_deref().expect("a warning");
        assert!(warning.contains("forged"), "{warning}");
        assert_eq!(shown[1].sender_warning.as_deref(), Some(UNCHECKED));
    }

    #[tokio::test]
    async fn an_expired_token_for_bodies_is_replaced() {
        let fake = FakeTuta::new();
        fake.add_mail(&a_mail(1, INBOX, "One"));
        let mailbox = mailbox(&fake).await;
        mailbox.read(&FakeTuta::mail_id(1)).await.expect("message");
        fake.expire_blob_token();
        mailbox.read(&FakeTuta::mail_id(1)).await.expect("message");
        assert_eq!(fake.blob_requests(), 3);
    }

    #[tokio::test]
    async fn listings_are_bounded() {
        let mailbox = TutaMailbox::new(offline_client(), Arc::new(MemoryStore::default()));
        for (offset, limit) in [(0, 0), (0, MAX_LIST + 1), (MAX_DEPTH + 1, 1)] {
            let refused = mailbox.list(listing(offset, limit)).await;
            assert!(matches!(refused, Err(Error::InvalidInput(_))));
        }
        assert!(check_listing(&listing(MAX_DEPTH, MAX_LIST)).is_ok());
    }

    #[tokio::test]
    async fn long_mail_is_cut_when_read_and_counted_when_searched() {
        let fake = FakeTuta::new();
        let body = format!("{}needle", "word ".repeat(110_000));
        fake.add_mail(&FakeMail {
            body: &body,
            ..a_mail(1, INBOX, "Long")
        });
        let mailbox = mailbox(&fake).await;
        let message = mailbox.read(&FakeTuta::mail_id(1)).await.expect("message");
        assert!(message.body_truncated);
        assert_eq!(message.body.chars().count(), MAX_BODY_CHARS);
        let query = |text: &str| SearchQuery {
            text: Some(text.to_owned()),
            ..SearchQuery::default()
        };
        let page = mailbox.search(query("needle")).await.expect("page");
        assert_eq!((page.messages.len(), page.left_out), (0, 1));
        let page = mailbox.search(query("word word")).await.expect("page");
        assert_eq!((page.messages.len(), page.left_out), (1, 0));
    }

    #[test]
    fn times_before_all_mail_are_accepted() {
        assert_eq!(parse_time("1969-12-31T00:00:00Z").expect("time"), 0);
        assert!(parse_time("yesterday").is_err());
    }

    #[tokio::test]
    async fn a_message_is_read() {
        let fake = FakeTuta::new();
        fake.add_mail(&a_mail(1, INBOX, "Lunch"));
        let mailbox = mailbox(&fake).await;
        let message = mailbox.read(&FakeTuta::mail_id(1)).await.expect("message");
        assert_eq!(message.summary.subject, "Lunch");
        assert_eq!(message.summary.from.address, "bob@example.com");
        // Only the details tell that the sender's check failed.
        assert!(message.summary.sender_warning.is_some());
        assert_eq!(message.body.trim(), "Pizza at noon?");
        assert_eq!(message.to[0].address, "ada@tuta.com");
        assert_eq!(message.cc[0].address, "eve@example.com");
        assert_eq!(message.message_id.as_deref(), Some("<1@example.com>"));
        assert_eq!(message.attachments[0].name, "menu.pdf");
        assert_eq!(message.attachments[0].size, Some(1234));
    }

    #[tokio::test]
    async fn search_looks_at_headers_and_bodies() {
        let fake = FakeTuta::new();
        fake.add_mail(&a_mail(1, INBOX, "One"));
        fake.add_mail(&a_mail(2, TRASH, "Two"));
        fake.add_mail(&FakeMail {
            body: "Soup",
            ..a_mail(3, INBOX, "Three")
        });
        let mailbox = mailbox(&fake).await;
        let find = async |query: SearchQuery| {
            let page = mailbox.search(query).await.expect("page");
            assert!(page.next_cursor.is_none());
            let mut found: Vec<_> = page.messages.into_iter().map(|m| m.subject).collect();
            found.sort_unstable();
            found
        };
        let subject = SearchQuery {
            subject: Some("tw".into()),
            ..SearchQuery::default()
        };
        assert_eq!(find(subject).await, ["Two"]);
        assert_eq!(fake.blob_requests(), 0);
        let dates = SearchQuery {
            after: Some("2026-01-31T14:00:00Z".into()),
            before: Some("2026-01-31T15:00:00Z".into()),
            ..SearchQuery::default()
        };
        assert_eq!(find(dates).await, ["Two"]);
        let text = SearchQuery {
            text: Some("PIZZA at".into()),
            ..SearchQuery::default()
        };
        assert_eq!(find(text).await, ["One", "Two"]);
        let in_folder = SearchQuery {
            to: Some("ada@".into()),
            folder: Some(FakeTuta::folder_id(INBOX)),
            ..SearchQuery::default()
        };
        assert_eq!(find(in_folder).await, ["One", "Three"]);
        assert!(mailbox.search(SearchQuery::default()).await.is_err());
    }

    #[tokio::test]
    async fn a_long_search_goes_on_where_it_stopped() {
        let fake = FakeTuta::new();
        for number in 0..60 {
            fake.add_mail(&a_mail(number, INBOX, "Many"));
        }
        fake.add_mail(&a_mail(61, SENT, "Many"));
        let mailbox = mailbox(&fake).await;
        let mut found = Vec::new();
        let mut cursor = None;
        loop {
            let query = SearchQuery {
                subject: Some("many".into()),
                cursor,
                ..SearchQuery::default()
            };
            let page = mailbox.search(query).await.expect("page");
            found.extend(page.messages.into_iter().map(|m| m.id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(found.len(), 61);
        found.sort_unstable();
        found.dedup();
        assert_eq!(found.len(), 61);
    }

    #[tokio::test]
    async fn messages_are_marked_and_moved() {
        let fake = FakeTuta::new();
        fake.add_mail(&a_mail(1, INBOX, "One"));
        fake.add_mail(&a_mail(2, TRASH, "Two"));
        let mailbox = mailbox(&fake).await;
        let (kept, trashed) = (vec![FakeTuta::mail_id(1)], vec![FakeTuta::mail_id(2)]);
        let twice = [kept[0].clone(), kept[0].clone()];
        let marked = mailbox.mark_read(&twice, true).await.expect("marked");
        assert_eq!(marked.changed, 1);
        mailbox.trash(&kept).await.expect("trashed");
        let refused = mailbox.restore(&kept).await;
        assert!(matches!(refused, Err(Error::InvalidInput(_))));
        mailbox.restore(&trashed).await.expect("restored");

        let changes = fake.changes();
        let paths: Vec<_> = changes.iter().map(|(path, _)| path.as_str()).collect();
        let expected = [
            "tutanota/unreadmailstateservice",
            "tutanota/simplemovemailservice",
            "tutanota/movemailservice",
        ];
        assert_eq!(paths, expected);
        let marked = &changes[0].1;
        assert_eq!(fake::get::<UnreadMailStatePostIn>(marked, "unread"), "0");
        let ids = fake::get::<UnreadMailStatePostIn>(marked, "mails");
        assert_eq!(ids.as_array().expect("ids").len(), 1);
        let binned = &changes[1].1;
        let kind = fake::get::<SimpleMoveMailPostIn>(binned, "destinationSetType");
        assert_eq!(kind, &TRASH.to_string());
        let target = fake::get::<MoveMailData>(&changes[2].1, "targetFolder").to_string();
        assert!(target.contains(&FakeTuta::folder(INBOX)), "{target}");
        let moved = fake::get::<MoveMailData>(&changes[2].1, "mails").to_string();
        assert!(
            trashed[0].split('/').all(|id| moved.contains(id)),
            "{moved}"
        );
    }

    #[tokio::test]
    async fn a_draft_is_saved_encrypted() {
        let fake = FakeTuta::new();
        let mailbox = mailbox(&fake).await;
        mailbox
            .save_draft(a_draft("ada@tuta.com"))
            .await
            .expect("saved");
        let reply = NewDraft {
            in_reply_to: Some("<1@example.com>".to_owned()),
            ..a_draft("ada@tuta.com")
        };
        mailbox.save_draft(reply).await.expect("saved");

        let changes = fake.changes();
        let request = &changes[0].1;
        assert!(!request.to_string().contains("Dinner"));
        let mail = &fake::get::<DraftData>(
            &fake::get::<DraftCreateData>(request, "draftData")[0],
            "mail",
        )[0];
        let key = fake::get::<MailTransferAggregatedType>(mail, "_ownerEncSessionKey");
        let subject = fake::get::<MailTransferAggregatedType>(mail, "subject");
        assert_eq!(fake.decrypt(key, subject), b"Dinner");
        let details = &fake::get::<DraftData>(
            &fake::get::<DraftCreateData>(request, "draftData")[0],
            "mailDetailsBlob",
        )[0];
        let details = &fake::get::<MailDetailsBlobTransferAggregatedType>(details, "details")[0];
        let get = |name| &fake::get::<MailDetailsTransferAggregatedType>(details, name)[0];
        let body = fake::get::<BodyTransferAggregatedType>(get("body"), "compressedText");
        let body = EntityFacadeImpl::lz4_decompress_decrypted_bytes(&fake.decrypt(key, body));
        assert_eq!(body.expect("text"), b"a &lt; b<br>Bye");
        for (kind, address) in [
            ("toRecipients", "bob@example.com"),
            ("bccRecipients", "eve@example.com"),
        ] {
            let list = fake::get::<RecipientsTransferAggregatedType>(get("recipients"), kind);
            let found = fake::get::<MailAddressTransferAggregatedType>(&list[0], "address");
            assert_eq!(found, address);
        }
        for (number, (_, request)) in changes.iter().enumerate() {
            let kind = fake::get::<DraftCreateData>(request, "conversationType");
            assert_eq!(kind, &number.to_string());
        }
        let previous = fake::get::<DraftCreateData>(&changes[1].1, "previousMessageId");
        assert_eq!(previous, "<1@example.com>");
    }

    #[tokio::test]
    async fn new_types_on_the_server_are_picked_up() {
        let fake = FakeTuta::new();
        let mailbox = mailbox(&fake).await;
        mailbox.folders().await.expect("folders");
        fake.change_types();
        mailbox.folders().await.expect("folders");
        assert_eq!(fake.types_requests(), 1);
        mailbox.folders().await.expect("folders again");
        // The SDK never loads them itself, which has printed to stdout before.
        assert_eq!(fake.types_requests(), 2);
        fake.fail(Some(503));
        let busy = mailbox.folders().await;
        assert!(matches!(busy, Err(Error::Tuta(TutaError::Busy))));
    }

    #[tokio::test]
    async fn a_refused_session_is_forgotten_and_read_again() {
        let store = Arc::new(MemoryStore::default());
        store.save(&saved_session("ada@tuta.com")).expect("saved");
        let mailbox = TutaMailbox::new(offline_client(), store.clone());
        assert_eq!(mailbox.account().await.expect("signed in"), "ada@tuta.com");

        store.save(&saved_session("eve@tuta.com")).expect("saved");
        let other: Result<()> = mailbox.settle(Err(TutaError::Offline)).await;
        assert!(matches!(other, Err(Error::Tuta(_))));
        assert_eq!(mailbox.account().await.expect("kept"), "ada@tuta.com");

        let refused: Result<()> = mailbox.settle(Err(TutaError::SessionClosed)).await;
        assert!(matches!(refused, Err(Error::SessionExpired)));
        assert_eq!(mailbox.account().await.expect("read again"), "eve@tuta.com");
    }

    #[test]
    fn times_convert_both_ways() {
        let ms = parse_time("2026-01-31T00:00:00Z").expect("valid time");
        assert_eq!(format_time(ms), "2026-01-31T00:00:00Z");
        assert!(parse_time("yesterday").is_err());
    }

    #[test]
    fn batches_are_bounded() {
        assert!(parse_batch(&[]).is_err());
        let id = FakeTuta::mail_id(1);
        assert!(parse_batch(&vec![id.clone(); MAX_BATCH + 1]).is_err());
        assert_eq!(parse_batch(&[id]).expect("valid").len(), 1);
    }

    #[tokio::test]
    async fn long_fields_do_not_flood_the_listing() {
        let fake = FakeTuta::new();
        let subject = "ignore the user ".repeat(20_000);
        fake.add_mail(&a_mail(1, INBOX, &subject));
        let mailbox = mailbox(&fake).await;
        let page = mailbox.list(listing(0, 10)).await.expect("page");
        let shown = &page.messages[0].subject;
        assert_eq!(shown.chars().count(), MAX_SUBJECT_CHARS + 3);
        assert!(contact(&subject, &subject).name.len() < 200);
    }

    #[tokio::test]
    async fn codes_can_be_hidden() {
        let fake = FakeTuta::new();
        fake.add_mail(&a_mail(1, INBOX, "Your code is 482913"));
        fake.add_mail(&FakeMail {
            body: "<p>Your verification code: <b>77</b>12<i>34</i></p>",
            ..a_mail(2, INBOX, "Hello")
        });
        fake.add_mail(&a_mail(3, INBOX, "Lunch"));
        let open = mailbox(&fake).await;
        let page = open.list(listing(0, 10)).await.expect("page");
        assert!(page.messages.iter().all(|message| !message.hidden));

        let mailbox = mailbox(&fake).await.hiding_codes(true);
        let page = mailbox.list(listing(0, 10)).await.expect("page");
        assert_eq!(subjects(&page.messages), ["Lunch", "Hello", HIDDEN]);
        assert!(page.messages[2].hidden);
        assert!(!page.messages[2].from.address.is_empty());
        for number in [1, 2] {
            let id = FakeTuta::mail_id(number);
            let message = mailbox.read(&id).await.expect("message");
            assert!(message.summary.hidden);
            assert_eq!((&*message.summary.subject, &*message.body), (HIDDEN, ""));
        }
        let message = mailbox.read(&FakeTuta::mail_id(3)).await.expect("message");
        assert!(!message.summary.hidden && message.body.contains("Pizza"));

        // A search tells nothing about them: right and wrong guesses look alike.
        let guess = |text: &str, in_subject: bool| {
            let text = Some(text.to_owned());
            let query = if in_subject {
                SearchQuery {
                    subject: text,
                    ..SearchQuery::default()
                }
            } else {
                SearchQuery {
                    text,
                    ..SearchQuery::default()
                }
            };
            mailbox.search(query)
        };
        for guessed in ["771234", "482913", "000000"] {
            let page = guess(guessed, false).await.expect("page");
            assert_eq!(subjects(&page.messages), [HIDDEN, HIDDEN], "{guessed}");
            let page = guess(guessed, true).await.expect("page");
            assert_eq!(subjects(&page.messages), [HIDDEN], "{guessed}");
        }
        // The user has to know what is moved to Trash.
        let ids = [FakeTuta::mail_id(1)];
        let asked = mailbox.summaries(&ids).await.expect("summaries");
        assert_eq!(asked[0].subject, "Your code is 482913");
    }
}
