//! Drives the server through a real MCP client, with a mailbox in memory.

#![allow(clippy::unwrap_used)]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use rmcp::{
    ClientHandler, ErrorData, RoleClient, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResult, ClientCapabilities, ClientConfig,
        ElicitRequestParams, ElicitResult, ElicitationAction, Implementation, ProtocolVersion,
    },
    service::{RequestContext, RunningService},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tutamcp::{
    Error, Result,
    cli::{ConfirmMode, ServeOptions},
    mail::{
        Changed, Contact, Folder, ListQuery, Mailbox, Message, MessagePage, MessageSummary,
        NewDraft, SavedDraft, SearchPage, SearchQuery,
    },
    server::{Approver, AuditLog, MailServer, http},
    token::Token,
};

#[derive(Default)]
struct FakeMailbox {
    drafts: Mutex<Vec<NewDraft>>,
    restored: Mutex<Vec<String>>,
    trashed: Mutex<Vec<String>>,
}

fn contact(address: &str) -> Contact {
    Contact {
        name: String::new(),
        address: address.to_owned(),
    }
}

fn message(id: &str) -> Message {
    Message {
        summary: MessageSummary {
            id: id.to_owned(),
            subject: "Lunch".to_owned(),
            from: contact("bob@tuta.com"),
            date: "2026-01-31T12:00:00Z".to_owned(),
            unread: true,
            end_to_end_encrypted: true,
            has_attachments: false,
            sender_warning: (id == "l/forged").then(|| "may be forged".to_owned()),
            unreadable: id == "l/secret",
            hidden: id == "l/code",
        },
        to: vec![contact("ada@tuta.com")],
        cc: vec![contact("eve@tuta.com")],
        reply_to: if id == "l/elsewhere" {
            vec![contact("mallory@example.com")]
        } else {
            vec![]
        },
        body: "Pizza?".to_owned(),
        body_truncated: false,
        attachments: vec![],
        more_recipients: usize::from(id == "l/crowd"),
        more_attachments: 0,
        message_id: Some("parent@tuta.com".to_owned()),
    }
}

fn changed(ids: &[String]) -> Changed {
    Changed { changed: ids.len() }
}

#[async_trait]
impl Mailbox for FakeMailbox {
    async fn account(&self) -> Result<String> {
        Ok("ada@tuta.com".to_owned())
    }
    async fn folders(&self) -> Result<Vec<Folder>> {
        Err(Error::NotSignedIn)
    }
    async fn list(&self, query: ListQuery) -> Result<MessagePage> {
        let id = query.folder.unwrap_or("l/1".to_owned());
        Ok(MessagePage {
            messages: vec![message(&id).summary],
            has_more: false,
            left_out: 0,
        })
    }
    async fn read(&self, id: &str) -> Result<Message> {
        Ok(message(id))
    }
    async fn summaries(&self, ids: &[String]) -> Result<Vec<MessageSummary>> {
        Ok(ids.iter().map(|id| message(id).summary).collect())
    }
    async fn search(&self, _: SearchQuery) -> Result<SearchPage> {
        Ok(SearchPage {
            messages: vec![],
            next_cursor: None,
            left_out: 0,
        })
    }
    async fn mark_read(&self, ids: &[String], _: bool) -> Result<Changed> {
        Ok(changed(ids))
    }
    async fn trash(&self, ids: &[String]) -> Result<Changed> {
        self.trashed.lock().unwrap().extend_from_slice(ids);
        Ok(changed(ids))
    }
    async fn restore(&self, ids: &[String]) -> Result<Changed> {
        self.restored.lock().unwrap().extend_from_slice(ids);
        Ok(changed(ids))
    }
    async fn save_draft(&self, mail: NewDraft) -> Result<SavedDraft> {
        self.drafts.lock().unwrap().push(mail);
        Ok(SavedDraft {
            id: "l/draft".to_owned(),
        })
    }
}

/// How the person at the client reacts to a question.
#[derive(Clone, Copy)]
enum User {
    Approves,
    LeavesTheBoxUnticked,
    Declines,
    /// The client has no way to ask.
    CannotBeAsked,
}

#[derive(Clone)]
struct TestClient {
    user: User,
    questions: Arc<AtomicUsize>,
    last_question: Arc<Mutex<String>>,
}

impl ClientHandler for TestClient {
    fn get_info(&self) -> ClientConfig {
        let capabilities = match self.user {
            User::CannotBeAsked => ClientCapabilities::default(),
            _ => ClientCapabilities::builder().enable_elicitation().build(),
        };
        ClientConfig::new(capabilities, Implementation::new("test", "0"))
            .with_protocol_version(ProtocolVersion::V_2025_11_25)
    }

    async fn create_elicitation(
        &self,
        params: ElicitRequestParams,
        _: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        self.questions.fetch_add(1, Ordering::SeqCst);
        if let ElicitRequestParams::FormElicitationParams { message, .. } = params {
            *self.last_question.lock().unwrap() = message;
        }
        let accept = |approve: bool| {
            ElicitResult::new(ElicitationAction::Accept).with_content(json!({ "approve": approve }))
        };
        Ok(match self.user {
            User::Approves => accept(true),
            User::LeavesTheBoxUnticked => accept(false),
            User::Declines | User::CannotBeAsked => ElicitResult::new(ElicitationAction::Decline),
        })
    }
}

struct Harness {
    client: RunningService<RoleClient, TestClient>,
    mailbox: Arc<FakeMailbox>,
    questions: Arc<AtomicUsize>,
    last_question: Arc<Mutex<String>>,
}

impl Harness {
    async fn start(user: User, options: ServeOptions) -> Self {
        let mailbox = Arc::new(FakeMailbox::default());
        let questions = Arc::new(AtomicUsize::new(0));
        let last_question = Arc::new(Mutex::new(String::new()));
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let audit = options.audit_log.as_deref().map(AuditLog::open);
        let mut server = MailServer::new(mailbox.clone(), options);
        if let Some(log) = audit {
            server = server.with_audit_log(Arc::new(log.unwrap()));
        }
        tokio::spawn(async move {
            let running = server.serve(server_io).await.expect("server starts");
            running.waiting().await.expect("server stops cleanly");
        });
        let client = TestClient {
            user,
            questions: questions.clone(),
            last_question: last_question.clone(),
        }
        .serve(client_io)
        .await
        .expect("client connects");
        Self {
            client,
            mailbox,
            questions,
            last_question,
        }
    }

    async fn call(&self, tool: &'static str, arguments: Value) -> CallToolResult {
        let Value::Object(arguments) = arguments else {
            panic!("arguments must be an object");
        };
        self.client
            .call_tool(CallToolRequestParams::new(tool).with_arguments(arguments))
            .await
            .expect("the call is answered")
    }

    async fn tools(&self) -> Vec<String> {
        let tools = self.client.list_all_tools().await.expect("tools");
        let mut names: Vec<_> = tools.into_iter().map(|t| t.name.into_owned()).collect();
        names.sort();
        names
    }

    fn trashed(&self) -> Vec<String> {
        self.mailbox.trashed.lock().unwrap().clone()
    }
}

fn a_message() -> Value {
    json!({ "ids": ["l/1"] })
}

fn failed(result: &CallToolResult) -> bool {
    result.is_error == Some(true)
}

#[tokio::test]
async fn all_tools_are_offered() {
    let harness = Harness::start(User::Approves, ServeOptions::default()).await;
    assert_eq!(
        harness.tools().await,
        [
            "create_draft",
            "draft_reply",
            "list_folders",
            "list_messages",
            "mark_messages",
            "read_message",
            "restore_messages",
            "search_messages",
            "trash_messages",
        ]
    );
}

#[tokio::test]
async fn read_only_offers_no_tool_that_writes() {
    let options = ServeOptions {
        read_only: true,
        ..ServeOptions::default()
    };
    let harness = Harness::start(User::Approves, options).await;
    assert_eq!(
        harness.tools().await,
        [
            "list_folders",
            "list_messages",
            "read_message",
            "search_messages"
        ]
    );
    let call = CallToolRequestParams::new("trash_messages")
        .with_arguments(a_message().as_object().unwrap().clone());
    assert!(harness.client.call_tool(call).await.is_err());
    assert!(harness.trashed().is_empty());
}

#[tokio::test]
async fn messages_are_listed_with_defaults() {
    let harness = Harness::start(User::Approves, ServeOptions::default()).await;
    let result = harness.call("list_messages", json!({})).await;
    let page = result.structured_content.expect("structured output");
    assert_eq!(page["messages"][0]["subject"], "Lunch");
    assert!(page.get("notice").is_none());
}

#[tokio::test]
async fn unreadable_messages_come_with_a_notice_for_the_user() {
    let harness = Harness::start(User::Approves, ServeOptions::default()).await;
    let secret = json!({ "folder": "l/secret" });
    let result = harness.call("list_messages", secret).await;
    let page = result.structured_content.expect("structured output");
    let notice = page["notice"].as_str().expect("a notice");
    assert!(notice.starts_with("Tell the user"), "{notice}");
    assert!(notice.contains("1 message(s)"), "{notice}");
}

#[tokio::test]
async fn hidden_messages_come_with_a_notice_and_get_no_draft() {
    let harness = Harness::start(User::Approves, ServeOptions::default()).await;
    let code = json!({ "id": "l/code" });
    let result = harness.call("read_message", code).await;
    let message = result.structured_content.expect("structured output");
    assert_eq!(message["from"]["address"], "bob@tuta.com");
    let notice = message["notice"].as_str().expect("a notice");
    assert!(notice.contains("--hide-codes"), "{notice}");
    let reply = json!({ "id": "l/code", "body": "Yes" });
    assert!(failed(&harness.call("draft_reply", reply).await));
    assert!(harness.mailbox.drafts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_reply_tells_where_it_goes() {
    let harness = Harness::start(User::Approves, ServeOptions::default()).await;
    let reply = json!({ "id": "l/1", "body": "Yes" });
    let result = harness.call("draft_reply", reply).await;
    let draft = result.structured_content.expect("structured output");
    assert_eq!(draft["to"], json!(["bob@tuta.com"]));
    assert!(draft.get("notice").is_none());
    let reply = json!({ "id": "l/elsewhere", "body": "Yes" });
    let result = harness.call("draft_reply", reply).await;
    let draft = result.structured_content.expect("structured output");
    assert_eq!(draft["to"], json!(["mallory@example.com"]));
    let notice = draft["notice"].as_str().expect("a notice");
    assert!(notice.contains("another address") && !notice.contains("mallory"));
    // Nobody is left out silently.
    let reply = json!({ "id": "l/crowd", "body": "Yes", "reply_all": true });
    assert!(failed(&harness.call("draft_reply", reply).await));
}

#[tokio::test]
async fn errors_tell_the_model_what_to_do() {
    let harness = Harness::start(User::Approves, ServeOptions::default()).await;
    let result = harness.call("list_folders", json!({})).await;
    assert!(failed(&result));
    let text = serde_json::to_string(&result.content).unwrap();
    assert!(text.contains("tutamcp login"), "{text}");
}

#[tokio::test]
async fn nothing_happens_without_a_clear_yes() {
    for user in [
        User::Declines,
        User::LeavesTheBoxUnticked,
        User::CannotBeAsked,
    ] {
        let harness = Harness::start(user, ServeOptions::default()).await;
        assert!(failed(&harness.call("trash_messages", a_message()).await));
        assert!(harness.trashed().is_empty());
    }
}

#[tokio::test]
async fn client_mode_leaves_the_question_to_the_client() {
    let options = ServeOptions {
        confirm: ConfirmMode::Client,
        ..ServeOptions::default()
    };
    let harness = Harness::start(User::CannotBeAsked, options).await;
    assert!(!failed(&harness.call("trash_messages", a_message()).await));
    assert_eq!(harness.questions.load(Ordering::SeqCst), 0);
    assert_eq!(harness.trashed(), ["l/1"]);
}

#[tokio::test]
async fn trashing_without_a_question_is_a_choice() {
    let options = ServeOptions {
        trash_without_asking: true,
        ..ServeOptions::default()
    };
    let harness = Harness::start(User::CannotBeAsked, options).await;
    assert!(!failed(&harness.call("trash_messages", a_message()).await));
    assert_eq!(harness.questions.load(Ordering::SeqCst), 0);
    assert_eq!(harness.trashed(), ["l/1"]);
    let info = serde_json::to_string(&*harness.client.peer_info().expect("info")).unwrap();
    assert!(info.contains("without asking"), "{info}");
}

#[tokio::test]
async fn approved_messages_go_to_trash() {
    let harness = Harness::start(User::Approves, ServeOptions::default()).await;
    let ids = json!({ "ids": ["l/1", "l/2"] });
    assert!(!failed(&harness.call("trash_messages", ids).await));
    assert_eq!(harness.trashed(), ["l/1", "l/2"]);
    assert_eq!(harness.questions.load(Ordering::SeqCst), 1);
}

/// Someone at the terminal who always gives the same answer.
struct Always(bool);

#[async_trait]
impl Approver for Always {
    async fn approve(&self, question: &str) -> bool {
        assert!(question.contains("bob@tuta.com"));
        self.0
    }
}

struct HttpHarness {
    address: std::net::SocketAddr,
    token: Token,
    mailbox: Arc<FakeMailbox>,
}

impl HttpHarness {
    async fn start(approves: bool) -> Self {
        let mailbox = Arc::new(FakeMailbox::default());
        let server = MailServer::new(mailbox.clone(), ServeOptions::default())
            .with_approver(Arc::new(Always(approves)));
        let listener = http::listen("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr().unwrap();
        let token = Token::generate().unwrap();
        tokio::spawn(http::serve(listener, server, token.clone()));
        Self {
            address,
            token,
            mailbox,
        }
    }

    /// Send a request as written, and return the whole response.
    async fn raw(&self, path: &str, headers: &str, body: &Value) -> String {
        let body = body.to_string();
        let request = format!(
            "POST {path} HTTP/1.1\r\nConnection: close\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    fn headers(&self) -> String {
        format!(
            "Host: host.docker.internal:{}\r\nAuthorization: Bearer {}\r\n",
            self.address.port(),
            self.token.expose()
        )
    }

    /// Open a session, call `trash_messages`, and return the response.
    async fn trash(&self) -> String {
        let opened = self.raw("/mcp", &self.headers(), &initialize()).await;
        assert!(opened.starts_with("HTTP/1.1 200"), "{opened}");
        let session = opened
            .lines()
            .find_map(|line| line.strip_prefix("mcp-session-id: "))
            .expect("a session");
        let headers = format!(
            "{}Mcp-Session-Id: {session}\r\nMcp-Protocol-Version: 2025-11-25\r\n",
            self.headers()
        );
        let ready = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        self.raw("/mcp", &headers, &ready).await;
        let call = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "trash_messages", "arguments": a_message() },
        });
        self.raw("/mcp", &headers, &call).await
    }
}

/// From a client that claims it could ask the user itself.
fn initialize() -> Value {
    json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": { "elicitation": {} },
            "clientInfo": { "name": "test", "version": "0" },
        },
    })
}

#[tokio::test]
async fn http_requires_the_token() {
    let harness = HttpHarness::start(true).await;
    let wrong = Token::generate().unwrap();
    for authorization in [
        String::new(),
        "Authorization: Bearer \r\n".to_owned(),
        format!("Authorization: Bearer {}\r\n", wrong.expose()),
        format!("Authorization: Basic {}\r\n", harness.token.expose()),
    ] {
        let headers = format!("Host: localhost\r\n{authorization}");
        for path in ["/mcp", "/"] {
            let response = harness.raw(path, &headers, &initialize()).await;
            assert!(response.starts_with("HTTP/1.1 401"), "{response}");
        }
    }
}

#[tokio::test]
async fn http_refuses_browsers_and_other_names() {
    let harness = HttpHarness::start(true).await;
    let authorization = format!("Authorization: Bearer {}\r\n", harness.token.expose());
    for headers in [
        format!("Host: evil.example\r\n{authorization}"),
        format!("{}Origin: https://evil.example\r\n", harness.headers()),
    ] {
        let response = harness.raw("/mcp", &headers, &initialize()).await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    }
    let response = harness.raw("/", &harness.headers(), &initialize()).await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
}

#[tokio::test]
async fn over_http_the_approver_decides_and_not_the_client() {
    let harness = HttpHarness::start(false).await;
    let response = harness.trash().await;
    assert!(response.contains("did not approve"), "{response}");
    assert!(!response.contains("elicitation/create"), "{response}");
    assert!(harness.mailbox.trashed.lock().unwrap().is_empty());

    let harness = HttpHarness::start(true).await;
    let response = harness.trash().await;
    assert!(response.contains("changed"), "{response}");
    assert_eq!(*harness.mailbox.trashed.lock().unwrap(), ["l/1"]);
}

#[tokio::test]
async fn drafts_are_saved_without_a_question() {
    let harness = Harness::start(User::CannotBeAsked, ServeOptions::default()).await;
    let draft = json!({ "subject": "Hi", "body": "Hello\u{200B}" });
    assert!(!failed(&harness.call("create_draft", draft).await));
    let reply = json!({ "id": "l/1", "body": "Yes", "reply_all": true });
    assert!(!failed(&harness.call("draft_reply", reply).await));
    let drafts = harness.mailbox.drafts.lock().unwrap().clone();
    assert_eq!(drafts[0].body, "Hello");
    assert!(drafts[0].to.is_empty());
    assert_eq!(drafts[1].from, "ada@tuta.com");
    assert_eq!(drafts[1].to, ["bob@tuta.com"]);
    assert_eq!(drafts[1].cc, ["eve@tuta.com"]);
    assert_eq!(drafts[1].subject, "Re: Lunch");
    assert_eq!(drafts[1].in_reply_to.as_deref(), Some("parent@tuta.com"));
}

#[tokio::test]
async fn a_doubtful_sender_is_pointed_out() {
    let harness = Harness::start(User::Declines, ServeOptions::default()).await;
    let read = harness
        .call("read_message", json!({ "id": "l/forged" }))
        .await;
    let content = read.structured_content.expect("structured output");
    assert_eq!(content["sender_warning"], "may be forged");
    harness
        .call("trash_messages", json!({ "ids": ["l/forged"] }))
        .await;
    let question = harness.last_question.lock().unwrap().clone();
    assert!(question.contains("may be forged"), "{question}");
}

#[tokio::test]
async fn trashed_messages_can_be_restored() {
    let harness = Harness::start(User::CannotBeAsked, ServeOptions::default()).await;
    let ids = json!({ "ids": ["l/1"] });
    assert!(!failed(&harness.call("restore_messages", ids).await));
    assert_eq!(*harness.mailbox.restored.lock().unwrap(), ["l/1"]);
}

#[tokio::test]
async fn the_audit_log_names_every_call_but_no_content() {
    let path = std::env::temp_dir().join(format!("tutamcp-audit-{}", std::process::id()));
    let options = ServeOptions {
        audit_log: Some(path.clone()),
        ..ServeOptions::default()
    };
    let harness = Harness::start(User::Declines, options).await;
    harness.call("read_message", json!({ "id": "l/1" })).await;
    harness.call("trash_messages", a_message()).await;
    let log = std::fs::read_to_string(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    std::fs::remove_file(&path).unwrap();

    let lines: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["tool"], "read_message");
    assert_eq!(lines[0]["messages"], json!(["l/1"]));
    assert_eq!(lines[0]["result"], "ok");
    assert_eq!(lines[1]["tool"], "trash_messages");
    assert!(
        lines[1]["result"]
            .as_str()
            .unwrap()
            .contains("did not approve")
    );
    for private in ["bob@", "Lunch", "Pizza"] {
        assert!(!log.contains(private), "{log}");
    }
}

#[tokio::test]
async fn idle_connections_only_take_their_own_places() {
    let harness = HttpHarness::start(true).await;
    let mut idle = Vec::new();
    for _ in 0..80 {
        idle.push(TcpStream::connect(harness.address).await.unwrap());
    }
    let headers = harness.headers();
    let body = initialize();
    let mut request = Box::pin(harness.raw("/mcp", &headers, &body));
    let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut request).await;
    assert!(early.is_err(), "there must be a limit");
    drop(idle);
    assert!(request.await.starts_with("HTTP/1.1 200"));
}

#[tokio::test]
async fn read_only_instructions_do_not_mention_other_tools() {
    let options = ServeOptions {
        read_only: true,
        ..ServeOptions::default()
    };
    let harness = Harness::start(User::Approves, options).await;
    let info = harness.client.peer_info().expect("info");
    let text = serde_json::to_string(&*info).unwrap();
    assert!(
        text.contains("read-only") && !text.contains("Save a draft"),
        "{text}"
    );
}
