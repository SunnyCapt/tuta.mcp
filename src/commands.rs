//! What each command does.

use std::{
    fmt::Write as _,
    io::{BufRead, ErrorKind, IsTerminal, Write},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, anyhow, bail};
use rmcp::{ServiceExt, transport::stdio};
use secrecy::SecretString;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};
use zeroize::Zeroizing;

use crate::{
    cli::{Cli, Command, ServeOptions},
    handover,
    mail::TutaMailbox,
    server::{AuditLog, MailServer, Terminal, http},
    session::{MemoryStore, SessionStore, SystemStore},
    token::Token,
    tuta::{Client, PendingSignIn, SavedSession, SignIn},
};

/// The name Tuta lists this session under in the account settings.
const CLIENT_NAME: &str = "tutamcp";
const NOT_CLOSED: &str =
    "\nThe session could not be closed. Close \"tutamcp\" in Tuta's settings, under Login.";
const TOTP_ATTEMPTS: usize = 3;
/// How long stopping the server may take to close the session.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long each step of handing over a session may take. No step waits for the user.
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `sign-in` waits for a server that was only just started.
const START_TIMEOUT: Duration = Duration::from_secs(5);

/// Run the parsed command.
///
/// # Errors
/// Whatever stopped the command, worded for the person at the terminal.
pub async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Login { email } => login(email, &client()?, &SystemStore).await,
        Command::Logout { local: true } => forget(&SystemStore),
        Command::Logout { local: false } => logout(&client()?, &SystemStore).await,
        Command::Status => status(&client()?, &SystemStore).await,
        Command::SignIn => sign_in(&client()?).await,
        Command::Serve(options) => serve(options).await,
        Command::Token => new_token(),
    }
}

fn client() -> anyhow::Result<Client> {
    Client::new().context("could not set up the connection")
}

async fn login(
    email: Option<String>,
    client: &Client,
    store: &dyn SessionStore,
) -> anyhow::Result<()> {
    // Checked first: a second sign-in would leave the old session open.
    if let Some(existing) = store.load()? {
        bail!(
            "already signed in as {}; run `tutamcp logout` first",
            existing.login()
        );
    }

    let email = match email {
        Some(email) => email,
        None => prompt("Tuta address: ")?,
    };
    let password = SecretString::from(rpassword::prompt_password("Password (not stored): ")?);

    let session = match client.sign_in(&email, &password, CLIENT_NAME).await {
        Ok(SignIn::Done(session)) => session,
        Ok(SignIn::NeedsCode(pending)) => second_factor(client, pending).await?,
        Err(error) => bail!("sign-in failed: {error}"),
    };

    // From here on there is a session that has to be closed if anything fails.
    let kept = match until_stopped(client.check(&session)).await {
        Ok(Some(Ok(()))) => store
            .save(&session)
            .context("the session could not be stored"),
        Ok(Some(Err(error))) => {
            Err(error).context("signed in, but the account could not be opened")
        }
        Ok(None) => Err(anyhow!("stopped")),
        Err(error) => Err(error).context("signals do not work"),
    };
    if let Err(error) = kept {
        // Do not leave a session open that nothing can use or close later.
        let closed = tokio::time::timeout(CLOSE_TIMEOUT, client.close(&session)).await;
        if !matches!(closed, Ok(Ok(()))) {
            tell(&format!(
                "Close the \"{CLIENT_NAME}\" session in Tuta's settings, under Login."
            ));
        }
        return Err(error);
    }
    tell(&format!("Signed in as {}.", session.login()));
    Ok(())
}

/// Sign in and hand the session to the server that waits for it.
async fn sign_in(client: &Client) -> anyhow::Result<()> {
    // Checked first, before asking for the password.
    let started = tokio::time::Instant::now();
    while let Err(error) = handover::connect() {
        if error.kind() == ErrorKind::Unsupported {
            bail!("`tutamcp sign-in` works only on Linux, for a server in a container");
        }
        if started.elapsed() >= START_TIMEOUT {
            bail!(
                "no server is waiting for a sign-in here; it is signed in already, \
                 or does not run with --wait-for-sign-in"
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let store = MemoryStore::default();
    login(None, client, &store).await?;
    let session = store.load()?.context("the session is gone")?;
    let handing_over = tokio::time::timeout(HANDOVER_TIMEOUT, async {
        handover::give(&mut handover::connect()?, &session).await
    });
    if let Ok(Some(Ok(Ok(answer)))) = until_stopped(handing_over).await {
        tell(&answer);
        return Ok(());
    }
    if !close(client, &store).await {
        tell(NOT_CLOSED);
    }
    bail!("the server did not take the session; is it still waiting?")
}

/// Wait until `sign_in` hands over a session, and put it into `store`. `answer` is
/// shown to the user there.
async fn wait_for_sign_in(
    listener: handover::Listener,
    client: &Client,
    store: &dyn SessionStore,
    answer: &str,
) -> anyhow::Result<()> {
    loop {
        let mut stream = listener.accept().await?;
        if receive_session(&mut stream, client, store, answer).await? {
            return Ok(());
        }
    }
}

/// Whether a session arrived on `stream` and is now in `store`.
async fn receive_session(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    client: &Client,
    store: &dyn SessionStore,
    answer: &str,
) -> anyhow::Result<bool> {
    // `sign_in` also connects just to see whether anybody waits.
    let taken = tokio::time::timeout(HANDOVER_TIMEOUT, handover::take(stream)).await;
    let Ok(Ok(session)) = taken else {
        return Ok(false);
    };
    // Before the confirmation, so that the session is closed if the server is stopped.
    store.save(&session)?;
    let confirmed = tokio::time::timeout(HANDOVER_TIMEOUT, handover::confirm(stream, answer)).await;
    if matches!(confirmed, Ok(Ok(()))) {
        return Ok(true);
    }
    // Nobody has seen the token.
    if !close(client, store).await {
        tell(NOT_CLOSED);
    }
    Ok(false)
}

/// Unlike `eprintln!`, this does not panic when the terminal is gone.
fn tell(message: &str) {
    let _ = writeln!(std::io::stderr(), "{message}");
}

async fn second_factor(client: &Client, pending: PendingSignIn) -> anyhow::Result<SavedSession> {
    for _ in 0..TOTP_ATTEMPTS {
        let code = Zeroizing::new(rpassword::prompt_password("Authenticator code: ")?);
        match client.complete_sign_in(&pending, &code).await {
            Ok(session) => return Ok(session),
            Err(error) => eprintln!("The code was not accepted: {error}"),
        }
    }
    client.cancel_sign_in(pending).await;
    bail!("sign-in cancelled after {TOTP_ATTEMPTS} attempts")
}

fn forget(store: &dyn SessionStore) -> anyhow::Result<()> {
    store.delete()?;
    println!(
        "Forgot the local session. If it is still open, close it in Tuta's settings, under Login.\n\
         A server that is still running keeps using it until it is restarted."
    );
    Ok(())
}

async fn logout(client: &Client, store: &dyn SessionStore) -> anyhow::Result<()> {
    let Some(saved) = store.load()? else {
        println!("Not signed in.");
        return Ok(());
    };
    if let Err(error) = client.close(&saved).await {
        // The local copy is kept, so that the logout can be retried.
        bail!(
            "the server did not close the session: {error}; \
             try again, or use `tutamcp logout --local`"
        );
    }
    store.delete()?;
    println!("Signed out.");
    Ok(())
}

async fn status(client: &Client, store: &dyn SessionStore) -> anyhow::Result<()> {
    let Some(saved) = store.load()? else {
        println!("Not signed in.");
        return Ok(());
    };
    let account = saved.login().to_owned();
    client
        .check(&saved)
        .await
        .map_err(crate::Error::from)
        .with_context(|| format!("the session of {account} does not work"))?;
    println!("Signed in as {account}. The session works.");
    Ok(())
}

async fn serve(options: ServeOptions) -> anyhow::Result<()> {
    let audit = match &options.audit_log {
        Some(path) => Some(
            AuditLog::open(path)
                .with_context(|| format!("cannot write to the audit log {}", path.display()))?,
        ),
        None => None,
    };
    let build = |store: Arc<dyn SessionStore>| -> anyhow::Result<MailServer> {
        let mailbox = TutaMailbox::new(client()?, store).hiding_codes(options.hide_codes);
        let server = MailServer::new(Arc::new(mailbox), options.clone());
        Ok(match audit {
            Some(audit) => server.with_audit_log(Arc::new(audit)),
            None => server,
        })
    };

    let Some(address) = options.http else {
        let service = build(Arc::new(SystemStore))?.serve(stdio()).await?;
        service.waiting().await?;
        return Ok(());
    };

    if !std::io::stdin().is_terminal() {
        if options.in_memory && !options.wait_for_sign_in {
            bail!("--in-memory asks for your password in the terminal, and this is none");
        }
        if options.needs_approval() {
            bail!(
                "approval is asked for in the terminal, and this is none; \
                 run it in one, or add --read-only or --trash-without-asking"
            );
        }
    }
    let listener = if options.in_container {
        TcpListener::bind(address).await
    } else {
        http::listen(address).await
    }
    .with_context(|| format!("cannot listen on {address}"))?;
    let address = listener.local_addr()?;

    let store: Arc<dyn SessionStore> = if options.in_memory {
        Arc::new(MemoryStore::default())
    } else {
        Arc::new(SystemStore)
    };
    let token = if options.in_memory {
        Token::generate()?
    } else {
        SystemStore
            .load_token()?
            .context("there is no token yet; run `tutamcp token` first")?
    };
    let mut server = build(Arc::clone(&store))?;
    let client = client()?;
    if options.needs_approval() {
        server = server.with_approver(Arc::new(Terminal::new()));
    }
    // A stored token was shown when it was made, and is not repeated.
    let new_token = options.in_memory.then_some(&token);
    let instructions = Zeroizing::new(how_to_connect(address, &options, new_token));
    // Signing in comes last, so that nothing after it can fail and leave the session open.
    if options.wait_for_sign_in {
        let listener = handover::Listener::new().context("cannot wait for a sign-in here")?;
        tell("Waiting for `tutamcp sign-in` in this container.");
        let waiting = wait_for_sign_in(listener, &client, &*store, &instructions);
        let signed_in = until_stopped(waiting).await;
        if !matches!(signed_in, Ok(Some(Ok(())))) {
            if !close(&client, &*store).await {
                tell(NOT_CLOSED);
            }
            return signed_in?.unwrap_or(Ok(()));
        }
        // The token was shown there, and is not repeated.
        tell("Signed in. The server is ready.");
    } else {
        if options.in_memory {
            login(None, &client, &*store).await?;
        }
        tell(&instructions);
    }
    let serving = http::serve(listener, server, token);
    if !options.in_memory {
        serving.await;
        return Ok(());
    }
    let stopped = until_stopped(serving).await;
    let message = if close(&client, &*store).await {
        "\nSigned out."
    } else {
        NOT_CLOSED
    };
    tell(message);
    stopped?;
    Ok(())
}

/// What the user needs to set up a client.
fn how_to_connect(
    address: SocketAddr,
    options: &ServeOptions,
    new_token: Option<&Token>,
) -> String {
    let in_container = options.in_container;
    let (port, path) = (address.port(), http::PATH);
    let mut places = Vec::new();
    if in_container {
        places.push(("On this computer", format!("127.0.0.1:{port}")));
    } else {
        places.push(("On this computer", address.to_string()));
    }
    places.push((
        "In any local container",
        format!("host.docker.internal:{port}"),
    ));
    if in_container {
        let name = http::CONTAINER_NAME;
        places.push(("In the network \"tutamcp\"", format!("{name}:{port}")));
    }

    // Writing to a String cannot fail.
    let mut text = String::from("\nThe server is ready. Its address for clients:\n\n");
    for (place, host) in places {
        let _ = writeln!(text, "  {place:<24} http://{host}{path}");
    }
    let token = if let Some(token) = new_token {
        let token = token.expose();
        let _ = writeln!(text, "\nToken, valid until the server stops:\n\n  {token}");
        token
    } else {
        text.push_str("\nToken: the one that `tutamcp token` printed.\n");
        "<token>"
    };
    let _ = write!(
        text,
        "\nFor example, for Claude Code in a container:\n\n  \
         claude mcp add --transport http tuta http://host.docker.internal:{port}{path} \
         --header \"Authorization: Bearer {token}\"\n\n"
    );
    if options.wait_for_sign_in {
        text.push_str(if options.needs_approval() {
            "Approval is asked for in the server's own terminal: keep it open with `docker attach`.\n"
        } else if options.read_only {
            ""
        } else {
            "Mail is moved to Trash without asking you.\n"
        });
        text.push_str("The server keeps running. Stopping it closes the session.\n");
        return text;
    }
    text.push_str(if options.needs_approval() {
        "Keep this terminal open: approval is asked for here. Stop with Ctrl+C.\n"
    } else if !options.read_only {
        "Mail is moved to Trash without asking you. Stop with Ctrl+C.\n"
    } else {
        "Stop with Ctrl+C.\n"
    });
    text
}

/// Run `work` until the user stops the program or closes its terminal, which
/// gives `None`.
async fn until_stopped<T>(work: impl Future<Output = T>) -> std::io::Result<Option<T>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        Ok(tokio::select! {
            done = work => Some(done),
            _ = interrupt.recv() => None,
            _ = terminate.recv() => None,
            _ = hangup.recv() => None,
        })
    }
    #[cfg(not(unix))]
    tokio::select! {
        done = work => Ok(Some(done)),
        stopped = tokio::signal::ctrl_c() => stopped.map(|()| None),
    }
}

/// Forget the session in `store` and close it on the server. Returns whether it
/// is closed.
async fn close(client: &Client, store: &dyn SessionStore) -> bool {
    let Ok(Some(saved)) = store.load() else {
        return true;
    };
    let _ = store.delete();
    let closed = tokio::time::timeout(CLOSE_TIMEOUT, client.close(&saved)).await;
    matches!(closed, Ok(Ok(())))
}

fn new_token() -> anyhow::Result<()> {
    let token = Token::generate()?;
    SystemStore.save_token(&token)?;
    eprintln!(
        "Clients send this as `Authorization: Bearer <token>`. It is shown only now.\n\
         A server that is already running keeps the previous token until restarted."
    );
    println!("{}", token.expose());
    Ok(())
}

fn prompt(label: &str) -> anyhow::Result<String> {
    eprint!("{label}");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    use crate::session::{
        encode,
        testing::{offline_client, saved_session},
    };

    fn signed_in() -> MemoryStore {
        let store = MemoryStore::default();
        store.save(&saved_session("ada@tuta.com")).expect("saved");
        store
    }

    fn is_signed_in(store: &MemoryStore) -> bool {
        store.load().expect("loads").is_some()
    }

    #[tokio::test]
    async fn a_second_login_is_refused_before_asking_for_the_password() {
        let store = signed_in();
        let error = login(Some("eve@tuta.com".into()), &offline_client(), &store)
            .await
            .expect_err("refused");
        assert!(
            error
                .to_string()
                .contains("already signed in as ada@tuta.com")
        );
        assert!(is_signed_in(&store));
    }

    #[tokio::test]
    async fn a_failed_logout_keeps_the_session_for_a_retry() {
        let store = signed_in();
        let error = logout(&offline_client(), &store).await.expect_err("fails");
        assert!(error.to_string().contains("--local"), "{error}");
        assert!(is_signed_in(&store));
    }

    #[test]
    fn a_local_logout_needs_no_server() {
        let store = signed_in();
        forget(&store).expect("forgets");
        assert!(!is_signed_in(&store));
        forget(&store).expect("forgetting twice is fine");
    }

    #[tokio::test]
    async fn status_reports_a_session_that_does_not_work() {
        let store = signed_in();
        let error = status(&offline_client(), &store).await.expect_err("fails");
        assert!(error.to_string().contains("ada@tuta.com"), "{error}");
        assert!(is_signed_in(&store));
    }

    #[tokio::test]
    async fn a_session_that_cannot_be_closed_is_forgotten_anyway() {
        let store = signed_in();
        assert!(!close(&offline_client(), &store).await);
        assert!(!is_signed_in(&store));
        assert!(close(&offline_client(), &store).await, "nothing to close");
    }

    #[tokio::test]
    async fn a_waiting_server_takes_the_session_that_is_handed_over() {
        let (mut ours, mut theirs) = tokio::io::duplex(1024);
        let (client, store) = (offline_client(), MemoryStore::default());
        let session = saved_session("ada@tuta.com");
        let (answer, received) = tokio::join!(
            handover::give(&mut ours, &session),
            receive_session(&mut theirs, &client, &store, "the token"),
        );
        assert_eq!(answer.expect("answer").as_str(), "the token");
        assert!(received.expect("received"));
        assert!(is_signed_in(&store));
    }

    #[tokio::test]
    async fn a_connection_without_a_session_changes_nothing() {
        let (ours, mut theirs) = tokio::io::duplex(1024);
        drop(ours);
        let (client, store) = (offline_client(), MemoryStore::default());
        let received = receive_session(&mut theirs, &client, &store, "the token").await;
        assert!(!received.expect("goes on"));
        assert!(!is_signed_in(&store));
    }

    #[tokio::test]
    async fn a_session_whose_token_nobody_saw_is_given_up() {
        let (mut ours, mut theirs) = tokio::io::duplex(1024);
        let (client, store) = (offline_client(), MemoryStore::default());
        let session = encode(&saved_session("ada@tuta.com")).expect("encodes");
        let length = u32::try_from(session.len()).expect("short");
        ours.write_u32(length).await.expect("sent");
        ours.write_all(&session).await.expect("sent");
        drop(ours);
        let received = receive_session(&mut theirs, &client, &store, "the token").await;
        assert!(!received.expect("goes on"));
        assert!(!is_signed_in(&store));
    }

    #[test]
    fn a_server_in_the_background_does_not_speak_of_ctrl_c() {
        let address = "0.0.0.0:8765".parse().expect("address");
        let options = ServeOptions {
            in_container: true,
            wait_for_sign_in: true,
            ..ServeOptions::default()
        };
        let text = how_to_connect(address, &options, None);
        assert!(!text.contains("Ctrl+C"));
        assert!(text.contains("docker attach"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn closing_the_terminal_stops_the_server_in_order() {
        let serving = async {
            let pid = std::process::id().to_string();
            let sent = std::process::Command::new("kill")
                .args(["-HUP", &pid])
                .status();
            assert!(sent.expect("kill runs").success());
            std::future::pending::<()>().await;
        };
        let stopped = tokio::time::timeout(Duration::from_secs(5), until_stopped(serving))
            .await
            .expect("stops")
            .expect("signals work");
        assert!(stopped.is_none());
    }

    #[test]
    fn the_user_is_told_how_to_connect() {
        let token = Token::generate().expect("token");
        let any = "0.0.0.0:9000".parse().expect("address");
        let options = ServeOptions {
            in_container: true,
            ..ServeOptions::default()
        };
        let text = how_to_connect(any, &options, Some(&token));
        for part in [
            "http://127.0.0.1:9000/mcp",
            "http://host.docker.internal:9000/mcp",
            "http://tutamcp:9000/mcp",
            &format!("\"Authorization: Bearer {}\"", token.expose()),
        ] {
            assert!(text.contains(part), "missing {part} in {text}");
        }
        assert!(!text.contains("0.0.0.0"));

        let local = "127.0.0.1:8765".parse().expect("address");
        assert!(text.contains("approval"));
        let options = ServeOptions {
            read_only: true,
            trash_without_asking: true,
            ..ServeOptions::default()
        };
        let text = how_to_connect(local, &options, None);
        assert!(!text.contains("approval") && !text.contains("Trash"));
        assert!(text.contains("http://127.0.0.1:8765/mcp"));
        assert!(text.contains("tutamcp token"));
        assert!(!text.contains("http://tutamcp"));
    }

    #[tokio::test]
    async fn without_a_session_there_is_nothing_to_do() {
        let store = MemoryStore::default();
        status(&offline_client(), &store).await.expect("status");
        logout(&offline_client(), &store).await.expect("logout");
    }
}
