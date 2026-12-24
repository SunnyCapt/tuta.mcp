//! Serving MCP over HTTP to clients that cannot start this program themselves,
//! such as an assistant in a container.

use std::{convert::Infallible, io, sync::Arc, time::Duration};

use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{AUTHORIZATION, HeaderValue, WWW_AUTHENTICATE},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tokio::{net::TcpListener, sync::Semaphore};

use super::MailServer;
use crate::token::Token;

/// The only path that is served.
pub const PATH: &str = "/mcp";

/// The name of the server in its own container network, as in `compose.yaml`.
pub const CONTAINER_NAME: &str = "tutamcp";

/// Names under which clients reach this computer. Anything else in `Host` is
/// refused, against web pages that point their own name at it.
const HOSTS: [&str; 8] = [
    "localhost",
    "127.0.0.1",
    "::1",
    "host.docker.internal",
    "host.orb.internal",
    "host.containers.internal",
    "host.lima.internal",
    CONTAINER_NAME,
];
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Whoever opens more has to wait, before the program runs out of files.
const MAX_CONNECTIONS: usize = 64;

type Mcp = StreamableHttpService<MailServer, LocalSessionManager>;
type Reply = Response<BoxBody<Bytes, Infallible>>;

/// Answer requests on `listener` that carry `token`, until the program ends.
pub async fn serve(listener: TcpListener, server: MailServer, token: Token) {
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(HOSTS)
        // Browsers send `Origin`; no page has any business here.
        .enforce_origin_validation();
    let mcp: Mcp = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let token = Arc::new(token);
    let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        // Never closed, so there is always a place in the end.
        let place = Arc::clone(&places).acquire_owned().await.ok();
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                // For example too many open files: wait for some to close.
                tracing::warn!(%error, "could not accept a connection");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let (mcp, token) = (mcp.clone(), Arc::clone(&token));
        tokio::spawn(async move {
            let _place = place;
            let service = service_fn(move |request| {
                let (mcp, token) = (mcp.clone(), Arc::clone(&token));
                async move { Ok::<_, Infallible>(answer(&mcp, &token, request).await) }
            });
            let outcome = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .await;
            if let Err(error) = outcome {
                tracing::debug!(%error, "connection failed");
            }
        });
    }
}

/// The token is checked before anything else of the request is looked at.
async fn answer(mcp: &Mcp, token: &Token, request: Request<Incoming>) -> Reply {
    if !is_authorized(&request, token) {
        let mut reply = refuse(StatusCode::UNAUTHORIZED);
        reply
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return reply;
    }
    if request.uri().path() != PATH {
        return refuse(StatusCode::NOT_FOUND);
    }
    mcp.handle(request).await
}

fn is_authorized<B>(request: &Request<B>, token: &Token) -> bool {
    request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.as_bytes().split_at_checked("Bearer ".len()))
        .is_some_and(|(scheme, candidate)| {
            scheme.eq_ignore_ascii_case(b"Bearer ") && token.matches(candidate)
        })
}

fn refuse(status: StatusCode) -> Reply {
    let mut reply = Response::new(Full::default().boxed());
    *reply.status_mut() = status;
    reply
}

/// Listen on `address`, which must belong to this computer only: the token and
/// the mail cross the connection unencrypted.
///
/// # Errors
/// When the address is not a loopback address or is in use.
pub async fn listen(address: std::net::SocketAddr) -> io::Result<TcpListener> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only loopback addresses such as 127.0.0.1 are allowed",
        ));
    }
    TcpListener::bind(address).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn other_computers_cannot_connect() {
        for address in ["0.0.0.0:0", "192.168.1.2:0", "[::]:0"] {
            assert!(listen(address.parse().expect("address")).await.is_err());
        }
        assert!(
            listen("127.0.0.1:0".parse().expect("address"))
                .await
                .is_ok()
        );
    }
}
