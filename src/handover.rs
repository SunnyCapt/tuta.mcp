//! Handing a session from `tutamcp sign-in` to a server that waits for one.
//!
//! Both run in the same container. They meet at an abstract socket, which only Linux
//! has: it is no file, and other containers cannot see it. The server takes one session,
//! then the socket is gone. Nothing ever gives a session back.
//!
//! `sign-in` sends the session, the server answers with what the user has to know, and
//! an empty message confirms that this arrived. Without that, both sides give the
//! session up.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{
    session::{decode, encode},
    tuta::SavedSession,
};

pub(crate) use socket::{Listener, connect};

/// Far more than a session or an answer needs.
const MAX_BYTES: u32 = 64 * 1024;

/// Give `session` to the server. Returns its answer for the user.
pub(crate) async fn give(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    session: &SavedSession,
) -> io::Result<Zeroizing<String>> {
    send(stream, &encode(session).map_err(io::Error::other)?).await?;
    let answer = receive(stream).await?;
    let answer = std::str::from_utf8(&answer)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?
        .to_owned();
    send(stream, &[]).await?;
    Ok(Zeroizing::new(answer))
}

/// Take a session that is being given. It counts only after [`confirm`].
pub(crate) async fn take(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<SavedSession> {
    decode(&receive(stream).await?).map_err(io::Error::other)
}

/// Answer, and wait until the answer has arrived.
pub(crate) async fn confirm(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    answer: &str,
) -> io::Result<()> {
    send(stream, answer.as_bytes()).await?;
    receive(stream).await.map(drop)
}

async fn send(stream: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    let length = u32::try_from(message.len()).map_err(io::Error::other)?;
    stream.write_u32(length).await?;
    stream.write_all(message).await?;
    stream.flush().await
}

async fn receive(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Zeroizing<Vec<u8>>> {
    let length = stream.read_u32().await?;
    if length > MAX_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut message = Zeroizing::new(vec![0; length as usize]);
    stream.read_exact(&mut message).await?;
    Ok(message)
}

#[cfg(target_os = "linux")]
mod socket {
    use std::{
        io,
        os::{
            linux::net::SocketAddrExt,
            unix::net::{self, SocketAddr},
        },
    };

    use tokio::net::{UnixListener, UnixStream};

    const NAME: &str = "tutamcp-sign-in";

    /// Where the server waits.
    pub(crate) struct Listener(UnixListener);

    impl Listener {
        /// Fails when another server waits already.
        pub(crate) fn new() -> io::Result<Self> {
            Self::named(NAME)
        }

        pub(super) fn named(name: &str) -> io::Result<Self> {
            let listener = net::UnixListener::bind_addr(&address(name)?)?;
            listener.set_nonblocking(true)?;
            UnixListener::from_std(listener).map(Self)
        }

        /// The next connection of this same user.
        pub(crate) async fn accept(&self) -> io::Result<UnixStream> {
            loop {
                let (stream, _) = self.0.accept().await?;
                if is_same_user(&stream)? {
                    return Ok(stream);
                }
            }
        }
    }

    /// Reach the server that waits.
    pub(crate) fn connect() -> io::Result<UnixStream> {
        connect_to(NAME)
    }

    pub(super) fn connect_to(name: &str) -> io::Result<UnixStream> {
        let stream = net::UnixStream::connect_addr(&address(name)?)?;
        stream.set_nonblocking(true)?;
        let stream = UnixStream::from_std(stream)?;
        if is_same_user(&stream)? {
            Ok(stream)
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    fn address(name: &str) -> io::Result<SocketAddr> {
        SocketAddr::from_abstract_name(name)
    }

    /// An abstract socket has no permissions of its own.
    fn is_same_user(stream: &UnixStream) -> io::Result<bool> {
        let (own, _) = UnixStream::pair()?;
        Ok(stream.peer_cred()?.uid() == own.peer_cred()?.uid())
    }
}

#[cfg(not(target_os = "linux"))]
mod socket {
    use std::io;

    use tokio::io::DuplexStream;

    /// Never exists here.
    pub(crate) struct Listener(std::convert::Infallible);

    impl Listener {
        pub(crate) fn new() -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        // As on Linux.
        #[allow(clippy::unused_async)]
        pub(crate) async fn accept(&self) -> io::Result<DuplexStream> {
            match self.0 {}
        }
    }

    pub(crate) fn connect() -> io::Result<DuplexStream> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::testing::saved_session;

    #[tokio::test]
    async fn a_session_is_handed_over_and_answered() {
        let (mut ours, mut theirs) = tokio::io::duplex(16);
        let session = saved_session("ada@tuta.com");
        let server = async {
            let taken = take(&mut theirs).await.expect("taken");
            confirm(&mut theirs, "the token").await.expect("confirmed");
            taken
        };
        let (answer, taken) = tokio::join!(give(&mut ours, &session), server);
        assert_eq!(answer.expect("answer").as_str(), "the token");
        assert_eq!(
            *encode(&taken).expect("encodes"),
            *encode(&session).expect("encodes")
        );
    }

    #[tokio::test]
    async fn an_answer_that_nobody_reads_is_not_confirmed() {
        let (mut ours, mut theirs) = tokio::io::duplex(1024);
        send(
            &mut ours,
            &encode(&saved_session("ada@tuta.com")).expect("encodes"),
        )
        .await
        .expect("sent");
        take(&mut theirs).await.expect("taken");
        drop(ours);
        assert!(confirm(&mut theirs, "the token").await.is_err());
    }

    #[tokio::test]
    async fn nonsense_is_refused_without_quoting_it() {
        let (mut ours, mut theirs) = tokio::io::duplex(1024);
        send(&mut ours, b"secret-token").await.expect("sent");
        let Err(error) = take(&mut theirs).await else {
            panic!("must not be taken");
        };
        assert!(!error.to_string().contains("secret-token"));
        ours.write_u32(u32::MAX).await.expect("sent");
        assert!(take(&mut theirs).await.is_err(), "too long");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_socket_is_gone_with_its_listener() {
        let name = format!("tutamcp-test-{}", std::process::id());
        assert!(socket::connect_to(&name).is_err());
        let listener = Listener::named(&name).expect("listens");
        assert!(Listener::named(&name).is_err(), "only one can wait");
        let _stream = socket::connect_to(&name).expect("connects");
        listener.accept().await.expect("same user");
        drop(listener);
        assert!(socket::connect_to(&name).is_err());
    }
}
