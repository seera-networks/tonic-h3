use std::net::SocketAddr;

use h3_msquic_async::msquic_async;
use hyper::body::Bytes;
use tokio::sync::mpsc;

use crate::server::{Accepted, H3Acceptor, H3Connected, H3IncomingAcceptor};

pub struct H3MsQuicAsyncAcceptor {
    listener: msquic_async::Listener,
    conn_sender: Option<mpsc::Sender<msquic_async::Connection>>,
}

impl H3MsQuicAsyncAcceptor {
    /// Accepts connections from `listener`.
    pub fn new(listener: msquic_async::Listener) -> Self {
        Self {
            listener,
            conn_sender: None,
        }
    }

    pub fn with_channel(mut self, sender: mpsc::Sender<msquic_async::Connection>) -> Self {
        self.conn_sender = Some(sender);
        self
    }

    /// Whether to honour the `SSLKEYLOGFILE` environment variable. Off unless
    /// this is called with `true`.
    ///
    /// When allowed and the variable names a file, the TLS secrets of every
    /// connection accepted from then on are appended to it in the NSS key log
    /// format, so that captured traffic can be decrypted (e.g. with
    /// Wireshark). The variable is read and the file opened here, once. If a
    /// key log file is already set on the listener, that one stays in use.
    ///
    /// On Unix the file is not used unless it is a regular file owned by the
    /// effective user, with no group or other permissions and no other hard
    /// link, and the path is not a symbolic link; a file this creates is mode
    /// 0600. A file that is
    /// refused is logged, and no secrets are written.
    ///
    /// **Anyone who can read the file can decrypt the traffic**, which is why
    /// this has to be asked for: keep it to debugging.
    pub fn allow_sslkeylogfile(self, allow: bool) -> Self {
        if allow && let Some(file) = super::sslkeylog_file() {
            match self.listener.set_sslkeylog_file(file) {
                Ok(()) => {}
                // The caller set one already; theirs wins.
                Err(msquic_async::ListenError::SslKeyLogFileAlreadySet) => {}
                Err(e) => tracing::warn!("cannot set SSLKEYLOGFILE on the listener: {e}"),
            }
        }
        self
    }
}

impl H3Acceptor for H3MsQuicAsyncAcceptor {
    type CONN = h3_msquic_async::Connection;
    type OS = h3_msquic_async::OpenStreams;
    type SS = h3_msquic_async::SendStream<Bytes>;
    type RS = h3_msquic_async::RecvStream;
    type BS = h3_msquic_async::BidiStream<Bytes>;

    async fn accept(&mut self) -> Result<Option<Self::CONN>, crate::Error> {
        Ok(self.accept_incoming().await?.map(|(conn, _)| conn))
    }
}

impl H3IncomingAcceptor for H3MsQuicAsyncAcceptor {
    type Incoming = msquic_async::Connection;

    async fn accept_incoming(&mut self) -> Result<Option<Accepted<Self>>, crate::Error> {
        match self.listener.accept().await {
            Ok(conn) => {
                if let Some(sender) = self.conn_sender.as_ref() {
                    sender.send(conn.clone()).await?;
                }
                let h3_conn = h3_msquic_async::Connection::new(conn.clone());
                Ok(Some((h3_conn, conn)))
            }
            Err(msquic_async::ListenError::Finished) => Ok(None),
            Err(e) => Err(Box::new(e)),
        }
    }
}

/// The peer's address when the connection was accepted.
impl H3Connected<msquic_async::Connection> for SocketAddr {
    fn connect_info(conn: &msquic_async::Connection) -> Result<Self, crate::Error> {
        Ok(conn.get_remote_addr()?)
    }
}
