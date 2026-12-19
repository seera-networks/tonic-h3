use hyper::body::Bytes;
//use std::future::Future;

//use crate::server_body::H3IncomingServer;

/// Returns whether a connection ended without an HTTP/3 or transport error.
pub fn is_benign_connection_close(error: &h3::error::ConnectionError) -> bool {
    if error.is_h3_no_error() {
        return true;
    }

    #[cfg(feature = "quinn")]
    if let h3::error::ConnectionError::Remote(h3::quic::ConnectionErrorIncoming::Undefined(source)) =
        error
        && let Some(quinn_error) = source
            .as_ref()
            .downcast_ref::<h3_quinn::quinn::ConnectionError>()
    {
        return matches!(
            quinn_error,
            h3_quinn::quinn::ConnectionError::ConnectionClosed(close)
                if close.error_code == h3_quinn::quinn::TransportErrorCode::NO_ERROR
        );
    }

    false
}

pub trait H3Acceptor {
    type CONN: h3::quic::Connection<
            Bytes,
            OpenStreams = Self::OS,
            SendStream = Self::SS,
            RecvStream = Self::RS,
            BidiStream = Self::BS,
        > + Send
        + 'static;
    type OS: h3::quic::OpenStreams<Bytes, BidiStream = Self::BS> + Clone + Send; // Clone is needed for cloning send_request
    type SS: h3::quic::SendStream<Bytes> + Send;
    type RS: h3::quic::RecvStream + Send + 'static;
    type BS: h3::quic::BidiStream<Bytes, RecvStream = Self::RS, SendStream = Self::SS>
        + Send
        + 'static;

    fn accept(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Option<Self::CONN>, crate::Error>> + std::marker::Send;
}

/// An [`H3Acceptor`] that also hands out the backend's own handle to each
/// connection it accepts.
///
/// The handle gives access to what the HTTP/3 connection (`Self::CONN`)
/// hides, such as the peer's address. It is the input from which an
/// [`H3Connected`] type builds a connection's info, for example axum's
/// `ConnectInfo` in `axum-h3`.
pub trait H3IncomingAcceptor: H3Acceptor {
    /// The backend's handle to an accepted connection, e.g.
    /// `quinn::Connection` or `msquic_async::Connection`.
    type Incoming: Clone + Send + Sync + 'static;

    /// Accepts the next connection, as [`H3Acceptor::accept`] does, together
    /// with the backend's handle to it.
    fn accept_incoming(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Option<Accepted<Self>>, crate::Error>>
    + std::marker::Send;
}

/// What [`H3IncomingAcceptor::accept_incoming`] yields for each connection:
/// the HTTP/3 connection and the backend's handle to it.
pub type Accepted<A> = (<A as H3Acceptor>::CONN, <A as H3IncomingAcceptor>::Incoming);

/// Builds a connection's info from the backend's handle `I` to it (see
/// [`H3IncomingAcceptor::Incoming`]).
///
/// This plays the role of axum's `Connected` trait for HTTP/3 servers:
/// implement it for your own type to choose what is recorded about each
/// connection. [`std::net::SocketAddr`] implements it for the `quinn` and
/// `msquic-async` backends, giving the peer's address.
///
/// `connect_info` is called once, when the connection is accepted; the value
/// is then cloned for each request on it. If it returns an error, the server
/// drops that connection and keeps accepting others.
///
/// QUIC connections can migrate to a new path, so an address taken here may
/// be out of date for later requests. To read the current address, keep a
/// clone of the handle in your type and query it when you need it.
///
/// With the `quinn` feature:
///
/// ```ignore
/// use std::net::SocketAddr;
/// use seera_h3_util::{quinn::h3_quinn::quinn, server::H3Connected};
///
/// #[derive(Clone)]
/// struct PeerInfo {
///     conn: quinn::Connection,
/// }
///
/// impl PeerInfo {
///     /// The peer's address on the connection's current path.
///     fn remote_addr(&self) -> SocketAddr {
///         self.conn.remote_address()
///     }
/// }
///
/// impl H3Connected<quinn::Connection> for PeerInfo {
///     fn connect_info(conn: &quinn::Connection) -> Result<Self, seera_h3_util::Error> {
///         Ok(PeerInfo { conn: conn.clone() })
///     }
/// }
/// ```
pub trait H3Connected<I>: Clone + Send + Sync + 'static {
    /// Builds the info for a newly accepted connection.
    fn connect_info(incoming: &I) -> Result<Self, crate::Error>;
}
