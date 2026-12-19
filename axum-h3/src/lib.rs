//! HTTP/3 server adapter for [axum], built on the [h3] crate.
//!
//! Developed as part of [`tonic-h3`]. This crate serves an [`axum::Router`]
//! over HTTP/3 by accepting QUIC connections from any [`h3-util`] backend
//! (via the [`h3_util::server::H3Acceptor`] trait) and dispatching each request
//! to the router.
//!
//! The entry point is [`H3Router`], which wraps an [`axum::Router`] and drives
//! it with [`H3Router::serve`] or [`H3Router::serve_with_shutdown`]. Each
//! accepted connection is served on its own task, and each request on that
//! connection is spawned as a separate task using a [`SharedExec`] executor
//! (Tokio by default).
//!
//! [`h3-util`] itself selects the concrete QUIC backend behind
//! [`h3_util::server::H3Acceptor`] via cargo features (`quinn`, `msquic`,
//! `s2n-quic`, `quiche`). **Only the `quinn` backend is supported for
//! production use;** the others are experimental.
//!
//! # Example
//!
//! The server is generic over the QUIC backend — provide any
//! [`h3_util::server::H3Acceptor`]:
//!
//! ```no_run
//! # use seera_axum_h3 as axum_h3;
//! use axum::{routing::get, Router};
//! use axum_h3::H3Router;
//! use h3_util::server::H3Acceptor;
//!
//! async fn serve<A: H3Acceptor>(acceptor: A) -> Result<(), h3_util::Error> {
//!     let app = Router::new().route("/", get(|| async { "hello over h3" }));
//!     H3Router::from(app).serve(acceptor).await
//! }
//! ```
//!
//! [axum]: https://github.com/tokio-rs/axum
//! [h3]: https://github.com/hyperium/h3
//! [`tonic-h3`]: https://github.com/youyuanwu/tonic-h3
//! [`h3-util`]: https://crates.io/crates/h3-util
//! [`SharedExec`]: h3_util::executor::SharedExec

use std::{future::Future, marker::PhantomData};

use axum::{body::Bytes, extract::ConnectInfo};
use h3::{error::Code, quic::OpenStreams};
use h3_util::{
    server::{H3Acceptor, H3Connected, H3IncomingAcceptor},
    server_body::H3IncomingServer,
};
use hyper::{Request, Response, body::Body, http::Extensions, rt::Executor};

/// Where [`serve_inner`] gets its connections from, and what it attaches to
/// each request on them.
trait ConnSource {
    type AC: H3Acceptor;
    /// Per-connection value attached to each request on the connection.
    type Info: Clone + Send + Sync + 'static;

    /// The next connection, or `None` once the acceptor is done.
    async fn next(
        &mut self,
    ) -> Result<Option<(<Self::AC as H3Acceptor>::CONN, Self::Info)>, h3_util::Error>;

    /// Attaches `info` to a request's extensions.
    fn attach(info: &Self::Info, extensions: &mut Extensions);
}

/// Connections from an [`H3Acceptor`], with nothing attached.
struct Plain<AC>(AC);

impl<AC: H3Acceptor> ConnSource for Plain<AC> {
    type AC = AC;
    type Info = ();

    async fn next(&mut self) -> Result<Option<(AC::CONN, ())>, h3_util::Error> {
        Ok(self.0.accept().await?.map(|conn| (conn, ())))
    }

    fn attach(_: &(), _: &mut Extensions) {}
}

/// Connections from an [`H3IncomingAcceptor`], with a [`ConnectInfo<C>`]
/// attached.
struct WithConnectInfo<AC, C>(AC, PhantomData<fn() -> C>);

impl<AC, C> ConnSource for WithConnectInfo<AC, C>
where
    AC: H3IncomingAcceptor,
    C: H3Connected<AC::Incoming>,
{
    type AC = AC;
    type Info = ConnectInfo<C>;

    async fn next(&mut self) -> Result<Option<(AC::CONN, ConnectInfo<C>)>, h3_util::Error> {
        loop {
            let Some((mut conn, incoming)) = self.0.accept_incoming().await? else {
                return Ok(None);
            };
            match C::connect_info(&incoming) {
                Ok(info) => return Ok(Some((conn, ConnectInfo(info)))),
                Err(e) => {
                    // Close this connection only; keep accepting others.
                    // Close it explicitly rather than just dropping it: a
                    // dropped quinn connection closes with code 0, which is
                    // not an HTTP/3 error code, and an msquic-async one stays
                    // open while another clone of its handle lives (e.g. one
                    // sent on the acceptor's channel).
                    tracing::warn!("connect info failed, closing connection: {e}");
                    conn.close(Code::H3_INTERNAL_ERROR, b"connect info failed");
                }
            }
        }
    }

    fn attach(info: &ConnectInfo<C>, extensions: &mut Extensions) {
        extensions.insert(info.clone());
    }
}

/// Accept each connection from acceptor, then for each connection
/// accept each request. Spawn a task to handle each request.
async fn serve_inner<S, F>(
    svc: axum::Router,
    executor: &h3_util::executor::SharedExec,
    mut acceptor: S,
    signal: F,
) -> Result<(), h3_util::Error>
where
    S: ConnSource,
    F: Future<Output = ()>,
{
    let svc = tower::ServiceBuilder::new().service(svc);

    // TODO: tonic body is wrapped? Is it for error to status conversion?
    // use tower::ServiceExt;
    // let h_svc =
    //     hyper_util::service::TowerToHyperService::new(svc.map_request(|req: http::Request<_>| {
    //         req.map(tonic::body::boxed::<crate::H3IncomingServer<AC::RS, Bytes>>)
    //     }));

    let h_svc = hyper_util::service::TowerToHyperService::new(svc);

    let mut sig = std::pin::pin!(signal);
    tracing::trace!("loop start");
    loop {
        tracing::trace!("loop");
        // get the next stream to run http on
        let conn = tokio::select! {
            res = acceptor.next() =>{
                match res{
                Ok(x) => x,
                Err(e) => {
                    tracing::error!("accept error : {e}");
                    return Err(e);
                }
            }
            }
            _ = &mut sig =>{
                tracing::trace!("cancellation triggered");
                return Ok(());
            }
        };

        let Some((conn, info)) = conn else {
            tracing::trace!("acceptor end of conn");
            return Ok(());
        };

        // server each connection in the background
        let h_svc_cp = h_svc.clone();
        let executor_clone = executor.clone();
        executor.execute(async move {
            let mut conn = match h3::server::Connection::new(conn).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("server connection failed: {}", e);
                    return;
                }
            };
            loop {
                let resolver = match conn.accept().await {
                    Ok(req) => match req {
                        Some(r) => r,
                        None => {
                            tracing::trace!("server connection ended:");
                            break;
                        }
                    },
                    Err(e) => {
                        if h3_util::server::is_benign_connection_close(&e) {
                            tracing::trace!("server connection ended without error: {e}");
                        } else {
                            tracing::warn!("server connection accept failed: {}", e);
                        }
                        break;
                    }
                };
                let h_svc_cp = h_svc_cp.clone();
                let info = info.clone();
                executor_clone.execute(async move {
                    let (mut req, stream) = match resolver.resolve_request().await {
                        Ok(req) => req,
                        Err(e) => {
                            tracing::warn!("fail resolve request {e:#?}");
                            return;
                        }
                    };
                    S::attach(&info, req.extensions_mut());
                    if let Err(e) =
                        serve_request::<S::AC, _, _>(req, stream, h_svc_cp.clone()).await
                    {
                        tracing::warn!("server request failed: {}", e);
                    }
                });
            }
        });
    }
}

async fn serve_request<AC, SVC, BD>(
    request: Request<()>,
    stream: h3::server::RequestStream<
        <<AC as H3Acceptor>::CONN as h3::quic::OpenStreams<Bytes>>::BidiStream,
        Bytes,
    >,
    service: SVC,
) -> Result<(), h3_util::Error>
where
    AC: H3Acceptor,
    SVC: hyper::service::Service<
            Request<H3IncomingServer<AC::RS, Bytes>>,
            Response = Response<BD>,
            Error = std::convert::Infallible,
        >,
    SVC::Future: 'static,
    BD: Body + 'static,
    BD::Error: Into<h3_util::Error>,
    <BD as Body>::Error: Into<h3_util::Error> + std::error::Error + Send + Sync,
    <BD as Body>::Data: Send + Sync,
{
    tracing::trace!("serving request");
    let (parts, _) = request.into_parts();
    let (mut w, r) = stream.split();

    let req = Request::from_parts(parts, H3IncomingServer::new(r));
    tracing::trace!("serving request call service");
    let res = service.call(req).await?;

    let (res_h, res_b) = res.into_parts();

    // write header
    tracing::trace!("serving request write header");
    w.send_response(Response::from_parts(res_h, ())).await?;

    // write body or trailer.
    h3_util::server_body::send_h3_server_body::<BD, AC::BS>(&mut w, res_b).await?;

    tracing::trace!("serving request end");
    Ok(())
}

pub struct H3Router {
    inner: axum::Router,
    executor: h3_util::executor::SharedExec, // expose this for the user.
}

impl H3Router {
    pub fn new(inner: axum::Router) -> Self {
        Self {
            inner,
            executor: h3_util::executor::SharedExec::tokio(),
        }
    }
}

impl From<axum::Router> for H3Router {
    fn from(value: axum::Router) -> Self {
        Self::new(value)
    }
}

impl H3Router {
    /// Runs the service on acceptor until shutdown.
    pub async fn serve_with_shutdown<AC, F>(
        self,
        acceptor: AC,
        signal: F,
    ) -> Result<(), h3_util::Error>
    where
        AC: H3Acceptor,
        F: Future<Output = ()>,
    {
        serve_inner(self.inner, &self.executor, Plain(acceptor), signal).await
    }

    /// Runs all services on acceptor
    pub async fn serve<AC>(self, acceptor: AC) -> Result<(), h3_util::Error>
    where
        AC: H3Acceptor,
    {
        self.serve_with_shutdown(acceptor, async {
            // never returns
            futures::future::pending().await
        })
        .await
    }

    /// Runs the service on acceptor until shutdown, attaching
    /// [`ConnectInfo<C>`] to every request.
    ///
    /// For each accepted connection, `C` is built once from the backend's
    /// handle to it with [`H3Connected::connect_info`] and then cloned into
    /// each request on that connection, where handlers read it with axum's
    /// [`ConnectInfo`] extractor. A connection for which `connect_info`
    /// fails is closed with `H3_INTERNAL_ERROR`; the server keeps accepting
    /// others.
    ///
    /// `C` can be [`std::net::SocketAddr`] for the peer's address, or your
    /// own type implementing [`H3Connected`]. QUIC connections can migrate,
    /// so a `SocketAddr` records the address at accept time; see
    /// [`H3Connected`] for reading the current one.
    ///
    /// ```no_run
    /// use std::net::SocketAddr;
    ///
    /// use axum::{extract::ConnectInfo, routing::get, Router};
    /// use axum_h3::H3Router;
    /// use h3_util::server::{H3Connected, H3IncomingAcceptor};
    ///
    /// async fn handler(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> String {
    ///     format!("hello, {addr}")
    /// }
    ///
    /// async fn serve<A>(acceptor: A) -> Result<(), h3_util::Error>
    /// where
    ///     A: H3IncomingAcceptor,
    ///     SocketAddr: H3Connected<A::Incoming>,
    /// {
    ///     let app = Router::new().route("/", get(handler));
    ///     H3Router::from(app)
    ///         .serve_with_connect_info::<SocketAddr, _>(acceptor)
    ///         .await
    /// }
    /// # use seera_axum_h3 as axum_h3;
    /// ```
    pub async fn serve_with_connect_info_and_shutdown<C, AC, F>(
        self,
        acceptor: AC,
        signal: F,
    ) -> Result<(), h3_util::Error>
    where
        AC: H3IncomingAcceptor,
        C: H3Connected<AC::Incoming>,
        F: Future<Output = ()>,
    {
        let source = WithConnectInfo::<AC, C>(acceptor, PhantomData);
        serve_inner(self.inner, &self.executor, source, signal).await
    }

    /// Runs the service on acceptor, attaching [`ConnectInfo<C>`] to every
    /// request. See [`H3Router::serve_with_connect_info_and_shutdown`].
    pub async fn serve_with_connect_info<C, AC>(self, acceptor: AC) -> Result<(), h3_util::Error>
    where
        AC: H3IncomingAcceptor,
        C: H3Connected<AC::Incoming>,
    {
        self.serve_with_connect_info_and_shutdown::<C, AC, _>(acceptor, async {
            // never returns
            futures::future::pending().await
        })
        .await
    }
}
