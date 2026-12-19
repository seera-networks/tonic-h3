//! `ConnectInfo` over HTTP/3, served by the quinn backend.

use std::{net::SocketAddr, sync::Arc};

use axum::{Router, body::Bytes, extract::ConnectInfo, routing::get};
use h3_util::{quinn::h3_quinn::quinn, server::H3Connected};
use http::{Request, Uri};
use http_body_util::BodyExt;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use seera_axum_h3::H3Router;

fn make_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    (certified.cert.der().clone(), key.into())
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::aws_lc_rs::default_provider().into()
}

fn server_endpoint(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> quinn::Endpoint {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}

fn client_endpoint(cert: CertificateDer<'static>) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    )));
    endpoint
}

/// Serves `app`, with `ConnectInfo<C>` attached, and GETs `/` from it.
/// Returns the client's local address and the response body.
async fn get_with_connect_info<C>(app: Router) -> (SocketAddr, String)
where
    C: H3Connected<quinn::Connection>,
{
    let (cert, key) = make_cert();
    let server = server_endpoint(cert.clone(), key);
    let listen_addr = server.local_addr().unwrap();
    let acceptor = h3_util::quinn::H3QuinnAcceptor::new(server.clone());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(async move {
        H3Router::from(app)
            .serve_with_connect_info_and_shutdown::<C, _, _>(acceptor, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });

    let client = client_endpoint(cert);
    let client_addr = client.local_addr().unwrap();
    let uri: Uri = format!("https://localhost:{}/", listen_addr.port())
        .parse()
        .unwrap();
    let body = {
        let connector = h3_util::quinn::H3QuinnConnector::new(
            format!("https://{listen_addr}").parse().unwrap(),
            "localhost".to_string(),
            client.clone(),
        );
        let channel = h3_util::client::H3Connection::new(connector, uri.clone(), None);
        let mut h3_client = h3_util::client::H3Client::new(channel);
        let request = Request::get(uri)
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let response = h3_client.send(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        response.into_body().collect().await.unwrap().to_bytes()
    };

    stop.send(()).unwrap();
    serving.await.unwrap();
    client.close(0_u16.into(), b"done");
    server.close(0_u16.into(), b"done");
    (client_addr, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn socket_addr_is_the_peer_address() {
    async fn handler(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> String {
        addr.to_string()
    }
    let app = Router::new().route("/", get(handler));

    let (client_addr, body) = get_with_connect_info::<SocketAddr>(app).await;
    assert_eq!(body, client_addr.to_string());
}

/// A user-defined connect info that keeps the connection handle, so that a
/// handler reads the address of the connection's current path.
#[derive(Clone)]
struct PeerInfo {
    conn: quinn::Connection,
}

impl H3Connected<quinn::Connection> for PeerInfo {
    fn connect_info(conn: &quinn::Connection) -> Result<Self, h3_util::Error> {
        Ok(PeerInfo { conn: conn.clone() })
    }
}

#[tokio::test]
async fn custom_connect_info_gets_the_backend_connection() {
    async fn handler(ConnectInfo(peer): ConnectInfo<PeerInfo>) -> String {
        peer.conn.remote_address().to_string()
    }
    let app = Router::new().route("/", get(handler));

    let (client_addr, body) = get_with_connect_info::<PeerInfo>(app).await;
    assert_eq!(body, client_addr.to_string());
}

/// A connect info that refuses every connection.
#[derive(Clone)]
struct Refuse;

impl H3Connected<quinn::Connection> for Refuse {
    fn connect_info(_: &quinn::Connection) -> Result<Self, h3_util::Error> {
        Err("refused".into())
    }
}

#[tokio::test]
async fn failing_connect_info_drops_only_the_connection() {
    let (cert, key) = make_cert();
    let server = server_endpoint(cert.clone(), key);
    let listen_addr = server.local_addr().unwrap();
    let acceptor = h3_util::quinn::H3QuinnAcceptor::new(server.clone());
    let app = Router::new().route("/", get(|| async { "unreachable" }));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(async move {
        H3Router::from(app)
            .serve_with_connect_info_and_shutdown::<Refuse, _, _>(acceptor, async {
                let _ = stopped.await;
            })
            .await
    });

    // Each connection is closed with H3_INTERNAL_ERROR once accepted...
    let client = client_endpoint(cert);
    for _ in 0..2 {
        let conn = client
            .connect(listen_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        match conn.closed().await {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code, quinn::VarInt::from_u32(0x102));
                assert_eq!(&close.reason[..], b"connect info failed");
            }
            error => panic!("expected an application close, got {error:?}"),
        }
    }
    // ...while the server keeps running until it is told to stop.
    assert!(!serving.is_finished());
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    server.close(0_u16.into(), b"done");
}
