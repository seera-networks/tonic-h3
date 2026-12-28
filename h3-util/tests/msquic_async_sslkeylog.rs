//! `SSLKEYLOGFILE` with the msquic-async backend: the acceptor and the
//! connector both append their connections' TLS secrets to the file it names.
//!
//! One test in this binary only: it sets the process environment.
#![cfg(feature = "msquic-async")]

use std::{path::Path, sync::Arc, time::Duration};

use seera_h3_util::{
    client::H3Connector,
    msquic_async::{
        H3MsQuicAsyncAcceptor, H3MsQuicAsyncConnector,
        h3_msquic_async::{msquic, msquic_async},
    },
    server::H3Acceptor,
};

fn configuration(reg: &msquic_async::Registration) -> msquic::Configuration {
    reg.open_configuration(
        &[msquic::BufferRef::from("h3")],
        Some(
            &msquic::Settings::new()
                .set_IdleTimeoutMs(5000)
                .set_PeerBidiStreamCount(100)
                .set_PeerUnidiStreamCount(100),
        ),
    )
    .unwrap()
}

/// Waits until `path` holds a key log line for a 1-RTT secret, and returns
/// its contents; `None` if that does not happen within a few seconds.
async fn wait_for_secrets(path: &Path) -> Option<String> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let log = std::fs::read_to_string(path).unwrap_or_default();
            if log.contains("CLIENT_TRAFFIC_SECRET_0 ") {
                return log;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .ok()
}

#[tokio::test]
async fn sslkeylogfile_gets_client_and_server_secrets() {
    let dir = std::env::temp_dir().join(format!("seera-h3-util-sslkeylog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let server_log = dir.join("server.keylog");
    let client_log = dir.join("client.keylog");

    let reg = msquic_async::Registration::new(&msquic::RegistrationConfig::default()).unwrap();

    // Server, with a self-signed certificate.
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
    let server_config = configuration(&reg);
    server_config
        .load_credential(&msquic::CredentialConfig::new().set_credential(
            msquic::Credential::CertificateFile(msquic::CertificateFile::new(
                key_path.to_string_lossy().into_owned(),
                cert_path.to_string_lossy().into_owned(),
            )),
        ))
        .unwrap();
    let listener = msquic_async::Listener::new(&reg, server_config).unwrap();
    listener
        .start(
            &[msquic::BufferRef::from("h3")],
            Some("127.0.0.1:0".parse().unwrap()),
        )
        .unwrap();
    let port = listener.local_addr().unwrap().port();

    // The acceptor reads SSLKEYLOGFILE when it is made, the connector each
    // time it connects, so each side can be pointed at a file of its own.
    // SAFETY: the only test in this binary, so no other thread reads the
    // environment meanwhile.
    unsafe { std::env::set_var("SSLKEYLOGFILE", &server_log) };
    let mut acceptor = H3MsQuicAsyncAcceptor::new(listener);
    unsafe { std::env::set_var("SSLKEYLOGFILE", &client_log) };

    let serving = tokio::spawn(async move {
        let conn = acceptor.accept().await.unwrap().unwrap();
        // Hold the connection until the test is done with it.
        tokio::time::sleep(Duration::from_secs(10)).await;
        drop(conn);
    });

    // Client. Certificate validation is off: this is about the key log, and
    // the certificate is self-signed.
    let client_config = configuration(&reg);
    client_config
        .load_credential(
            &msquic::CredentialConfig::new_client()
                .set_credential_flags(msquic::CredentialFlags::NO_CERTIFICATE_VALIDATION),
        )
        .unwrap();
    let connector = H3MsQuicAsyncConnector::new(
        format!("https://127.0.0.1:{port}").parse().unwrap(),
        Arc::new(client_config),
        None,
        false,
        Arc::new(reg),
    );
    let conn = connector.connect().await.unwrap();
    unsafe { std::env::remove_var("SSLKEYLOGFILE") };

    let client_secrets = wait_for_secrets(&client_log).await;
    let server_secrets = wait_for_secrets(&server_log).await;

    // Close everything before the registration goes: dropping it waits for
    // every listener and connection opened on it. The aborted task only drops
    // the acceptor (and with it the listener) once it is awaited.
    drop(conn);
    serving.abort();
    let _ = serving.await;
    drop(connector);
    let _ = std::fs::remove_dir_all(&dir);

    // Checked only now: a panic above would leave the server task holding the
    // listener while the registration is dropped, and hang instead of fail.
    let client_secrets = client_secrets.expect("no TLS secrets from the client");
    let server_secrets = server_secrets.expect("no TLS secrets from the server");
    // Both ends of one connection log the same secrets.
    assert_eq!(client_secrets, server_secrets);
}
