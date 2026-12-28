//! `SSLKEYLOGFILE` with the msquic-async backend: once allowed, the acceptor
//! and the connector both append their connections' TLS secrets to the file
//! it names; without `allow_sslkeylogfile(true)` nothing is written.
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

/// Waits until `done` holds for the contents of `path`, and returns them;
/// `None` if that does not happen within a few seconds.
///
/// msquic-async writes each key log line in several writes, so a read can
/// land in the middle of one: `done` has to look for complete lines.
async fn wait_for(path: &Path, done: impl Fn(&str) -> bool) -> Option<String> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let log = std::fs::read_to_string(path).unwrap_or_default();
            if done(&log) {
                return log;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .ok()
}

/// Whether `log` holds a connection's secrets in full: the last line written
/// for one, `SERVER_TRAFFIC_SECRET_0`, through to its newline.
fn has_complete_secrets(log: &str) -> bool {
    log.ends_with('\n')
        && log
            .lines()
            .any(|line| line.starts_with("SERVER_TRAFFIC_SECRET_0 "))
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

    // The acceptor reads SSLKEYLOGFILE when it is allowed to, the connector
    // each time it connects, so each side can be pointed at a file of its own.
    // SAFETY: the only test in this binary, so no other thread reads the
    // environment meanwhile.
    unsafe { std::env::set_var("SSLKEYLOGFILE", &server_log) };
    let mut acceptor = H3MsQuicAsyncAcceptor::new(listener).allow_sslkeylogfile(true);
    unsafe { std::env::set_var("SSLKEYLOGFILE", &client_log) };

    let serving = tokio::spawn(async move {
        // Hold every connection until the test is done with them.
        let mut conns = Vec::new();
        while let Ok(Some(conn)) = acceptor.accept().await {
            conns.push(conn);
        }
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
    let client_config = Arc::new(client_config);
    let reg = Arc::new(reg);
    let connector = |allow| {
        H3MsQuicAsyncConnector::new(
            format!("https://127.0.0.1:{port}").parse().unwrap(),
            client_config.clone(),
            None,
            false,
            reg.clone(),
        )
        .allow_sslkeylogfile(allow)
    };

    // Not allowed (the default): the variable is set, but nothing is written.
    let not_allowed = connector(false);
    let conn_not_allowed = not_allowed.connect().await.unwrap();
    let written_without_opt_in = client_log.exists();

    // Allowed.
    let allowed = connector(true);
    let conn_allowed = allowed.connect().await.unwrap();
    unsafe { std::env::remove_var("SSLKEYLOGFILE") };

    let client_secrets = wait_for(&client_log, has_complete_secrets).await;
    #[cfg(unix)]
    let client_log_mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&client_log)
            .map(|m| m.permissions().mode() & 0o777)
            .ok()
    };
    // The server log holds both connections; the allowed one's lines are the
    // same on both ends.
    let server_secrets = match &client_secrets {
        Some(client) => wait_for(&server_log, |log| log.contains(client.as_str())).await,
        None => None,
    };

    // Close everything before the registration goes: dropping it waits for
    // every listener, connection and configuration opened on it. The aborted task only drops
    // the acceptor (and with it the listener) once it is awaited.
    drop(conn_not_allowed);
    drop(conn_allowed);
    serving.abort();
    let _ = serving.await;
    drop(not_allowed);
    drop(allowed);
    // The configuration before the registration it was opened on.
    drop(client_config);
    drop(reg);
    let _ = std::fs::remove_dir_all(&dir);

    // Checked only now: a panic above would leave the server task holding the
    // listener while the registration is dropped, and hang instead of fail.
    assert!(
        !written_without_opt_in,
        "SSLKEYLOGFILE was written without allow_sslkeylogfile(true)"
    );
    let client_secrets = client_secrets.expect("no TLS secrets from the client");
    assert!(
        server_secrets.is_some(),
        "the server's key log lacks the client's secrets"
    );
    // One connection's worth: written once, by the allowed connection.
    assert_eq!(
        client_secrets
            .lines()
            .filter(|line| line.starts_with("SERVER_TRAFFIC_SECRET_0 "))
            .count(),
        1
    );
    #[cfg(unix)]
    assert_eq!(client_log_mode, Some(0o600), "key log readable by others");
}
