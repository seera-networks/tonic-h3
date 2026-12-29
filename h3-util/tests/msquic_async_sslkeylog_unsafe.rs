//! `SSLKEYLOGFILE` naming a file it is not safe to write TLS secrets to, with
//! the msquic-async backend: a symbolic link (to a file or dangling), a hard
//! link, a FIFO, or a file others can read. Allowed or not, none of them is
//! written to.
//!
//! One test in this binary only: it sets the process environment.
#![cfg(all(unix, feature = "msquic-async"))]

use std::{
    ffi::CString,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, mpsc},
    time::Duration,
};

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

/// Points `SSLKEYLOGFILE` at `path`.
fn set_keylog(path: &Path) {
    // SAFETY: the only test in this binary, so no other thread reads the
    // environment meanwhile.
    unsafe { std::env::set_var("SSLKEYLOGFILE", path) };
}

/// A file of the given mode holding `contents`.
fn write_file(path: &Path, contents: &str, mode: u32) {
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mkfifo(path: &Path) {
    let path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid, NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

#[tokio::test]
async fn sslkeylogfile_refuses_unsafe_files() {
    let dir = std::env::temp_dir().join(format!(
        "seera-h3-util-sslkeylog-unsafe-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // What the links point at. They hold a marker, so that an append shows.
    let marker = "untouched\n";
    let link_target = dir.join("link-target");
    write_file(&link_target, marker, 0o600);
    let link = dir.join("link.keylog");
    std::os::unix::fs::symlink(&link_target, &link).unwrap();
    let dangling_target = dir.join("dangling-target");
    let dangling = dir.join("dangling.keylog");
    std::os::unix::fs::symlink(&dangling_target, &dangling).unwrap();
    let server_target = dir.join("server-target");
    write_file(&server_target, marker, 0o600);
    let server_link = dir.join("server-link.keylog");
    std::os::unix::fs::symlink(&server_target, &server_link).unwrap();
    // Readable by others.
    let shared = dir.join("shared.keylog");
    write_file(&shared, marker, 0o644);
    // One FIFO with nobody reading it, which a blocking open would hang on,
    // and one with a reader, which opens and has to be refused afterwards.
    let fifo_unread = dir.join("unread.fifo");
    mkfifo(&fifo_unread);
    let fifo_read = dir.join("read.fifo");
    mkfifo(&fifo_read);
    let mut fifo_reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo_read)
        .unwrap();
    // A hard link to another of the user's files, which passes every other
    // check. Once the link is gone, that file is fine on its own.
    let hard_original = dir.join("hard-original.keylog");
    write_file(&hard_original, marker, 0o600);
    let hard = dir.join("hard.keylog");
    std::fs::hard_link(&hard_original, &hard).unwrap();
    // The control: a path that is fine, which shows that secrets are written.
    let control = dir.join("control.keylog");

    let reg = msquic_async::Registration::new(&msquic::RegistrationConfig::default()).unwrap();

    // Server, with a self-signed certificate, and its key log behind a link.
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
    set_keylog(&server_link);
    let mut acceptor = H3MsQuicAsyncAcceptor::new(listener).allow_sslkeylogfile(true);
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
    let connector = {
        let client_config = client_config.clone();
        let reg = reg.clone();
        move |keylog: &Path| {
            set_keylog(keylog);
            H3MsQuicAsyncConnector::new(
                format!("https://127.0.0.1:{port}").parse().unwrap(),
                client_config.clone(),
                None,
                false,
                reg.clone(),
            )
            .allow_sslkeylogfile(true)
        }
    };

    // The unread FIFO first, on a thread of its own: if the open blocked,
    // this would hang rather than fail.
    let (built, unread_fifo_built) = mpsc::channel();
    std::thread::spawn({
        let connector = connector.clone();
        let fifo_unread = fifo_unread.clone();
        move || {
            let _ = built.send(connector(&fifo_unread));
        }
    });
    let unread_fifo_connector = unread_fifo_built.recv_timeout(Duration::from_secs(5)).ok();
    let blocked_on_fifo = unread_fifo_connector.is_none();

    // One connection for each path. The client writes its secrets during the
    // handshake, so they are all in by the time `connect` returns.
    let mut connectors = Vec::new();
    let mut conns = Vec::new();
    for path in [&link, &dangling, &hard, &shared, &fifo_read, &control] {
        let connector = connector(path);
        conns.push(connector.connect().await.unwrap());
        connectors.push(connector);
    }
    if let Some(connector) = unread_fifo_connector {
        conns.push(connector.connect().await.unwrap());
        connectors.push(connector);
    }
    // Read before the link goes, then the original file on its own.
    let hard_original_log = std::fs::read_to_string(&hard_original).unwrap();
    std::fs::remove_file(&hard).unwrap();
    let alone = connector(&hard_original);
    conns.push(alone.connect().await.unwrap());
    connectors.push(alone);
    let hard_original_alone_log = std::fs::read_to_string(&hard_original).unwrap();
    // SAFETY: as in `set_keylog`.
    unsafe { std::env::remove_var("SSLKEYLOGFILE") };
    // The server writes its own when its side of the handshake completes,
    // which is about the same time; give it a moment.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let read = |path: &Path| std::fs::read_to_string(path).unwrap();
    let link_target_log = read(&link_target);
    let server_target_log = read(&server_target);
    let shared_log = read(&shared);
    let control_log = std::fs::read_to_string(&control).unwrap_or_default();
    let dangling_target_created = dangling_target.exists();
    let mut fifo_log = String::new();
    let _ = fifo_reader.read_to_string(&mut fifo_log);
    let link_is_link = std::fs::symlink_metadata(&link)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);

    // Close everything before the registration goes: dropping it waits for
    // every listener, connection and configuration opened on it. The aborted
    // task only drops the acceptor (and with it the listener) once it is
    // awaited.
    drop(conns);
    serving.abort();
    let _ = serving.await;
    drop(connectors);
    drop(connector);
    // The configuration before the registration it was opened on.
    drop(client_config);
    drop(reg);
    drop(fifo_reader);
    let _ = std::fs::remove_dir_all(&dir);

    // Checked only now: a panic above would leave the server task holding the
    // listener while the registration is dropped, and hang instead of fail.
    assert!(
        control_log
            .lines()
            .any(|line| line.starts_with("SERVER_TRAFFIC_SECRET_0 ")),
        "no TLS secrets in the control file, so the other checks prove nothing"
    );
    assert_eq!(
        hard_original_log, marker,
        "secrets written through a hard link"
    );
    assert!(
        hard_original_alone_log
            .lines()
            .any(|line| line.starts_with("SERVER_TRAFFIC_SECRET_0 ")),
        "the hard link's original was refused once on its own"
    );
    assert!(!blocked_on_fifo, "opening a FIFO nobody reads blocked");
    assert_eq!(link_target_log, marker, "secrets written through a link");
    assert!(link_is_link, "the link was replaced");
    assert!(
        !dangling_target_created,
        "a dangling link's target was created"
    );
    assert_eq!(
        server_target_log, marker,
        "the acceptor wrote secrets through a link"
    );
    assert_eq!(
        shared_log, marker,
        "secrets written to a file others can read"
    );
    assert_eq!(fifo_log, "", "secrets written to a FIFO");
}
