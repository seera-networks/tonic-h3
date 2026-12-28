mod server;
pub use server::H3MsQuicAsyncAcceptor;
mod client;
pub use client::{
    Binding, Connected, Established, H3MsQuicAsyncConnector, PeerCertificateCallback,
};

pub use h3_msquic_async;
pub use h3_msquic_async::msquic_async::LocalAddressPolicyAction;

/// The file named by `SSLKEYLOGFILE`, opened for appending, or `None` when
/// the variable is unset or empty.
///
/// TLS secrets go there in the NSS key log format, so that tools such as
/// Wireshark can decrypt captured traffic. This is a debugging aid, so a file
/// that cannot be opened is logged rather than failing the connection.
///
/// Only called once a caller has opted in with `allow_sslkeylogfile(true)`:
/// anyone who can read the file can decrypt the traffic, so inheriting the
/// variable alone must not be enough to turn it on.
fn sslkeylog_file() -> Option<std::fs::File> {
    let path = std::env::var_os("SSLKEYLOGFILE").filter(|path| !path.is_empty())?;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    // Readable by its owner only, when this creates it; an existing file
    // keeps the permissions it has.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(&path) {
        Ok(file) => {
            tracing::info!(path = %path.to_string_lossy(), "writing TLS secrets to SSLKEYLOGFILE");
            Some(file)
        }
        Err(e) => {
            tracing::warn!(path = %path.to_string_lossy(), "cannot open SSLKEYLOGFILE: {e}");
            None
        }
    }
}

/// Sets the `SSLKEYLOGFILE` file, if any, on a client connection. Must be
/// called before the connection is started.
fn set_sslkeylog_file(conn: &h3_msquic_async::msquic_async::Connection) {
    if let Some(file) = sslkeylog_file()
        && let Err(e) = conn.set_sslkeylog_file(file)
    {
        tracing::warn!("cannot set SSLKEYLOGFILE on the connection: {e}");
    }
}
