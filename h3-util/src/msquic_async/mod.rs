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
fn sslkeylog_file() -> Option<std::fs::File> {
    let path = std::env::var_os("SSLKEYLOGFILE").filter(|path| !path.is_empty())?;
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        Ok(file) => Some(file),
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
