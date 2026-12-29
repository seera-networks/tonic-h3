mod server;
pub use server::H3MsQuicAsyncAcceptor;
mod client;
pub use client::{
    Binding, Connected, Established, H3MsQuicAsyncConnector, PeerCertificateCallback,
};

pub use h3_msquic_async;
pub use h3_msquic_async::msquic_async::LocalAddressPolicyAction;

/// The file named by `SSLKEYLOGFILE`, opened for appending, or `None` when
/// the variable is unset or empty, or the file cannot be used.
///
/// TLS secrets go there in the NSS key log format, so that tools such as
/// Wireshark can decrypt captured traffic. This is a debugging aid, so a file
/// that cannot be used is logged rather than failing the connection.
///
/// Only called once a caller has opted in with `allow_sslkeylogfile(true)`,
/// and then once: the file is kept open, so the path is not looked up again
/// later. Anyone who can read the file can decrypt the traffic, so inheriting
/// the variable alone must not be enough to turn it on.
///
/// On Unix the file is refused unless it is safe to write secrets to:
/// - the path itself must not be a symbolic link, dangling or not, so that a
///   link planted there cannot send the secrets elsewhere (links in the
///   directories above it are still followed);
/// - it must be a regular file: a FIFO or device is refused, and opening one
///   does not block;
/// - it must be owned by the effective user and have no group or other
///   permission bits. A file this creates is mode 0600;
/// - it must have exactly one link, so that a hard link planted at the path
///   cannot append the secrets to another of the user's files.
///
/// The open also passes `O_NOCTTY`, so that naming a terminal cannot make it
/// the controlling terminal before it is refused.
fn sslkeylog_file() -> Option<std::fs::File> {
    let path = std::env::var_os("SSLKEYLOGFILE").filter(|path| !path.is_empty())?;
    match open_sslkeylog_file(std::path::Path::new(&path)) {
        Ok(file) => {
            tracing::info!(path = %path.to_string_lossy(), "writing TLS secrets to SSLKEYLOGFILE");
            Some(file)
        }
        Err(e) => {
            tracing::warn!(path = %path.to_string_lossy(), "cannot use SSLKEYLOGFILE: {e}");
            None
        }
    }
}

fn open_sslkeylog_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW fails on a link in the last component, including a
        // dangling one that O_CREAT would otherwise create the target of.
        // O_NONBLOCK keeps a FIFO from blocking the open, and O_NOCTTY keeps
        // a terminal from becoming the controlling one; both are refused
        // below.
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::io::{Error, ErrorKind};
        use std::os::unix::fs::MetadataExt;
        // Checked on the open handle, so it is the file that will be written.
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("owned by uid {}, not {euid}", meta.uid()),
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "mode {:o} lets others in; it must be 0600 or stricter",
                    meta.mode() & 0o7777
                ),
            ));
        }
        // A hard link shares the file it was made to: the checks above hold
        // for that file, but it is not the one the path is meant to name.
        if meta.nlink() != 1 {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("has {} links; it must have exactly one", meta.nlink()),
            ));
        }
    }
    Ok(file)
}

/// Sets a copy of `file` as a client connection's key log file. Must be called
/// before the connection is started.
fn set_sslkeylog_file(conn: &h3_msquic_async::msquic_async::Connection, file: &std::fs::File) {
    let result = file
        .try_clone()
        .map_err(|e| e.to_string())
        .and_then(|file| conn.set_sslkeylog_file(file).map_err(|e| e.to_string()));
    if let Err(e) = result {
        tracing::warn!("cannot set SSLKEYLOGFILE on the connection: {e}");
    }
}
