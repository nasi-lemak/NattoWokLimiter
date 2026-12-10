//! The client side of the daemon's local authentication channel.
//!
//! The HTTP API needs a session. Clients on the same computer get one from a
//! channel the operating system authenticates, so nobody types a password and
//! no secret sits in a file:
//!
//! * Unix: a socket in [`socket_dirs`]; the daemon asks the kernel who is
//!   connecting (`SO_PEERCRED`).
//! * Windows: a named pipe; the daemon checks the connecting process's
//!   account.
//!
//! There are two endpoints: [`Kind::Session`] returns a bearer token for the
//! CLI and the desktop app, [`Kind::Login`] a one-time code that signs a
//! browser in to the web dashboard. The daemon writes one JSON line, either a
//! [`Grant`] or `{"error": "..."}`, and closes the connection.

use crate::api::Grant;
use std::io::Read;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Session,
    Login,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Session => "session",
            Kind::Login => "login",
        }
    }
}

/// Directory name under `/run` (or `$XDG_RUNTIME_DIR` for a daemon running as
/// an ordinary user).
pub const DIR_NAME: &str = "nattowok-limiter";

/// Where the sockets may be, in the order clients try them. `NWL_AUTH_DIR`
/// overrides.
#[cfg(unix)]
pub fn socket_dirs() -> Vec<std::path::PathBuf> {
    if let Some(dir) = std::env::var_os("NWL_AUTH_DIR") {
        return vec![std::path::PathBuf::from(dir)];
    }
    let mut dirs = vec![std::path::PathBuf::from("/run").join(DIR_NAME)];
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        dirs.push(std::path::PathBuf::from(runtime).join(DIR_NAME));
    }
    dirs
}

/// `\\.\pipe\nattowok-limiter-session` and `-login`.
#[cfg(windows)]
pub fn pipe_name(kind: Kind) -> String {
    format!(r"\\.\pipe\{DIR_NAME}-{}", kind.name())
}

/// The largest reply accepted.
const MAX_REPLY: u64 = 4096;

/// Parses the daemon's reply line.
pub fn parse_reply(text: &str) -> Result<Grant, String> {
    let value: serde_json::Value =
        serde_json::from_str(text.trim()).map_err(|e| format!("unexpected reply from nwld: {e}"))?;
    if let Some(error) = value.get("error").and_then(|e| e.as_str()) {
        return Err(error.to_string());
    }
    serde_json::from_value(value).map_err(|e| format!("unexpected reply from nwld: {e}"))
}

fn read_reply(mut stream: impl Read) -> Result<Grant, String> {
    let mut text = String::new();
    stream
        .by_ref()
        .take(MAX_REPLY)
        .read_to_string(&mut text)
        .map_err(|e| format!("reading from nwld: {e}"))?;
    parse_reply(&text)
}

/// Asks the local daemon for a session token or a browser login code.
#[cfg(unix)]
pub fn request(kind: Kind) -> Result<Grant, String> {
    use std::os::unix::net::UnixStream;
    let mut last = None;
    for dir in socket_dirs() {
        let path = dir.join(format!("{}.sock", kind.name()));
        match UnixStream::connect(&path) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                return read_reply(stream);
            }
            Err(e) => last = Some(format!("{}: {e}", path.display())),
        }
    }
    Err(format!(
        "can't reach the NattoWok service's sign-in socket ({}); is nwld running?",
        last.unwrap_or_default()
    ))
}

#[cfg(windows)]
pub fn request(kind: Kind) -> Result<Grant, String> {
    let name = pipe_name(kind);
    // The pipe may be busy for a moment between two clients.
    let mut attempt = 0;
    loop {
        match std::fs::OpenOptions::new().read(true).open(&name) {
            Ok(pipe) => return read_reply(pipe),
            Err(e) if attempt < 20 && e.raw_os_error() == Some(231) => {
                // ERROR_PIPE_BUSY
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => {
                return Err(format!(
                    "can't reach the NattoWok service's sign-in pipe ({name}: {e}); is nwld running?"
                ))
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
pub fn request(_kind: Kind) -> Result<Grant, String> {
    Err("local sign-in isn't supported on this platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Role;

    #[test]
    fn replies() {
        let g = parse_reply(r#"{"secret":"abc","role":"admin","user":"ann"}"#).unwrap();
        assert_eq!(g, Grant { secret: "abc".into(), role: Role::Admin, user: "ann".into() });
        assert_eq!(parse_reply(r#"{"error":"not allowed"}"#).unwrap_err(), "not allowed");
        assert!(parse_reply("garbage").is_err());
        assert!(parse_reply(r#"{"secret":"abc","role":"root","user":"x"}"#).is_err());
    }
}
