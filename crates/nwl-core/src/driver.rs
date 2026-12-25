//! Windows' optional packet driver (WinDivert): what it is there for, its
//! state, and how installing it can end. Shared by the service, which uses
//! it, and the desktop app, which offers it.

use serde::{Deserialize, Serialize};

/// What doesn't work without the driver.
pub const NEEDS_DRIVER: [&str; 3] = [
    "Download limits",
    "One limit for everything together, or shared by several apps",
    "Slowing downloads down once a quota is used up",
];

pub const WORKS_WITHOUT: &str =
    "Watching, blocking, asking about new apps, quotas and upload limits for single apps work without it.";

/// `GET /api/capabilities` on Windows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketDriver {
    pub state: DriverState,
    /// Why it isn't working ([`DriverState::Failed`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub problem: String,
    /// The service is in a folder only administrators can write to: the
    /// driver isn't loaded from anywhere else.
    pub can_install: bool,
    /// WinDivert as another program brought it along.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<OtherDriver>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverState {
    #[default]
    NotInstalled,
    /// Installed; started with the first limit.
    Ready,
    Running,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtherDriver {
    /// Its file, as Windows knows it.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub fit: Fit,
}

/// Whether limits can go through a driver another program loaded. Windows
/// runs one WinDivert, whoever loaded it first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fit {
    /// Both programs use the same one.
    Shared,
    /// Older than 2.2.
    TooOld,
    /// Registered, but its file is gone, so Windows can't start it.
    Missing,
}

impl Fit {
    /// `version`: `None` when the file doesn't say. (Its real version is
    /// checked once it is opened.)
    pub fn of(running: bool, file_exists: bool, version: Option<(u16, u16)>) -> Self {
        match version {
            _ if !running && !file_exists => Fit::Missing,
            Some(v) if !fits(v) => Fit::TooOld,
            _ => Fit::Shared,
        }
    }
}

/// Whether this version of the driver works with our library, 2.2.
pub fn fits((major, minor): (u16, u16)) -> bool {
    major == 2 && minor >= 2
}

/// How `nwld --install-driver` or `--remove-driver` failed: its exit code,
/// which is all that comes back from a program run as administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverError {
    Other = 1,
    /// Not an administrator.
    Rights = 10,
    Folder = 11,
    Download = 12,
    NotGenuine = 13,
    Files = 14,
    /// Windows refuses the signature.
    Signature = 15,
    /// Security software or a policy refuses it.
    Refused = 16,
    Start = 17,
    /// Another program's older one is loaded.
    TooOld = 18,
}

impl DriverError {
    const ALL: [DriverError; 10] = [
        DriverError::Other,
        DriverError::Rights,
        DriverError::Folder,
        DriverError::Download,
        DriverError::NotGenuine,
        DriverError::Files,
        DriverError::Signature,
        DriverError::Refused,
        DriverError::Start,
        DriverError::TooOld,
    ];

    pub fn code(self) -> i32 {
        self as i32
    }

    pub fn from_code(code: i32) -> Self {
        Self::ALL.into_iter().find(|e| e.code() == code).unwrap_or(DriverError::Other)
    }

    pub fn text(self) -> &'static str {
        match self {
            DriverError::Other => "Something went wrong.",
            DriverError::Rights => "This needs an administrator.",
            DriverError::Folder => {
                "NattoWok Limiter runs from a folder other accounts can write to, and the driver is only loaded \
                 from a protected one. Install NattoWok Limiter with its installer first."
            }
            DriverError::Download => {
                "The driver couldn't be downloaded. Check the connection (and whether a rule blocks nwld.exe), or \
                 run the installer again and tick “Install the packet driver”."
            }
            DriverError::NotGenuine => {
                "What was downloaded isn't the driver as its author released it, so it wasn't installed."
            }
            DriverError::Files => {
                "The driver's files couldn't be written or removed. Security software may have stopped it."
            }
            DriverError::Signature => "Windows doesn't accept the driver's signature, so it was removed again.",
            DriverError::Refused => {
                "Windows or security software refuses to load the driver, so it was removed again."
            }
            DriverError::Start => "The driver didn't start, so it was removed again.",
            DriverError::TooOld => {
                "Another program has loaded an older WinDivert, which can't be shared. Close that program, restart \
                 the computer and try again."
            }
        }
    }
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for DriverError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_come_back() {
        for e in DriverError::ALL {
            assert_eq!(DriverError::from_code(e.code()), e);
            assert_ne!(e.code(), 0, "that is success");
        }
        assert_eq!(DriverError::from_code(-1073741819), DriverError::Other, "a crash");
    }

    #[test]
    fn another_programs_driver() {
        assert_eq!(Fit::of(true, true, Some((2, 2))), Fit::Shared);
        assert_eq!(
            Fit::of(true, false, None),
            Fit::Shared,
            "loaded, then deleted: still there until a restart"
        );
        assert_eq!(Fit::of(true, true, Some((2, 1))), Fit::TooOld);
        assert_eq!(Fit::of(true, true, Some((3, 0))), Fit::TooOld);
        assert_eq!(Fit::of(false, false, None), Fit::Missing);
        assert_eq!(Fit::of(false, true, Some((2, 2))), Fit::Shared, "Windows starts it when asked");
    }
}
