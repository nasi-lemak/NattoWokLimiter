//! Platform-independent core of NattoWokLimiter.
//!
//! * [`model`]: processes, sockets and snapshots as reported by a backend.
//! * [`rules`]: the allow / block / limit / quota rule engine.
//! * [`accounting`]: per-application rates, totals and history.
//! * [`quota`]: per-period data caps.
//! * [`rate`]: parsing and formatting of sizes and rates.
//! * [`remotes`]: bytes per remote address per application.
//! * [`history`]: long-term traffic history per minute and hour.
//! * [`dns`]: domain names of remote addresses, from DNS answers.
//! * [`network`]: the current network (metered or not) and rules that depend on it.
//! * [`presets`]: ready-made rule sets.
//! * [`spikes`]: traffic spike detection per application.
//! * [`driver`]: Windows' optional packet driver.
//! * [`api`]: request and response types of the daemon's HTTP API.

pub mod accounting;
pub mod api;
pub mod dns;
pub mod driver;
#[doc(hidden)]
pub mod garble;
pub mod history;
#[cfg(not(target_arch = "wasm32"))]
pub mod local_auth;
pub mod model;
pub mod network;
pub mod presets;
pub mod quota;
pub mod rate;
pub mod remotes;
pub mod rules;
pub mod spikes;
pub mod tls;

macro_rules! notice {
    () => {
        "Copyright (C) 2026 The NattoWokLimiter contributors.
License GPL-3.0-or-later <https://www.gnu.org/licenses/gpl-3.0.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law."
    };
}

/// The copyright and license notice every program shows (`--version`, the
/// app's About window), as the GPL asks of interactive programs.
pub const NOTICE: &str = notice!();

/// Where the source code is.
pub const SOURCE: &str = env!("CARGO_PKG_REPOSITORY");

/// `--version` text: the version, then [`NOTICE`] and [`SOURCE`].
pub const LONG_VERSION: &str =
    concat!(env!("CARGO_PKG_VERSION"), "\n", notice!(), "\nSource: ", env!("CARGO_PKG_REPOSITORY"));
