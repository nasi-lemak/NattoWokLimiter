//! One-click actions on an application, shared by the window, the tray menu
//! and notification buttons, so they all create the same rules.

use nwl_core::api::AppView;
use nwl_core::model::AppId;
use nwl_core::rate::format_bytes;
use nwl_core::rules::glob_escape;
use serde_json::{json, Value};

/// Limit presets offered in the tray and on notifications, bytes/s.
pub const LIMIT_PRESETS: [u64; 3] = [256_000, 1_000_000, 5_000_000];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickAction {
    Block,
    /// Block for this many seconds (a temporary rule).
    BlockFor(u64),
    Unblock,
    /// Limit download and upload to this many bytes/s.
    Limit(u64),
    RemoveLimit,
    /// Answer about an app waiting to use the network.
    Answer(nwl_core::api::Answer),
}

/// The parts of an app an action needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub app: AppId,
    pub name: String,
    /// The app's one-click block rule, if any.
    pub block_rule: Option<u64>,
    /// The app's one-click limit rule, if any.
    pub limit_rule: Option<u64>,
}

impl From<&AppView> for Target {
    fn from(a: &AppView) -> Self {
        Target {
            app: a.app.clone(),
            name: a.name.clone(),
            block_rule: a.block_rule,
            limit_rule: a.limit_rule,
        }
    }
}

/// An API request carrying out an action.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
    /// What to tell the user when it worked.
    pub done: String,
}

/// The request for `action` on `target`, or `None` if there is nothing to
/// do (unblocking an app that is not blocked, ...). An existing one-click
/// rule is updated rather than duplicated.
pub fn request(target: &Target, action: &QuickAction) -> Option<Request> {
    let name = &target.name;
    Some(match action {
        QuickAction::Block if target.block_rule.is_some() => return None,
        // First, so that no earlier allow rule overrides it.
        QuickAction::Block => Request {
            method: "POST",
            path: "/api/rules?index=0".into(),
            body: Some(
                json!({"name": format!("Block {name}"), "match": {"app": glob_escape(&target.app.0)}, "action": {"type": "block"}}),
            ),
            done: format!("Blocked {name}"),
        },
        QuickAction::BlockFor(_) if target.block_rule.is_some() => return None,
        QuickAction::BlockFor(secs) => {
            let until = chrono::Utc::now().timestamp() + *secs as i64;
            Request {
                method: "POST",
                path: "/api/rules?index=0".into(),
                body: Some(json!({
                    "name": format!("Block {name} for {}", span(*secs)),
                    "match": {"app": glob_escape(&target.app.0)},
                    "action": {"type": "block"},
                    "expires_at": until,
                })),
                done: format!("Blocked {name} for {}", span(*secs)),
            }
        }
        QuickAction::Unblock => Request {
            method: "DELETE",
            path: format!("/api/rules/{}", target.block_rule?),
            body: None,
            done: format!("Unblocked {name}"),
        },
        QuickAction::Limit(rate) => {
            let body = json!({
                "name": format!("Limit {name}"),
                "match": {"app": glob_escape(&target.app.0)},
                "action": {"type": "limit", "download": rate, "upload": rate},
            });
            let (method, path) = match target.limit_rule {
                Some(id) => ("PUT", format!("/api/rules/{id}")),
                None => ("POST", "/api/rules".to_string()),
            };
            Request {
                method,
                path,
                body: Some(body),
                done: format!("Limited {name} to {}/s", format_bytes(*rate)),
            }
        }
        QuickAction::RemoveLimit => Request {
            method: "DELETE",
            path: format!("/api/rules/{}", target.limit_rule?),
            body: None,
            done: format!("Removed the limit on {name}"),
        },
        QuickAction::Answer(answer) => Request {
            method: "POST",
            path: "/api/prompts/answer".into(),
            body: Some(json!({"app": target.app, "answer": answer})),
            done: match answer {
                nwl_core::api::Answer::Allow => format!("Allowed {name}"),
                nwl_core::api::Answer::Once => format!("Allowed {name} this time"),
                nwl_core::api::Answer::Block => format!("Blocked {name}"),
                nwl_core::api::Answer::AllowFor(secs) => format!("Allowed {name} for {}", how_long(*secs)),
                nwl_core::api::Answer::BlockFor(secs) => format!("Blocked {name} for {}", how_long(*secs)),
            },
        },
    })
}

/// `15 minutes`, `1 hour`, `2 hours`.
pub fn span(secs: u64) -> String {
    let (n, unit) = if secs >= 3600 && secs.is_multiple_of(3600) {
        (secs / 3600, "hour")
    } else {
        (secs.div_ceil(60), "minute")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(block: Option<u64>, limit: Option<u64>) -> Target {
        Target {
            app: AppId("/usr/bin/rclone".into()),
            name: "rclone".into(),
            block_rule: block,
            limit_rule: limit,
        }
    }

    #[test]
    fn requests() {
        let r = request(&target(None, None), &QuickAction::Block).unwrap();
        assert_eq!((r.method, r.path.as_str()), ("POST", "/api/rules?index=0"));
        assert_eq!(r.body.unwrap()["match"]["app"], "/usr/bin/rclone");
        assert_eq!(request(&target(Some(4), None), &QuickAction::Block), None, "already blocked");
        let r = request(&target(None, None), &QuickAction::BlockFor(3600)).unwrap();
        let body = r.body.unwrap();
        assert_eq!(body["name"], "Block rclone for 1 hour");
        let until = body["expires_at"].as_i64().unwrap();
        assert!((until - chrono::Utc::now().timestamp() - 3600).abs() < 5);
        assert_eq!(span(900), "15 minutes");
        assert_eq!(request(&target(Some(4), None), &QuickAction::Unblock).unwrap().path, "/api/rules/4");
        assert_eq!(request(&target(None, None), &QuickAction::Unblock), None);

        let new = request(&target(None, None), &QuickAction::Limit(1_000_000)).unwrap();
        assert_eq!((new.method, new.done.as_str()), ("POST", "Limited rclone to 1.00 MB/s"));
        let body = new.body.unwrap();
        assert_eq!(
            (body["action"]["download"].as_u64(), body["action"]["upload"].as_u64()),
            (Some(1_000_000), Some(1_000_000))
        );
        let existing = request(&target(None, Some(9)), &QuickAction::Limit(256_000)).unwrap();
        assert_eq!(
            (existing.method, existing.path.as_str()),
            ("PUT", "/api/rules/9"),
            "updates, never duplicates"
        );
        assert_eq!(request(&target(None, None), &QuickAction::RemoveLimit), None);
    }
}

/// "15 minutes", "1 hour", "8 hours", "2 days".
pub fn how_long(secs: u64) -> String {
    let (n, unit) = match secs {
        s if s >= 86_400 && s % 86_400 == 0 => (s / 86_400, "day"),
        s if s >= 3600 && s % 3600 == 0 => (s / 3600, "hour"),
        s => (s.div_ceil(60), "minute"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod how_long_tests {
    #[test]
    fn durations_read_naturally() {
        assert_eq!(super::how_long(900), "15 minutes");
        assert_eq!(super::how_long(3600), "1 hour");
        assert_eq!(super::how_long(28_800), "8 hours");
        assert_eq!(super::how_long(172_800), "2 days");
        assert_eq!(super::how_long(90), "2 minutes");
    }
}
