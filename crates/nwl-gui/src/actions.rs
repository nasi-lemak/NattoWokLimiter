//! One-click actions on an application, shared by the window, the tray menu
//! and notification buttons, so they all create the same rules.

use crate::words::arrows;
use nwl_core::model::AppId;
use nwl_core::rate::Rate;
use nwl_core::rules::{glob_escape, Action, Rule};
use serde_json::{json, Value};

/// Limit presets offered in the tray and on notifications, bytes/s.
pub const LIMIT_PRESETS: [u64; 3] = [256_000, 1_000_000, 5_000_000];
/// How long an app can be blocked for with one choice, in seconds.
pub const BLOCK_SPANS: [u64; 5] = [900, 3600, 28_800, 86_400, 604_800];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickAction {
    Block,
    /// Block for this many seconds (a temporary rule).
    BlockFor(u64),
    Unblock,
    /// Limit download and upload to this many bytes/s.
    Limit(u64),
    /// Limit each direction on its own (`None`: no limit), until then.
    SetLimit {
        download: Option<u64>,
        upload: Option<u64>,
        until: Option<i64>,
    },
    RemoveLimit,
    /// Answer about an app waiting to use the network.
    Answer(nwl_core::api::Answer),
}

/// The parts of an app an action needs.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub app: AppId,
    pub name: String,
    /// The app's own block and limit rules, on or off: they are changed
    /// rather than added to. See [`crate::status::target`].
    pub block: Option<Rule>,
    pub limit: Option<Rule>,
}

impl Target {
    /// Its block rule, if that is on.
    pub fn blocked(&self) -> Option<&Rule> {
        self.block.as_ref().filter(|r| r.enabled)
    }

    /// Its limit rule, if that is on.
    pub fn limited(&self) -> Option<&Rule> {
        self.limit.as_ref().filter(|r| r.enabled)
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

/// Changes the app's rule, or adds one: `first`, so that no earlier allow
/// rule overrides it. Changing keeps the rest of the rule (name, end).
fn put(
    target: &Target,
    rule: Option<&Rule>,
    kind: &str,
    change: impl Fn(&mut Rule),
    done: String,
) -> Request {
    let mut r = rule.cloned().unwrap_or_else(|| {
        let new = json!({
            "name": format!("{kind} {}", target.name),
            "match": {"app": glob_escape(&target.app.0)},
            "action": {"type": "block"},
        });
        serde_json::from_value(new).expect("a valid rule")
    });
    r.enabled = true;
    change(&mut r);
    let body = serde_json::to_value(&r).ok();
    match rule {
        Some(old) => Request { method: "PUT", path: format!("/api/rules/{}", old.id), body, done },
        None => {
            let first = if kind == "Block" { "?index=0" } else { "" };
            Request { method: "POST", path: format!("/api/rules{first}"), body, done }
        }
    }
}

fn delete(rule: &Rule, done: String) -> Request {
    Request { method: "DELETE", path: format!("/api/rules/{}", rule.id), body: None, done }
}

/// The request for `action` on `target`, or `None` if there is nothing to
/// do (unblocking an app that is not blocked, ...). The app's own rule is
/// updated rather than duplicated.
pub fn request(target: &Target, action: &QuickAction) -> Option<Request> {
    let name = &target.name;
    let block = target.block.as_ref();
    let set_limit = |download: Option<u64>, upload: Option<u64>, until: Option<i64>| {
        let (download, upload) = (download.map(Rate), upload.map(Rate));
        let done = format!("Limited {name}: {}", arrows(download, upload));
        let change = |r: &mut Rule| {
            r.action = Action::Limit { download, upload };
            r.expires_at = until;
        };
        put(target, target.limit.as_ref(), "Limit", change, done)
    };
    Some(match action {
        QuickAction::Block if target.blocked().is_some_and(|r| r.expires_at.is_none()) => return None,
        QuickAction::Block => put(target, block, "Block", |r| r.expires_at = None, format!("Blocked {name}")),
        QuickAction::BlockFor(secs) => {
            let until = chrono::Utc::now().timestamp() + *secs as i64;
            let done = format!("Blocked {name} for {}", how_long(*secs));
            put(target, block, "Block", |r| r.expires_at = Some(until), done)
        }
        QuickAction::Unblock => delete(target.blocked()?, format!("Unblocked {name}")),
        QuickAction::Limit(rate) => {
            let until = target.limited().and_then(|r| r.expires_at);
            set_limit(Some(*rate), Some(*rate), until)
        }
        QuickAction::SetLimit { download: None, upload: None, .. } | QuickAction::RemoveLimit => {
            delete(target.limited()?, format!("Removed the limit on {name}"))
        }
        QuickAction::SetLimit { download, upload, until } => set_limit(*download, *upload, *until),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(json: Value) -> Rule {
        serde_json::from_value(json).unwrap()
    }

    fn target(block: Option<Rule>, limit: Option<Rule>) -> Target {
        Target { app: AppId("/usr/bin/rclone".into()), name: "rclone".into(), block, limit }
    }

    #[test]
    fn requests() {
        let app = json!({"app": "/usr/bin/rclone"});
        let blocking = rule(json!({"id": 4, "match": app, "action": {"type": "block"}}));
        let r = request(&target(None, None), &QuickAction::Block).unwrap();
        assert_eq!((r.method, r.path.as_str()), ("POST", "/api/rules?index=0"));
        assert_eq!(r.body.unwrap()["match"]["app"], "/usr/bin/rclone");
        let blocked = target(Some(blocking.clone()), None);
        assert_eq!(request(&blocked, &QuickAction::Block), None, "already blocked");
        assert_eq!(request(&blocked, &QuickAction::Unblock).unwrap().path, "/api/rules/4");
        assert_eq!(request(&target(None, None), &QuickAction::Unblock), None);

        let r = request(&blocked, &QuickAction::BlockFor(3600)).unwrap();
        assert_eq!((r.method, r.path.as_str()), ("PUT", "/api/rules/4"), "updates, never duplicates");
        assert_eq!(r.done, "Blocked rclone for 1 hour");
        let until = r.body.unwrap()["expires_at"].as_i64().unwrap();
        assert!((until - chrono::Utc::now().timestamp() - 3600).abs() < 5);
        // A temporary block, or one switched off, becomes a lasting one.
        for change in [json!({"expires_at": 99}), json!({"enabled": false})] {
            let mut old = serde_json::to_value(&blocking).unwrap();
            old.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
            let r = request(&target(Some(rule(old)), None), &QuickAction::Block).unwrap();
            let body = r.body.unwrap();
            assert_eq!((r.method, body["enabled"].as_bool()), ("PUT", Some(true)));
            assert!(body.get("expires_at").is_none());
        }
    }

    #[test]
    fn changing_a_limit_keeps_the_rest_of_the_rule() {
        let new = request(&target(None, None), &QuickAction::Limit(1_000_000)).unwrap();
        assert_eq!((new.method, new.done.as_str()), ("POST", "Limited rclone: ↓ 1 MB/s  ↑ 1 MB/s"));
        let old = rule(json!({"id": 9, "name": "Nightly copy", "match": {"app": "rclone"},
            "action": {"type": "limit", "upload": 5}, "expires_at": 99}));
        let set = QuickAction::SetLimit { download: Some(256_000), upload: None, until: Some(99) };
        let r = request(&target(None, Some(old.clone())), &set).unwrap();
        assert_eq!((r.method, r.path.as_str()), ("PUT", "/api/rules/9"));
        let changed = rule(r.body.unwrap());
        let action = Action::Limit { download: Some(Rate(256_000)), upload: None };
        assert_eq!(changed, Rule { action, ..old.clone() });
        let none = QuickAction::SetLimit { download: None, upload: None, until: None };
        assert_eq!(request(&target(None, Some(old)), &none).unwrap().method, "DELETE");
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
