// SPDX-License-Identifier: MIT
//! Policy decision logic (application/MAC/whitelist).

use crate::config::Config;
use crate::model::App;

/// Enforcement decision for an identified flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block { reason: String },
}

/// Decide whether an identified application should be blocked.
pub fn app_verdict(cfg: &Config, app: Option<&App>) -> Verdict {
    if !cfg.appfilter.enable {
        return Verdict::Allow;
    }
    match app {
        None => Verdict::Allow,
        Some(app) => {
            if cfg.appfilter.blocked_classes.contains(&app.class_id) {
                Verdict::Block {
                    reason: format!("class {} ({}) is blocked", app.class_id, app.name),
                }
            } else if cfg.appfilter.blocked_apps.contains(&app.appid) {
                Verdict::Block {
                    reason: format!("app {} ({}) is blocked", app.appid, app.name),
                }
            } else {
                Verdict::Allow
            }
        }
    }
}

/// Whether a MAC address is on the block list.
pub fn mac_blocked(cfg: &Config, mac: &str) -> bool {
    cfg.macfilter.enable
        && cfg
            .macfilter
            .blocked_macs
            .iter()
            .any(|m| m.eq_ignore_ascii_case(mac))
}

/// Whether a host/domain is explicitly whitelisted (exempt from filtering).
pub fn domain_whitelisted(cfg: &Config, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    cfg.whitelist_domains
        .iter()
        .any(|d| host.contains(&d.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::db::FeatureDb;

    #[test]
    fn block_by_app_and_class() {
        let mut cfg = Config::default();
        let db = FeatureDb::parse(
            "version 1\napp 1001 1 Chat tcp:443:x.com:*:*\napp 2001 2 Game udp:1:y.com:*:*\n",
        )
        .unwrap();
        let chat = db.find_by_id(1001).unwrap();
        let game = db.find_by_id(2001).unwrap();

        assert_eq!(app_verdict(&cfg, Some(chat)), Verdict::Allow);

        cfg.block_app(1001);
        assert!(matches!(
            app_verdict(&cfg, Some(chat)),
            Verdict::Block { .. }
        ));
        assert_eq!(app_verdict(&cfg, Some(game)), Verdict::Allow);

        cfg.unblock_app(1001);
        cfg.block_class(2);
        assert!(matches!(
            app_verdict(&cfg, Some(game)),
            Verdict::Block { .. }
        ));
    }

    #[test]
    fn whitelist_domain() {
        let mut cfg = Config::default();
        assert!(!domain_whitelisted(&cfg, "example.com"));
        cfg.add_whitelist_domain("example.com");
        assert!(domain_whitelisted(&cfg, "www.example.com"));
    }
}
