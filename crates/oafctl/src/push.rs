// SPDX-License-Identifier: MIT
//! Auto-report unidentified flows to the signature server, feeding the
//! reviewer's candidate queue (`POST /v1/report`).

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use oaf_core::client::{self, TlsOptions};
use oaf_core::config::Config;
use oaf_core::feature::db::FeatureDb;
use oaf_core::report::{build_report, Report, UnknownFlow};

/// Aggregates unidentified flows into a reportable form.
#[derive(Default)]
pub struct UnknownCollector {
    // (proto, dport, host) -> (count, bytes, first_seen, last_seen)
    map: BTreeMap<(String, u16, Option<String>), (u64, u64, u64, u64)>,
}

impl UnknownCollector {
    pub fn new() -> Self {
        UnknownCollector::default()
    }

    pub fn add(&mut self, proto: &str, dport: u16, host: Option<&str>, bytes: u64, now: u64) {
        // Only client->server flows are useful for review: keep flows that
        // carry an SNI/Host or target a service port, and skip DNS plus the
        // inbound response direction (ephemeral destination port).
        let host = host.map(str::trim).filter(|h| !h.is_empty());
        if dport == 53 || (host.is_none() && dport > 1024) {
            return;
        }
        let key = (
            proto.to_string(),
            dport,
            host.map(|h| h.to_ascii_lowercase()),
        );
        let e = self.map.entry(key).or_insert((0, 0, now, now));
        e.0 += 1;
        e.1 += bytes;
        e.3 = now;
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Drain the buffer into a `Report` (None when nothing was collected).
    pub fn take(&mut self, db: &FeatureDb) -> Option<Report> {
        if self.map.is_empty() {
            return None;
        }
        let flows = std::mem::take(&mut self.map)
            .into_iter()
            .map(
                |((proto, dport, host), (count, bytes, first, last))| UnknownFlow {
                    proto,
                    dport,
                    host,
                    uri_prefix: None,
                    payload_fingerprint: None,
                    count,
                    bytes,
                    first_seen: first,
                    last_seen: last,
                },
            )
            .collect();
        Some(build_report(db, flows))
    }
}

/// POST a report to `{server.url}/v1/report` (no-op when no server is set).
pub fn push(cfg: &Config, report: &Report) -> Result<()> {
    let base = cfg.server.url.trim_end_matches('/');
    if base.is_empty() {
        return Ok(());
    }
    let body = serde_json::to_vec(report).context("serialize report")?;
    client::request(
        &TlsOptions::default(),
        "POST",
        &format!("{base}/v1/report"),
        &body,
        &[("Content-Type", "application/json")],
    )
    .context("POST /v1/report failed")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oaf_core::feature::db::FeatureDb;

    #[test]
    fn collector_drains_into_report() {
        let db = FeatureDb::parse("version 1\napp 1001 1 Chat tcp:443:x.com:*:*\n").unwrap();
        let mut c = UnknownCollector::new();
        assert!(c.take(&db).is_none());

        c.add("tcp", 443, Some("EXAMPLE.com"), 100, 10);
        c.add("tcp", 443, Some("example.com"), 200, 12);
        c.add("udp", 123, None, 50, 11);
        c.add("tcp", 50000, None, 99, 13); // inbound/ephemeral -> filtered
        c.add("udp", 53, None, 7, 14); // DNS -> filtered

        let r = c.take(&db).expect("report");
        assert_eq!(r.flows.len(), 2);
        assert!(r.flows.iter().all(|f| f.dport != 50000 && f.dport != 53));
        let web = r
            .flows
            .iter()
            .find(|f| f.host.as_deref() == Some("example.com"))
            .unwrap();
        assert_eq!(web.count, 2);
        assert_eq!(web.bytes, 300);
        assert!(c.is_empty());
    }
}
