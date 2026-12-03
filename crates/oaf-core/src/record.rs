// SPDX-License-Identifier: MIT
//! Flow records and aggregate statistics, persisted as JSON Lines.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{OafError, Result};

/// One classified flow record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowRecord {
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    pub src_mac: String,
    pub src_ip: String,
    pub dst_ip: String,
    /// Client-side (ephemeral) port for outbound flows; for return flows this is
    /// the server's port.
    #[serde(default)]
    pub src_port: u16,
    pub dst_port: u16,
    /// `"tcp"` or `"udp"`.
    pub protocol: String,
    pub appid: u32,
    pub app_name: String,
    pub bytes: u64,
    pub blocked: bool,
}

impl FlowRecord {
    pub fn now_timestamp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Per-application aggregate statistic.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppStat {
    pub appid: u32,
    pub app_name: String,
    pub flows: usize,
    pub bytes: u64,
    pub blocked_flows: usize,
}

/// Per-MAC aggregate statistic.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MacStat {
    pub mac: String,
    pub flows: usize,
    pub bytes: u64,
}

/// Overall statistics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Stats {
    pub total_flows: usize,
    pub total_bytes: u64,
    pub blocked_flows: usize,
    pub by_app: Vec<AppStat>,
    pub by_mac: Vec<MacStat>,
}

/// Append-only JSON-Lines record store rooted at a directory.
#[derive(Debug, Clone)]
pub struct RecordStore {
    dir: PathBuf,
    enabled: bool,
    max_file_bytes: u64,
    keep_files: usize,
    index_interval: u64,
}

impl RecordStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self::with_options(dir, true, 10 * 1024 * 1024, 10)
    }

    /// `enabled=false` turns recording off entirely (zero extra I/O);
    /// `max_file_bytes` rotates `records.jsonl` once it grows past that size,
    /// keeping at most `keep_files` rotated parts.
    pub fn with_options(
        dir: impl Into<PathBuf>,
        enabled: bool,
        max_file_bytes: u64,
        keep_files: usize,
    ) -> Self {
        RecordStore {
            dir: dir.into(),
            enabled,
            max_file_bytes,
            keep_files: keep_files.max(1),
            index_interval: 600,
        }
    }

    /// Same as [`with_options`], plus the traffic-index bucket width.
    pub fn with_index_interval(mut self, interval: u64) -> Self {
        self.index_interval = interval;
        self
    }

    pub fn index_interval(&self) -> u64 {
        self.index_interval
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn records_file(&self) -> PathBuf {
        self.dir.join("records.jsonl")
    }

    fn rotated_files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(&self.dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| {
                                n.starts_with("records.")
                                    && n.ends_with(".jsonl")
                                    && n != "records.jsonl"
                            })
                            .unwrap_or(false)
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    pub fn append(&self, rec: &FlowRecord) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        let path = self.records_file();
        if self.max_file_bytes > 0 {
            if let Ok(meta) = fs::metadata(&path) {
                if meta.len() >= self.max_file_bytes {
                    self.rotate()?;
                }
            }
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
        serde_json::to_writer(&mut f, rec).map_err(|e| OafError::Config(e.to_string()))?;
        f.write_all(b"\n")?;
        Ok(())
    }

    fn rotate(&self) -> Result<()> {
        let path = self.records_file();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = fs::rename(&path, self.dir.join(format!("records.{ts}.jsonl")));
        let files = self.rotated_files();
        if files.len() > self.keep_files {
            for p in &files[..files.len() - self.keep_files] {
                let _ = fs::remove_file(p);
            }
        }
        Ok(())
    }

    /// Read all records, oldest first (rotated parts, then the live file).
    pub fn read_all(&self) -> Result<Vec<FlowRecord>> {
        let mut out = Vec::new();
        let mut skipped = 0usize;
        let mut paths = self.rotated_files();
        paths.push(self.records_file());
        for path in paths {
            if !path.exists() {
                continue;
            }
            let file = File::open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                // A torn line (power loss, daemon killed mid-write) must not make
                // every query fail: skip it and keep going.
                let Ok(rec) = serde_json::from_str::<FlowRecord>(&line) else {
                    skipped += 1;
                    continue;
                };
                out.push(rec);
            }
        }
        if skipped > 0 {
            eprintln!("oafctl: skipped {skipped} malformed record line(s)");
        }
        Ok(out)
    }

    /// Read records with `timestamp >= since` and (when `until > 0`)
    /// `timestamp <= until`.
    pub fn read_range(&self, since: u64, until: u64) -> Result<Vec<FlowRecord>> {
        let mut out = self.read_all()?;
        out.retain(|r| r.timestamp >= since && (until == 0 || r.timestamp <= until));
        Ok(out)
    }

    pub fn index_path(&self) -> PathBuf {
        self.dir.join("stats_index.json")
    }

    /// Rebuild the per-bucket traffic index from the flow records.
    ///
    /// This is a full scan; the daemon keeps a [`StatsIndex`] in memory instead
    /// and only calls this once at start-up (or when the index file is missing).
    pub fn rebuild_index(&self, interval: u64) -> Result<()> {
        if interval == 0 {
            return Ok(());
        }
        let records = self.read_all()?;
        let mut idx = StatsIndex::default();
        for r in &records {
            idx.add(r, interval);
        }
        idx.saved_at = FlowRecord::now_timestamp();
        idx.save(&self.index_path())
    }

    /// Timestamp of the oldest record still on disk (0 when there is none).
    ///
    /// Used to prune index buckets whose records have already been rotated away.
    pub fn oldest_timestamp(&self) -> u64 {
        let mut files = self.rotated_files();
        files.push(self.records_file());
        for path in files {
            let Ok(f) = fs::File::open(&path) else {
                continue;
            };
            let mut line = String::new();
            if std::io::BufReader::new(f).read_line(&mut line).is_err() {
                continue;
            }
            if let Ok(r) = serde_json::from_str::<FlowRecord>(line.trim()) {
                return r.timestamp;
            }
        }
        0
    }

    /// Per-app totals for `[since, until]` computed from the index file.
    ///
    /// Returns `None` when the index is missing, empty or stale, so callers can
    /// fall back to scanning the records.
    pub fn index_stats(&self, since: u64, until: u64, interval: u64) -> Result<Option<Stats>> {
        if interval == 0 {
            return Ok(None);
        }
        let text = match fs::read_to_string(self.index_path()) {
            Ok(t) => t,
            Err(_) => return Ok(None),
        };
        let idx = StatsIndex::from_json(&text);
        Ok(idx.stats(since, until, interval))
    }

    pub fn clear(&self) -> Result<()> {
        for p in self.rotated_files() {
            let _ = fs::remove_file(p);
        }
        let path = self.records_file();
        if path.exists() {
            fs::remove_file(path)?;
        }
        let _ = fs::remove_file(self.index_path());
        Ok(())
    }

    /// Compute aggregate statistics over all records.
    pub fn stats(&self) -> Result<Stats> {
        let records = self.read_all()?;
        Ok(compute_stats(&records))
    }
}

/// One `(client, app)` aggregate row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientAppStat {
    /// Client address inside the LAN (the private side of the flow).
    pub client: String,
    /// Device MAC when it was observed (empty otherwise).
    #[serde(default)]
    pub mac: String,
    pub appid: u32,
    pub app_name: String,
    pub flows: usize,
    pub bytes: u64,
    pub blocked_flows: usize,
}

/// In-memory per-bucket traffic index.
///
/// On disk: `{"saved_at": <ts>, "buckets": {"<bucket>": {"<app>": [appid, flows, bytes, blocked]}}}`.
/// The older plain-map form (no `saved_at`) is still accepted.
///
/// The daemon updates this incrementally per flushed flow and rewrites the file
/// every few minutes, so a flush never has to re-read the whole record log.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct StatsIndex {
    #[serde(default)]
    pub saved_at: u64,
    pub buckets: BTreeMap<u64, BTreeMap<String, [u64; 4]>>,
    /// bucket → client IP → app → `[appid, flows, bytes, blocked]`.
    #[serde(default)]
    pub clients: BTreeMap<u64, BTreeMap<String, BTreeMap<String, [u64; 4]>>>,
    /// Client IP → MAC, learnt from the outbound direction.
    #[serde(default)]
    pub client_macs: BTreeMap<String, String>,
    /// MAC → the client IPs it was seen for (shared routers have several).
    #[serde(default)]
    pub mac_ips: BTreeMap<String, std::collections::BTreeSet<String>>,
    /// MACs seen for several IPs — a router/gateway, not a client.
    #[serde(default)]
    pub shared_macs: std::collections::BTreeSet<String>,
}

impl StatsIndex {
    /// Parse the on-disk layout.
    pub fn from_json(text: &str) -> Self {
        serde_json::from_str(text).unwrap_or_default()
    }

    pub fn load(path: &std::path::Path) -> Self {
        fs::read_to_string(path)
            .map(|t| Self::from_json(&t))
            .unwrap_or_default()
    }

    /// Fold one record into its bucket.
    pub fn add(&mut self, rec: &FlowRecord, interval: u64) {
        if interval == 0 {
            return;
        }
        let b = rec.timestamp / interval * interval;
        let e = self
            .buckets
            .entry(b)
            .or_default()
            .entry(rec.app_name.clone())
            .or_insert([rec.appid as u64, 0, 0, 0]);
        e[1] += 1;
        e[2] += rec.bytes;
        if rec.blocked {
            e[3] += 1;
        }

        // Per-client view: attribute the flow to the LAN side, so outbound and
        // return traffic of the same device land under one key.
        if let Some(client) = Self::client_of(rec) {
            let ce = self
                .clients
                .entry(b)
                .or_default()
                .entry(client.clone())
                .or_default()
                .entry(rec.app_name.clone())
                .or_insert([rec.appid as u64, 0, 0, 0]);
            ce[1] += 1;
            ce[2] += rec.bytes;
            if rec.blocked {
                ce[3] += 1;
            }
            if !rec.src_mac.is_empty() && crate::filter::is_local_ip(&rec.src_ip) {
                // Behind a layer-3 hop every client shares the router's MAC, so a
                // MAC seen for many different IPs is dropped instead of being
                // attributed to one of them. One machine using both an IPv4 and
                // an IPv6 address is normal, hence the >2 threshold.
                let mac = rec.src_mac.to_ascii_lowercase();
                let seen = self.mac_ips.entry(mac.clone()).or_default();
                seen.insert(client.clone());
                if seen.len() > 2 {
                    self.shared_macs.insert(mac.clone());
                }
                if !self.shared_macs.contains(&mac) {
                    self.client_macs.insert(client, mac);
                }
            }
        }
    }

    /// The LAN-side address of a record, if it has one.
    fn client_of(rec: &FlowRecord) -> Option<String> {
        if crate::filter::is_local_ip(&rec.src_ip) {
            return Some(rec.src_ip.clone());
        }
        if crate::filter::is_local_ip(&rec.dst_ip) {
            return Some(rec.dst_ip.clone());
        }
        None
    }

    /// Per `(client, app)` totals for `[since, until]`, largest traffic first.
    ///
    /// `app` and `client` filter case-insensitively (substring on the client so a
    /// MAC fragment works too).
    pub fn client_stats(
        &self,
        since: u64,
        until: u64,
        interval: u64,
        app: Option<&str>,
        client: Option<&str>,
        limit: usize,
    ) -> Option<Vec<ClientAppStat>> {
        if interval == 0 || self.clients.is_empty() {
            return None;
        }
        let end = if until > 0 {
            until
        } else {
            FlowRecord::now_timestamp()
        };
        let fresh_until = if self.saved_at > 0 {
            self.saved_at
        } else {
            self.clients.keys().next_back().copied().unwrap_or(0)
        };
        if fresh_until.saturating_add(interval * 2) < end {
            return None;
        }

        let app_f = app.map(|a| a.to_ascii_lowercase());
        let client_f = client.map(|c| c.to_ascii_lowercase());
        let mut per: BTreeMap<(String, String), (u32, usize, u64, usize)> = BTreeMap::new();
        // Aggregate key -> (representative address, mac)
        let mut reps: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (b, by_client) in &self.clients {
            if *b < since || (until > 0 && *b > until) {
                continue;
            }
            for (ip, apps) in by_client {
                let mac = self.client_macs.get(ip).map(String::as_str).unwrap_or("");
                if let Some(f) = &client_f {
                    let hit =
                        ip.to_ascii_lowercase().contains(f) || mac.to_ascii_lowercase().contains(f);
                    if !hit {
                        continue;
                    }
                }
                for (app_name, v) in apps {
                    if let Some(f) = &app_f {
                        if !app_name.to_ascii_lowercase().contains(f) {
                            continue;
                        }
                    }
                    // One host may hold both an IPv4 and an IPv6 address: key the
                    // aggregate on the MAC when known so they count as one client.
                    let key = if mac.is_empty() {
                        format!("ip:{ip}")
                    } else {
                        format!("mac:{mac}")
                    };
                    let rep = reps
                        .entry(key.clone())
                        .or_insert_with(|| (ip.clone(), mac.to_string()));
                    if rep.0.contains(':') && !ip.contains(':') {
                        rep.0 = ip.clone(); // prefer the IPv4 form for display
                    }
                    let e = per
                        .entry((key, app_name.clone()))
                        .or_insert((v[0] as u32, 0, 0, 0));
                    e.1 += v[1] as usize;
                    e.2 += v[2];
                    e.3 += v[3] as usize;
                }
            }
        }

        let mut rows: Vec<ClientAppStat> = per
            .into_iter()
            .map(|((key, app_name), (appid, flows, bytes, blocked))| {
                let (client, mac) = reps
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| (key, String::new()));
                ClientAppStat {
                    mac,
                    client,
                    appid,
                    app_name,
                    flows,
                    bytes,
                    blocked_flows: blocked,
                }
            })
            .collect();
        rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.client.cmp(&b.client)));
        if limit > 0 {
            rows.truncate(limit);
        }
        Some(rows)
    }

    /// Recompute the shared-MAC set from what has actually been observed.
    ///
    /// A MAC is only "shared" (a router) when it appears for more than two
    /// client addresses; this also recovers entries left behind by older
    /// builds that used a stricter rule.
    pub fn refresh_shared_macs(&mut self) {
        self.shared_macs = self
            .mac_ips
            .iter()
            .filter(|(_, ips)| ips.len() > 2)
            .map(|(m, _)| m.clone())
            .collect();
        // Rebuild IP -> MAC from the observation set: this also recovers
        // addresses whose mapping was skipped while a stale "shared" flag was
        // still set.
        let mut rebuilt = BTreeMap::new();
        for (mac, ips) in &self.mac_ips {
            if self.shared_macs.contains(mac) {
                continue;
            }
            for ip in ips {
                rebuilt.insert(ip.clone(), mac.clone());
            }
        }
        self.client_macs = rebuilt;
    }

    /// Drop buckets that lie entirely before `oldest` (records rotated away).
    pub fn prune(&mut self, oldest: u64, interval: u64) {
        if oldest == 0 || interval == 0 {
            return;
        }
        self.buckets
            .retain(|b, _| b.saturating_add(interval) >= oldest);
        self.clients
            .retain(|b, _| b.saturating_add(interval) >= oldest);
        // Forget MACs of clients that no longer have any bucket.
        let live: std::collections::BTreeSet<String> = self
            .clients
            .values()
            .flat_map(|m| m.keys().cloned())
            .collect();
        self.client_macs.retain(|ip, _| live.contains(ip));
        self.refresh_shared_macs();
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    /// Write the index atomically (tmp file + rename).
    pub fn save(&self, path: &std::path::Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let body = serde_json::to_string(self).map_err(|e| OafError::Config(e.to_string()))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, body)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Per-app totals for `[since, until]` (None when empty or stale).
    pub fn stats(&self, since: u64, until: u64, interval: u64) -> Option<Stats> {
        if interval == 0 || self.buckets.is_empty() {
            return None;
        }
        let end = if until > 0 {
            until
        } else {
            FlowRecord::now_timestamp()
        };
        // Freshness: prefer the recorded save time, fall back to the newest bucket.
        let fresh_until = if self.saved_at > 0 {
            self.saved_at
        } else {
            self.buckets.keys().next_back().copied().unwrap_or(0)
        };
        if fresh_until.saturating_add(interval * 2) < end {
            return None;
        }

        let mut per_app: BTreeMap<(u32, String), (usize, u64, usize)> = BTreeMap::new();
        let (mut total_flows, mut total_bytes, mut blocked_flows) = (0usize, 0u64, 0usize);
        for (b, apps) in &self.buckets {
            if *b < since || (until > 0 && *b > until) {
                continue;
            }
            for (name, v) in apps {
                let e = per_app
                    .entry((v[0] as u32, name.clone()))
                    .or_insert((0, 0, 0));
                e.0 += v[1] as usize;
                e.1 += v[2];
                e.2 += v[3] as usize;
                total_flows += v[1] as usize;
                total_bytes += v[2];
                blocked_flows += v[3] as usize;
            }
        }

        let mut by_app: Vec<AppStat> = per_app
            .into_iter()
            .map(|((appid, app_name), (flows, bytes, blocked))| AppStat {
                appid,
                app_name,
                flows,
                bytes,
                blocked_flows: blocked,
            })
            .collect();
        by_app.sort_by_key(|a| std::cmp::Reverse(a.bytes));
        Some(Stats {
            total_flows,
            total_bytes,
            blocked_flows,
            by_app,
            by_mac: Vec::new(),
        })
    }
}

/// Aggregate a slice of records into statistics.
pub fn compute_stats(records: &[FlowRecord]) -> Stats {
    let mut stats = Stats {
        total_flows: records.len(),
        ..Default::default()
    };

    let mut by_app: BTreeMap<(u32, String), (usize, u64, usize)> = BTreeMap::new();
    let mut by_mac: BTreeMap<String, (usize, u64)> = BTreeMap::new();

    for r in records {
        stats.total_bytes += r.bytes;
        if r.blocked {
            stats.blocked_flows += 1;
        }
        let app_entry = by_app
            .entry((r.appid, r.app_name.clone()))
            .or_insert((0, 0, 0));
        app_entry.0 += 1;
        app_entry.1 += r.bytes;
        if r.blocked {
            app_entry.2 += 1;
        }
        let mac_entry = by_mac.entry(r.src_mac.clone()).or_insert((0, 0));
        mac_entry.0 += 1;
        mac_entry.1 += r.bytes;
    }

    stats.by_app = by_app
        .into_iter()
        .map(
            |((appid, app_name), (flows, bytes, blocked_flows))| AppStat {
                appid,
                app_name,
                flows,
                bytes,
                blocked_flows,
            },
        )
        .collect();
    stats.by_mac = by_mac
        .into_iter()
        .map(|(mac, (flows, bytes))| MacStat { mac, flows, bytes })
        .collect();
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_index_updates_incrementally() {
        let mut idx = StatsIndex::default();
        let mut r = rec(7, "Chat", "aa:bb", 100, false);
        r.timestamp = 1_000;
        idx.add(&r, 600);
        r.timestamp = 1_100; // same bucket
        idx.add(&r, 600);
        r.timestamp = 1_700; // next bucket
        r.bytes = 50;
        idx.add(&r, 600);

        assert_eq!(idx.buckets.len(), 2);
        assert_eq!(idx.buckets[&600]["Chat"], [7, 2, 200, 0]);
        assert_eq!(idx.buckets[&1200]["Chat"], [7, 1, 50, 0]);

        // Fresh enough to answer.
        idx.saved_at = 1_750;
        let s = idx.stats(0, 1_750, 600).expect("fresh");
        assert_eq!(s.total_flows, 3);
        assert_eq!(s.total_bytes, 250);

        // A window that excludes the first bucket only sees the second.
        let s = idx.stats(1_200, 1_750, 600).expect("fresh");
        assert_eq!(s.total_flows, 1);
    }

    #[test]
    fn stats_index_prunes_old_buckets() {
        let mut idx = StatsIndex::default();
        let mut r = rec(1, "Old", "aa", 10, false);
        r.timestamp = 600;
        idx.add(&r, 600);
        r.app_name = "New".into();
        r.timestamp = 3_600;
        idx.add(&r, 600);
        idx.prune(3_000, 600);
        assert_eq!(idx.buckets.len(), 1);
        assert!(idx.buckets.contains_key(&3_600));
    }

    #[test]
    fn client_stats_group_by_client_and_app() {
        let mut idx = StatsIndex::default();

        let mut a = rec(7, "Chat", "aa:bb", 100, false);
        a.timestamp = 1_000;
        a.src_ip = "192.168.1.10".into();
        a.dst_ip = "1.1.1.1".into();
        idx.add(&a, 600);

        let mut b = rec(8, "Video", "cc:dd", 500, false);
        b.timestamp = 1_100;
        b.src_ip = "192.168.1.11".into();
        b.dst_ip = "2.2.2.2".into();
        idx.add(&b, 600);

        // Return direction of the first flow lands on the same client.
        let mut c = rec(7, "Chat", "", 100, false);
        c.timestamp = 1_150;
        c.src_ip = "1.1.1.1".into();
        c.dst_ip = "192.168.1.10".into();
        idx.add(&c, 600);
        idx.saved_at = 1_200;

        let rows = idx.client_stats(0, 1_200, 600, None, None, 10).unwrap();
        assert_eq!(rows.len(), 2);
        let chat = rows.iter().find(|r| r.app_name == "Chat").unwrap();
        assert_eq!(chat.client, "192.168.1.10");
        assert_eq!(chat.flows, 2);
        assert_eq!(chat.bytes, 200);
        assert_eq!(chat.mac, "aa:bb");

        // App and client filters.
        assert_eq!(
            idx.client_stats(0, 1_200, 600, Some("vid"), None, 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            idx.client_stats(0, 1_200, 600, None, Some("192.168.1.11"), 10)
                .unwrap()
                .len(),
            1
        );
        // MAC fragment works too.
        assert_eq!(
            idx.client_stats(0, 1_200, 600, None, Some("cc:dd"), 10)
                .unwrap()
                .len(),
            1
        );
    }

    fn rec(appid: u32, name: &str, mac: &str, bytes: u64, blocked: bool) -> FlowRecord {
        FlowRecord {
            timestamp: 1,
            src_mac: mac.to_string(),
            src_ip: "10.0.0.1".into(),
            dst_ip: "1.2.3.4".into(),
            src_port: 50000,
            dst_port: 443,
            protocol: "tcp".into(),
            appid,
            app_name: name.to_string(),
            bytes,
            blocked,
        }
    }

    #[test]
    fn aggregate_stats() {
        let records = vec![
            rec(1001, "Chat", "AA", 10, false),
            rec(1001, "Chat", "AA", 20, true),
            rec(2001, "Game", "BB", 5, false),
        ];
        let s = compute_stats(&records);
        assert_eq!(s.total_flows, 3);
        assert_eq!(s.total_bytes, 35);
        assert_eq!(s.blocked_flows, 1);
        assert_eq!(s.by_app.len(), 2);
        assert_eq!(s.by_mac.len(), 2);

        let chat = s.by_app.iter().find(|a| a.appid == 1001).unwrap();
        assert_eq!(chat.flows, 2);
        assert_eq!(chat.bytes, 30);
        assert_eq!(chat.blocked_flows, 1);
    }

    #[test]
    fn store_round_trip() {
        // Use a workspace-local temp dir: `std::env::temp_dir()` may be
        // restricted for spawned test binaries under some sandboxes.
        let base = std::env::current_dir()
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("target")
            .join("oaf-record-test");
        let dir = base.join(format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = RecordStore::new(&dir);
        store.clear().ok();
        store.append(&rec(1001, "Chat", "AA", 10, false)).unwrap();
        let all = store.read_all().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(store.stats().unwrap().total_flows, 1);
        store.clear().unwrap();
        assert_eq!(store.read_all().unwrap().len(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
