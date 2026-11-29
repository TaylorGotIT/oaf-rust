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
                let rec: FlowRecord = serde_json::from_str(&line)
                    .map_err(|e| OafError::Config(format!("bad record line: {e}")))?;
                out.push(rec);
            }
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

    fn index_path(&self) -> PathBuf {
        self.dir.join("stats_index.json")
    }

    /// Rebuild the per-bucket traffic index from the flow records.
    ///
    /// Layout: `{"<bucket_start>": {"<app>": [appid, flows, bytes, blocked]}}`
    /// with buckets `interval` seconds wide.
    pub fn rebuild_index(&self, interval: u64) -> Result<()> {
        if interval == 0 {
            return Ok(());
        }
        let records = self.read_all()?;
        let mut buckets: BTreeMap<u64, BTreeMap<String, [u64; 4]>> = BTreeMap::new();
        for r in &records {
            let b = r.timestamp / interval * interval;
            let e = buckets
                .entry(b)
                .or_default()
                .entry(r.app_name.clone())
                .or_insert([r.appid as u64, 0, 0, 0]);
            e[1] += 1;
            e[2] += r.bytes;
            if r.blocked {
                e[3] += 1;
            }
        }
        fs::create_dir_all(&self.dir)?;
        let body = serde_json::to_string(&buckets).map_err(|e| OafError::Config(e.to_string()))?;
        fs::write(self.index_path(), body)?;
        Ok(())
    }

    /// Per-app totals for `[since, until]` computed from the index.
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
        let buckets: BTreeMap<u64, BTreeMap<String, [u64; 4]>> = match serde_json::from_str(&text) {
            Ok(b) => b,
            Err(_) => return Ok(None),
        };
        let Some(last) = buckets.keys().next_back().copied() else {
            return Ok(None);
        };
        // Stale index: the newest bucket is more than two intervals behind the
        // requested end (or the present).
        let end = if until > 0 {
            until
        } else {
            FlowRecord::now_timestamp()
        };
        if last.saturating_add(interval * 2) < end {
            return Ok(None);
        }

        let mut per_app: BTreeMap<(u32, String), (usize, u64, usize)> = BTreeMap::new();
        let mut total_flows = 0usize;
        let mut total_bytes = 0u64;
        let mut blocked_flows = 0usize;
        for (b, apps) in &buckets {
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
        Ok(Some(Stats {
            total_flows,
            total_bytes,
            blocked_flows,
            by_app,
            by_mac: Vec::new(),
        }))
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
