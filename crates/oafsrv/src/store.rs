// SPDX-License-Identifier: MIT
//! Signature server storage: reports, aggregated candidates, approval queue,
//! and the published (encrypted) feature bundle + manifest.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use oaf_core::feature::crypto::encrypt_feature_file;
use oaf_core::feature::db::FeatureDb;
use oaf_core::feature::format::{feature_to_text, parse_feature_text};
use oaf_core::hash::{hex, hmac_sha256, sha256};
use oaf_core::model::{App, Protocol};
use oaf_core::report::Report;

use crate::ai::AiConfig;

/// One aggregated, deduplicated unidentified-flow candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    pub proto: String,
    pub dport: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_fingerprint: Option<String>,
    /// Best-effort feature spec derived from the flow (for the reviewer).
    pub suggested_feature: String,
    pub count: u64,
    pub bytes: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_feature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_reason: Option<String>,
}

/// The published bundle manifest (downloaded by terminals).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: String,
    pub app_count: usize,
    pub sha256: String,
    pub url: String,
    pub published_at: u64,
    /// HMAC-SHA256 over `version:sha256`, hex, when a signing key is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// One client feature-database sync (bundle download) event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEvent {
    pub ts: u64,
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// The bundle version the client downloaded.
    pub version: String,
}

/// Approval request body: turn a candidate into a concrete signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveReq {
    pub id: String,
    pub appid: u32,
    pub class_id: u32,
    pub name: String,
    pub feature: String,
}

/// AI annotation: attach a suggested app/class/signature to a candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnnotateReq {
    pub id: String,
    pub app: String,
    pub class: String,
    pub feature: String,
    pub confidence: f64,
}

/// One row of the feature library (as returned by `GET /v1/apps`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppRow {
    pub id: u32,
    pub class_id: u32,
    pub name: String,
    /// Comma-joined feature specs.
    pub feature: String,
    /// Approved but not yet published (lives in `pending.txt`).
    #[serde(default)]
    pub pending: bool,
}

/// Create/update a feature-library entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpsertReq {
    pub id: u32,
    #[serde(default)]
    pub class_id: u32,
    pub name: String,
    pub feature: String,
}

/// Delete one or more feature-library entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppDeleteReq {
    #[serde(default)]
    pub id: Option<u32>,
    #[serde(default)]
    pub ids: Option<Vec<u32>>,
}

/// Delete one or more candidates by id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteCandidatesReq {
    pub ids: Vec<String>,
}

/// A domain claimed by more than one app, resolved to a single owner.
#[derive(Debug, Clone, Serialize)]
pub struct Conflict {
    pub proto: String,
    pub port: u16,
    pub domain: String,
    pub kept_appid: u32,
    pub kept_name: String,
    /// `(appid, name)` of the apps that lost the claim.
    pub dropped: Vec<(u32, String)>,
}

/// Outcome of [`Store::merge_library`].
#[derive(Debug, Default, Serialize)]
pub struct MergeReport {
    pub features_before: usize,
    pub features_after: usize,
    pub candidates_pruned: usize,
    /// `(removed appid, kept appid)` for same-name apps folded together.
    pub appids_remapped: Vec<(u32, u32)>,
    /// Domains that several apps claimed; only one owner was kept.
    pub conflicts: Vec<Conflict>,
}

/// `(mtime, file length, parsed database)`
type BaseCache = (std::time::SystemTime, u64, FeatureDb);

pub struct Store {
    dir: PathBuf,
    sign_key: Option<[u8; 32]>,
    ai: Option<AiConfig>,
    /// Parsed `base.txt` cache: re-parsed only when the file changes, so
    /// `/v1/apps` and every publish do not reparse the library.
    base_cache: std::sync::Mutex<Option<BaseCache>>,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>, sign_key: Option<[u8; 32]>, ai: Option<AiConfig>) -> Self {
        Store {
            dir: dir.into(),
            sign_key,
            ai,
            base_cache: std::sync::Mutex::new(None),
        }
    }

    pub fn init(&self) -> Result<()> {
        fs::create_dir_all(&self.dir)?;
        let base = self.dir.join("base.txt");
        if !base.exists() {
            fs::write(&base, "version 1\n")?;
        }
        Ok(())
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn candidate_id(
        proto: &str,
        dport: u16,
        host: Option<&str>,
        uri: Option<&str>,
        fp: Option<&str>,
    ) -> String {
        let key = format!(
            "{proto}|{dport}|{}|{}|{}",
            host.unwrap_or(""),
            uri.unwrap_or(""),
            fp.unwrap_or("")
        );
        hex(&sha256(key.as_bytes()))[..16].to_string()
    }

    /// Registrable domain of `host` (`rr4---sn-x.googlevideo.com` → `googlevideo.com`).
    ///
    /// Signatures match on label boundaries, so one entry per registrable domain
    /// covers every CDN edge hostname instead of filling the library with one
    /// row per edge node. IP literals and single labels are returned unchanged.
    pub fn base_domain(host: &str) -> String {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || h.parse::<std::net::IpAddr>().is_ok() {
            return h;
        }
        let labels: Vec<&str> = h.split('.').collect();
        if labels.len() <= 2 {
            return h;
        }
        // Two-label public suffixes where the registrable part is 3 labels.
        const TWO_LEVEL: &[&str] = &[
            "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.uk", "org.uk", "ac.uk", "co.jp",
            "ne.jp", "com.au", "net.au", "com.tw", "com.hk", "com.sg", "com.br", "co.kr", "com.mx",
            "com.tr", "com.ru", "com.my", "co.in", "com.ar",
        ];
        let last2 = labels[labels.len() - 2..].join(".");
        let take = if TWO_LEVEL.contains(&last2.as_str()) {
            3
        } else {
            2
        };
        if labels.len() < take {
            return h;
        }
        labels[labels.len() - take..].join(".")
    }

    fn suggested_feature(proto: &str, dport: u16, host: Option<&str>, uri: Option<&str>) -> String {
        let h = host.unwrap_or("*");
        let u = uri.unwrap_or("*");
        if h == "*" && u == "*" {
            String::new()
        } else {
            format!("{proto}:{dport}:{h}:{u}:*")
        }
    }

    /// Ownership key of a domain signature: `(proto, port, domain)`.
    fn claim_key(f: &oaf_core::model::Feature) -> Option<(String, u16, String)> {
        let d = f.domain.as_deref()?.trim().to_ascii_lowercase();
        if d.is_empty() || d == "*" {
            return None;
        }
        let port = f.dest_port.map(|p| p.start).unwrap_or(0);
        Some((f.protocol.as_str().to_string(), port, d))
    }

    /// Which app should own a shared domain: the one named after the domain
    /// (`qq.com` → `QQ`), then the shortest name, then the lowest appid.
    fn owner_rank(name: &str, domain: &str, appid: u32) -> (u8, usize, u32) {
        let label = domain.split('.').next().unwrap_or("");
        let exact = name.eq_ignore_ascii_case(label) as u8;
        ((1 - exact), name.len(), appid)
    }

    /// Rewrite a feature spec before it enters the library:
    ///
    /// * each domain is reduced to its registrable form, **unless another app
    ///   already owns that domain** — then the host is kept as-is, so signing up
    ///   `music.qq.com` does not hijack `qq.com` from QQ;
    /// * a `:443:` domain signature is emitted for both TCP and UDP, because
    ///   HTTP/3 (QUIC) serves the same application;
    /// * duplicates are dropped.
    fn canonical_feature(
        text: &str,
        claims: &BTreeMap<(String, u16, String), u32>,
        self_appid: u32,
    ) -> Result<String> {
        let mut out: Vec<String> = Vec::new();
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let mut f = parse_feature_text(part).context("invalid feature spec")?;
            if let Some(d) = f.domain.clone() {
                if !d.is_empty() && d != "*" {
                    let base = Self::base_domain(&d);
                    let key = (
                        f.protocol.as_str().to_string(),
                        f.dest_port.map(|p| p.start).unwrap_or(0),
                        base.clone(),
                    );
                    let owned_by_other = claims
                        .get(&key)
                        .map(|owner| *owner != 0 && *owner != self_appid)
                        .unwrap_or(false);
                    // Only collapse to the registrable domain when nobody else
                    // already answers for it.
                    if !owned_by_other {
                        f.domain = Some(base);
                    }
                }
            }
            let main = feature_to_text(&f).map_err(|e| anyhow::anyhow!("{e}"))?;
            if !out.contains(&main) {
                out.push(main);
            }
            let has_domain = f
                .domain
                .as_deref()
                .map(|d| !d.is_empty() && d != "*")
                .unwrap_or(false);
            let on_443 = f.dest_port.map(|p| p.contains(443)).unwrap_or(false);
            if has_domain && on_443 {
                let mut alt = f.clone();
                alt.protocol = match f.protocol {
                    Protocol::Tcp => Protocol::Udp,
                    Protocol::Udp => Protocol::Tcp,
                };
                let alt_text = feature_to_text(&alt).map_err(|e| anyhow::anyhow!("{e}"))?;
                if !out.contains(&alt_text) {
                    out.push(alt_text);
                }
            }
        }
        if out.is_empty() {
            bail!("feature spec has no usable entries");
        }
        Ok(out.join(","))
    }

    /// Hosts pointing at an intranet address (`192.168.1.5:8700`, `[fd00::1]:80`)
    /// are not stable identifiers and must not feed the AI analysis.
    fn is_intranet_host(host: &str) -> bool {
        let ip = host
            .trim_start_matches('[')
            .split([']', ':'])
            .next()
            .unwrap_or(host);
        oaf_core::filter::is_local_ip(ip)
    }

    fn candidates_path(&self) -> PathBuf {
        self.dir.join("candidates.json")
    }

    fn load_candidates(&self) -> Result<BTreeMap<String, Candidate>> {
        let p = self.candidates_path();
        if !p.exists() {
            return Ok(BTreeMap::new());
        }
        let text = fs::read_to_string(&p)?;
        Ok(serde_json::from_str(&text).unwrap_or_default())
    }

    fn save_candidates(&self, map: &BTreeMap<String, Candidate>) -> Result<()> {
        fs::write(self.candidates_path(), serde_json::to_string_pretty(map)?)?;
        Ok(())
    }

    /// Icons merged in priority order (highest wins):
    ///   manual overrides > AI-generated > build-time generated
    pub fn icons(&self) -> BTreeMap<String, String> {
        let mut map: BTreeMap<String, String> =
            serde_json::from_str(include_str!("icons.json")).unwrap_or_default();
        map.extend(self.load_icon_file("icons_ai.json"));
        map.extend(self.load_icon_overrides());
        map
    }

    fn load_icon_file(&self, name: &str) -> BTreeMap<String, String> {
        fs::read_to_string(self.dir.join(name))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    /// Add or replace the manual icon for one app.
    pub fn set_icon(&self, name: &str, svg: &str) -> Result<()> {
        let mut map = self.load_icon_overrides();
        map.insert(name.to_string(), svg.to_string());
        fs::write(
            self.icons_override_path(),
            serde_json::to_string_pretty(&map)?,
        )?;
        Ok(())
    }

    /// Remove a manual icon (falls back to the generated one, then the avatar).
    pub fn delete_icon(&self, name: &str) -> Result<()> {
        let mut map = self.load_icon_overrides();
        map.remove(name);
        fs::write(
            self.icons_override_path(),
            serde_json::to_string_pretty(&map)?,
        )?;
        Ok(())
    }

    fn icons_override_path(&self) -> std::path::PathBuf {
        self.dir.join("icon_overrides.json")
    }

    fn load_icon_overrides(&self) -> BTreeMap<String, String> {
        self.load_icon_file("icon_overrides.json")
    }

    /// App names that have no icon in any layer yet.
    pub fn apps_without_icon(&self) -> Result<Vec<String>> {
        let icons = self.icons();
        let mut out = Vec::new();
        for a in self.list_apps()? {
            let lower = a.name.to_lowercase();
            let has = icons.keys().any(|k| {
                let kk = k.to_lowercase();
                kk == lower || lower.contains(&kk) || kk.contains(&lower)
            });
            if !has {
                out.push(a.name);
            }
        }
        Ok(out)
    }

    /// Merge a batch of AI-generated icons into `icons_ai.json`.
    pub fn set_icons_ai(&self, map: &BTreeMap<String, String>) -> Result<()> {
        let mut cur = self.load_icon_file("icons_ai.json");
        cur.extend(map.clone());
        fs::write(
            self.dir.join("icons_ai.json"),
            serde_json::to_string_pretty(&cur)?,
        )?;
        Ok(())
    }

    pub fn ai_config(&self) -> Option<&AiConfig> {
        self.ai.as_ref()
    }

    /// (proto, dport, host) triples already covered by approved signatures
    /// (`pending.txt` + the published `base.txt`). Flow reports matching one of
    /// these are suppressed so an approved app does not keep coming back.
    fn approved_flow_keys(&self) -> std::collections::BTreeSet<(String, u16, String)> {
        let mut set = std::collections::BTreeSet::new();
        for file in ["pending.txt", "base.txt"] {
            let text = fs::read_to_string(self.dir.join(file)).unwrap_or_default();
            for line in text.lines() {
                let l = line.trim();
                if !l.starts_with("app ") {
                    continue;
                }
                let mut it = l.splitn(5, char::is_whitespace);
                let _ = it.next(); // "app"
                let _ = it.next(); // appid
                let _ = it.next(); // class
                let _ = it.next(); // name
                let Some(feats) = it.next() else { continue };
                for f in feats.split(',') {
                    let parts: Vec<&str> = f.trim().splitn(5, ':').collect();
                    if parts.len() < 3 {
                        continue;
                    }
                    let Ok(dport) = parts[1].trim().parse::<u16>() else {
                        continue;
                    };
                    let host = parts[2].trim().to_ascii_lowercase();
                    if host.is_empty() || host == "*" {
                        continue;
                    }
                    set.insert((
                        parts[0].trim().to_ascii_lowercase(),
                        dport,
                        Self::base_domain(&host),
                    ));
                }
            }
        }
        set
    }

    /// Rewrite `base.txt` and `pending.txt`, merging CDN hostnames into their
    /// registrable domain, adding the missing transport for `:443:` entries and
    /// folding same-name apps into one appid.
    /// Returns `(features_before, features_after, candidates_pruned, remapped)`.
    pub fn merge_library(&self) -> Result<MergeReport> {
        let mut before = 0usize;
        let mut after = 0usize;
        let mut remapped: Vec<(u32, u32)> = Vec::new();
        let mut conflicts: Vec<Conflict> = Vec::new();
        for name in ["base.txt", "pending.txt"] {
            let path = self.dir.join(name);
            if !path.exists() {
                continue;
            }
            let text = fs::read_to_string(&path)?;
            // Keep the previous revision: merging is destructive.
            let _ = fs::write(self.dir.join(format!("{name}.bak")), &text);
            let (rewritten, b, a, remap, mut found) = Self::merge_feature_lines(&text);
            before += b;
            after += a;
            remapped.extend(remap);
            conflicts.append(&mut found);
            if rewritten != text {
                fs::write(&path, rewritten)?;
            }
        }
        remapped.sort_unstable();
        remapped.dedup();

        // The library now answers for whole domains, so candidates that used to
        // be distinct edge hostnames are already covered and no longer need a
        // review slot.
        let approved = self.approved_flow_keys();
        let mut map = self.load_candidates()?;
        let before_len = map.len();
        map.retain(|_, c| {
            let Some(host) = c.host.as_deref() else {
                return true;
            };
            let key = (
                c.proto.to_ascii_lowercase(),
                c.dport,
                Self::base_domain(host),
            );
            !approved.contains(&key)
        });
        let pruned = before_len - map.len();
        if pruned > 0 {
            self.save_candidates(&map)?;
        }
        Ok(MergeReport {
            features_before: before,
            features_after: after,
            candidates_pruned: pruned,
            appids_remapped: remapped,
            conflicts,
        })
    }

    fn merge_feature_lines(text: &str) -> (String, usize, usize, Vec<(u32, u32)>, Vec<Conflict>) {
        let mut head = String::new();
        let (mut before, mut after) = (0usize, 0usize);
        // One library row per approved candidate means the same app can appear
        // many times; group by appid (the identity) so they collapse into one.
        let mut groups: Vec<(String, String, String, Vec<String>)> = Vec::new();
        let mut index: BTreeMap<String, usize> = BTreeMap::new();

        for line in text.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with("app ") {
                head.push_str(line);
                head.push('\n');
                continue;
            }
            let mut it = trimmed.splitn(5, char::is_whitespace);
            let _ = it.next();
            let id = it.next().unwrap_or("0").to_string();
            let class = it.next().unwrap_or("0").to_string();
            let name = it.next().unwrap_or("unnamed").to_string();
            let feats = it.next().unwrap_or("");
            for f in feats.split(',') {
                let f = f.trim();
                if f.is_empty() {
                    continue;
                }
                before += 1;
                let idx = *index.entry(id.clone()).or_insert_with(|| {
                    groups.push((id.clone(), class.clone(), name.clone(), Vec::new()));
                    groups.len() - 1
                });
                groups[idx].3.push(f.to_string());
            }
        }

        // The same application name may exist under several appids (legacy id
        // plus a freshly generated one). Keep the lowest appid and fold the rest
        // into it, reporting each remap so rules can be updated.
        let mut remapped: Vec<(u32, u32)> = Vec::new();
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, g) in groups.iter().enumerate() {
            by_name.entry(g.2.to_ascii_lowercase()).or_default().push(i);
        }
        let mut drop: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        for (_, members) in by_name {
            if members.len() < 2 {
                continue;
            }
            // members are in first-seen order; pick the smallest appid to keep.
            let target = *members
                .iter()
                .min_by_key(|&&i| groups[i].0.parse::<u32>().unwrap_or(u32::MAX))
                .unwrap();
            for &i in &members {
                if i == target {
                    continue;
                }
                let moved = groups[i].3.clone();
                groups[target].3.extend(moved);
                let from = groups[i].0.parse::<u32>().unwrap_or(0);
                let to = groups[target].0.parse::<u32>().unwrap_or(0);
                if from != to {
                    remapped.push((from, to));
                }
                drop.insert(i);
            }
        }
        remapped.sort_unstable();
        remapped.dedup();

        // Canonicalise every app's features first (with no ownership map, so the
        // collapse is uniform), then resolve cross-app collisions.
        let empty = BTreeMap::new();
        let mut canonical: Vec<(String, String, String, Vec<String>)> = Vec::new();
        for (id, class, name, feats) in groups {
            let joined = feats.join(",");
            let merged =
                Self::canonical_feature(&joined, &empty, id.parse().unwrap_or(0)).unwrap_or(joined);
            canonical.push((
                id,
                class,
                name,
                merged.split(',').map(str::to_string).collect(),
            ));
        }

        // (proto, port, domain) -> appids claiming it
        let mut claims: BTreeMap<(String, u16, String), Vec<usize>> = BTreeMap::new();
        for (i, (_, _, _, feats)) in canonical.iter().enumerate() {
            for t in feats {
                if let Ok(f) = parse_feature_text(t) {
                    if let Some(k) = Self::claim_key(&f) {
                        let e = claims.entry(k).or_default();
                        if !e.contains(&i) {
                            e.push(i);
                        }
                    }
                }
            }
        }

        // One owner per domain: drop the signature from every other app so a
        // shared registrable domain cannot be attributed to the wrong app.
        let mut conflicts: Vec<Conflict> = Vec::new();
        let mut drop_feature: Vec<(usize, String)> = Vec::new();
        for (key, owners) in &claims {
            if owners.len() < 2 {
                continue;
            }
            let mut ranked: Vec<(usize, (u8, usize, u32))> = owners
                .iter()
                .map(|&i| {
                    let (id, _, name, _) = &canonical[i];
                    let appid = id.parse().unwrap_or(u32::MAX);
                    (i, Self::owner_rank(name, &key.2, appid))
                })
                .collect();
            ranked.sort_by_key(|(_, r)| *r);
            let keep = ranked[0].0;
            for &(i, _) in &ranked[1..] {
                for t in &canonical[i].3 {
                    if let Ok(f) = parse_feature_text(t) {
                        if Self::claim_key(&f).as_ref() == Some(key) {
                            drop_feature.push((i, t.clone()));
                        }
                    }
                }
            }
            conflicts.push(Conflict {
                proto: key.0.clone(),
                port: key.1,
                domain: key.2.clone(),
                kept_appid: canonical[keep].0.parse().unwrap_or(0),
                kept_name: canonical[keep].2.clone(),
                dropped: ranked[1..]
                    .iter()
                    .map(|&(i, _)| (canonical[i].0.parse().unwrap_or(0), canonical[i].2.clone()))
                    .collect(),
            });
        }
        for (i, feat) in &drop_feature {
            canonical[*i].3.retain(|t| t != feat);
        }

        let mut body = String::new();
        for (id, class, name, feats) in canonical {
            if feats.is_empty() {
                continue;
            }
            after += feats.len();
            body.push_str(&format!("app {id} {class} {name} {}\n", feats.join(",")));
        }
        (format!("{head}{body}"), before, after, remapped, conflicts)
    }

    /// Append a report and merge its flows into the candidate set.
    pub fn ingest(&self, report: &Report) -> Result<usize> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("reports.jsonl"))?;
        serde_json::to_writer(&mut f, report)?;
        f.write_all(b"\n")?;

        let mut map = self.load_candidates()?;
        let approved = self.approved_flow_keys();
        for flow in &report.flows {
            // Collapse CDN edge hostnames to their registrable domain, so one
            // candidate covers `rr1---sn-x.googlevideo.com`, `rr2---...`, ...
            let host = flow
                .host
                .as_deref()
                .map(Self::base_domain)
                .filter(|h| !h.is_empty());
            // Already approved/published: never re-enter the review queue.
            if let Some(h) = host.as_deref() {
                let key = (flow.proto.to_ascii_lowercase(), flow.dport, h.to_string());
                if approved.contains(&key) {
                    continue;
                }
            }
            let id = Self::candidate_id(
                &flow.proto,
                flow.dport,
                host.as_deref(),
                flow.uri_prefix.as_deref(),
                flow.payload_fingerprint.as_deref(),
            );
            let suggested = Self::suggested_feature(
                &flow.proto,
                flow.dport,
                host.as_deref(),
                flow.uri_prefix.as_deref(),
            );
            let entry = map.entry(id.clone()).or_insert_with(|| Candidate {
                id,
                proto: flow.proto.clone(),
                dport: flow.dport,
                host: host.clone(),
                uri_prefix: flow.uri_prefix.clone(),
                payload_fingerprint: flow.payload_fingerprint.clone(),
                suggested_feature: suggested,
                count: 0,
                bytes: 0,
                first_seen: flow.first_seen,
                last_seen: flow.last_seen,
                ai_app: None,
                ai_class: None,
                ai_feature: None,
                ai_confidence: None,
                ai_reason: None,
            });
            entry.count += flow.count;
            entry.bytes += flow.bytes;
            entry.first_seen = entry.first_seen.min(flow.first_seen);
            entry.last_seen = entry.last_seen.max(flow.last_seen);
        }
        self.save_candidates(&map)?;
        Ok(report.flows.len())
    }

    pub fn candidates(&self) -> Result<Vec<Candidate>> {
        let map = self.load_candidates()?;
        let mut v: Vec<Candidate> = map.into_values().collect();
        v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.dport.cmp(&b.dport)));
        Ok(v)
    }

    /// Deterministic appid for a brand-new app: stable for the same name, so
    /// several signatures of one app share an id.
    fn auto_appid(name: &str) -> u32 {
        let h = sha256(name.as_bytes());
        900_000 + (u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 100_000)
    }

    /// `(proto, port, registrable domain) -> owning appid` for the current library.
    fn library_claims(&self) -> BTreeMap<(String, u16, String), u32> {
        let mut claims = BTreeMap::new();
        for file in ["base.txt", "pending.txt"] {
            let text = fs::read_to_string(self.dir.join(file)).unwrap_or_default();
            for line in text.lines() {
                let t = line.trim();
                let Some(rest) = t.strip_prefix("app ") else {
                    continue;
                };
                let mut it = rest.splitn(4, char::is_whitespace);
                let Some(appid) = it.next().and_then(|s| s.parse::<u32>().ok()) else {
                    continue;
                };
                let _ = it.next();
                let _ = it.next();
                let Some(feats) = it.next() else { continue };
                for f in feats.split(',') {
                    let Ok(feat) = parse_feature_text(f.trim()) else {
                        continue;
                    };
                    let Some(d) = feat.domain.as_deref() else {
                        continue;
                    };
                    let d = d.trim().to_ascii_lowercase();
                    if d.is_empty() || d == "*" {
                        continue;
                    }
                    let key = (
                        feat.protocol.as_str().to_string(),
                        feat.dest_port.map(|p| p.start).unwrap_or(0),
                        Self::base_domain(&d),
                    );
                    claims.entry(key).or_insert(appid);
                }
            }
        }
        claims
    }

    /// Approve a candidate, appending one signature line to `pending.txt`
    /// and removing the candidate from the review queue.
    pub fn approve(&self, req: &ApproveReq) -> Result<()> {
        let mut map = self.load_candidates()?;
        if !map.contains_key(&req.id) {
            bail!("no such candidate id: {}", req.id);
        }
        // App names must be a single token in `app <id> <class> <name> <feature>`;
        // AI suggestions often contain spaces, so normalise them instead of failing.
        let name = req.name.trim().replace(char::is_whitespace, "_");
        if name.is_empty() {
            bail!("app name must not be empty");
        }
        parse_feature_text(&req.feature).context("invalid feature spec")?;
        // appid 0 means "assign automatically from the app name".
        let appid = if req.appid == 0 {
            Self::auto_appid(&name)
        } else {
            req.appid
        };
        // Do not let a new signature collapse onto a domain another app owns
        // (`music.qq.com` must stay specific when `qq.com` belongs to QQ).
        let claims = self.library_claims();
        let feature = Self::canonical_feature(&req.feature, &claims, appid)?;
        let line = format!("app {} {} {} {}\n", appid, req.class_id, name, feature);
        // Never append the same signature twice (e.g. re-approving a flow).
        let existing = fs::read_to_string(self.dir.join("pending.txt")).unwrap_or_default();
        if !existing.lines().any(|l| l.trim() == line.trim()) {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.join("pending.txt"))?;
            f.write_all(line.as_bytes())?;
        }
        map.remove(&req.id);
        self.save_candidates(&map)?;
        Ok(())
    }

    /// Attach an AI suggestion to a candidate (visible in `/v1/candidates`).
    pub fn annotate(&self, req: &AnnotateReq) -> Result<()> {
        let mut map = self.load_candidates()?;
        let cand = map
            .get_mut(&req.id)
            .with_context(|| format!("no such candidate id: {}", req.id))?;
        cand.ai_app = Some(req.app.clone());
        cand.ai_class = Some(req.class.clone());
        cand.ai_feature = Some(req.feature.clone());
        cand.ai_confidence = Some(req.confidence);
        self.save_candidates(&map)?;
        Ok(())
    }

    /// List apps in the base feature library.
    pub fn list_apps(&self) -> Result<Vec<AppRow>> {
        let db = self.load_base_db()?;
        let mut rows = Vec::new();
        for app in &db.apps {
            let mut feats = Vec::new();
            for f in &app.features {
                feats.push(feature_to_text(f).map_err(|e| anyhow::anyhow!("{e}"))?);
            }
            rows.push(AppRow {
                id: app.appid,
                class_id: app.class_id,
                name: app.name.clone(),
                feature: feats.join(","),
                pending: false,
            });
        }
        // Approved-but-unpublished entries so an approval shows up immediately.
        let pending = fs::read_to_string(self.dir.join("pending.txt")).unwrap_or_default();
        for line in pending.lines() {
            let l = line.trim();
            if !l.starts_with("app ") {
                continue;
            }
            let mut it = l.splitn(5, char::is_whitespace);
            let _ = it.next();
            let Some(id) = it.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let Some(class_id) = it.next().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let Some(name) = it.next() else { continue };
            let Some(feature) = it.next() else { continue };
            rows.push(AppRow {
                id,
                class_id,
                name: name.to_string(),
                feature: feature.to_string(),
                pending: true,
            });
        }
        rows.sort_by_key(|r| r.id);
        Ok(rows)
    }

    /// Add or replace an app in the base feature library.
    pub fn upsert_app(&self, req: &AppUpsertReq) -> Result<()> {
        let name = req.name.trim();
        if name.is_empty() || name.split_whitespace().count() != 1 {
            bail!("app name must be a single non-empty token (no spaces)");
        }
        if req.id == 0 {
            bail!("appid must be non-zero");
        }
        let mut features = Vec::new();
        for f in req.feature.split(',') {
            let f = f.trim();
            if f.is_empty() {
                continue;
            }
            features.push(parse_feature_text(f).map_err(|e| anyhow::anyhow!("{e}"))?);
        }
        if features.is_empty() {
            bail!("at least one feature spec is required");
        }
        let app = App {
            appid: req.id,
            name: name.to_string(),
            class_id: req.class_id,
            features,
        };
        let mut db = self.load_base_db()?;
        if let Some(existing) = db.apps.iter_mut().find(|a| a.appid == req.id) {
            *existing = app;
        } else {
            db.apps.push(app);
        }
        self.save_base_db(&db)?;
        Ok(())
    }

    /// Delete apps from the base feature library; returns how many were removed.
    pub fn delete_apps(&self, ids: &[u32]) -> Result<usize> {
        let mut db = self.load_base_db()?;
        let before = db.apps.len();
        db.apps.retain(|a| !ids.contains(&a.appid));
        let removed = before - db.apps.len();
        if removed > 0 {
            self.save_base_db(&db)?;
        }
        Ok(removed)
    }

    /// Delete candidates by id; returns how many were removed.
    pub fn delete_candidates(&self, ids: &[String]) -> Result<usize> {
        let mut map = self.load_candidates()?;
        let before = map.len();
        for id in ids {
            map.remove(id);
        }
        let removed = before - map.len();
        if removed > 0 {
            self.save_candidates(&map)?;
        }
        Ok(removed)
    }

    /// Approve several candidates at once; returns (approved, errors).
    pub fn approve_batch(&self, reqs: &[ApproveReq]) -> Result<(usize, Vec<String>)> {
        let mut n = 0;
        let mut errors = Vec::new();
        for req in reqs {
            match self.approve(req) {
                Ok(()) => n += 1,
                Err(e) => errors.push(format!("{}: {e}", req.id)),
            }
        }
        // 审批即发布：把 pending 合并进特征库并生成新版本
        if n > 0 {
            self.publish()?;
        }
        Ok((n, errors))
    }

    fn load_base_db(&self) -> Result<FeatureDb> {
        let path = self.dir.join("base.txt");
        let meta = fs::metadata(&path).ok();
        let stamp = meta.as_ref().and_then(|m| m.modified().ok());
        let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        if let (Some(stamp), Ok(cache)) = (stamp, self.base_cache.lock()) {
            if let Some((c_stamp, c_len, db)) = cache.as_ref() {
                if *c_stamp == stamp && *c_len == len {
                    return Ok(db.clone());
                }
            }
        }

        let text = fs::read_to_string(&path).unwrap_or_default();
        let db = if text.trim().is_empty() {
            FeatureDb {
                version: "1".into(),
                ..Default::default()
            }
        } else {
            FeatureDb::parse(&text).map_err(|e| anyhow::anyhow!("{e}"))?
        };

        if let Some(stamp) = stamp {
            if let Ok(mut cache) = self.base_cache.lock() {
                *cache = Some((stamp, len, db.clone()));
            }
        }
        Ok(db)
    }

    fn save_base_db(&self, db: &FeatureDb) -> Result<()> {
        let text = db.to_plaintext().map_err(|e| anyhow::anyhow!("{e}"))?;
        fs::write(self.dir.join("base.txt"), text)?;
        Ok(())
    }

    /// Run the configured LLM over candidates that have no AI suggestion yet.
    ///
    /// All candidates go in a single request (much cheaper than one request
    /// per flow); only very large sets are chunked to bound the context.
    pub fn analyze(&self) -> Result<usize> {
        let ai = self
            .ai
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("AI is not configured (set OAFSRV_AI_KEY)"))?;
        let mut map = self.load_candidates()?;
        let ids: Vec<String> = map
            .iter()
            .filter(|(_, c)| c.ai_app.is_none())
            .map(|(id, _)| id.clone())
            .collect();
        if ids.is_empty() {
            return Ok(0);
        }
        let inputs: Vec<crate::ai::BatchInput> = ids
            .iter()
            .enumerate()
            .filter_map(|(i, id)| {
                map.get(id).map(|c| crate::ai::BatchInput {
                    id: i as u32,
                    proto: c.proto.clone(),
                    dport: c.dport,
                    // Intranet IP hosts are unstable: leave them out of the prompt
                    // so only protocol + port are analysed.
                    host: c.host.clone().filter(|h| !Self::is_intranet_host(h)),
                    uri: c.uri_prefix.clone(),
                })
            })
            .collect();
        let mut n = 0;
        for chunk in inputs.chunks(80) {
            match ai.analyze_batch(chunk) {
                Ok(results) => {
                    for (idx, sug) in results {
                        if let Some(id) = ids.get(idx as usize) {
                            if let Some(c) = map.get_mut(id) {
                                c.ai_app = Some(sug.app);
                                c.ai_class = Some(sug.class);
                                c.ai_feature = Some(sug.feature);
                                c.ai_confidence = Some(sug.confidence);
                                c.ai_reason = Some(sug.reason);
                                n += 1;
                            }
                        }
                    }
                }
                Err(e) => eprintln!("oafsrv: AI batch failed: {e:#}"),
            }
        }
        if n > 0 {
            self.save_candidates(&map)?;
        }
        Ok(n)
    }

    /// Merge the approved signatures into the base DB, encrypt, and publish.
    pub fn publish(&self) -> Result<Manifest> {
        let version = Self::now().to_string();
        let base = fs::read_to_string(self.dir.join("base.txt")).unwrap_or_default();
        let pending = fs::read_to_string(self.dir.join("pending.txt")).unwrap_or_default();

        let mut out = format!("version {version}\n");
        for line in base.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with("version ") {
                continue;
            }
            out.push_str(l);
            out.push('\n');
        }
        for line in pending.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            // Require `app <appid> <class> <name> <feature...>` (>= 5 fields).
            if l.split_whitespace().count() < 5 {
                continue;
            }
            out.push_str(l);
            out.push('\n');
        }

        let db = FeatureDb::parse(&out)?;
        let plain = db.to_plaintext()?;
        let bin = encrypt_feature_file(plain.as_bytes(), 0);
        fs::write(self.dir.join("feature.bin"), &bin)?;

        let sha = hex(&sha256(&bin));
        let mut manifest = Manifest {
            version: db.version.clone(),
            app_count: db.app_count(),
            sha256: sha.clone(),
            url: "/v1/feature.bin".into(),
            published_at: Self::now(),
            signature: None,
        };
        if let Some(key) = &self.sign_key {
            let msg = format!("{}:{}", manifest.version, manifest.sha256);
            manifest.signature = Some(hex(&hmac_sha256(key, msg.as_bytes())));
        }
        fs::write(
            self.dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;
        fs::write(self.dir.join("base.txt"), &plain)?;
        fs::write(self.dir.join("pending.txt"), "")?;
        Ok(manifest)
    }

    pub fn manifest(&self) -> Option<Manifest> {
        let text = fs::read_to_string(self.dir.join("manifest.json")).ok()?;
        serde_json::from_str(&text).ok()
    }

    pub fn feature_bin(&self) -> Option<Vec<u8>> {
        fs::read(self.dir.join("feature.bin")).ok()
    }

    /// Record one client sync (a bundle download).
    pub fn record_sync(&self, ip: &str, ua: Option<&str>, version: &str) -> Result<()> {
        let ev = SyncEvent {
            ts: Self::now(),
            ip: ip.to_string(),
            user_agent: ua.map(str::to_string),
            version: version.to_string(),
        };
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("syncs.jsonl"))?;
        serde_json::to_writer(&mut f, &ev)?;
        f.write_all(b"\n")?;
        Ok(())
    }

    /// List the most recent sync events (newest first).
    pub fn list_syncs(&self, limit: usize) -> Result<Vec<SyncEvent>> {
        let text = fs::read_to_string(self.dir.join("syncs.jsonl")).unwrap_or_default();
        let mut all: Vec<SyncEvent> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        all.reverse();
        all.truncate(limit);
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_domain_keeps_a_single_owner() {
        // Both apps claim qq.com; QQ is named after the domain, so it wins and
        // the other app must not keep the same signature.
        let text = "version 1\napp 942377 0 QQ tcp:443:qq.com:*:*\napp 985425 0 Tencent_QQ_Browser tcp:443:qq.com:*:*\n";
        let (out, _, _, _, conflicts) = Store::merge_feature_lines(text);
        // One conflict per transport (443 signatures get a tcp+udp twin).
        assert_eq!(conflicts.len(), 2);
        for c in &conflicts {
            assert_eq!(c.domain, "qq.com");
            assert_eq!(c.kept_appid, 942377);
            assert!(c.dropped.iter().any(|(id, _)| *id == 985425));
        }
        assert!(out.contains("app 942377 0 QQ"));
        assert!(!out.contains("985425"));
    }

    #[test]
    fn approving_does_not_collapse_onto_an_owned_domain() {
        // qq.com is owned by appid 942377, so a new signature keeps its host.
        let mut claims = BTreeMap::new();
        claims.insert(("tcp".to_string(), 443u16, "qq.com".to_string()), 942377u32);
        let out = Store::canonical_feature("tcp:443:music.qq.com:*:*", &claims, 1234).unwrap();
        assert!(out.contains("music.qq.com"));
        assert!(!out.contains("tcp:443:qq.com"));

        // Without an owner it still collapses (CDN case).
        let out = Store::canonical_feature(
            "tcp:443:rr1---sn-a.googlevideo.com:*:*",
            &BTreeMap::new(),
            1234,
        )
        .unwrap();
        assert!(out.contains("googlevideo.com"));
    }

    #[test]
    fn base_domain_collapses_cdn_hosts() {
        assert_eq!(
            Store::base_domain("rr4---sn-i3b7knsd.googlevideo.com"),
            "googlevideo.com"
        );
        assert_eq!(Store::base_domain("www.youtube.com"), "youtube.com");
        assert_eq!(Store::base_domain("yt3.ggpht.com"), "ggpht.com");
        assert_eq!(Store::base_domain("i.ytimg.com"), "ytimg.com");
        // Two-label public suffixes keep three labels.
        assert_eq!(Store::base_domain("a.b.example.com.cn"), "example.com.cn");
        // Already registrable / IP literals are untouched.
        assert_eq!(Store::base_domain("youtube.com"), "youtube.com");
        assert_eq!(Store::base_domain("192.168.1.5"), "192.168.1.5");
    }

    #[test]
    fn canonical_feature_merges_domain_and_adds_both_transports() {
        let out = Store::canonical_feature(
            "tcp:443:rr1---sn-x.googlevideo.com:*:*",
            &BTreeMap::new(),
            1,
        )
        .unwrap();
        assert_eq!(
            out,
            "tcp:443:googlevideo.com:*:*,udp:443:googlevideo.com:*:*"
        );

        // A UDP signature also grows its TCP twin.
        let out =
            Store::canonical_feature("udp:443:www.youtube.com:*:*", &BTreeMap::new(), 1).unwrap();
        assert_eq!(out, "udp:443:youtube.com:*:*,tcp:443:youtube.com:*:*");

        // Non-443 ports keep a single transport.
        let out =
            Store::canonical_feature("tcp:80:www.baidu.com:*:*", &BTreeMap::new(), 1).unwrap();
        assert_eq!(out, "tcp:80:baidu.com:*:*");

        // Port-only signatures are not duplicated across transports.
        let out = Store::canonical_feature("tcp:443:*:*:*", &BTreeMap::new(), 1).unwrap();
        assert_eq!(out, "tcp:443:*:*:*");
    }

    #[test]
    fn merging_lines_reduces_feature_count() {
        let text = "version 9\napp 900001 0 YouTube tcp:443:www.youtube.com:*:*\napp 900001 0 YouTube udp:443:rr1---sn-a.googlevideo.com:*:*\napp 900001 0 YouTube tcp:443:rr2---sn-b.googlevideo.com:*:*\n";
        let (out, before, after, remapped, _conflicts) = Store::merge_feature_lines(text);
        assert_eq!(before, 3);
        // youtube.com (tcp+udp) + googlevideo.com (tcp+udp)
        assert_eq!(after, 4);
        assert!(remapped.is_empty());
        assert!(
            out.contains("app 900001 0 YouTube tcp:443:youtube.com:*:*,udp:443:youtube.com:*:*")
        );
        assert!(out.contains("googlevideo.com"));
        assert!(!out.contains("rr1---sn-a"));
    }

    #[test]
    fn merging_folds_same_name_into_lowest_appid() {
        let text = "version 1\napp 3101 3 YouTube tcp:*:youtube.com:*:*\napp 929087 0 YouTube udp:443:googlevideo.com:*:*\napp 5100 0 Other tcp:80:other.com:*:*\n";
        let (out, _, _, remapped, _conflicts) = Store::merge_feature_lines(text);
        assert_eq!(remapped, vec![(929087, 3101)]);
        assert_eq!(out.lines().filter(|l| l.starts_with("app ")).count(), 2);
        assert!(out.contains("app 3101 3 YouTube"));
        assert!(!out.contains("app 929087 "));
        // The folded feature survived.
        assert!(out.contains("googlevideo.com"));
    }
}
