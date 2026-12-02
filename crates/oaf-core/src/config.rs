// SPDX-License-Identifier: MIT
//! Versioned single-file configuration (TOML). Replaces OpenWrt UCI files.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::model::Device;
use crate::{OafError, Result};

/// Bump when the configuration shape changes incompatibly.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GlobalConfig {
    /// Network interfaces the engine should attach to (empty = all).
    pub interfaces: Vec<String>,
    /// Send TCP RST when dropping an established flow.
    pub tcp_rst: bool,
    /// Shared HMAC key (64 hex chars) for verifying signed feature bundles.
    pub sign_key: String,
    /// NFQUEUE number for enforcement (0 = observe-only AF_PACKET capture).
    pub nfqueue: u16,
    /// Auto-install/remove the iptables rule that feeds `nfqueue`.
    pub auto_rule: bool,
    /// iptables chain used by the auto-installed rule (e.g. "FORWARD").
    pub nfqueue_chain: String,
    /// How often unidentified flows are reported to the server, in seconds.
    pub report_interval_secs: u64,
    /// The device's own addresses. Traffic to/from these is the router itself
    /// (DNS, updates, sync) and is skipped: no matching, records or uploads.
    pub local_ips: Vec<String>,
    /// Minimum lifetime of a DNS `(client, resolved IP) -> domain` binding, in
    /// seconds. CDN addresses rarely change, so this may safely exceed the
    /// record's own TTL. Default 3600 (1 hour).
    pub dns_ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppFilterConfig {
    pub enable: bool,
    /// Blocked application ids.
    pub blocked_apps: Vec<u32>,
    /// Blocked class ids (blocks every app in the class).
    pub blocked_classes: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MacFilterConfig {
    pub enable: bool,
    /// Blocked MAC addresses (uppercase, colon-separated).
    pub blocked_macs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RecordConfig {
    pub enable: bool,
    pub record_time: u32,
    pub app_valid_time: u32,
    pub history_data_size: u32,
    /// Directory for flow records and derived stats.
    pub data_path: String,
    /// Rotate `records.jsonl` once it grows past this many bytes
    /// (0 disables rotation). Default 10 MiB.
    pub max_file_bytes: u64,
    /// Bucket width of the traffic index in seconds (default 600 = 10 min;
    /// 0 disables the index).
    pub index_interval_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServerConfig {
    /// Signature server base URL, e.g. `http://192.168.75.14:8700`.
    pub url: String,
    /// Auto-sync from the daemon (`oafctl run`).
    pub auto_sync: bool,
    /// Daily sync time in local time, "HH:MM" (e.g. "02:00").
    pub sync_at: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            url: String::new(),
            auto_sync: true,
            sync_at: "02:00".into(),
        }
    }
}

impl Default for GlobalConfig {
    fn default() -> Self {
        GlobalConfig {
            interfaces: Vec::new(),
            tcp_rst: true,
            sign_key: String::new(),
            nfqueue: 0,
            auto_rule: true,
            nfqueue_chain: "FORWARD".into(),
            report_interval_secs: 300,
            local_ips: Vec::new(),
            dns_ttl_secs: 3600,
        }
    }
}

impl Default for AppFilterConfig {
    fn default() -> Self {
        AppFilterConfig {
            enable: true,
            blocked_apps: Vec::new(),
            blocked_classes: Vec::new(),
        }
    }
}

impl Default for MacFilterConfig {
    fn default() -> Self {
        MacFilterConfig {
            enable: true,
            blocked_macs: Vec::new(),
        }
    }
}

impl Default for RecordConfig {
    fn default() -> Self {
        RecordConfig {
            enable: true,
            record_time: 3,
            app_valid_time: 3,
            history_data_size: 10,
            data_path: default_data_dir().to_string_lossy().into_owned(),
            max_file_bytes: 10 * 1024 * 1024,
            index_interval_secs: 600,
        }
    }
}

/// Top-level configuration, stored as a single TOML file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub schema_version: u32,
    pub global: GlobalConfig,
    pub appfilter: AppFilterConfig,
    pub macfilter: MacFilterConfig,
    pub record: RecordConfig,
    pub server: ServerConfig,
    /// Domains exempt from application filtering.
    pub whitelist_domains: Vec<String>,
    /// Known devices (MAC -> name/user).
    pub devices: Vec<Device>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            schema_version: SCHEMA_VERSION,
            global: GlobalConfig::default(),
            appfilter: AppFilterConfig::default(),
            macfilter: MacFilterConfig::default(),
            record: RecordConfig::default(),
            server: ServerConfig::default(),
            whitelist_domains: Vec::new(),
            devices: Vec::new(),
        }
    }
}

/// Default data directory for records.
pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(d) = std::env::var("PROGRAMDATA") {
            return PathBuf::from(d).join("oaf");
        }
        PathBuf::from(".").join("oaf-data")
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(d) = std::env::var("OAF_DATA_DIR") {
            return PathBuf::from(d);
        }
        PathBuf::from("/var/lib/oaf")
    }
}

/// Default configuration file path (overridable via `OAF_CONFIG`).
pub fn default_config_path() -> PathBuf {
    if let Ok(p) = std::env::var("OAF_CONFIG") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(d) = std::env::var("PROGRAMDATA") {
            return PathBuf::from(d).join("oaf").join("config.toml");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(d) = std::env::var("XDG_CONFIG_HOME") {
            if !d.is_empty() {
                return PathBuf::from(d).join("oaf").join("config.toml");
            }
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".config")
        .join("oaf")
        .join("config.toml")
}

impl Config {
    /// Load configuration from `path`; if missing, return a default config.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Config::default());
        }
        let text = fs::read_to_string(path)?;
        Self::parse(&text)
    }

    /// Atomically write configuration to `path`.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let text = self.to_string()?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text).map_err(|e| OafError::Config(e.to_string()))?;
        if cfg.schema_version != 0 && cfg.schema_version != SCHEMA_VERSION {
            return Err(OafError::Config(format!(
                "unsupported schema_version {} (expected {})",
                cfg.schema_version, SCHEMA_VERSION
            )));
        }
        Ok(cfg)
    }

    pub fn to_string(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| OafError::Config(e.to_string()))
    }

    /// Read a field as JSON using a dot path (e.g. `appfilter.enable`,
    /// `devices.0.name`).
    pub fn get(&self, key: &str) -> Result<Json> {
        let root = serde_json::to_value(self).map_err(|e| OafError::Config(e.to_string()))?;
        get_path(&root, key)
            .cloned()
            .ok_or_else(|| OafError::NotFound(format!("config key not found: {key}")))
    }

    /// Set a field from a JSON literal (or a bare string when unparsable).
    pub fn set(&mut self, key: &str, value: &str) -> Result<()> {
        let parsed: Json =
            serde_json::from_str(value).unwrap_or_else(|_| Json::String(value.to_string()));
        let mut root = serde_json::to_value(&*self).map_err(|e| OafError::Config(e.to_string()))?;
        set_path(&mut root, key, parsed)?;
        *self = serde_json::from_value(root).map_err(|e| OafError::Config(e.to_string()))?;
        Ok(())
    }

    // -- mutation helpers used by the CLI (keeps the CLI thin) --

    pub fn block_app(&mut self, appid: u32) {
        if !self.appfilter.blocked_apps.contains(&appid) {
            self.appfilter.blocked_apps.push(appid);
            self.appfilter.blocked_apps.sort_unstable();
        }
    }

    pub fn unblock_app(&mut self, appid: u32) {
        self.appfilter.blocked_apps.retain(|x| *x != appid);
    }

    pub fn block_class(&mut self, class_id: u32) {
        if !self.appfilter.blocked_classes.contains(&class_id) {
            self.appfilter.blocked_classes.push(class_id);
            self.appfilter.blocked_classes.sort_unstable();
        }
    }

    pub fn unblock_class(&mut self, class_id: u32) {
        self.appfilter.blocked_classes.retain(|x| *x != class_id);
    }

    pub fn block_mac(&mut self, mac: &str) {
        let mac = normalize_mac(mac);
        if !self.macfilter.blocked_macs.contains(&mac) {
            self.macfilter.blocked_macs.push(mac);
        }
    }

    pub fn unblock_mac(&mut self, mac: &str) {
        let mac = normalize_mac(mac);
        self.macfilter.blocked_macs.retain(|x| *x != mac);
    }

    pub fn add_whitelist_domain(&mut self, domain: &str) {
        if !self.whitelist_domains.iter().any(|d| d == domain) {
            self.whitelist_domains.push(domain.to_string());
        }
    }

    pub fn remove_whitelist_domain(&mut self, domain: &str) {
        self.whitelist_domains.retain(|d| d != domain);
    }

    /// Add or update a device. The identifier may be a MAC **or** an IP
    /// address: behind a layer-3 hop the frame's MAC belongs to the router, so
    /// users have to be bound by IP there.
    pub fn upsert_device(&mut self, ident: &str, name: &str, user_id: &str) {
        let ip = ident.trim();
        if ip.parse::<std::net::IpAddr>().is_ok() {
            if let Some(d) = self.devices.iter_mut().find(|d| d.ip == ip) {
                d.name = name.to_string();
                d.user_id = user_id.to_string();
                return;
            }
            self.devices.push(Device {
                mac: String::new(),
                ip: ip.to_string(),
                name: name.to_string(),
                user_id: user_id.to_string(),
            });
            return;
        }
        let mac = normalize_mac(ident);
        if let Some(d) = self.devices.iter_mut().find(|d| d.mac == mac) {
            d.name = name.to_string();
            d.user_id = user_id.to_string();
        } else {
            self.devices
                .push(Device::new(mac, name.to_string(), user_id.to_string()));
        }
    }

    pub fn remove_device(&mut self, ident: &str) -> bool {
        let ip = ident.trim();
        let is_ip = ip.parse::<std::net::IpAddr>().is_ok();
        let mac = normalize_mac(ident);
        let before = self.devices.len();
        self.devices
            .retain(|d| if is_ip { d.ip != ip } else { d.mac != mac });
        self.devices.len() != before
    }
}

/// Normalize a MAC address to uppercase colon-separated form.
pub fn normalize_mac(mac: &str) -> String {
    let compact: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let mut out = String::new();
    for (i, c) in compact.chars().enumerate() {
        if i > 0 && i % 2 == 0 {
            out.push(':');
        }
        out.push(c);
    }
    out
}

fn get_path<'a>(root: &'a Json, key: &str) -> Option<&'a Json> {
    let mut cur = root;
    for seg in key.split('.') {
        cur = match cur {
            Json::Object(map) => map.get(seg)?,
            Json::Array(arr) => {
                let idx: usize = seg.parse().ok()?;
                arr.get(idx)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

fn set_path(root: &mut Json, key: &str, value: Json) -> Result<()> {
    let segs: Vec<&str> = key.split('.').collect();
    let mut cur = root;
    for (i, seg) in segs.iter().enumerate() {
        let last = i + 1 == segs.len();
        if last {
            match cur {
                Json::Object(map) => {
                    map.insert(seg.to_string(), value);
                    return Ok(());
                }
                Json::Array(arr) => {
                    let idx: usize = seg
                        .parse()
                        .map_err(|_| OafError::Config(format!("bad array index: {seg}")))?;
                    if idx >= arr.len() {
                        return Err(OafError::Config(format!("array index out of range: {seg}")));
                    }
                    arr[idx] = value;
                    return Ok(());
                }
                _ => {
                    return Err(OafError::Config(format!(
                        "cannot index into scalar at {seg}"
                    )));
                }
            }
        }
        cur = match cur {
            Json::Object(map) => map
                .get_mut(*seg)
                .ok_or_else(|| OafError::NotFound(format!("config key not found: {seg}")))?,
            Json::Array(arr) => {
                let idx: usize = seg
                    .parse()
                    .map_err(|_| OafError::Config(format!("bad array index: {seg}")))?;
                arr.get_mut(idx)
                    .ok_or_else(|| OafError::NotFound(format!("index out of range: {seg}")))?
            }
            _ => {
                return Err(OafError::Config(format!(
                    "cannot descend into scalar at {seg}"
                )))
            }
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_round_trip() {
        let cfg = Config::default();
        let text = cfg.to_string().expect("serialize");
        let parsed = Config::parse(&text).expect("deserialize");
        assert_eq!(cfg, parsed);
    }

    #[test]
    fn get_and_set_dot_path() {
        let mut cfg = Config::default();
        assert_eq!(cfg.get("appfilter.enable").unwrap(), Json::Bool(true));

        cfg.set("appfilter.enable", "false").unwrap();
        assert!(!cfg.appfilter.enable);

        cfg.set("global.interfaces", r#"["eth0","wlan0"]"#).unwrap();
        assert_eq!(cfg.global.interfaces, vec!["eth0", "wlan0"]);

        cfg.set("record.data_path", "/tmp/oaf").unwrap();
        assert_eq!(cfg.record.data_path, "/tmp/oaf");
    }

    #[test]
    fn normalize_mac_forms() {
        assert_eq!(normalize_mac("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac("aabbccddeeff"), "AA:BB:CC:DD:EE:FF");
        assert_eq!(normalize_mac("AA-BB-CC-DD-EE-FF"), "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn mutation_helpers() {
        let mut cfg = Config::default();
        cfg.block_app(1001);
        cfg.block_app(1001); // idempotent
        assert_eq!(cfg.appfilter.blocked_apps, vec![1001]);
        cfg.unblock_app(1001);
        assert!(cfg.appfilter.blocked_apps.is_empty());

        cfg.upsert_device("aabbccddeeff", "laptop", "u1");
        assert_eq!(cfg.devices.len(), 1);
        assert_eq!(cfg.devices[0].mac, "AA:BB:CC:DD:EE:FF");
        assert!(cfg.remove_device("AA:BB:CC:DD:EE:FF"));
        assert!(!cfg.remove_device("AA:BB:CC:DD:EE:FF"));
    }
}
