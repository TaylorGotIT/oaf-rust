// SPDX-License-Identifier: MIT
//! In-memory feature database: decrypt, parse, and query.

use std::collections::BTreeMap;

use crate::model::App;
use crate::{OafError, Result};

use super::crypto;
use super::format::{feature_to_text, parse_feature_text};

/// A fully loaded application feature database.
#[derive(Debug, Clone, Default)]
pub struct FeatureDb {
    pub version: String,
    /// class_id -> display name, from `class` lines when present.
    pub class_names: BTreeMap<u32, String>,
    pub apps: Vec<App>,
}

impl FeatureDb {
    /// Parse a decrypted plaintext feature database.
    pub fn from_plaintext(data: &[u8]) -> Result<Self> {
        Self::parse(&String::from_utf8_lossy(data))
    }

    /// Parse from plaintext string form.
    pub fn parse(text: &str) -> Result<Self> {
        let mut version = String::new();
        let mut class_names = BTreeMap::new();
        let mut apps = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(v) = line.strip_prefix("version ") {
                version = v.trim().to_string();
            } else if let Some(c) = line.strip_prefix("class ") {
                let mut parts = c.split_whitespace();
                let id = parts.next().and_then(|s| s.parse::<u32>().ok());
                let name = parts.next().map(str::to_string).unwrap_or_default();
                if let (Some(id), Some(name)) = (id, (!name.is_empty()).then_some(name)) {
                    class_names.insert(id, name);
                }
            } else if let Some(a) = line.strip_prefix("app ") {
                apps.push(parse_app_line(a)?);
            } else {
                return Err(OafError::InvalidFeatureDb(format!(
                    "unrecognized line: {line}"
                )));
            }
        }
        if version.is_empty() {
            return Err(OafError::InvalidFeatureDb("missing version".into()));
        }
        Ok(FeatureDb {
            version,
            class_names,
            apps,
        })
    }

    /// Decrypt and parse an encrypted feature database.
    pub fn from_encrypted(bytes: &[u8]) -> Result<Self> {
        let plain = crypto::decrypt_feature_file(bytes)?;
        Self::from_plaintext(&plain)
    }

    /// Serialize the database back to plaintext.
    pub fn to_plaintext(&self) -> Result<String> {
        let mut out = format!("version {}\n", self.version);
        for (id, name) in &self.class_names {
            out.push_str(&format!("class {id} {name}\n"));
        }
        for app in &self.apps {
            out.push_str(&app_to_line(app)?);
            out.push('\n');
        }
        Ok(out)
    }

    pub fn app_count(&self) -> usize {
        self.apps.len()
    }

    pub fn find_by_id(&self, appid: u32) -> Option<&App> {
        self.apps.iter().find(|a| a.appid == appid)
    }

    pub fn find_by_name(&self, name: &str) -> Option<&App> {
        self.apps.iter().find(|a| a.name.eq_ignore_ascii_case(name))
    }

    /// Display name for a class id, when defined.
    pub fn class_name(&self, class_id: u32) -> Option<&str> {
        self.class_names.get(&class_id).map(|s| s.as_str())
    }

    /// List apps filtered by class id and/or case-insensitive name substring.
    pub fn list(&self, class: Option<u32>, search: Option<&str>) -> Vec<&App> {
        self.apps
            .iter()
            .filter(|a| {
                class.map_or(true, |c| a.class_id == c)
                    && search.map_or(true, |s| {
                        a.name
                            .to_ascii_lowercase()
                            .contains(&s.to_ascii_lowercase())
                    })
            })
            .collect()
    }

    /// Unique class ids present in the database, sorted ascending.
    pub fn classes(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self.apps.iter().map(|a| a.class_id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }
}

/// Parse an app line body: `<id> <class_id> <name> <fspec>[,<fspec>...]`.
fn parse_app_line(rest: &str) -> Result<App> {
    let mut parts = rest.split_whitespace();
    let id = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| OafError::InvalidFeature(format!("bad appid in: {rest}")))?;
    let class_id = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| OafError::InvalidFeature(format!("bad class_id in: {rest}")))?;
    let name = parts
        .next()
        .ok_or_else(|| OafError::InvalidFeature(format!("missing name in: {rest}")))?
        .to_string();
    let fspecs = parts
        .next()
        .ok_or_else(|| OafError::InvalidFeature(format!("missing features in: {rest}")))?;
    if parts.next().is_some() {
        return Err(OafError::InvalidFeature(format!(
            "unexpected trailing fields in: {rest}"
        )));
    }
    if id == 0 || name.is_empty() {
        return Err(OafError::InvalidFeature(format!(
            "invalid app entry: {rest}"
        )));
    }
    let mut features = Vec::new();
    for f in fspecs.split(',') {
        features.push(parse_feature_text(f)?);
    }
    Ok(App {
        appid: id,
        name,
        class_id,
        features,
    })
}

/// Serialize an app to a single line.
fn app_to_line(app: &App) -> Result<String> {
    let mut feats = Vec::with_capacity(app.features.len());
    for f in &app.features {
        feats.push(feature_to_text(f)?);
    }
    Ok(format!(
        "app {} {} {} {}",
        app.appid,
        app.class_id,
        app.name,
        feats.join(",")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DB: &str = "version 1.0.0\nclass 1 Chat\nclass 2 Game\napp 1001 1 Chat tcp:443:example.com:*:*\napp 2001 2 Game udp:9999:game.test:*:1=16\n";

    #[test]
    fn parse_and_query() {
        let db = FeatureDb::parse(DB).expect("parse ok");
        assert_eq!(db.version, "1.0.0");
        assert_eq!(db.app_count(), 2);
        assert_eq!(db.find_by_id(2001).map(|a| a.name.as_str()), Some("Game"));
        assert_eq!(db.class_name(1), Some("Chat"));
        assert_eq!(db.list(Some(1), None).len(), 1);
        assert_eq!(db.list(None, Some("game")).len(), 1);
        assert_eq!(db.classes(), vec![1, 2]);
    }

    #[test]
    fn round_trip_plaintext() {
        let db = FeatureDb::parse(DB).expect("parse ok");
        let out = db.to_plaintext().expect("serialize ok");
        let db2 = FeatureDb::parse(&out).expect("reparse ok");
        assert_eq!(db.version, db2.version);
        assert_eq!(db.apps, db2.apps);
    }
}
