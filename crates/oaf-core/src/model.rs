// SPDX-License-Identifier: MIT
//! Core domain types shared across the crate.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::OafError;

/// Transport-layer protocol used by a feature signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Protocol {
    type Err = OafError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Protocol::Tcp),
            "udp" => Ok(Protocol::Udp),
            _ => Err(OafError::Invalid(format!("unknown protocol: {s}"))),
        }
    }
}

/// A destination port or an inclusive port range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, OafError> {
        if start == 0 || end == 0 || start > end {
            return Err(OafError::Invalid(format!(
                "invalid port range {start}-{end}"
            )));
        }
        Ok(PortRange { start, end })
    }

    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl FromStr for PortRange {
    type Err = OafError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(OafError::Invalid("empty port range".into()));
        }
        if let Some((a, b)) = s.split_once('-') {
            if b.contains('-') {
                return Err(OafError::Invalid(format!("invalid port range: {s}")));
            }
            let start = a
                .parse::<u16>()
                .map_err(|_| OafError::Invalid(format!("bad port: {a}")))?;
            let end = b
                .parse::<u16>()
                .map_err(|_| OafError::Invalid(format!("bad port: {b}")))?;
            PortRange::new(start, end)
        } else {
            let port = s
                .parse::<u16>()
                .map_err(|_| OafError::Invalid(format!("bad port: {s}")))?;
            PortRange::new(port, port)
        }
    }
}

/// A single byte-value match at a payload offset. A negative offset addresses
/// from the end of the payload (`len + offset`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadMatch {
    pub offset: i32,
    pub value: u8,
}

/// One application feature signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feature {
    pub protocol: Protocol,
    pub dest_port: Option<PortRange>,
    pub domain: Option<String>,
    pub uri: Option<String>,
    pub payloads: Vec<PayloadMatch>,
}

impl Feature {
    /// True when the feature carries at least one concrete match field.
    pub fn has_any_field(&self) -> bool {
        self.dest_port.is_some()
            || self.domain.is_some()
            || self.uri.is_some()
            || !self.payloads.is_empty()
    }
}

/// An application entry in the feature database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct App {
    pub appid: u32,
    pub name: String,
    pub class_id: u32,
    pub features: Vec<Feature>,
}

/// A user/device record bound to a MAC address, or to an IP when the traffic
/// reaches the sensor through a layer-3 hop (then there is no client MAC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub ip: String,
    pub name: String,
    #[serde(default)]
    pub user_id: String,
}

impl Device {
    pub fn new(mac: String, name: String, user_id: String) -> Self {
        Device {
            mac,
            ip: String::new(),
            name,
            user_id,
        }
    }
}
