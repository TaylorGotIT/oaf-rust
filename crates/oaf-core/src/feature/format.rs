// SPDX-License-Identifier: MIT
//! Parse and serialize feature signatures (this project's own format).
//!
//! A feature spec is a colon-separated string:
//! ```text
//! <proto>:<port>:<host>:<uri>:<payload>
//! ```
//! where `<proto>` is `tcp` or `udp`; `<port>` is `*` (any), a port, or a
//! `start-end` range; `<host>` and `<uri>` are substrings or `*`; and
//! `<payload>` is `*` or a pipe-separated list of `offset=hex` byte matches.

use std::str::FromStr;

use crate::model::{Feature, PayloadMatch, PortRange, Protocol};
use crate::{OafError, Result};

pub const MAX_FEATURES_PER_APP: usize = 64;
pub const MAX_PAYLOADS: usize = 64;

const WILD: &str = "*";

fn forbidden(c: char) -> bool {
    c.is_whitespace() || c == ':' || c == ',' || c == '|'
}

fn validate_host(text: &str) -> Result<String> {
    if text.is_empty() || text.len() > 128 || text.chars().any(forbidden) || text.contains('*') {
        return Err(OafError::InvalidFeature("host is invalid".into()));
    }
    // Require a real domain (a dot plus a >=2-char TLD) instead of a bare
    // keyword like `line`, which matches far too broadly as a substring and
    // causes false positives (e.g. `line` hitting `airline.com`).
    let tld_ok = text
        .rsplit_once('.')
        .map(|(_, tld)| tld.len() >= 2)
        .unwrap_or(false);
    if !tld_ok || text.starts_with('.') || text.ends_with('.') {
        return Err(OafError::InvalidFeature(
            "host must be a domain (e.g. example.com), not a bare keyword".into(),
        ));
    }
    Ok(text.to_string())
}

fn validate_uri(text: &str) -> Result<String> {
    if text.is_empty() || text.len() > 256 || text.chars().any(forbidden) {
        return Err(OafError::InvalidFeature("uri is invalid".into()));
    }
    Ok(text.to_string())
}

fn parse_port(text: &str) -> Result<Option<PortRange>> {
    if text == WILD || text.is_empty() {
        return Ok(None);
    }
    Ok(Some(PortRange::from_str(text)?))
}

/// Parse a comma-separated payload string of `offset=hex` items.
pub fn parse_payload_text(text: &str) -> Result<Vec<PayloadMatch>> {
    if text == WILD || text.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in text.split('|') {
        if out.len() >= MAX_PAYLOADS {
            return Err(OafError::InvalidFeature("too many payload items".into()));
        }
        let (off, val) = item
            .split_once('=')
            .ok_or_else(|| OafError::InvalidFeature(format!("bad payload item: {item}")))?;
        if val.contains('=') {
            return Err(OafError::InvalidFeature(format!(
                "bad payload item: {item}"
            )));
        }
        let offset: i32 = off
            .parse()
            .map_err(|_| OafError::InvalidFeature(format!("bad payload offset: {off}")))?;
        if val.len() != 2 || !val.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(OafError::InvalidFeature(format!(
                "bad payload value: {val}"
            )));
        }
        let value = u8::from_str_radix(val, 16)
            .map_err(|_| OafError::InvalidFeature(format!("bad payload value: {val}")))?;
        out.push(PayloadMatch { offset, value });
    }
    Ok(out)
}

/// Serialize payload matches to `offset=hex,...`, or `*` when empty.
pub fn payload_to_text(payloads: &[PayloadMatch]) -> String {
    if payloads.is_empty() {
        return WILD.to_string();
    }
    payloads
        .iter()
        .map(|p| format!("{}={:02x}", p.offset, p.value))
        .collect::<Vec<_>>()
        .join("|")
}

/// Parse a feature spec `<proto>:<port>:<host>:<uri>:<payload>`.
pub fn parse_feature_text(text: &str) -> Result<Feature> {
    let fields: Vec<&str> = text.split(':').collect();
    if fields.len() != 5 {
        return Err(OafError::InvalidFeature(
            "feature must be proto:port:host:uri:payload (5 fields)".into(),
        ));
    }
    let protocol = Protocol::from_str(fields[0])?;
    let dest_port = parse_port(fields[1])?;
    let domain = if fields[2] == WILD {
        None
    } else {
        Some(validate_host(fields[2])?)
    };
    let uri = if fields[3] == WILD {
        None
    } else {
        Some(validate_uri(fields[3])?)
    };
    let payloads = parse_payload_text(fields[4])?;

    let feature = Feature {
        protocol,
        dest_port,
        domain,
        uri,
        payloads,
    };
    if !feature.has_any_field() {
        return Err(OafError::InvalidFeature(
            "feature has no concrete match fields".into(),
        ));
    }
    Ok(feature)
}

/// Serialize a feature back to spec form.
pub fn feature_to_text(feature: &Feature) -> Result<String> {
    let port = feature
        .dest_port
        .map(|p| p.to_string())
        .unwrap_or_else(|| WILD.to_string());
    let domain = feature.domain.as_deref().unwrap_or(WILD);
    let uri = feature.uri.as_deref().unwrap_or(WILD);
    let payload = payload_to_text(&feature.payloads);
    Ok(format!(
        "{}:{}:{}:{}:{}",
        feature.protocol, port, domain, uri, payload
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Protocol;

    #[test]
    fn parse_feature_full() {
        let f = parse_feature_text("tcp:443:facebook.com:/api/login:1=16|3=03").expect("parse");
        assert_eq!(f.protocol, Protocol::Tcp);
        assert_eq!(
            f.dest_port,
            Some(PortRange {
                start: 443,
                end: 443
            })
        );
        assert_eq!(f.domain.as_deref(), Some("facebook.com"));
        assert_eq!(f.uri.as_deref(), Some("/api/login"));
        assert_eq!(
            f.payloads,
            vec![
                PayloadMatch {
                    offset: 1,
                    value: 0x16
                },
                PayloadMatch {
                    offset: 3,
                    value: 0x03
                }
            ]
        );
    }

    #[test]
    fn wildcard_fields() {
        let f = parse_feature_text("tcp:*:facebook.com:*:*").expect("parse");
        assert_eq!(f.dest_port, None);
        assert_eq!(f.uri, None);
        assert!(f.payloads.is_empty());
        assert_eq!(feature_to_text(&f).unwrap(), "tcp:*:facebook.com:*:*");
    }

    #[test]
    fn round_trip_serialize() {
        let s = "udp:8000-9000:game.example.com:*:1=16";
        let f = parse_feature_text(s).expect("parse");
        assert_eq!(feature_to_text(&f).unwrap(), s);
    }

    #[test]
    fn negative_offset_allowed() {
        let payloads = parse_payload_text("-1=16").expect("parse");
        assert_eq!(payloads[0].offset, -1);
    }

    #[test]
    fn rejects_invalid() {
        assert!(parse_feature_text("tcp:443:facebook.com:*").is_err()); // 4 fields
        assert!(parse_feature_text("tcp:*:*:*:*").is_err()); // no concrete fields
        assert!(parse_payload_text("1=1").is_err()); // value must be 2 hex digits
        assert!(parse_payload_text("x=16").is_err()); // bad offset
    }

    #[test]
    fn host_requires_a_real_domain() {
        // Bare keywords (no dot) would match far too broadly as substrings.
        assert!(parse_feature_text("tcp:443:line:*:*").is_err());
        assert!(parse_feature_text("tcp:443:youtube:*:*").is_err());
        // Wildcards / leading dots are not supported by substring matching.
        assert!(parse_feature_text("tcp:443:*.example.com:*:*").is_err());
        assert!(parse_feature_text("tcp:443:.example.com:*:*").is_err());
        // A 1-char TLD is not a real domain.
        assert!(parse_feature_text("tcp:443:a.b:*:*").is_err());
        // Real domains are accepted.
        assert!(parse_feature_text("tcp:443:example.com:*:*").is_ok());
        assert!(parse_feature_text("tcp:443:www.example.co:*:*").is_ok());
    }

    #[test]
    fn port_range_parsing() {
        assert_eq!(
            PortRange::from_str("443").unwrap(),
            PortRange {
                start: 443,
                end: 443
            }
        );
        assert_eq!(
            PortRange::from_str("8000-9000").unwrap(),
            PortRange {
                start: 8000,
                end: 9000
            }
        );
        assert!(PortRange::from_str("9000-8000").is_err());
        assert!(PortRange::from_str("0").is_err());
    }
}
