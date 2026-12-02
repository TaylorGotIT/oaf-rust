// SPDX-License-Identifier: MIT
//! DPI matcher: decides whether a flow matches an application signature.

use crate::model::{App, Feature, PayloadMatch, Protocol};

use crate::feature::db::FeatureDb;

/// Everything the matcher needs to classify one direction of a flow.
#[derive(Debug, Clone)]
pub struct MatchContext<'a> {
    pub protocol: Protocol,
    pub dest_port: Option<u16>,
    /// Transport-layer payload (after IP + TCP/UDP headers).
    pub payload: &'a [u8],
    /// TLS SNI server name or HTTP `Host` header value.
    pub host: Option<&'a str>,
    /// HTTP request path (e.g. `/api/v1/login`).
    pub uri: Option<&'a str>,
}

impl<'a> MatchContext<'a> {
    pub fn new(protocol: Protocol, payload: &'a [u8]) -> Self {
        MatchContext {
            protocol,
            dest_port: None,
            payload,
            host: None,
            uri: None,
        }
    }

    pub fn host(&self) -> &str {
        self.host.unwrap_or("")
    }

    pub fn uri(&self) -> &str {
        self.uri.unwrap_or("")
    }
}

fn payload_byte_matches(payload: &[u8], pm: PayloadMatch) -> bool {
    let len = payload.len() as i64;
    let idx = if pm.offset >= 0 {
        i64::from(pm.offset)
    } else {
        len + i64::from(pm.offset)
    };
    if idx < 0 || idx >= len {
        return false;
    }
    payload[idx as usize] == pm.value
}

/// Does `host` belong to `domain`?
///
/// A signature stores a domain (usually the registrable one, e.g. `googlevideo.com`)
/// and must match that domain and all of its subdomains — but not a longer name
/// that merely *ends* with the same characters (`notgooglevideo.com`). Comparing
/// on label boundaries keeps one CDN entry usable for every edge hostname
/// (`rr3---sn-x.googlevideo.com`) without over-matching.
pub fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    host.len() > domain.len()
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// A feature matches when every populated constraint matches (AND semantics).
pub fn feature_matches(feature: &Feature, ctx: &MatchContext<'_>) -> bool {
    if feature.protocol != ctx.protocol {
        return false;
    }
    if let Some(port) = feature.dest_port {
        match ctx.dest_port {
            Some(p) if port.contains(p) => {}
            _ => return false,
        }
    }
    if let Some(domain) = &feature.domain {
        if !domain.is_empty() {
            let host = ctx.host().to_ascii_lowercase();
            if host.is_empty() || !domain_matches(&host, &domain.to_ascii_lowercase()) {
                return false;
            }
        }
    }
    if let Some(uri) = &feature.uri {
        if !uri.is_empty() {
            let u = ctx.uri();
            if u.is_empty() || !u.contains(uri) {
                return false;
            }
        }
    }
    feature
        .payloads
        .iter()
        .all(|pm| payload_byte_matches(ctx.payload, *pm))
}

/// An app matches when any of its features matches.
pub fn app_matches(app: &App, ctx: &MatchContext<'_>) -> bool {
    app.features.iter().any(|f| feature_matches(f, ctx))
}

impl FeatureDb {
    /// Return the first app whose signature matches the flow, if any.
    pub fn match_app(&self, ctx: &MatchContext<'_>) -> Option<&App> {
        if let Some(a) = self.match_with(ctx, ctx.protocol) {
            return Some(a);
        }
        // QUIC carries the very same applications as TCP/443, but signatures are
        // usually written for TCP. Retry them when a UDP/443 flow matched nothing
        // of its own, so HTTP/3 traffic is not stuck as "QUIC".
        if ctx.protocol == Protocol::Udp && ctx.dest_port == Some(443) {
            return self.match_with(ctx, Protocol::Tcp);
        }
        None
    }

    /// Match against the signatures of one transport, testing only the apps the
    /// index says can possibly match.
    fn match_with(&self, ctx: &MatchContext<'_>, proto: Protocol) -> Option<&App> {
        let candidates = self
            .match_index()
            .candidate_apps(proto, ctx.dest_port, ctx.host());
        if candidates.is_empty() {
            return None;
        }
        if proto == ctx.protocol {
            for ai in candidates {
                let app = &self.apps[ai];
                if app_matches(app, ctx) {
                    return Some(app);
                }
            }
            return None;
        }
        // Transport retry: the signatures say TCP while the packet is UDP.
        let retry = MatchContext {
            protocol: proto,
            ..ctx.clone()
        };
        for ai in candidates {
            let app = &self.apps[ai];
            if app_matches(app, &retry) {
                return Some(app);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::format::parse_feature_text;

    fn feature(s: &str) -> crate::Result<Feature> {
        parse_feature_text(s)
    }

    #[test]
    fn matches_port_and_domain() {
        let f = feature("tcp:443:example.com:*:*").unwrap();
        let ctx = MatchContext {
            protocol: Protocol::Tcp,
            dest_port: Some(443),
            payload: b"",
            host: Some("www.example.com"),
            uri: None,
        };
        assert!(feature_matches(&f, &ctx));

        let wrong_port = MatchContext {
            dest_port: Some(80),
            ..ctx.clone()
        };
        assert!(!feature_matches(&f, &wrong_port));

        let wrong_host = MatchContext {
            host: Some("other.com"),
            ..ctx.clone()
        };
        assert!(!feature_matches(&f, &wrong_host));
    }

    #[test]
    fn domain_matches_subdomains_only() {
        assert!(domain_matches("www.youtube.com", "youtube.com"));
        assert!(domain_matches("youtube.com", "youtube.com"));
        assert!(domain_matches(
            "rr4---sn-i3b7knsd.googlevideo.com",
            "googlevideo.com"
        ));
        // Must not match a longer name that merely shares the suffix.
        assert!(!domain_matches("notyoutube.com", "youtube.com"));
        assert!(!domain_matches("example.com.evil.org", "example.com"));
    }

    #[test]
    fn quic_falls_back_to_tcp_signatures() {
        let db = FeatureDb::parse("version 1\napp 1001 1 Chat tcp:443:x.com:*:*\n").unwrap();

        // HTTP/3 to the same domain must still resolve to the TCP signature.
        let quic = MatchContext {
            protocol: Protocol::Udp,
            dest_port: Some(443),
            payload: b"",
            host: Some("www.x.com"),
            uri: None,
        };
        assert_eq!(db.match_app(&quic).map(|a| a.name.as_str()), Some("Chat"));

        // Any other UDP port must not borrow the TCP signature.
        let other = MatchContext {
            dest_port: Some(444),
            ..quic.clone()
        };
        assert!(db.match_app(&other).is_none());
    }

    #[test]
    fn matches_payload_offsets() {
        let f = feature("tcp:*:*:*:1=16|3=03").unwrap();
        let ctx = MatchContext::new(Protocol::Tcp, b"\x00\x16\x00\x03");
        assert!(feature_matches(&f, &ctx));

        let bad = MatchContext::new(Protocol::Tcp, b"\x00\x16\x00\x04");
        assert!(!feature_matches(&f, &bad));
    }

    #[test]
    fn negative_offset_from_end() {
        let f = feature("tcp:*:*:*:-1=16").unwrap();
        // Last byte == 0x16
        let ctx = MatchContext::new(Protocol::Tcp, b"\xaa\xbb\x16");
        assert!(feature_matches(&f, &ctx));

        let ctx2 = MatchContext::new(Protocol::Tcp, b"\xaa\xbb\x17");
        assert!(!feature_matches(&f, &ctx2));
    }

    #[test]
    fn protocol_must_match() {
        let f = feature("tcp:443:*:*:*").unwrap();
        let ctx = MatchContext {
            protocol: Protocol::Udp,
            dest_port: Some(443),
            payload: b"",
            host: None,
            uri: None,
        };
        assert!(!feature_matches(&f, &ctx));
    }

    #[test]
    fn db_match_app() {
        let db = FeatureDb::parse("version 1\napp 1001 1 Chat tcp:443:example.com:*:*\n").unwrap();
        let ctx = MatchContext {
            protocol: Protocol::Tcp,
            dest_port: Some(443),
            payload: b"",
            host: Some("example.com"),
            uri: None,
        };
        let app = db.match_app(&ctx).expect("matched");
        assert_eq!(app.appid, 1001);
    }
}

#[cfg(test)]
mod index_tests {
    use super::*;
    use crate::feature::db::FeatureDb;

    #[test]
    fn index_finds_domain_signature() {
        let db =
            FeatureDb::parse("version 1\napp 1001 1 Facebook tcp:443:example.com:*:*\n").unwrap();
        let ctx = MatchContext {
            protocol: Protocol::Tcp,
            dest_port: Some(443),
            payload: b"",
            host: Some("example.com"),
            uri: None,
        };
        let cands = db
            .match_index()
            .candidate_apps(Protocol::Tcp, Some(443), "example.com");
        eprintln!("candidates = {cands:?}");
        assert_eq!(
            db.match_app(&ctx).map(|a| a.name.as_str()),
            Some("Facebook")
        );
    }
}
