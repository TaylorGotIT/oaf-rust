// SPDX-License-Identifier: MIT
//! IP → domain cache learnt from observed TLS SNI values.
//!
//! Used to attribute host-less flows (persistent connections, resumed
//! sessions, QUIC) to the domain that was seen earlier for the same
//! destination IP. IPs that host more than one domain (CDN / shared hosting)
//! are marked ambiguous and never used, to avoid mis-attribution.

use std::collections::BTreeMap;

/// How long an observation stays valid by default.
const TTL_SECS: u64 = 600;

struct Entry {
    domain: String,
    ambiguous: bool,
    ts: u64,
}

/// Cache of `destination IP -> domain`, learnt from ClientHello SNI values.
#[derive(Default)]
pub struct IpDomainCache {
    map: BTreeMap<String, Entry>,
    ttl: u64,
}

impl IpDomainCache {
    pub fn new() -> Self {
        IpDomainCache {
            map: BTreeMap::new(),
            ttl: TTL_SECS,
        }
    }

    /// Override how long an observation stays valid.
    ///
    /// CDN addresses rarely change owner, so a long TTL is safe and greatly
    /// improves attribution of later connections to already-resolved IPs.
    pub fn with_ttl(mut self, secs: u64) -> Self {
        self.ttl = secs.max(1);
        self
    }

    /// Record `domain` observed for `ip`. A second, different domain for the
    /// same IP marks it ambiguous (typical for CDN / shared hosting).
    pub fn observe(&mut self, ip: &str, domain: &str, now: u64) {
        let domain = domain.trim();
        if ip.is_empty() || domain.is_empty() {
            return;
        }
        match self.map.get_mut(ip) {
            None => {
                self.map.insert(
                    ip.to_string(),
                    Entry {
                        domain: domain.to_ascii_lowercase(),
                        ambiguous: false,
                        ts: now,
                    },
                );
            }
            Some(e) => {
                e.ts = now;
                if !e.ambiguous && !e.domain.eq_ignore_ascii_case(domain) {
                    e.ambiguous = true;
                }
            }
        }
    }

    /// Look up the domain for `ip` (None when unknown, ambiguous or expired).
    pub fn lookup(&self, ip: &str, now: u64) -> Option<&str> {
        let e = self.map.get(ip)?;
        if e.ambiguous || now.saturating_sub(e.ts) >= self.ttl {
            return None;
        }
        Some(&e.domain)
    }

    /// Number of ambiguous (shared/CDN) IPs seen so far.
    pub fn ambiguous_count(&self) -> usize {
        self.map.values().filter(|e| e.ambiguous).count()
    }

    /// Forget observations older than the TTL.
    pub fn expire(&mut self, now: u64) {
        let ttl = self.ttl;
        self.map.retain(|_, e| now.saturating_sub(e.ts) < ttl);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learns_and_attributes() {
        let mut c = IpDomainCache::new();
        c.observe("1.2.3.4", "www.a.com", 100);
        assert_eq!(c.lookup("1.2.3.4", 110), Some("www.a.com"));
        // Same domain again (different case) stays usable.
        c.observe("1.2.3.4", "WWW.A.COM", 120);
        assert_eq!(c.lookup("1.2.3.4", 130), Some("www.a.com"));
        // Unknown IP is never guessed.
        assert_eq!(c.lookup("5.6.7.8", 110), None);
    }

    #[test]
    fn shared_ip_becomes_ambiguous() {
        let mut c = IpDomainCache::new();
        c.observe("1.2.3.4", "a.com", 100);
        c.observe("1.2.3.4", "b.com", 101);
        assert_eq!(c.lookup("1.2.3.4", 102), None);
        assert_eq!(c.ambiguous_count(), 1);
    }

    #[test]
    fn expires() {
        let mut c = IpDomainCache::new();
        c.observe("1.2.3.4", "a.com", 100);
        assert_eq!(c.lookup("1.2.3.4", 100 + TTL_SECS - 1), Some("a.com"));
        assert_eq!(c.lookup("1.2.3.4", 100 + TTL_SECS), None);
        c.expire(100 + TTL_SECS + 1);
        assert!(c.is_empty());
    }
}
