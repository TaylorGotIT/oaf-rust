// SPDX-License-Identifier: MIT
//! DNS parsing and correlation.
//!
//! Two things live here:
//! * [`parse_dns`] — question name, the CNAME chain and the A/AAAA addresses,
//!   matched by *owner-name chain* (record order is not meaningful).
//! * [`DnsCorrelator`] — per-client `(client IP, resolved IP) -> main domain`,
//!   so host-less flows (QUIC, persistent connections) can be attributed to
//!   the domain the client just resolved.

use std::collections::HashMap;

/// A parsed DNS message: the question name, the CNAME chain and A/AAAA IPs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsMessage {
    pub qname: String,
    /// CNAME targets, in chain order starting from `qname`.
    pub chain: Vec<String>,
    pub ips: Vec<String>,
    pub ttl: u32,
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse a DNS message payload (UDP/TCP port 53).
pub fn parse_dns(payload: &[u8]) -> Option<DnsMessage> {
    if payload.len() < 12 {
        return None;
    }
    let qd = be16(payload, 4)? as usize;
    let an = be16(payload, 6)? as usize;
    if qd == 0 {
        return None;
    }
    let mut p = 12usize;
    let qname = read_name(payload, &mut p)?;
    p = p.checked_add(4)?; // qtype + qclass

    // owner name (lowercased) -> target / address
    let mut cnames: HashMap<String, String> = HashMap::new();
    let mut addrs: Vec<(String, String)> = Vec::new();
    let mut ttl = 0u32;

    for _ in 0..an {
        let owner = read_name(payload, &mut p)?.to_ascii_lowercase();
        let rtype = be16(payload, p)?;
        let rttl = be32(payload, p + 4)?;
        let rdlen = be16(payload, p + 8)? as usize;
        p = p.checked_add(10)?;
        if p + rdlen > payload.len() {
            return None;
        }
        match rtype {
            5 => {
                // CNAME: the rdata is a (possibly compressed) name.
                let mut rp = p;
                if let Some(target) = read_name(payload, &mut rp) {
                    cnames.insert(owner, target);
                }
            }
            1 if rdlen == 4 => {
                addrs.push((
                    owner,
                    format!(
                        "{}.{}.{}.{}",
                        payload[p],
                        payload[p + 1],
                        payload[p + 2],
                        payload[p + 3]
                    ),
                ));
                ttl = rttl;
            }
            28 if rdlen == 16 => {
                addrs.push((owner, ipv6_str(&payload[p..p + 16])));
                ttl = rttl;
            }
            _ => {}
        }
        p += rdlen;
    }

    // Follow the CNAME chain from the question name (order-independent).
    let mut chain = Vec::new();
    let mut cur = qname.to_ascii_lowercase();
    for _ in 0..16 {
        match cnames.get(&cur) {
            Some(t) if !t.is_empty() => {
                chain.push(t.clone());
                cur = t.to_ascii_lowercase();
            }
            _ => break,
        }
    }

    let mut ips: Vec<String> = addrs
        .iter()
        .filter(|(o, _)| *o == cur)
        .map(|(_, ip)| ip.clone())
        .collect();
    if ips.is_empty() {
        // Some resolvers keep the question name as the A/AAAA owner.
        let q = qname.to_ascii_lowercase();
        ips = addrs
            .iter()
            .filter(|(o, _)| *o == q)
            .map(|(_, ip)| ip.clone())
            .collect();
    }
    if ips.is_empty() {
        ips = addrs.iter().map(|(_, ip)| ip.clone()).collect();
    }

    Some(DnsMessage {
        qname,
        chain,
        ips,
        ttl,
    })
}

/// Read a (possibly compressed) DNS name, advancing `*p`.
fn read_name(msg: &[u8], p: &mut usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut pos = *p;
    let mut jumped = false;
    for _ in 0..64 {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            let off = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
            if !jumped {
                *p = pos + 2;
                jumped = true;
            }
            pos = off;
            continue;
        }
        let start = pos + 1;
        let end = start + len;
        if end > msg.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[start..end]).into_owned());
        pos = end;
    }
    if !jumped {
        *p = pos;
    }
    Some(labels.join("."))
}

fn ipv6_str(b: &[u8]) -> String {
    let mut groups = [0u16; 8];
    for (i, g) in groups.iter_mut().enumerate() {
        *g = ((b[i * 2] as u16) << 8) | b[i * 2 + 1] as u16;
    }
    groups
        .iter()
        .map(|g| format!("{g:x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// TTL-bounded global IP → domain cache (used by the offline report).
#[derive(Debug, Clone, Default)]
pub struct DnsCache {
    map: HashMap<String, (String, u64)>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, ip: &str, domain: &str, ttl_secs: u32, now: u64) {
        let expiry = now.saturating_add(ttl_secs.max(1) as u64);
        self.map
            .insert(ip.to_string(), (domain.to_string(), expiry));
    }

    pub fn lookup(&self, ip: &str, now: u64) -> Option<&str> {
        self.map
            .get(ip)
            .and_then(|(d, exp)| if *exp > now { Some(d.as_str()) } else { None })
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

struct Entry {
    domain: String,
    chain: Vec<String>,
    expiry: u64,
    ambiguous: bool,
}

/// Per-client DNS correlation: `(client IP, resolved IP) -> main domain`.
///
/// Per-client + TTL windowed, so CDN IPs shared across domains and clients do
/// not get mis-attributed. If the same client resolves two different names to
/// the same IP inside the window, that entry becomes ambiguous and is unused.
#[derive(Default)]
pub struct DnsCorrelator {
    map: HashMap<String, HashMap<String, Entry>>,
}

impl DnsCorrelator {
    pub fn new() -> Self {
        DnsCorrelator::default()
    }

    /// Learn all resolved IPs of one DNS response. `client_ip` is the client
    /// that asked (the response packet's destination).
    pub fn learn(&mut self, client_ip: &str, msg: &DnsMessage, default_ttl: u32, now: u64) {
        if client_ip.is_empty() || msg.qname.is_empty() || msg.ips.is_empty() {
            return;
        }
        let ttl = msg.ttl.max(default_ttl).max(1) as u64;
        let expiry = now.saturating_add(ttl);
        let domain = msg.qname.to_ascii_lowercase();
        let per_client = self.map.entry(client_ip.to_string()).or_default();
        for ip in &msg.ips {
            match per_client.get_mut(ip) {
                None => {
                    per_client.insert(
                        ip.clone(),
                        Entry {
                            domain: domain.clone(),
                            chain: msg.chain.clone(),
                            expiry,
                            ambiguous: false,
                        },
                    );
                }
                Some(e) => {
                    e.expiry = expiry;
                    if !e.ambiguous && e.domain != domain {
                        e.ambiguous = true;
                    }
                }
            }
        }
    }

    /// Main domain resolved by `client_ip` for `dst_ip` (None if unknown,
    /// ambiguous or expired).
    pub fn lookup(&self, client_ip: &str, dst_ip: &str, now: u64) -> Option<&str> {
        let e = self.map.get(client_ip)?.get(dst_ip)?;
        if e.ambiguous || e.expiry <= now {
            return None;
        }
        Some(&e.domain)
    }

    /// The CNAME chain seen for `(client, dst)`, if still valid.
    pub fn chain(&self, client_ip: &str, dst_ip: &str, now: u64) -> Option<&[String]> {
        let e = self.map.get(client_ip)?.get(dst_ip)?;
        if e.ambiguous || e.expiry <= now {
            return None;
        }
        Some(&e.chain)
    }

    pub fn expire(&mut self, now: u64) {
        self.map.retain(|_, inner| {
            inner.retain(|_, e| e.expiry > now);
            !inner.is_empty()
        });
    }

    pub fn len(&self) -> usize {
        self.map.values().map(|m| m.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(b: &mut Vec<u8>, s: &str) {
        for label in s.split('.') {
            b.push(label.len() as u8);
            b.extend_from_slice(label.as_bytes());
        }
        b.push(0);
    }

    fn sample_response() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]); // id + flags(response)
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // qd=1, an=1
        b.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // ns=0, ar=0
        name(&mut b, "ip111.cn");
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
                                                        // answer: name pointer -> offset 12, A, IN, ttl 300, rdlen 4
        b.extend_from_slice(&[0xc0, 0x0c]);
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c]);
        b.extend_from_slice(&[0x00, 0x04]);
        b.extend_from_slice(&[104, 21, 0, 1]);
        b
    }

    /// qname -> CNAME a.example -> CNAME cdn.example -> A 1.2.3.4 (out of order)
    fn cname_response() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x12, 0x35, 0x81, 0x80]);
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x03]); // qd=1, an=3
        b.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        name(&mut b, "www.site.com");
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // answer 1: A record with owner "cdn.example" (listed FIRST on purpose)
        name(&mut b, "cdn.example");
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        b.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c]);
        b.extend_from_slice(&[0x00, 0x04]);
        b.extend_from_slice(&[1, 2, 3, 4]);
        // answer 2: www.site.com CNAME a.example
        b.extend_from_slice(&[0xc0, 0x0c]);
        b.extend_from_slice(&[0x00, 0x05, 0x00, 0x01]);
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c]);
        let mut rdata = Vec::new();
        name(&mut rdata, "a.example");
        b.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        b.extend_from_slice(&rdata);
        // answer 3: a.example CNAME cdn.example
        name(&mut b, "a.example");
        b.extend_from_slice(&[0x00, 0x05, 0x00, 0x01]);
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c]);
        let mut rdata = Vec::new();
        name(&mut rdata, "cdn.example");
        b.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        b.extend_from_slice(&rdata);
        b
    }

    #[test]
    fn parses_question_and_a_answer() {
        let msg = parse_dns(&sample_response()).expect("parse");
        assert_eq!(msg.qname, "ip111.cn");
        assert_eq!(msg.ips, vec!["104.21.0.1"]);
        assert_eq!(msg.ttl, 300);
        assert!(msg.chain.is_empty());
    }

    #[test]
    fn follows_cname_chain_regardless_of_order() {
        let msg = parse_dns(&cname_response()).expect("parse");
        assert_eq!(msg.qname, "www.site.com");
        assert_eq!(msg.chain, vec!["a.example", "cdn.example"]);
        assert_eq!(msg.ips, vec!["1.2.3.4"]);
    }

    #[test]
    fn correlator_is_per_client_and_ambiguous_safe() {
        let msg = parse_dns(&cname_response()).unwrap();
        let mut c = DnsCorrelator::new();
        c.learn("192.168.1.10", &msg, 60, 100);
        assert_eq!(
            c.lookup("192.168.1.10", "1.2.3.4", 110),
            Some("www.site.com")
        );
        assert_eq!(
            c.chain("192.168.1.10", "1.2.3.4", 110),
            Some(&["a.example".to_string(), "cdn.example".to_string()][..])
        );
        // Another client did not resolve it.
        assert_eq!(c.lookup("192.168.1.11", "1.2.3.4", 110), None);

        // Same client, same IP, different domain -> ambiguous.
        let mut other = msg.clone();
        other.qname = "other.com".into();
        c.learn("192.168.1.10", &other, 60, 120);
        assert_eq!(c.lookup("192.168.1.10", "1.2.3.4", 130), None);

        // Expiry.
        assert_eq!(c.lookup("192.168.1.10", "1.2.3.4", 10_000), None);
    }

    #[test]
    fn cache_respects_ttl() {
        let mut c = DnsCache::new();
        c.insert("104.21.0.1", "ip111.cn", 300, 1000);
        assert_eq!(c.lookup("104.21.0.1", 1100), Some("ip111.cn"));
        assert_eq!(c.lookup("104.21.0.1", 1400), None);
        assert_eq!(c.lookup("1.2.3.4", 1100), None);
    }

    #[test]
    fn rejects_short_input() {
        assert!(parse_dns(&[0u8; 4]).is_none());
    }
}
