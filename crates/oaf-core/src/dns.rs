// SPDX-License-Identifier: MIT
//! Minimal DNS message parsing and a TTL-bounded IP→domain cache.
//!
//! Used to label flows whose host is not visible in cleartext (QUIC/HTTP3,
//! ECH, bare-IP connections) with the domain that was just resolved.

use std::collections::HashMap;

/// A parsed DNS message: the question name plus any A/AAAA answers.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DnsMessage {
    pub qname: String,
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

/// Parse a DNS message payload (UDP/TCP port 53). Returns the question name
/// and any A/AAAA answer IPs.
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

    let mut ips = Vec::new();
    let mut ttl = 0u32;
    for _ in 0..an {
        let _name = read_name(payload, &mut p)?;
        let rtype = be16(payload, p)?;
        let _class = be16(payload, p + 2)?;
        let rttl = be32(payload, p + 4)?;
        let rdlen = be16(payload, p + 8)? as usize;
        p = p.checked_add(10)?;
        if p + rdlen > payload.len() {
            return None;
        }
        match (rtype, rdlen) {
            (1, 4) => {
                ips.push(format!(
                    "{}.{}.{}.{}",
                    payload[p],
                    payload[p + 1],
                    payload[p + 2],
                    payload[p + 3]
                ));
                ttl = rttl;
            }
            (28, 16) => {
                ips.push(ipv6_str(&payload[p..p + 16]));
                ttl = rttl;
            }
            _ => {}
        }
        p += rdlen;
    }
    Some(DnsMessage { qname, ips, ttl })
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

/// TTL-bounded IP → domain cache.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_response() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]); // id + flags(response)
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // qd=1, an=1
        b.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // ns=0, ar=0
                                                        // question: 5 ip111 2 cn 0, type A, class IN
        b.extend_from_slice(&[0x05]);
        b.extend_from_slice(b"ip111");
        b.extend_from_slice(&[0x02]);
        b.extend_from_slice(b"cn");
        b.extend_from_slice(&[0x00]);
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // answer: name pointer -> offset 12, A, IN, ttl 300, rdlen 4
        b.extend_from_slice(&[0xc0, 0x0c]);
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c]);
        b.extend_from_slice(&[0x00, 0x04]);
        b.extend_from_slice(&[104, 21, 0, 1]);
        b
    }

    #[test]
    fn parses_question_and_a_answer() {
        let msg = parse_dns(&sample_response()).expect("parse");
        assert_eq!(msg.qname, "ip111.cn");
        assert_eq!(msg.ips, vec!["104.21.0.1"]);
        assert_eq!(msg.ttl, 300);
    }

    #[test]
    fn cache_respects_ttl() {
        let mut c = DnsCache::new();
        c.insert("104.21.0.1", "ip111.cn", 300, 1000);
        assert_eq!(c.lookup("104.21.0.1", 1100), Some("ip111.cn"));
        assert_eq!(c.lookup("104.21.0.1", 1400), None); // expired
        assert_eq!(c.lookup("1.2.3.4", 1100), None);
    }

    #[test]
    fn rejects_short_input() {
        assert!(parse_dns(&[0u8; 4]).is_none());
    }
}
