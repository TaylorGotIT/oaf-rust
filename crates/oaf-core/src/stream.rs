// SPDX-License-Identifier: MIT
//! Minimal TCP payload re-assembly to recover the TLS SNI when the ClientHello
//! spans multiple segments. Deliberately not a full TCP state machine: it
//! tracks the first handshake record per flow, assumes in-order arrival, and
//! remembers the extracted host so later packets of the same flow reuse it.

use std::collections::BTreeMap;

use crate::model::Protocol;
use crate::packet::{extract_tls_sni, ParsedPacket};

/// Cap on buffered bytes per flow (a ClientHello is a few KB at most).
const MAX_BUF: usize = 8192;
/// Cap on tracked flows (drop everything when exceeded).
const MAX_FLOWS: usize = 4096;
/// Idle flows are forgotten after this many seconds.
const FLOW_TTL_SECS: u64 = 60;

type Key = (String, u16, String, u16);

/// Per-flow SNI reassembly + host memory.
#[derive(Default)]
pub struct StreamCache {
    // flow -> (buffered client bytes, last seen, extracted host)
    flows: BTreeMap<Key, (Vec<u8>, u64, Option<String>)>,
}

impl StreamCache {
    pub fn new() -> Self {
        StreamCache::default()
    }

    /// Feed one packet; returns the flow's SNI once the ClientHello is complete
    /// (or from memory for later packets of the same flow).
    pub fn feed(&mut self, pkt: &ParsedPacket, now: u64) -> Option<String> {
        if pkt.protocol != Protocol::Tcp || pkt.payload.is_empty() {
            return None;
        }
        let key = (
            pkt.src_ip.clone(),
            pkt.src_port,
            pkt.dst_ip.clone(),
            pkt.dst_port,
        );
        match self.flows.get_mut(&key) {
            None => {
                // Only start on a TLS handshake record (handshake, TLS 1.x).
                if pkt.payload.len() >= 5 && pkt.payload[0] == 0x16 && pkt.payload[1] == 0x03 {
                    if self.flows.len() >= MAX_FLOWS {
                        self.flows.clear();
                    }
                    self.flows
                        .insert(key.clone(), (pkt.payload.clone(), now, None));
                } else {
                    return None;
                }
            }
            Some((_, ts, Some(host))) => {
                // Already identified: remember the host for later packets.
                *ts = now;
                return Some(host.clone());
            }
            Some((buf, ts, None)) => {
                if buf.len() < MAX_BUF {
                    buf.extend_from_slice(&pkt.payload);
                }
                *ts = now;
            }
        }
        let entry = self.flows.get_mut(&key)?;
        if let Some(sni) = extract_tls_sni(&entry.0) {
            entry.2 = Some(sni.clone());
            return Some(sni);
        }
        None
    }

    /// Forget flows idle for longer than the TTL (call periodically).
    pub fn expire(&mut self, now: u64) {
        self.flows
            .retain(|_, (_, ts, _)| now.saturating_sub(*ts) < FLOW_TTL_SECS);
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse_ethernet;

    /// Build an Ethernet/IPv4/TCP frame with the given payload.
    fn frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut eth = vec![0u8; 14];
        eth[12] = 0x08;
        eth[13] = 0x00;
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[93, 184, 216, 34]);
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        let mut f = eth;
        f.extend_from_slice(&ip);
        f.extend_from_slice(&tcp);
        f.extend_from_slice(payload);
        f
    }

    /// A valid TLS 1.2 ClientHello record with SNI `example.com`.
    fn client_hello() -> Vec<u8> {
        let sni = b"example.com";
        let mut e = vec![0u8];
        e.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        e.extend_from_slice(sni);
        let mut l = (e.len() as u16).to_be_bytes().to_vec();
        l.extend_from_slice(&e);
        let mut x = vec![0u8, 0u8];
        x.extend_from_slice(&(l.len() as u16).to_be_bytes());
        x.extend_from_slice(&l);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.push(0x01);
        body.push(0x00);
        body.extend_from_slice(&(x.len() as u16).to_be_bytes());
        body.extend_from_slice(&x);
        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn reassembles_split_client_hello() {
        let record = client_hello();
        let split = record.len() / 2;
        let mut cache = StreamCache::new();

        let p1 = parse_ethernet(&frame(50000, 443, &record[..split]))
            .unwrap()
            .unwrap();
        assert!(cache.feed(&p1, 1).is_none());

        let p2 = parse_ethernet(&frame(50000, 443, &record[split..]))
            .unwrap()
            .unwrap();
        assert_eq!(cache.feed(&p2, 1).as_deref(), Some("example.com"));

        // Later application-data packets reuse the remembered host.
        let p3 = parse_ethernet(&frame(50000, 443, &[0x17, 0x03, 0x03, 0, 5]))
            .unwrap()
            .unwrap();
        assert_eq!(cache.feed(&p3, 2).as_deref(), Some("example.com"));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn ignores_non_tls_and_expires() {
        let mut cache = StreamCache::new();
        let p = parse_ethernet(&frame(50000, 80, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
            .unwrap()
            .unwrap();
        assert!(cache.feed(&p, 1).is_none());
        assert_eq!(cache.len(), 0);

        // A handshake that never completes is expired.
        let mut rec = vec![0x16, 0x03, 0x01, 0x10, 0x00];
        rec.extend_from_slice(&[0x01, 0x00, 0x00]);
        let p = parse_ethernet(&frame(50001, 443, &rec)).unwrap().unwrap();
        assert!(cache.feed(&p, 1).is_none());
        assert_eq!(cache.len(), 1);
        cache.expire(100);
        assert_eq!(cache.len(), 0);
    }
}
