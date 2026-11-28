// SPDX-License-Identifier: MIT
//! Minimal IPv4 fragment reassembly.
//!
//! Large TLS ClientHellos (with key shares / ECH) can exceed the MTU and get
//! fragmented at the IP layer. Without reassembly the SNI in the later
//! fragments is lost and a flow shows up as host-less.

use std::collections::BTreeMap;

const MAX_ENTRIES: usize = 1024;
const ENTRY_TTL_SECS: u64 = 30;

type Key = (String, String, u16, u8);

struct Entry {
    pieces: BTreeMap<usize, Vec<u8>>, // fragment offset -> payload bytes
    total: Option<usize>,             // total IP payload length (last fragment)
    header: Vec<u8>,                  // IP header from the offset-0 fragment
    ts: u64,
}

/// What the caller should do after feeding one IP packet.
#[derive(Debug)]
pub enum Fed {
    /// Not fragmented: parse the input directly.
    Whole,
    /// Fragment stored, not complete yet.
    Pending,
    /// Complete reassembled IP packet.
    Ready(Vec<u8>),
}

/// Reassembles fragmented IPv4 datagrams.
#[derive(Default)]
pub struct FragmentCache {
    entries: BTreeMap<Key, Entry>,
}

impl FragmentCache {
    pub fn new() -> Self {
        FragmentCache::default()
    }

    /// Feed a raw IPv4 packet (starting at the IP header).
    pub fn feed(&mut self, ip: &[u8], now: u64) -> Fed {
        if ip.len() < 20 || ip[0] >> 4 != 4 {
            return Fed::Whole;
        }
        let ihl = (ip[0] & 0x0f) as usize * 4;
        let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let flags_frag = u16::from_be_bytes([ip[6], ip[7]]);
        let more = flags_frag & 0x2000 != 0;
        let offset = (flags_frag & 0x1fff) as usize * 8;
        if !more && offset == 0 {
            return Fed::Whole;
        }
        if ihl < 20 || ihl > ip.len() || total_len < ihl || total_len > ip.len() {
            return Fed::Whole;
        }
        let payload = ip[ihl..total_len].to_vec();
        let key = (
            format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]),
            format!("{}.{}.{}.{}", ip[16], ip[17], ip[18], ip[19]),
            u16::from_be_bytes([ip[4], ip[5]]),
            ip[9],
        );

        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&key) {
            self.entries.clear();
        }
        let e = self.entries.entry(key.clone()).or_insert_with(|| Entry {
            pieces: BTreeMap::new(),
            total: None,
            header: Vec::new(),
            ts: now,
        });
        if offset == 0 {
            e.header = ip[..ihl].to_vec();
        }
        if more {
            e.pieces.insert(offset, payload);
        } else {
            let end = offset + payload.len();
            e.pieces.insert(offset, payload);
            e.total = Some(end);
        }
        e.ts = now;

        let total = match e.total {
            Some(t) => t,
            None => return Fed::Pending,
        };
        if e.header.is_empty() {
            return Fed::Pending;
        }

        // Require contiguous coverage from offset 0 (tolerating overlaps).
        let mut covered = 0usize;
        for (off, data) in e.pieces.iter() {
            if *off > covered {
                return Fed::Pending;
            }
            covered = covered.max(off + data.len());
        }
        if covered < total {
            return Fed::Pending;
        }

        let mut body = Vec::with_capacity(total);
        for (off, data) in e.pieces.iter() {
            if *off >= total {
                continue;
            }
            let take = (total - *off).min(data.len());
            body.extend_from_slice(&data[..take]);
        }
        body.truncate(total);

        let mut header = e.header.clone();
        let new_total = header.len() + body.len();
        header[2..4].copy_from_slice(&(new_total as u16).to_be_bytes());
        header[6..8].copy_from_slice(&0u16.to_be_bytes());
        // Recompute the IPv4 header checksum.
        header[10..12].copy_from_slice(&0u16.to_be_bytes());
        let mut sum = 0u32;
        for c in header.chunks(2) {
            let hi = c[0] as u32;
            let lo = if c.len() > 1 { c[1] as u32 } else { 0 };
            sum += (hi << 8) | lo;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        header[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());

        self.entries.remove(&key);
        let mut out = header;
        out.extend_from_slice(&body);
        Fed::Ready(out)
    }

    /// Forget incomplete datagrams older than the TTL.
    pub fn expire(&mut self, now: u64) {
        self.entries
            .retain(|_, e| now.saturating_sub(e.ts) < ENTRY_TTL_SECS);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an IPv4 fragment: `off` in bytes, `more` = MF flag.
    fn frag(id: u16, off: usize, more: bool, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        let mut ff = (off / 8) as u16;
        if more {
            ff |= 0x2000;
        }
        ip[6..8].copy_from_slice(&ff.to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[93, 184, 216, 34]);
        ip.extend_from_slice(payload);
        ip
    }

    #[test]
    fn reassembles_two_fragments() {
        let data: Vec<u8> = (0..64u8).collect();
        let f1 = frag(7, 0, true, &data[..32]);
        let f2 = frag(7, 32, false, &data[32..]);

        let mut c = FragmentCache::new();
        assert!(matches!(c.feed(&f1, 1), Fed::Pending));
        match c.feed(&f2, 1) {
            Fed::Ready(ip) => {
                assert_eq!(ip.len(), 20 + 64);
                assert_eq!(&ip[20..], &data[..]);
                // MF/frag cleared.
                assert_eq!(&ip[6..8], &[0, 0]);
            }
            other => panic!("expected Ready, got {other:?}"),
        }
        assert!(c.is_empty());
    }

    #[test]
    fn passes_whole_packets_and_expires() {
        let mut c = FragmentCache::new();
        let whole = {
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&20u16.to_be_bytes());
            ip[9] = 6;
            ip
        };
        assert!(matches!(c.feed(&whole, 1), Fed::Whole));

        // A lone fragment (missing the tail) is dropped on expiry.
        let f = frag(9, 0, true, &[1, 2, 3, 4]);
        assert!(matches!(c.feed(&f, 1), Fed::Pending));
        assert_eq!(c.len(), 1);
        c.expire(1000);
        assert!(c.is_empty());
    }
}
