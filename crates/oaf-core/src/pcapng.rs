// SPDX-License-Identifier: MIT
//! Minimal pcapng → classic-pcap converter, behind the `pcapng` feature.
//!
//! This exists so the *test* builds can read Wireshark/tshark/dumpcap default
//! output directly. It is intentionally not part of the default (release)
//! build. Handles SHB / IDB / EPB / SPB blocks with microsecond timestamps and
//! a single (the first) interface link type.

use crate::{OafError, Result};

fn u16_at(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

fn u32_at(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

/// Convert a pcapng byte stream into a classic pcap file.
pub fn to_pcap(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() < 12 {
        return Err(OafError::Packet("pcapng: too short".into()));
    }
    // The byte-order magic decides the section endianness.
    let bom = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let le = match bom {
        0x1A2B_3C4D => true,
        0x4D3C_2B1A => false,
        _ => return Err(OafError::Packet("pcapng: bad byte-order magic".into())),
    };

    let mut linktypes: Vec<u32> = Vec::new();
    let mut packets: Vec<(u64, Vec<u8>)> = Vec::new();

    let mut pos = 0usize;
    while pos + 12 <= bytes.len() {
        let btype = match u32_at(bytes, pos, le) {
            Some(t) => t,
            None => break,
        };
        let blen = match u32_at(bytes, pos + 4, le) {
            Some(l) => l as usize,
            None => break,
        };
        if blen < 12 || pos + blen > bytes.len() {
            break;
        }
        let body = &bytes[pos + 8..pos + blen - 4];
        match btype {
            0x0000_0001 => {
                // Interface Description Block: linktype(2), reserved(2), snaplen(4)
                if let Some(lt) = u16_at(body, 0, le) {
                    linktypes.push(lt as u32);
                }
            }
            0x0000_0006 => {
                // Enhanced Packet Block
                if body.len() >= 20 {
                    let ts = ((u32_at(body, 4, le).unwrap_or(0) as u64) << 32)
                        | u32_at(body, 8, le).unwrap_or(0) as u64;
                    let caplen = u32_at(body, 12, le).unwrap_or(0) as usize;
                    let cap = caplen.min(body.len() - 20);
                    packets.push((ts, body[20..20 + cap].to_vec()));
                }
            }
            0x0000_0003 => {
                // Simple Packet Block: origlen(4) + data (padded)
                if body.len() > 4 {
                    let ts = packets.last().map(|p| p.0).unwrap_or(0);
                    packets.push((ts, body[4..].to_vec()));
                }
            }
            _ => {}
        }
        pos += blen;
    }

    if packets.is_empty() {
        return Err(OafError::Packet("pcapng: no packet blocks found".into()));
    }
    let linktype = linktypes.first().copied().unwrap_or(1);

    // Emit a big-endian classic pcap file.
    let mut out = Vec::with_capacity(24 + packets.iter().map(|p| p.1.len() + 16).sum::<usize>());
    out.extend_from_slice(&0xa1b2c3d4u32.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes()); // version major
    out.extend_from_slice(&4u16.to_be_bytes()); // version minor
    out.extend_from_slice(&0i32.to_be_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_be_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_be_bytes()); // snaplen
    out.extend_from_slice(&linktype.to_be_bytes());
    for (ts, data) in packets {
        let sec = (ts / 1_000_000) as u32;
        let usec = (ts % 1_000_000) as u32;
        out.extend_from_slice(&sec.to_be_bytes());
        out.extend_from_slice(&usec.to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&data);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_minimal_pcapng() {
        // SHB (28 bytes): type, len, BOM, ver, section_len, len
        let mut b = Vec::new();
        b.extend_from_slice(&0x0A0D0D0Au32.to_le_bytes());
        b.extend_from_slice(&28u32.to_le_bytes());
        b.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&(-1i64).to_le_bytes());
        b.extend_from_slice(&28u32.to_le_bytes());
        // IDB (20 bytes): linktype 1 (Ethernet)
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&20u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&65535u32.to_le_bytes());
        b.extend_from_slice(&20u32.to_le_bytes());
        // EPB with 4-byte payload, ts = 3_000_002 us
        let data = [0xde, 0xad, 0xbe, 0xef];
        let body_len = 20 + 4; // header + padded data
        let total = 4 + 4 + body_len + 4;
        b.extend_from_slice(&6u32.to_le_bytes());
        b.extend_from_slice(&(total as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes()); // iface
        b.extend_from_slice(&0u32.to_le_bytes()); // ts high
        b.extend_from_slice(&3_000_002u32.to_le_bytes()); // ts low
        b.extend_from_slice(&4u32.to_le_bytes()); // caplen
        b.extend_from_slice(&4u32.to_le_bytes()); // origlen
        b.extend_from_slice(&data);
        b.extend_from_slice(&(total as u32).to_le_bytes());

        let pcap = to_pcap(&b).unwrap();
        // Classic header + one record; parse it back with the normal reader.
        let reader = crate::pcap::PcapReader::parse(&pcap).unwrap();
        let mut reader = reader;
        let rec = reader.next_record().unwrap().unwrap();
        assert_eq!(rec.ts_sec, 3);
        assert_eq!(rec.frame, &data);
    }
}
