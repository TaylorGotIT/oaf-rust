// SPDX-License-Identifier: MIT
//! Pure-Rust PCAP file reader (classic pcap format), no libpcap needed.

use crate::packet::{parse_ethernet, parse_linux_cooked, parse_raw_ip, ParsedPacket};
use crate::{OafError, Result};

/// Byte order of a pcap file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Big,
    Little,
}

/// Link-layer type constants used by pcap.
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;
pub const LINKTYPE_LINUX_SLL: u32 = 113;

/// One captured pcap record with its (coarse) timestamp.
#[derive(Debug, Clone, Copy)]
pub struct PacketRecord<'a> {
    pub ts_sec: u64,
    pub frame: &'a [u8],
}

fn read_u32(data: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(match endian {
        Endian::Big => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
        Endian::Little => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
    })
}

/// Normalise pcap/pcapng input to a classic pcap byte slice.
///
/// pcapng (the Wireshark/tshark/dumpcap default) is only accepted when the
/// crate is built with the `pcapng` feature (dev/test builds); the release
/// build returns an actionable error instead.
pub fn normalize(bytes: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>> {
    use std::borrow::Cow;
    if bytes.len() >= 4 && bytes[0..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
        #[cfg(feature = "pcapng")]
        {
            return Ok(Cow::Owned(crate::pcapng::to_pcap(bytes)?));
        }
        #[cfg(not(feature = "pcapng"))]
        {
            return Err(OafError::Packet(
                "pcapng input: convert with `tshark -r in.pcapng -w out.pcap -F pcap` \
                 (or build with the `pcapng` feature)"
                    .into(),
            ));
        }
    }
    Ok(Cow::Borrowed(bytes))
}

/// Iterator over the packets of an in-memory pcap capture.
#[derive(Debug)]
pub struct PcapReader<'a> {
    data: &'a [u8],
    pos: usize,
    endian: Endian,
    linktype: u32,
}

impl<'a> PcapReader<'a> {
    /// Parse the 24-byte global header and return a reader positioned at the
    /// first packet record.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 24 {
            return Err(OafError::Packet("pcap smaller than 24-byte header".into()));
        }
        let (endian, _nanosecond) = match &data[0..4] {
            [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, false),
            [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, false),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, true),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, true),
            other => {
                return Err(OafError::Packet(format!(
                    "unrecognized pcap magic {:02x?}",
                    other
                )))
            }
        };
        let linktype = read_u32(data, 20, endian).unwrap_or(0);
        Ok(PcapReader {
            data,
            pos: 24,
            endian,
            linktype,
        })
    }

    pub fn linktype(&self) -> u32 {
        self.linktype
    }

    /// Return the next captured record (timestamp + frame bytes).
    pub fn next_record(&mut self) -> Result<Option<PacketRecord<'a>>> {
        if self.pos + 16 > self.data.len() {
            return Ok(None);
        }
        let ts_sec = read_u32(self.data, self.pos, self.endian).unwrap_or(0) as u64;
        let incl_len = read_u32(self.data, self.pos + 8, self.endian)
            .ok_or_else(|| OafError::Packet("truncated packet header".into()))?
            as usize;
        let start = self.pos + 16;
        if start + incl_len > self.data.len() {
            return Err(OafError::Packet(format!(
                "packet length {incl_len} exceeds file at offset {start}"
            )));
        }
        let frame = &self.data[start..start + incl_len];
        self.pos = start + incl_len;
        Ok(Some(PacketRecord { ts_sec, frame }))
    }

    /// Return the next captured packet's bytes (frame, link-layer included).
    pub fn next_packet(&mut self) -> Result<Option<&'a [u8]>> {
        Ok(self.next_record()?.map(|r| r.frame))
    }

    /// Parse the next frame into a DPI-relevant packet, dispatching on
    /// link type. Returns `Ok(None)` both at end-of-file and for frames we
    /// cannot classify (e.g. non-IP or fragmented).
    pub fn next_parsed(&mut self) -> Result<Option<ParsedPacket>> {
        let Some(frame) = self.next_packet()? else {
            return Ok(None);
        };
        self.parse_frame(frame)
    }

    /// Parse a single frame according to this capture's link type.
    pub fn parse_frame(&self, frame: &[u8]) -> Result<Option<ParsedPacket>> {
        match self.linktype {
            LINKTYPE_ETHERNET => parse_ethernet(frame),
            LINKTYPE_RAW => parse_raw_ip(frame),
            LINKTYPE_LINUX_SLL => parse_linux_cooked(frame),
            other => Err(OafError::Packet(format!("unsupported linktype {other}"))),
        }
    }
}
