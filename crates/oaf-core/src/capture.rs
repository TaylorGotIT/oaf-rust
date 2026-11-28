// SPDX-License-Identifier: MIT
//! Pluggable packet-capture backends.
//!
//! The trait lets the engine swap sources without touching the classification
//! and recording logic: offline `pcap`, Linux `live` (AF_PACKET / NFQUEUE),
//! or a `null` sink. This is the seam the plan calls out for a future NFQUEUE
//! or XDP backend.

use crate::pcap::PcapReader;
use crate::Result;

/// One captured link-layer frame with a coarse timestamp.
#[derive(Debug, Clone)]
pub struct Frame {
    pub ts_sec: u64,
    pub data: Vec<u8>,
}

/// A source of raw link-layer frames.
pub trait CaptureBackend {
    /// Return the next frame, or `None` on timeout / end of input.
    fn next_frame(&mut self) -> Result<Option<Frame>>;
    /// Short label for logs (e.g. "pcap", "live", "null").
    fn label(&self) -> &str;
}

/// Offline backend over an in-memory pcap capture.
pub struct PcapBackend<'a> {
    reader: PcapReader<'a>,
}

impl<'a> PcapBackend<'a> {
    pub fn open(bytes: &'a [u8]) -> Result<Self> {
        Ok(PcapBackend {
            reader: PcapReader::parse(bytes)?,
        })
    }
}

impl<'a> CaptureBackend for PcapBackend<'a> {
    fn next_frame(&mut self) -> Result<Option<Frame>> {
        Ok(self.reader.next_record()?.map(|rec| Frame {
            ts_sec: rec.ts_sec,
            data: rec.frame.to_vec(),
        }))
    }

    fn label(&self) -> &str {
        "pcap"
    }
}

/// A backend that never yields frames (keeps the daemon alive with no capture).
pub struct NullBackend;

impl CaptureBackend for NullBackend {
    fn next_frame(&mut self) -> Result<Option<Frame>> {
        Ok(None)
    }

    fn label(&self) -> &str {
        "null"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_backend_is_empty() {
        let mut b = NullBackend;
        assert!(b.next_frame().unwrap().is_none());
        assert_eq!(b.label(), "null");
    }

    #[test]
    fn pcap_backend_yields_frames() {
        // Minimal pcap: 1 packet of 4 bytes.
        let mut data = Vec::new();
        data.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]);
        data.extend_from_slice(&[0x00, 0x02, 0x00, 0x04]);
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        let mut b = PcapBackend::open(&data).unwrap();
        let f = b.next_frame().unwrap().expect("frame");
        assert_eq!(f.data, vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(b.next_frame().unwrap().is_none());
    }
}
