// SPDX-License-Identifier: MIT
//! End-to-end pipeline test: build a synthetic pcap capture in memory and
//! verify that pcap reading 鈫?packet parsing 鈫?DPI matching identifies the
//! application correctly (no libpcap or network access required).

use oaf_core::feature::db::FeatureDb;
use oaf_core::matcher::MatchContext;
use oaf_core::pcap::{PcapReader, LINKTYPE_ETHERNET};

/// Build a one-packet pcap: Ethernet + IPv4 + TCP + HTTP request to
/// `example.com:443`.
fn build_pcap() -> Vec<u8> {
    let mut out = Vec::new();
    // pcap global header (big-endian), linktype = Ethernet.
    out.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]);
    out.extend_from_slice(&[0x00, 0x02, 0x00, 0x04]); // version 2.4
    out.extend_from_slice(&[0; 4]); // thiszone
    out.extend_from_slice(&[0; 4]); // sigfigs
    out.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]); // snaplen
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // network = Ethernet

    let mut frame = Vec::new();
    // Ethernet: dst, src, ethertype 0x0800 (IPv4).
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&[0x08, 0x00]);

    let payload = b"GET /api/login HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let total_len = 20 + 20 + payload.len();

    // IPv4 header (20 bytes).
    frame.push(0x45); // version 4, IHL 5
    frame.push(0x00); // DSCP/ECN
    frame.extend_from_slice(&(total_len as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]); // id
    frame.extend_from_slice(&[0x00, 0x00]); // flags/fragment offset = 0
    frame.push(64); // TTL
    frame.push(6); // protocol TCP
    frame.extend_from_slice(&[0x00, 0x00]); // header checksum (not validated)
    frame.extend_from_slice(&[10, 0, 0, 1]); // src 10.0.0.1
    frame.extend_from_slice(&[93, 184, 216, 34]); // dst example.com

    // TCP header (20 bytes).
    frame.extend_from_slice(&50000u16.to_be_bytes()); // src port
    frame.extend_from_slice(&443u16.to_be_bytes()); // dst port
    frame.extend_from_slice(&0u32.to_be_bytes()); // seq
    frame.extend_from_slice(&0u32.to_be_bytes()); // ack
    frame.push(0x50); // data offset 5
    frame.push(0x18); // PSH | ACK
    frame.extend_from_slice(&65535u16.to_be_bytes()); // window
    frame.extend_from_slice(&[0x00, 0x00]); // checksum
    frame.extend_from_slice(&[0x00, 0x00]); // urgent pointer
    frame.extend_from_slice(payload);

    // pcap packet record.
    out.extend_from_slice(&[0; 4]); // ts_sec
    out.extend_from_slice(&[0; 4]); // ts_usec
    out.extend_from_slice(&(frame.len() as u32).to_be_bytes()); // incl_len
    out.extend_from_slice(&(frame.len() as u32).to_be_bytes()); // orig_len
    out.extend_from_slice(&frame);

    out
}

#[test]
fn pcap_pipeline_identifies_app() {
    let pcap = build_pcap();
    let mut reader = PcapReader::parse(&pcap).expect("parse pcap");
    assert_eq!(reader.linktype(), LINKTYPE_ETHERNET);

    let pkt = reader
        .next_parsed()
        .expect("read packet")
        .expect("classifiable");
    assert_eq!(pkt.dst_port, 443);
    assert_eq!(pkt.host.as_deref(), Some("example.com"));
    assert_eq!(pkt.uri.as_deref(), Some("/api/login"));

    let db = FeatureDb::parse("version 1\napp 1001 1 Facebook tcp:443:example.com:*:*\n")
        .expect("parse db");
    let ctx = MatchContext {
        protocol: pkt.protocol,
        dest_port: Some(pkt.dst_port),
        payload: &pkt.payload,
        host: pkt.host.as_deref(),
        uri: pkt.uri.as_deref(),
    };
    let app = db.match_app(&ctx).expect("matched app");
    assert_eq!(app.appid, 1001);
    assert_eq!(app.name, "Facebook");

    // No further packets in the capture.
    assert!(reader.next_packet().expect("eof").is_none());
}
