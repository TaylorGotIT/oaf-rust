// SPDX-License-Identifier: MIT
//! Minimal network packet parsing (Ethernet/IPv4/IPv6/TCP/UDP + TLS/HTTP)
//! sufficient to extract a [`matcher::MatchContext`] for DPI classification.
//!
//! This is a pure-Rust implementation with no libpcap dependency, used by the
//! offline pcap analyzer and (later) the Linux NFQUEUE engine.

use crate::model::Protocol;
use crate::Result;

/// A parsed, DPI-relevant view of one packet.
#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub protocol: Protocol,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    /// Transport-layer payload (after IP and TCP/UDP headers).
    pub payload: Vec<u8>,
    /// TLS SNI server name or HTTP `Host` value, when extractable.
    pub host: Option<String>,
    /// HTTP request path, when extractable.
    pub uri: Option<String>,
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
}

/// Parse an Ethernet frame, returning a packet only when it carries an
/// IPv4/IPv6 TCP or UDP segment we can classify.
pub fn parse_ethernet(frame: &[u8]) -> Result<Option<ParsedPacket>> {
    if frame.len() < 14 {
        return Ok(None);
    }
    match be16(frame, 12) {
        Some(0x0800) => parse_ipv4(&frame[14..]),
        Some(0x86dd) => parse_ipv6(&frame[14..]),
        _ => Ok(None),
    }
}

/// Parse a raw IPv4/IPv6 packet (pcap linktype 101).
pub fn parse_raw_ip(packet: &[u8]) -> Result<Option<ParsedPacket>> {
    match packet.first() {
        Some(&b) if b >> 4 == 4 => parse_ipv4(packet),
        Some(&b) if b >> 4 == 6 => parse_ipv6(packet),
        _ => Ok(None),
    }
}

/// Parse a Linux cooked capture v2 frame (pcap linktype 113).
pub fn parse_linux_cooked(frame: &[u8]) -> Result<Option<ParsedPacket>> {
    if frame.len() < 16 {
        return Ok(None);
    }
    match be16(frame, 14) {
        Some(0x0800) => parse_ipv4(&frame[16..]),
        Some(0x86dd) => parse_ipv6(&frame[16..]),
        _ => Ok(None),
    }
}

/// Return the IPv4/IPv6 packet carried by an Ethernet frame (after the L2
/// header, including an optional 802.1Q/802.1ad VLAN tag). Used by the live
/// engine before IP-fragment reassembly.
pub fn ethernet_ip(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 14 {
        return None;
    }
    let mut off = 14;
    let mut ethertype = be16(frame, 12)?;
    while ethertype == 0x8100 || ethertype == 0x88a8 {
        if frame.len() < off + 4 {
            return None;
        }
        ethertype = be16(frame, off + 2)?;
        off += 4;
    }
    match ethertype {
        0x0800 | 0x86dd if frame.len() > off => Some(&frame[off..]),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Result<Option<ParsedPacket>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return Ok(None);
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    let total_len = be16(packet, 2).unwrap_or(0) as usize;
    if ihl < 20 || ihl > packet.len() || total_len < ihl || total_len > packet.len() {
        return Ok(None);
    }
    // Reject fragmented packets: we need the full transport header.
    let frag = be16(packet, 6).unwrap_or(0) & 0x1fff;
    if frag != 0 {
        return Ok(None);
    }
    let src = format!(
        "{}.{}.{}.{}",
        packet[12], packet[13], packet[14], packet[15]
    );
    let dst = format!(
        "{}.{}.{}.{}",
        packet[16], packet[17], packet[18], packet[19]
    );
    let payload = &packet[ihl..total_len];
    match packet[9] {
        6 => parse_tcp(payload, src, dst),
        17 => parse_udp(payload, src, dst),
        _ => Ok(None),
    }
}

fn parse_ipv6(packet: &[u8]) -> Result<Option<ParsedPacket>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return Ok(None);
    }
    let src = ipv6_to_string(&packet[8..24]);
    let dst = ipv6_to_string(&packet[24..40]);

    let mut nh = packet[6];
    let mut off = 40usize;
    for _ in 0..8 {
        if off > packet.len() {
            return Ok(None);
        }
        match nh {
            6 => return parse_tcp(&packet[off..], src, dst),
            17 => return parse_udp(&packet[off..], src, dst),
            0 | 43 | 60 => {
                // Hop-by-hop / routing / destination options: (next, hdr_ext_len)
                nh = packet[off];
                let ext_len = (packet[off + 1] as usize + 1) * 8;
                off += ext_len;
            }
            44 => {
                // Fragment header: fixed 8 bytes.
                nh = packet[off];
                off += 8;
            }
            51 => {
                // AH: (next, payload_len), length = (payload_len + 2) * 4.
                nh = packet[off];
                let len = (packet[off + 1] as usize + 2) * 4;
                off += len;
            }
            _ => return Ok(None), // ESP or unknown.
        }
    }
    Ok(None)
}

fn ipv6_to_string(b: &[u8]) -> String {
    let mut groups = [0u16; 8];
    for (i, g) in groups.iter_mut().enumerate() {
        *g = ((b[i * 2] as u16) << 8) | b[i * 2 + 1] as u16;
    }
    // Simple, non-compressed rendering is fine for display purposes.
    groups
        .iter()
        .map(|g| format!("{g:x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn parse_tcp(seg: &[u8], src_ip: String, dst_ip: String) -> Result<Option<ParsedPacket>> {
    if seg.len() < 20 {
        return Ok(None);
    }
    let src_port = be16(seg, 0).unwrap();
    let dst_port = be16(seg, 2).unwrap();
    let data_offset = ((seg[12] >> 4) as usize) * 4;
    if data_offset < 20 || data_offset > seg.len() {
        return Ok(None);
    }
    let payload = &seg[data_offset..];
    let (host, uri) = extract_app_payload(payload);
    Ok(Some(ParsedPacket {
        protocol: Protocol::Tcp,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload: payload.to_vec(),
        host,
        uri,
    }))
}

fn parse_udp(seg: &[u8], src_ip: String, dst_ip: String) -> Result<Option<ParsedPacket>> {
    if seg.len() < 8 {
        return Ok(None);
    }
    let src_port = be16(seg, 0).unwrap();
    let dst_port = be16(seg, 2).unwrap();
    let payload = &seg[8..];
    Ok(Some(ParsedPacket {
        protocol: Protocol::Udp,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload: payload.to_vec(),
        host: None,
        uri: None,
    }))
}

/// Try TLS ClientHello SNI first, then an HTTP request's Host/path.
fn extract_app_payload(payload: &[u8]) -> (Option<String>, Option<String>) {
    if let Some(sni) = extract_tls_sni(payload) {
        return (Some(sni), None);
    }
    if let Some((host, uri)) = extract_http(payload) {
        return (Some(host), Some(uri));
    }
    (None, None)
}

/// Extract the SNI server name from a TLS ClientHello, if present.
pub(crate) fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 9 || payload[0] != 0x16 || payload[5] != 0x01 {
        return None;
    }
    let mut p = 9usize; // start of ClientHello body
                        // legacy_version (2)
    if p + 2 > payload.len() {
        return None;
    }
    p += 2;
    // random (32)
    if p + 32 > payload.len() {
        return None;
    }
    p += 32;
    // session id
    if p + 1 > payload.len() {
        return None;
    }
    let sid_len = payload[p] as usize;
    p += 1;
    if p + sid_len > payload.len() {
        return None;
    }
    p += sid_len;
    // cipher suites
    if p + 2 > payload.len() {
        return None;
    }
    let cs_len = ((payload[p] as usize) << 8) | payload[p + 1] as usize;
    p += 2;
    if p + cs_len > payload.len() {
        return None;
    }
    p += cs_len;
    // compression methods
    if p + 1 > payload.len() {
        return None;
    }
    let cm_len = payload[p] as usize;
    p += 1;
    if p + cm_len > payload.len() {
        return None;
    }
    p += cm_len;
    // extensions
    if p + 2 > payload.len() {
        return None;
    }
    let ext_total = ((payload[p] as usize) << 8) | payload[p + 1] as usize;
    p += 2;
    let ext_end = p + ext_total;
    if ext_end > payload.len() {
        return None;
    }
    while p + 4 <= ext_end {
        let ext_type = ((payload[p] as usize) << 8) | payload[p + 1] as usize;
        let ext_len = ((payload[p + 2] as usize) << 8) | payload[p + 3] as usize;
        p += 4;
        if p + ext_len > ext_end {
            return None;
        }
        if ext_type == 0 {
            // SNI extension: server_name_list
            if ext_len < 2 {
                return None;
            }
            let list_len = ((payload[p] as usize) << 8) | payload[p + 1] as usize;
            let mut q = p + 2;
            if q + list_len > p + ext_len {
                return None;
            }
            if q + 3 > p + ext_len {
                return None;
            }
            let name_type = payload[q];
            q += 1;
            let name_len = ((payload[q] as usize) << 8) | payload[q + 1] as usize;
            q += 2;
            if name_type == 0 && q + name_len <= p + ext_len {
                return Some(String::from_utf8_lossy(&payload[q..q + name_len]).into_owned());
            }
            return None;
        }
        p += ext_len;
    }
    None
}

/// Extract the HTTP `Host` header and request path, if present.
fn extract_http(payload: &[u8]) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(payload);
    let header_end = text.find("\r\n\r\n").or_else(|| text.find("\n\n"))?;
    let headers = &text[..header_end];
    let mut lines = headers.split("\r\n").flat_map(|l| l.split('\n'));
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let _method = parts.next()?;
    let uri = parts.next()?.to_string();
    let mut host = String::new();
    for line in lines {
        if let Some(idx) = line.find(':') {
            let (k, v) = line.split_at(idx);
            if k.trim().eq_ignore_ascii_case("host") {
                host = v[1..].trim().to_string();
                break;
            }
        }
    }
    Some((host, uri))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_tls_sni() {
        // Hand-crafted minimal ClientHello with an SNI extension.
        let mut hello = Vec::new();
        hello.push(0x16); // handshake
        hello.extend_from_slice(&[0x03, 0x03]); // version
        hello.extend_from_slice(&[0x00, 0x00]); // length placeholder
        hello.push(0x01); // ClientHello
        hello.extend_from_slice(&[0x00, 0x00, 0x00]); // body length placeholder
        hello.extend_from_slice(&[0x03, 0x03]); // client_version
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0); // session id len
        hello.extend_from_slice(&[0x00, 0x02]); // cipher suites len
        hello.extend_from_slice(&[0x13, 0x01]); // cipher suite
        hello.push(0x01); // compression methods len
        hello.push(0x00);
        // extensions: one SNI extension carrying a hostname.
        let sni = b"example.com";
        let name_entry_len = 1 + 2 + sni.len(); // type(1) + name_len(2) + name
        let list_len = name_entry_len; // server_name_list content
        let ext_len = 2 + list_len; // list_len field + content
        let ext_total = 2 + 2 + ext_len; // ext type(2) + ext len(2) + data
        hello.extend_from_slice(&[(ext_total >> 8) as u8, (ext_total & 0xff) as u8]);
        hello.push(0x00);
        hello.push(0x00); // ext type SNI
        hello.extend_from_slice(&[(ext_len >> 8) as u8, (ext_len & 0xff) as u8]); // ext len
        hello.extend_from_slice(&[(list_len >> 8) as u8, (list_len & 0xff) as u8]); // list len
        hello.push(0); // name type hostname
        hello.extend_from_slice(&[(sni.len() >> 8) as u8, (sni.len() & 0xff) as u8]);
        hello.extend_from_slice(sni);

        // Fix body length (everything after the 4-byte handshake header).
        let body_len = hello.len() - 9;
        hello[6] = (body_len >> 16) as u8;
        hello[7] = (body_len >> 8) as u8;
        hello[8] = (body_len & 0xff) as u8;
        // Fix handshake length (type + body).
        let hs_len = hello.len() - 5;
        hello[3] = (hs_len >> 8) as u8;
        hello[4] = (hs_len & 0xff) as u8;

        assert_eq!(extract_tls_sni(&hello).as_deref(), Some("example.com"));
    }

    #[test]
    fn extracts_http_host_and_uri() {
        let req = b"GET /api/login HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (host, uri) = extract_http(req).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(uri, "/api/login");
    }
}
