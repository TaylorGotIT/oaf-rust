// SPDX-License-Identifier: MIT
//! Shared "is this flow worth reviewing?" filters.
//!
//! Review candidates should be real internet application flows. LAN
//! discovery/組播, link-local noise and well-known infrastructure protocols
//! (DHCP/DNS/NTP/discovery/...) are already "known" and are excluded.

/// Loopback / link-local / unspecified / broadcast / multicast / private
/// (RFC1918 + IPv6 ULA): never a reviewable application flow.
pub fn is_local_ip(ip: &str) -> bool {
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_broadcast()
            || v4.is_multicast()
            || v4.is_private();
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        let first = v6.segments()[0];
        return v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || (first & 0xffc0) == 0xfe80 // fe80::/10 link-local
            || (first & 0xfe00) == 0xfc00; // fc00::/7 unique-local
    }
    false
}

/// Well-known infrastructure ports that are not "apps" to review.
pub fn is_infra_port(dport: u16) -> bool {
    matches!(
        dport,
        // DNS / DHCP / DHCPv6
        53 | 67 | 68 | 546 | 547
        // NTP
        | 123
        // NetBIOS name/datagram/session
        | 137 | 138 | 139
        // SNMP
        | 161 | 162
        // Kerberos / LDAP (AD)
        | 88 | 389 | 636
        // BGP (routing)
        | 179
        // IPsec IKE / NAT-T
        | 500 | 4500
        // SSDP / WS-Discovery / mDNS / LLMNR / NAT-PMP / PCP
        | 1900 | 3702 | 5350 | 5351 | 5353 | 5355
    )
}

/// Client-side ephemeral port range (Linux 32768-60999, IANA up to 65535).
pub fn is_ephemeral(dport: u16) -> bool {
    dport >= 32768
}

/// The port that carries the service for this packet.
///
/// Outbound traffic sends from an ephemeral port to the service port; return
/// traffic is the mirror image (service port in `src_port`, ephemeral in
/// `dst_port`). Judging by the ports also works when the server itself lives on
/// a private address (e.g. a local DNS resolver).
pub fn service_port(_dst_ip: &str, src_port: u16, dst_port: u16) -> u16 {
    if is_ephemeral(dst_port) && !is_ephemeral(src_port) {
        src_port
    } else {
        dst_port
    }
}

/// Last-resort classification by well-known port, used when no feature matched
/// and no host could be recovered.
pub fn port_fallback(proto: &str, port: u16) -> Option<(u32, &'static str)> {
    if proto.eq_ignore_ascii_case("udp") {
        return match port {
            // QUIC is HTTP/3 over UDP 443.
            443 => Some((910_028, "QUIC")),
            _ => None,
        };
    }
    if !proto.eq_ignore_ascii_case("tcp") {
        return None;
    }
    match port {
        80 | 8080 => Some((910_026, "HTTP")),
        443 | 8443 => Some((910_027, "HTTPS")),
        _ => None,
    }
}

/// Broadcast / multicast destinations: never worth recording as an app.
pub fn is_broadcast_or_multicast(ip: &str) -> bool {
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        return v4.is_broadcast() || v4.is_multicast();
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        return v6.is_multicast();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_and_multicast_ips() {
        for ip in [
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "255.255.255.255",
            "239.255.255.250",
            "192.168.1.1",
            "10.1.2.3",
            "172.16.0.1",
            "::1",
            "fe80::1",
            "ff02::c",
            "fd00::1",
        ] {
            assert!(is_local_ip(ip), "{ip} should be local");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_local_ip(ip), "{ip} should not be local");
        }
    }

    #[test]
    fn infra_ports() {
        for p in [53, 67, 68, 123, 137, 161, 1900, 3702, 5353, 5355, 547] {
            assert!(is_infra_port(p), "{p} should be infra");
        }
        for p in [80, 443, 22, 5060, 8080] {
            assert!(!is_infra_port(p), "{p} should not be infra");
        }
    }
}
