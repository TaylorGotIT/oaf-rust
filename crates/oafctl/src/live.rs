// SPDX-License-Identifier: MIT
//! Linux live capture via AF_PACKET (raw socket) + classification + recording.
//!
//! Requires root / CAP_NET_RAW. This is the userspace path from the plan: it
//! feeds the real-time application traffic table that `oafctl record stats`
//! exposes. Verdict enforcement (NFQUEUE) is a later step; this backend only
//! observes.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use oaf_core::capture::{CaptureBackend, Frame};
use oaf_core::config::Config;
use oaf_core::feature::db::FeatureDb;
use oaf_core::frag::{Fed, FragmentCache};
use oaf_core::matcher::MatchContext;
use oaf_core::packet::{ethernet_ip, parse_raw_ip};
use oaf_core::record::{FlowRecord, RecordStore, StatsIndex};
use oaf_core::rule::{app_verdict, Verdict};

/// AF_PACKET raw-socket capture backend.
pub struct LiveBackend {
    fd: libc::c_int,
    /// When several interfaces are configured the socket stays unbound (so it
    /// receives from every interface) and frames from other interfaces are
    /// filtered out here.
    allow: Option<Vec<i32>>,
}

impl LiveBackend {
    /// Open a raw capture socket for `interfaces` (empty = every interface).
    pub fn open(interfaces: &[String]) -> Result<Self> {
        unsafe {
            let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
            let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto);
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("socket(AF_PACKET) failed (need root / CAP_NET_RAW)");
            }

            // 1s timeout so the loop can flush records periodically.
            let tv = libc::timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            // Large capture buffer: the default is small and silently drops
            // ClientHello segments under real traffic, losing the SNI.
            let rcvbuf: libc::c_int = 8 * 1024 * 1024;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );

            let mut allow: Option<Vec<i32>> = None;
            match interfaces {
                // Exactly one named interface: bind the socket to it.
                [one] => {
                    let cname =
                        std::ffi::CString::new(one.as_str()).context("bad interface name")?;
                    let ifindex = libc::if_nametoindex(cname.as_ptr());
                    if ifindex == 0 {
                        libc::close(fd);
                        bail!("unknown interface: {one}");
                    }
                    let mut addr: libc::sockaddr_ll = std::mem::zeroed();
                    addr.sll_family = libc::AF_PACKET as u16;
                    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
                    addr.sll_ifindex = ifindex as i32;
                    let rc = libc::bind(
                        fd,
                        &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                    );
                    if rc < 0 {
                        libc::close(fd);
                        return Err(std::io::Error::last_os_error())
                            .context("bind(AF_PACKET) failed");
                    }
                }
                // Several interfaces: one socket cannot bind to more than one, so
                // stay unbound and keep only frames from the configured set.
                many if !many.is_empty() => {
                    let mut idx = Vec::with_capacity(many.len());
                    for name in many {
                        let cname =
                            std::ffi::CString::new(name.as_str()).context("bad interface name")?;
                        let i = libc::if_nametoindex(cname.as_ptr());
                        if i == 0 {
                            libc::close(fd);
                            bail!("unknown interface: {name}");
                        }
                        idx.push(i as i32);
                    }
                    allow = Some(idx);
                }
                _ => {}
            }
            Ok(LiveBackend { fd, allow })
        }
    }
}

impl CaptureBackend for LiveBackend {
    fn next_frame(&mut self) -> oaf_core::Result<Option<Frame>> {
        let mut buf = vec![0u8; 65536];
        loop {
            let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut alen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut addr as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                    &mut alen,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) {
                    return Ok(None);
                }
                return Err(err.into());
            }
            if let Some(allow) = &self.allow {
                if !allow.contains(&addr.sll_ifindex) {
                    continue; // frame from an interface we were not asked to watch
                }
            }
            buf.truncate(n as usize);
            return Ok(Some(Frame {
                ts_sec: now_secs(),
                data: buf,
            }));
        }
    }

    fn label(&self) -> &str {
        "live"
    }
}

impl Drop for LiveBackend {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Agg {
    appid: u32,
    app_name: String,
    src_mac: String,
    bytes: u64,
    blocked: bool,
}

type FlowKey = (String, String, u16, u16, String, u32);

/// How often the in-memory traffic index is written back to disk.
const INDEX_SAVE_SECS: u64 = 300;

/// Run the live capture loop forever, flushing per-flow records every 10s.
pub fn run_capture(cfg: Config, db: FeatureDb) -> Result<()> {
    let mut backend = LiveBackend::open(&cfg.global.interfaces)?;
    let store = RecordStore::with_options(
        &cfg.record.data_path,
        cfg.record.enable,
        cfg.record.max_file_bytes,
        cfg.record.history_data_size as usize,
    )
    .with_index_interval(cfg.record.index_interval_secs);
    eprintln!(
        "oafd: live capture on {} ({} apps, record dir {})",
        if cfg.global.interfaces.is_empty() {
            "* (all interfaces)".to_string()
        } else {
            cfg.global.interfaces.join(",")
        },
        db.app_count(),
        cfg.record.data_path
    );

    // Traffic index: kept in memory and persisted periodically, so a flush never
    // has to re-read the whole record log (which grows to ~100 MB with rotation).
    let index_interval = store.index_interval();
    let index_path = store.index_path();
    let mut index = StatsIndex::load(&index_path);
    if index.is_empty() {
        let _ = store.rebuild_index(index_interval);
        index = StatsIndex::load(&index_path);
    }
    let mut last_index_save = now_secs();

    let mut flows: BTreeMap<FlowKey, Agg> = BTreeMap::new();
    let mut last_flush = now_secs();
    let mut unknown = crate::push::UnknownCollector::new();
    let mut sni_hits = 0u64;
    let mut ipmap_hits = 0u64;
    let mut dns_hits = 0u64;
    let mut no_host_hits = 0u64;
    let mut tls_pkts = 0u64;
    let mut last_push = now_secs();
    let mut streams = oaf_core::stream::StreamCache::new();
    let mut appcache = oaf_core::appcache::AppCache::new();
    let mut ipmap = oaf_core::ipmap::IpDomainCache::new().with_ttl(cfg.global.dns_ttl_secs);
    let mut dns = oaf_core::dns::DnsCorrelator::new();
    let mut frags = FragmentCache::new();
    let report_interval = cfg.global.report_interval_secs.max(10);
    loop {
        if crate::rules::shutdown_requested() {
            return Ok(());
        }
        match backend.next_frame() {
            Ok(Some(frame)) => {
                let now = now_secs();
                // Reassemble IP fragments first (large ClientHellos are split
                // below the TCP layer), then parse the complete packet.
                let reassembled = match ethernet_ip(&frame.data) {
                    Some(ip) => match frags.feed(ip, now) {
                        Fed::Whole => Some(ip.to_vec()),
                        Fed::Ready(v) => Some(v),
                        Fed::Pending => None,
                    },
                    None => None,
                };
                let parsed = reassembled
                    .as_deref()
                    .and_then(|b| parse_raw_ip(b).ok().flatten());
                if let Some(pkt) = parsed {
                    // DNS responses teach (client, resolved IP) -> domain.
                    // Done *before* the local_ips / broadcast filters so the
                    // router's own DNS replies still populate the map.
                    if pkt.src_port == 53 {
                        if let Some(msg) = oaf_core::dns::parse_dns(&pkt.payload) {
                            dns.learn(
                                &pkt.dst_ip,
                                &msg,
                                cfg.global.dns_ttl_secs.min(u32::MAX as u64) as u32,
                                now,
                            );
                            // A local caching resolver (dnsmasq) answers the
                            // router, so the per-client key never matches the
                            // LAN client: also feed the global IP -> domain map.
                            for ip in &msg.ips {
                                ipmap.observe(ip, &msg.qname, now);
                            }
                        }
                    }
                    // Broadcast / multicast is discovery noise, not app traffic.
                    if oaf_core::filter::is_broadcast_or_multicast(&pkt.dst_ip) {
                        continue;
                    }
                    // Skip the router's own traffic (DNS, updates, sync).
                    if cfg
                        .global
                        .local_ips
                        .iter()
                        .any(|ip| ip == &pkt.src_ip || ip == &pkt.dst_ip)
                    {
                        continue;
                    }
                    let src_mac = mac_of(&frame.data);
                    // Count TLS handshake records so a broken SNI extraction is
                    // distinguishable from "no handshakes on the wire".
                    if pkt.payload.first() == Some(&0x16) && pkt.payload.get(1) == Some(&0x03) {
                        tls_pkts += 1;
                    }
                    // Always feed the stream cache: it both reassembles split
                    // ClientHellos and remembers the host for later packets.
                    let sni = streams.feed(&pkt, now).or_else(|| pkt.host.clone());
                    if let Some(s) = &sni {
                        ipmap.observe(&pkt.dst_ip, s, now);
                    }
                    let host = if let Some(h) = sni {
                        sni_hits += 1;
                        Some(h)
                    } else if let Some(h) = ipmap.lookup(&pkt.dst_ip, now) {
                        ipmap_hits += 1;
                        Some(h.to_string())
                    } else if let Some(h) = dns.lookup(&pkt.src_ip, &pkt.dst_ip, now) {
                        dns_hits += 1;
                        Some(h.to_string())
                    } else {
                        no_host_hits += 1;
                        None
                    };
                    let ctx = MatchContext {
                        protocol: pkt.protocol,
                        dest_port: Some(oaf_core::filter::service_port(
                            &pkt.dst_ip,
                            pkt.src_port,
                            pkt.dst_port,
                        )),
                        payload: &pkt.payload,
                        host: host.as_deref(),
                        uri: pkt.uri.as_deref(),
                    };
                    let app = db.match_app(&ctx);
                    // Flow-level binding: a known flow also labels its return
                    // direction, which carries no SNI/Host.
                    let (appid, app_name) = match app {
                        Some(a) => {
                            let pair = (a.appid, a.name.clone());
                            appcache.remember(
                                &pkt.src_ip,
                                pkt.src_port,
                                &pkt.dst_ip,
                                pkt.dst_port,
                                pair.0,
                                &pair.1,
                                now,
                            );
                            pair
                        }
                        None => appcache
                            .lookup(&pkt.src_ip, pkt.src_port, &pkt.dst_ip, pkt.dst_port, now)
                            .unwrap_or((0, "unknown".to_string())),
                    };
                    // Remember whether the flow was genuinely identified: the
                    // port fallback only labels the protocol, so a fallback
                    // result must still be offered to the review queue.
                    let unidentified = appid == 0;
                    // Last resort: classify by well-known port.
                    let (appid, app_name) = if appid == 0 {
                        let sp =
                            oaf_core::filter::service_port(&pkt.dst_ip, pkt.src_port, pkt.dst_port);
                        match oaf_core::filter::port_fallback(&pkt.protocol.to_string(), sp) {
                            Some((id, name)) => (id, name.to_string()),
                            None => (appid, app_name),
                        }
                    } else {
                        (appid, app_name)
                    };
                    let blocked = matches!(app_verdict(&cfg, app), Verdict::Block { .. });
                    let key = (
                        pkt.src_ip.clone(),
                        pkt.dst_ip.clone(),
                        pkt.src_port,
                        pkt.dst_port,
                        pkt.protocol.to_string(),
                        appid,
                    );
                    let entry = flows.entry(key).or_insert(Agg {
                        appid,
                        app_name,
                        src_mac,
                        bytes: 0,
                        blocked,
                    });
                    entry.bytes += pkt.payload.len() as u64 + 40; // ~wire size
                    entry.blocked = entry.blocked || blocked;
                    if unidentified {
                        unknown.add(
                            &pkt.protocol.to_string(),
                            pkt.dst_port,
                            &pkt.dst_ip,
                            host.as_deref(),
                            pkt.payload.len() as u64 + 40,
                            now,
                        );
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("oafd: capture error: {e}");
                return Err(e.into());
            }
        }

        let now = now_secs();
        if now >= last_flush + 10 {
            flush(&store, &mut flows, now, &mut index, index_interval);
            last_flush = now;
            streams.expire(now);
            frags.expire(now);
            ipmap.expire(now);
            dns.expire(now);
        }
        // Persist the traffic index every few minutes instead of every flush.
        if now >= last_index_save + INDEX_SAVE_SECS {
            index.prune(store.oldest_timestamp(), index_interval);
            index.refresh_shared_macs();
            index.saved_at = now;
            if let Err(e) = index.save(&index_path) {
                eprintln!("oafd: index save failed: {e}");
            }
            last_index_save = now;
        }
        if now >= last_push + report_interval {
            let (seen, local, infra, no_host, queued) = unknown.counters();
            eprintln!(
                "oafd: report window: {seen} unidentified ({local} local, {infra} infra, {no_host} no host), {queued} queued | host: sni {sni_hits}, ipmap {ipmap_hits} (size {}), dns {dns_hits}, none {no_host_hits}, tls pkts {tls_pkts}",
                ipmap.len()
            );
            sni_hits = 0;
            ipmap_hits = 0;
            dns_hits = 0;
            no_host_hits = 0;
            tls_pkts = 0;
            if let Some(report) = unknown.take(&db) {
                match crate::push::push(&cfg, &report) {
                    Ok(()) => eprintln!("oafd: reported {} flows", report.flows.len()),
                    Err(e) => eprintln!("oafd: report push failed: {e:#}"),
                }
            }
            last_push = now;
        }
    }
}

fn flush(
    store: &RecordStore,
    flows: &mut BTreeMap<FlowKey, Agg>,
    now: u64,
    index: &mut StatsIndex,
    index_interval: u64,
) {
    for ((src_ip, dst_ip, src_port, dst_port, proto, _appid), agg) in flows.iter() {
        let rec = FlowRecord {
            timestamp: now,
            src_mac: agg.src_mac.clone(),
            src_ip: src_ip.clone(),
            dst_ip: dst_ip.clone(),
            src_port: *src_port,
            dst_port: *dst_port,
            protocol: proto.clone(),
            appid: agg.appid,
            app_name: agg.app_name.clone(),
            bytes: agg.bytes,
            blocked: agg.blocked,
        };
        if let Err(e) = store.append(&rec) {
            eprintln!("oafd: record write failed: {e}");
        }
        index.add(&rec, index_interval);
    }
    flows.clear();
    // Index updates happen in memory per record; see the periodic save below.
}

fn mac_of(frame: &[u8]) -> String {
    if frame.len() >= 12 {
        let m = &frame[6..12];
        format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    } else {
        String::new()
    }
}
