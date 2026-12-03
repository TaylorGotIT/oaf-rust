// SPDX-License-Identifier: MIT
//! Linux NFQUEUE enforcement engine (userspace verdict).
//!
//! Packets reach this via an `iptables`/`nftables` rule such as
//! `iptables -I FORWARD -j NFQUEUE --queue-num 1`. We classify each packet and
//! return ACCEPT or DROP — this is what actually *disables* an application.
//!
//! Netlink byte order: `nlmsghdr` and attribute headers are **native** order;
//! `nfgenmsg.res_id` and the nfqnl payload structs are **big-endian**.

use std::collections::BTreeMap;
use std::os::unix::io::RawFd;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use oaf_core::config::Config;
use oaf_core::feature::db::FeatureDb;
use oaf_core::matcher::MatchContext;
use oaf_core::packet::{parse_raw_ip, ParsedPacket};
use oaf_core::record::{FlowRecord, RecordStore, StatsIndex};
use oaf_core::rule::{app_verdict, Verdict};

const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NF_ACCEPT: u32 = 1;
const NF_DROP: u32 = 0;

/// Native-order u16 (netlink header / attributes).
fn n16(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}
/// Native-order u32 (netlink header).
fn n32(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
/// Big-endian u32 (nfqnl payload structs).
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn push_attr(buf: &mut Vec<u8>, typ: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&typ.to_ne_bytes());
    buf.extend_from_slice(payload);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn header(msg_type: u16, flags: u16, seq: u32, len: u32) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[0..4].copy_from_slice(&len.to_ne_bytes());
    h[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    h[6..8].copy_from_slice(&flags.to_ne_bytes());
    h[8..12].copy_from_slice(&seq.to_ne_bytes());
    h[12..16].copy_from_slice(&0u32.to_ne_bytes());
    h
}

/// NFQUEUE netlink socket.
pub struct Nfqueue {
    fd: RawFd,
    queue: u16,
}

impl Nfqueue {
    pub fn open(queue: u16) -> Result<Self> {
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER);
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("socket(AF_NETLINK) failed (need root)");
            }
            let mut sa: libc::sockaddr_nl = std::mem::zeroed();
            sa.nl_family = libc::AF_NETLINK as u16;
            if libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                let e = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(e).context("bind(AF_NETLINK) failed");
            }
            let mut kaddr: libc::sockaddr_nl = std::mem::zeroed();
            kaddr.nl_family = libc::AF_NETLINK as u16;
            kaddr.nl_pid = 0;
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
            let q = Nfqueue { fd, queue };
            q.bind_queue()?;
            Ok(q)
        }
    }

    fn bind_queue(&self) -> Result<()> {
        let mut buf = vec![0u8; 16];
        buf.push(0); // nfgen_family = AF_UNSPEC
        buf.push(0); // version = NFNETLINK_V0
        buf.extend_from_slice(&self.queue.to_be_bytes()); // res_id (be16)
                                                          // struct nfqnl_msg_config_cmd { __u8 command; __u8 _pad; __be16 pf; }
        push_attr(&mut buf, NFQA_CFG_CMD, &[NFQNL_CFG_CMD_BIND, 0, 0, 0]);
        // struct nfqnl_msg_config_params { __be32 copy_range; __u8 copy_mode; }
        let mut params = Vec::new();
        params.extend_from_slice(&0xFFFFu32.to_be_bytes());
        params.push(2); // NFQNL_COPY_PACKET
        push_attr(&mut buf, NFQA_CFG_PARAMS, &params);
        let len = buf.len() as u32;
        let h = header(
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST | NLM_F_ACK,
            1,
            len,
        );
        buf[0..16].copy_from_slice(&h);
        self.send(&buf)?;

        // Read the ACK so a failed bind surfaces instead of silently dropping.
        let mut ack = vec![0u8; 4096];
        let n = unsafe { libc::recv(self.fd, ack.as_mut_ptr() as *mut libc::c_void, ack.len(), 0) };
        if n >= 20 {
            let mtype = n16(&ack, 4);
            let err = i32::from_ne_bytes([ack[16], ack[17], ack[18], ack[19]]);
            if mtype == 2 && err != 0 {
                bail!(
                    "nfqueue bind failed: {}",
                    std::io::Error::from_raw_os_error(-err)
                );
            }
        }
        Ok(())
    }

    fn send(&self, buf: &[u8]) -> Result<()> {
        let mut kaddr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kaddr.nl_family = libc::AF_NETLINK as u16;
        kaddr.nl_pid = 0;
        let n = unsafe {
            libc::sendto(
                self.fd,
                buf.as_ptr() as *const libc::c_void,
                buf.len(),
                0,
                &kaddr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error()).context("netlink sendto failed");
        }
        Ok(())
    }

    /// Receive one queued packet, classify it, return the verdict + packet.
    /// `None` on timeout (no packet).
    pub fn process(&self, cfg: &Config, db: &FeatureDb) -> Result<Option<(Verdict, ParsedPacket)>> {
        let mut buf = vec![0u8; 65536];
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                return Ok(None);
            }
            return Err(err).context("netlink recv failed");
        }
        buf.truncate(n as usize);

        let mut off = 0usize;
        while off + 16 <= buf.len() {
            let len = n32(&buf, off) as usize;
            if len < 16 || off + len > buf.len() {
                break;
            }
            let mtype = n16(&buf, off + 4);
            if mtype == ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) {
                let mut p = off + 20;
                let end = off + len;
                let mut pkt_id: Option<u32> = None;
                let mut payload: Option<&[u8]> = None;
                while p + 4 <= end {
                    let alen = n16(&buf, p) as usize;
                    let atyp = n16(&buf, p + 2);
                    if alen < 4 || p + alen > end {
                        break;
                    }
                    let data = &buf[p + 4..p + alen];
                    match atyp {
                        NFQA_PACKET_HDR if data.len() >= 4 => pkt_id = Some(be32(data, 0)),
                        NFQA_PAYLOAD => payload = Some(data),
                        _ => {}
                    }
                    p += (alen + 3) & !3;
                }
                if let (Some(id), Some(pay)) = (pkt_id, payload) {
                    if let Some((verdict, pkt)) = classify(cfg, db, pay) {
                        let block = matches!(verdict, Verdict::Block { .. });
                        self.verdict(id, if block { NF_DROP } else { NF_ACCEPT })?;
                        return Ok(Some((verdict, pkt)));
                    }
                    self.verdict(id, NF_ACCEPT)?;
                    return Ok(None);
                }
            }
            off += (len + 3) & !3;
        }
        Ok(None)
    }

    fn verdict(&self, id: u32, v: u32) -> Result<()> {
        let mut buf = vec![0u8; 16];
        buf.push(0);
        buf.push(0);
        buf.extend_from_slice(&self.queue.to_be_bytes());
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&v.to_be_bytes());
        hdr.extend_from_slice(&id.to_be_bytes());
        push_attr(&mut buf, NFQA_VERDICT_HDR, &hdr);
        let len = buf.len() as u32;
        let h = header(
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT,
            NLM_F_REQUEST,
            2,
            len,
        );
        buf[0..16].copy_from_slice(&h);
        self.send(&buf)
    }
}

impl Drop for Nfqueue {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

fn classify(cfg: &Config, db: &FeatureDb, packet: &[u8]) -> Option<(Verdict, ParsedPacket)> {
    let Ok(Some(pkt)) = parse_raw_ip(packet) else {
        return None;
    };
    let ctx = MatchContext {
        protocol: pkt.protocol,
        dest_port: Some(oaf_core::filter::service_port(
            &pkt.dst_ip,
            pkt.src_port,
            pkt.dst_port,
        )),
        payload: &pkt.payload,
        host: pkt.host.as_deref(),
        uri: pkt.uri.as_deref(),
    };
    let verdict = app_verdict(cfg, db.match_app(&ctx));
    Some((verdict, pkt))
}

struct Agg {
    appid: u32,
    app_name: String,
    bytes: u64,
    blocked: bool,
}

type FlowKey = (String, String, u16, u16, String, u32);

/// How often the in-memory traffic index is written back to disk.
const INDEX_SAVE_SECS: u64 = 300;

/// Run the NFQUEUE engine forever: verdict each packet and record flows.
pub fn run(cfg: &Config, db: &FeatureDb, queue: u16) -> Result<()> {
    if queue == 0 {
        bail!("nfqueue number must be non-zero");
    }
    let q = Nfqueue::open(queue)?;
    let store = RecordStore::with_options(
        &cfg.record.data_path,
        cfg.record.enable,
        cfg.record.max_file_bytes,
        cfg.record.history_data_size as usize,
    )
    .with_index_interval(cfg.record.index_interval_secs);
    eprintln!(
        "oafd: nfqueue engine on queue {queue} ({} apps, appfilter={})",
        db.app_count(),
        cfg.appfilter.enable
    );

    // Traffic index kept in memory and persisted periodically (see live.rs).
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
    let mut last_push = now_secs();
    let mut streams = oaf_core::stream::StreamCache::new();
    let mut appcache = oaf_core::appcache::AppCache::new();
    let mut ipmap = oaf_core::ipmap::IpDomainCache::new().with_ttl(cfg.global.dns_ttl_secs);
    let mut dns = oaf_core::dns::DnsCorrelator::new();
    let report_interval = cfg.global.report_interval_secs.max(10);
    let mut dropped = 0u64;
    loop {
        if crate::rules::shutdown_requested() {
            return Ok(());
        }
        if let Some((verdict, pkt)) = q.process(cfg, db)? {
            let now = now_secs();
            // DNS responses teach (client, resolved IP) -> domain.
            // Done *before* the local_ips / broadcast filters so the router's
            // own DNS replies still populate the map.
            if pkt.src_port == 53 {
                if let Some(msg) = oaf_core::dns::parse_dns(&pkt.payload) {
                    dns.learn(
                        &pkt.dst_ip,
                        &msg,
                        cfg.global.dns_ttl_secs.min(u32::MAX as u64) as u32,
                        now,
                    );
                    // A local caching resolver (dnsmasq) answers the router, so
                    // the per-client key never matches the LAN client: also feed
                    // the global IP -> domain map.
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
            let blocked = matches!(verdict, Verdict::Block { .. });
            if blocked {
                dropped += 1;
            }
            // Always feed the stream cache: it both reassembles split
            // ClientHellos and remembers the host for later packets.
            let sni = streams.feed(&pkt, now).or_else(|| pkt.host.clone());
            if let Some(s) = &sni {
                ipmap.observe(&pkt.dst_ip, s, now);
            }
            // SNI first, then the IP->domain cache, then the per-client DNS map.
            let host = sni
                .or_else(|| ipmap.lookup(&pkt.dst_ip, now).map(str::to_string))
                .or_else(|| {
                    dns.lookup(&pkt.src_ip, &pkt.dst_ip, now)
                        .map(str::to_string)
                });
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
            // Flow-level binding: a known flow also labels its return direction.
            let matched = db.match_app(&ctx);
            let (appid, app_name) = match matched {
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
            // Remember whether the flow was genuinely identified: the port
            // fallback only labels the protocol, so a fallback result must
            // still be offered to the review queue.
            let unidentified = appid == 0;
            // Last resort: classify by well-known port.
            let (appid, app_name) = if appid == 0 {
                let sp = oaf_core::filter::service_port(&pkt.dst_ip, pkt.src_port, pkt.dst_port);
                match oaf_core::filter::port_fallback(&pkt.protocol.to_string(), sp) {
                    Some((id, name)) => (id, name.to_string()),
                    None => (appid, app_name),
                }
            } else {
                (appid, app_name)
            };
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
                bytes: 0,
                blocked,
            });
            entry.bytes += pkt.payload.len() as u64 + 40;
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

        let now = now_secs();
        if now >= last_flush + 10 {
            flush(&store, &mut flows, now, &mut index, index_interval);
            last_flush = now;
            streams.expire(now);
            if dropped > 0 {
                eprintln!("oafd: nfqueue dropped {dropped} packets so far");
            }
        }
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
            if seen > 0 {
                eprintln!(
                    "oafd: report window: {seen} unidentified ({local} local, {infra} infra, {no_host} no host), {queued} queued"
                );
            }
            if let Some(report) = unknown.take(db) {
                match crate::push::push(cfg, &report) {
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
            src_mac: String::new(),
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
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
