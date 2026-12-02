// SPDX-License-Identifier: MIT
//! Per-flow application binding.
//!
//! Once a flow is identified, the result is remembered for **both directions**
//! so the return traffic — which carries no SNI/Host — inherits the same app.
//! This removes the bulk of "unknown" flows on the server-to-client direction.
//!
//! Keys are hashed to `u64` instead of storing the addresses: the lookup runs on
//! the packet path and must not allocate.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};

/// `(appid, app name, expiry)`
type Binding = (u32, String, u64);

/// Maps a 5-tuple to the app identified for that flow.
#[derive(Debug)]
pub struct AppCache {
    map: HashMap<u64, Binding>,
    ttl: u64,
    max: usize,
}

fn flow_key(src: &str, sport: u16, dst: &str, dport: u16) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    src.hash(&mut h);
    sport.hash(&mut h);
    dst.hash(&mut h);
    dport.hash(&mut h);
    h.finish()
}

impl AppCache {
    pub fn new() -> Self {
        AppCache {
            map: HashMap::new(),
            ttl: 600,
            max: 50_000,
        }
    }

    /// Override the entry TTL in seconds (default 600).
    pub fn with_ttl(mut self, ttl: u64) -> Self {
        self.ttl = ttl.max(1);
        self
    }

    /// Remember `appid`/`name` for this flow, keyed in both directions.
    #[allow(clippy::too_many_arguments)]
    pub fn remember(
        &mut self,
        src: &str,
        sport: u16,
        dst: &str,
        dport: u16,
        appid: u32,
        name: &str,
        now: u64,
    ) {
        let expiry = now.saturating_add(self.ttl);
        let entry = (appid, name.to_string(), expiry);
        self.map
            .insert(flow_key(src, sport, dst, dport), entry.clone());
        self.map.insert(flow_key(dst, dport, src, sport), entry);
        if self.map.len() > self.max {
            self.expire(now);
        }
    }

    /// Look up the app bound to this flow (either direction).
    pub fn lookup(
        &self,
        src: &str,
        sport: u16,
        dst: &str,
        dport: u16,
        now: u64,
    ) -> Option<(u32, String)> {
        let (appid, name, expiry) = self.map.get(&flow_key(src, sport, dst, dport))?;
        if *expiry <= now {
            return None;
        }
        Some((*appid, name.clone()))
    }

    /// Drop expired entries.
    pub fn expire(&mut self, now: u64) {
        self.map.retain(|_, (_, _, exp)| *exp > now);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl Default for AppCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_both_directions() {
        let mut c = AppCache::new();
        c.remember("10.0.0.1", 50000, "1.2.3.4", 443, 7, "Web", 100);
        // forward
        assert_eq!(
            c.lookup("10.0.0.1", 50000, "1.2.3.4", 443, 100),
            Some((7, "Web".to_string()))
        );
        // return direction inherits the same app
        assert_eq!(
            c.lookup("1.2.3.4", 443, "10.0.0.1", 50000, 100),
            Some((7, "Web".to_string()))
        );
        // expired
        assert_eq!(c.lookup("10.0.0.1", 50000, "1.2.3.4", 443, 1000), None);
    }

    #[test]
    fn different_flows_do_not_collide() {
        let mut c = AppCache::new();
        c.remember("10.0.0.1", 50000, "1.2.3.4", 443, 7, "Web", 100);
        assert_eq!(c.lookup("10.0.0.1", 50001, "1.2.3.4", 443, 100), None);
        assert_eq!(c.lookup("10.0.0.1", 50000, "1.2.3.5", 443, 100), None);
    }
}
