// SPDX-License-Identifier: MIT
//! oaf-core: the cross-platform engine for OAF-Rust.
//!
//! A pure-Rust library implementing DPI-based application identification
//! (feature database, signature matcher), policy rules, and flow records,
//! plus a dependency-free packet/pcap parser. It has no OpenWrt/UCI/kernel-
//! module dependencies and is driven by the `oafctl` command-line front end.

pub mod appcache;
pub mod capture;
pub mod client;
pub mod config;
pub mod dns;
pub mod error;
pub mod feature;
pub mod filter;
pub mod frag;
pub mod hash;
pub mod ipmap;
pub mod matcher;
pub mod model;
pub mod oui;
pub mod packet;
pub mod pcap;
#[cfg(feature = "pcapng")]
pub mod pcapng;
pub mod record;
pub mod report;
pub mod rule;
pub mod stream;

pub use error::{OafError, Result};
