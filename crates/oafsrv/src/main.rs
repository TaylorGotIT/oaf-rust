// SPDX-License-Identifier: MIT
//! oafsrv — the OAF-Rust signature maintenance server (pure Rust).
//!
//! Endpoints:
//!   POST /v1/report       ingest a terminal report
//!   GET  /v1/candidates   list aggregated unidentified-flow candidates
//!   POST /v1/approve      approve a candidate as a signature
//!   POST /v1/publish      build + encrypt + sign (manifest) the bundle
//!   GET  /v1/manifest     serve the current manifest
//!   GET  /v1/feature.bin  serve the encrypted bundle
//!
//! Usage: oafsrv [data-dir] [bind-addr] [sign-key-hex]
//!   data-dir     default "oafsrv-data"
//!   bind-addr    default "127.0.0.1:8700"
//!   sign-key-hex optional 64-char HMAC key for signing manifests

mod ai;
mod http;
mod store;

use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use serde_json::{json, Value};

use store::{AnnotateReq, AppDeleteReq, AppUpsertReq, ApproveReq, DeleteCandidatesReq, Store};

/// Embedded single-page review console.
const INDEX_HTML: &str = include_str!("index.html");

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let data_dir = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "oafsrv-data".to_string());
    let addr = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:8700".to_string());
    let sign_key_arg = args
        .get(3)
        .cloned()
        .or_else(|| std::env::var("OAFSRV_SIGN_KEY").ok());
    let sign_key = match sign_key_arg {
        Some(s) => match oaf_core::hash::parse_hex_32(&s) {
            Some(k) => Some(k),
            None => bail!("invalid sign key: must be exactly 64 hex chars"),
        },
        None => None,
    };

    let ai = ai::AiConfig::from_env();
    let store = Arc::new(Mutex::new(Store::new(data_dir, sign_key, ai)));
    store.lock().unwrap().init()?;

    http::serve(&addr, move |req| route(&store, req))?;
    Ok(())
}

fn route(store: &Mutex<Store>, req: http::Request) -> http::Response {
    let store = store.lock().unwrap();
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => http::Response::html(200, INDEX_HTML),
        ("POST", "/v1/report") => ingest(&store, &req.body),
        ("GET", "/v1/candidates") => candidates(&store),
        ("POST", "/v1/approve") => approve(&store, &req.body),
        ("POST", "/v1/annotate") => annotate(&store, &req.body),
        ("POST", "/v1/approve-batch") => approve_batch(&store, &req.body),
        ("POST", "/v1/candidates/delete") => delete_candidates(&store, &req.body),
        ("POST", "/v1/analyze") => analyze(&store),
        ("GET", "/v1/icons") => icons_get(&store),
        ("POST", "/v1/icons") => icons_set(&store, &req.body),
        ("POST", "/v1/icons/delete") => icons_delete(&store, &req.body),
        ("POST", "/v1/icons/ai") => icons_ai(&store),
        ("GET", "/v1/apps") => apps(&store),
        ("POST", "/v1/apps") => upsert_app(&store, &req.body),
        ("POST", "/v1/apps/delete") => delete_app(&store, &req.body),
        ("POST", "/v1/publish") => publish(&store),
        ("POST", "/v1/features/merge") => merge_features(&store),
        ("GET", "/v1/manifest") => manifest(&store),
        ("GET", "/v1/feature.bin") => feature_bin(&store, &req.peer, req.user_agent.as_deref()),
        ("GET", "/v1/syncs") => syncs(&store),
        _ => http::Response::not_found(),
    }
}

fn ingest(store: &Store, body: &[u8]) -> http::Response {
    match serde_json::from_slice::<oaf_core::report::Report>(body) {
        Ok(report) => match store.ingest(&report) {
            Ok(n) => ok(json!({ "ok": true, "received": n })),
            Err(e) => err(500, &format!("{e}")),
        },
        Err(e) => err(400, &format!("bad report: {e}")),
    }
}

fn candidates(store: &Store) -> http::Response {
    match store.candidates() {
        Ok(v) => ok(json!(v)),
        Err(e) => err(500, &format!("{e}")),
    }
}

/// Collapse CDN hostnames in the library into registrable domains and add the
/// missing transport for `:443:` signatures.
fn merge_features(store: &Store) -> http::Response {
    match store.merge_library() {
        Ok(r) => {
            let published = store.publish().ok().map(|m| m.app_count);
            ok(json!({
                "ok": true,
                "features_before": r.features_before,
                "features_after": r.features_after,
                "candidates_pruned": r.candidates_pruned,
                "appids_remapped": r.appids_remapped,
                "conflicts": r.conflicts,
                "apps": published,
            }))
        }
        Err(e) => err(500, &format!("{e}")),
    }
}

fn approve(store: &Store, body: &[u8]) -> http::Response {
    match serde_json::from_slice::<ApproveReq>(body) {
        Ok(req) => match store
            .approve(&req)
            .and_then(|()| store.publish().map(|_| ()))
        {
            Ok(()) => ok(json!({ "ok": true })),
            Err(e) => err(400, &format!("{e}")),
        },
        Err(e) => err(400, &format!("bad approve request: {e}")),
    }
}

fn annotate(store: &Store, body: &[u8]) -> http::Response {
    match serde_json::from_slice::<AnnotateReq>(body) {
        Ok(req) => match store.annotate(&req) {
            Ok(()) => ok(json!({ "ok": true })),
            Err(e) => err(400, &format!("{e}")),
        },
        Err(e) => err(400, &format!("bad annotate request: {e}")),
    }
}

fn analyze(store: &Store) -> http::Response {
    match store.analyze() {
        Ok(n) => ok(json!({ "ok": true, "analyzed": n })),
        Err(e) => err(500, &format!("{e}")),
    }
}

fn icons_get(store: &Store) -> http::Response {
    ok(json!(store.icons()))
}

fn icons_set(store: &Store, body: &[u8]) -> http::Response {
    let v: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return err(400, &format!("bad json: {e}")),
    };
    let name = v["name"].as_str().unwrap_or("").trim();
    let svg = v["svg"].as_str().unwrap_or("").trim();
    if name.is_empty() || !svg.starts_with("<svg") {
        return err(400, "name and an <svg> payload are required");
    }
    match store.set_icon(name, svg) {
        Ok(()) => ok(json!({ "ok": true })),
        Err(e) => err(500, &format!("{e}")),
    }
}

fn icons_delete(store: &Store, body: &[u8]) -> http::Response {
    let v: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return err(400, &format!("bad json: {e}")),
    };
    let name = v["name"].as_str().unwrap_or("").trim();
    if name.is_empty() {
        return err(400, "name is required");
    }
    match store.delete_icon(name) {
        Ok(()) => ok(json!({ "ok": true })),
        Err(e) => err(500, &format!("{e}")),
    }
}

fn icons_ai(store: &Store) -> http::Response {
    let names = match store.apps_without_icon() {
        Ok(n) => n,
        Err(e) => return err(500, &format!("{e}")),
    };
    if names.is_empty() {
        return ok(json!({ "ok": true, "generated": 0 }));
    }
    let ai = match store.ai_config() {
        Some(a) => a,
        None => return err(400, "AI is not configured (set OAFSRV_AI_KEY)"),
    };
    let mut generated = 0usize;
    // Chunk only to bound the model context; still one call per chunk.
    for chunk in names.chunks(25) {
        match ai.gen_icons_batch(chunk) {
            Ok(pairs) => {
                let map: std::collections::BTreeMap<String, String> = pairs.into_iter().collect();
                generated += map.len();
                if let Err(e) = store.set_icons_ai(&map) {
                    return err(500, &format!("{e}"));
                }
            }
            Err(e) => return err(500, &format!("{e}")),
        }
    }
    ok(json!({ "ok": true, "generated": generated }))
}

fn apps(store: &Store) -> http::Response {
    match store.list_apps() {
        Ok(v) => ok(json!(v)),
        Err(e) => err(500, &format!("{e}")),
    }
}

fn upsert_app(store: &Store, body: &[u8]) -> http::Response {
    match serde_json::from_slice::<AppUpsertReq>(body) {
        Ok(req) => match store.upsert_app(&req) {
            Ok(()) => ok(json!({ "ok": true })),
            Err(e) => err(400, &format!("{e}")),
        },
        Err(e) => err(400, &format!("bad app request: {e}")),
    }
}

fn approve_batch(store: &Store, body: &[u8]) -> http::Response {
    match serde_json::from_slice::<Vec<ApproveReq>>(body) {
        Ok(reqs) => match store.approve_batch(&reqs) {
            Ok((n, errors)) => ok(json!({ "ok": true, "approved": n, "errors": errors })),
            Err(e) => err(500, &format!("{e}")),
        },
        Err(e) => err(400, &format!("bad approve-batch request: {e}")),
    }
}

fn delete_candidates(store: &Store, body: &[u8]) -> http::Response {
    match serde_json::from_slice::<DeleteCandidatesReq>(body) {
        Ok(req) => match store.delete_candidates(&req.ids) {
            Ok(n) => ok(json!({ "ok": true, "deleted": n })),
            Err(e) => err(500, &format!("{e}")),
        },
        Err(e) => err(400, &format!("bad candidates delete request: {e}")),
    }
}

fn delete_app(store: &Store, body: &[u8]) -> http::Response {
    match serde_json::from_slice::<AppDeleteReq>(body) {
        Ok(req) => {
            let ids = match (req.ids, req.id) {
                (Some(ids), _) => ids,
                (None, Some(id)) => vec![id],
                (None, None) => return err(400, "missing id or ids"),
            };
            match store.delete_apps(&ids) {
                Ok(n) => ok(json!({ "ok": true, "deleted": n })),
                Err(e) => err(500, &format!("{e}")),
            }
        }
        Err(e) => err(400, &format!("bad app delete request: {e}")),
    }
}

fn publish(store: &Store) -> http::Response {
    match store.publish() {
        Ok(m) => ok(json!(m)),
        Err(e) => err(500, &format!("{e}")),
    }
}

fn manifest(store: &Store) -> http::Response {
    match store.manifest() {
        Some(m) => ok(json!(m)),
        None => http::Response::not_found(),
    }
}

fn feature_bin(store: &Store, ip: &str, ua: Option<&str>) -> http::Response {
    match store.feature_bin() {
        Some(bin) => {
            // Record the client sync (who pulled which version when).
            let version = store.manifest().map(|m| m.version).unwrap_or_default();
            if let Err(e) = store.record_sync(ip, ua, &version) {
                eprintln!("oafsrv: failed to record sync: {e}");
            }
            http::Response::binary(200, bin)
        }
        None => http::Response::not_found(),
    }
}

fn syncs(store: &Store) -> http::Response {
    match store.list_syncs(200) {
        Ok(v) => ok(json!(v)),
        Err(e) => err(500, &format!("{e}")),
    }
}

fn ok(v: Value) -> http::Response {
    http::Response::json(200, serde_json::to_vec(&v).unwrap_or_default())
}

fn err(status: u16, msg: &str) -> http::Response {
    let v = json!({ "error": msg });
    http::Response::json(status, serde_json::to_vec(&v).unwrap_or_default())
}
