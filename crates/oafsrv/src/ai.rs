// SPDX-License-Identifier: MIT
//! Server-side LLM analysis (OpenAI-compatible chat completions).
//!
//! Configured via environment variables:
//!   OAFSRV_AI_KEY        API key (required to enable AI)
//!   OAFSRV_AI_ENDPOINT   default https://api.deepseek.com/v1/chat/completions
//!   OAFSRV_AI_MODEL      default deepseek-chat
//!   OAFSRV_AI_INSECURE   "1" to skip TLS verification
//!   OAFSRV_AI_CA         custom CA bundle (PEM)

use anyhow::{anyhow, Result};
use serde_json::json;

use oaf_core::client::TlsOptions;

/// Runtime AI configuration for the server.
#[derive(Debug, Clone)]
pub struct AiConfig {
    pub endpoint: String,
    pub api_key: String,
    pub model: String,
    pub tls: TlsOptions,
}

/// A parsed suggestion returned by the model.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Suggestion {
    pub app: String,
    pub class: String,
    pub feature: String,
    pub confidence: f64,
    pub reason: String,
}

impl AiConfig {
    /// Build from the environment; returns `None` when no key is configured.
    pub fn from_env() -> Option<Self> {
        let api_key = std::env::var("OAFSRV_AI_KEY").ok()?;
        let endpoint = std::env::var("OAFSRV_AI_ENDPOINT")
            .unwrap_or_else(|_| "https://api.deepseek.com/v1/chat/completions".into());
        let model = std::env::var("OAFSRV_AI_MODEL").unwrap_or_else(|_| "deepseek-chat".into());
        let tls = TlsOptions {
            insecure: std::env::var("OAFSRV_AI_INSECURE")
                .map(|v| v == "1")
                .unwrap_or(false),
            ca_file: std::env::var("OAFSRV_AI_CA")
                .ok()
                .map(std::path::PathBuf::from),
        };
        Some(AiConfig {
            endpoint,
            api_key,
            model,
            tls,
        })
    }

    /// Ask the model for a signature suggestion for one flow.
    pub fn analyze(
        &self,
        proto: &str,
        dport: u16,
        host: Option<&str>,
        uri: Option<&str>,
        fp: Option<&str>,
    ) -> Result<Suggestion> {
        let prompt = format!(
            "Identify this unidentified network flow for a DPI / app-control system.\n\
             proto={}\ndport={}\nhost={}\nuri={}\npayload_sha256={}\n\n\
             IMPORTANT: output exactly one JSON object and nothing else — no \
             markdown fences, no numbering, no explanation before or after.\n\
             Shape: \
             {{\"app\":\"name\",\"class\":\"category\",\"feature\":\"proto:port:host:uri:payload\",\
             \"confidence\":0.0,\"reason\":\"...\"}}. \
             In `feature`, use concrete values where known and `*` for unknown fields, \
             e.g. \"tcp:443:example.com:/api/*:*\".",
            proto,
            dport,
            host.unwrap_or("*"),
            uri.unwrap_or("*"),
            fp.unwrap_or("*"),
        );

        let body = json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are a network DPI signature analyst. Output strict JSON only."},
                {"role": "user", "content": prompt}
            ],
            "temperature": 0,
            "response_format": {"type": "json_object"}
        });
        let body = serde_json::to_vec(&body)?;
        let auth = format!("Bearer {}", self.api_key);
        let headers = [
            ("Content-Type", "application/json"),
            ("Authorization", auth.as_str()),
        ];
        let resp = oaf_core::client::request(&self.tls, "POST", &self.endpoint, &body, &headers)?;

        let v: serde_json::Value = serde_json::from_slice(&resp)?;
        let content = v["choices"][0]["message"]["content"]
            .as_str()
            .ok_or_else(|| anyhow!("unexpected LLM response (no choices[0].message.content)"))?;
        let content = strip_code_fence(content);
        // Models sometimes wrap the object in prose or extra fences: take the
        // first complete JSON object instead of trusting the whole payload.
        let json = extract_first_json_object(content).unwrap_or(content);
        match serde_json::from_str(json) {
            Ok(s) => Ok(s),
            Err(e) => {
                eprintln!("oafsrv: AI raw content: {content}");
                Err(anyhow!("LLM JSON parse failed: {e}"))
            }
        }
    }
}

/// Extract the first balanced `{...}` object from `s` (string-aware).
fn extract_first_json_object(s: &str) -> Option<&str> {
    let start = s.find('{')?;
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, &c) in bytes.iter().enumerate().skip(start) {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[start..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_code_fence(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_prefix("```json").unwrap_or(s);
    let s = s.strip_prefix("```").unwrap_or(s);
    let s = s.strip_suffix("```").unwrap_or(s);
    s.trim()
}
