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

/// One flow to analyze in a batch request.
#[derive(Debug, Clone)]
pub struct BatchInput {
    pub id: u32,
    pub proto: String,
    pub dport: u16,
    pub host: Option<String>,
    pub uri: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct BatchItem {
    id: u32,
    app: String,
    #[serde(default)]
    class: String,
    #[serde(default)]
    feature: String,
    #[serde(default)]
    confidence: f64,
    #[serde(default)]
    reason: String,
}

#[derive(Debug, serde::Deserialize)]
struct BatchReply {
    items: Vec<BatchItem>,
}

#[derive(Debug, serde::Deserialize)]
struct IconItem {
    n: String,
    s: String,
}

#[derive(Debug, serde::Deserialize)]
struct IconReply {
    icons: Vec<IconItem>,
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

    /// One chat-completion call, returning the assistant content.
    fn chat(&self, prompt: &str) -> Result<String> {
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
        Ok(content.to_string())
    }

    /// Analyze many flows in **one** model call (much lower token cost than
    /// one request per flow: the system prompt and overhead are paid once).
    pub fn analyze_batch(&self, items: &[BatchInput]) -> Result<Vec<(u32, Suggestion)>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let list = items
            .iter()
            .map(|i| {
                format!(
                    "#{} proto={} dport={} host={} uri={}",
                    i.id,
                    i.proto,
                    i.dport,
                    i.host.as_deref().unwrap_or("*"),
                    i.uri.as_deref().unwrap_or("*"),
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let prompt = format!(
            "Identify these unidentified network flows for a DPI / app-control system.\n\n\
             {list}\n\n\
             Output ONLY one JSON object of the form \
             {{\"items\":[{{\"id\":1,\"app\":\"name\",\"class\":\"category\",\
             \"feature\":\"proto:port:host:uri:payload\",\"confidence\":0.0,\"reason\":\"...\"}}]}} \
             with exactly one item per `#id`, and nothing else — no markdown, no prose. \
             In `feature`, use concrete values where known and `*` for unknown fields, \
             e.g. \"tcp:443:example.com:*:*\"."
        );
        let content = self.chat(&prompt)?;
        let c = strip_code_fence(&content);
        let json = extract_first_json_value(c).unwrap_or(c);
        if let Ok(reply) = serde_json::from_str::<BatchReply>(json) {
            return Ok(to_pairs(reply.items));
        }
        if let Ok(arr) = serde_json::from_str::<Vec<BatchItem>>(json) {
            return Ok(to_pairs(arr));
        }
        eprintln!("oafsrv: AI batch raw content: {content}");
        Err(anyhow!("LLM JSON parse failed (batch)"))
    }

    /// Generate a minimal SVG logo for each app name in **one** model call.
    ///
    /// Token-minimal by design: the input is just the bare name list, the
    /// output uses single-letter keys (`n` name / `s` svg), and each SVG is a
    /// single flat path with a brand colour — approximating the real logo.
    pub fn gen_icons_batch(&self, names: &[String]) -> Result<Vec<(String, String)>> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let list = names.join("\n");
        let prompt = format!(
            "{list}\n\n\
             For each name make a minimal SVG resembling its real logo: one flat \
             single-colour path, brand colour, viewBox 0 0 24 24, no text, no gradients. \
             Output ONLY JSON: {{\"icons\":[{{\"n\":\"Name\",\"s\":\"<svg viewBox=\\\"0 0 24 24\\\"><path fill=\\\"#hex\\\" d=\\\"...\\\"/></svg>\"}}]}}"
        );
        let content = self.chat(&prompt)?;
        let c = strip_code_fence(&content);
        let json = extract_first_json_value(c).unwrap_or(c);
        let reply: IconReply = serde_json::from_str(json)
            .map_err(|e| anyhow!("LLM JSON parse failed (icons): {e}"))?;
        Ok(reply.icons.into_iter().map(|i| (i.n, i.s)).collect())
    }
}

fn to_pairs(items: Vec<BatchItem>) -> Vec<(u32, Suggestion)> {
    items
        .into_iter()
        .map(|b| {
            (
                b.id,
                Suggestion {
                    app: b.app,
                    class: b.class,
                    feature: b.feature,
                    confidence: b.confidence,
                    reason: b.reason,
                },
            )
        })
        .collect()
}

fn strip_code_fence(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_prefix("```json").unwrap_or(s);
    let s = s.strip_prefix("```").unwrap_or(s);
    let s = s.strip_suffix("```").unwrap_or(s);
    s.trim()
}

/// Extract the first balanced JSON value (`{...}` or `[...]`) from `s`.
fn extract_first_json_value(s: &str) -> Option<&str> {
    let start = s.find(['{', '['])?;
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
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&s[start..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_wrapped_array() {
        let s = "Here are the results:\n```json\n{\"items\":[{\"id\":1,\"app\":\"A\"}]}\n```";
        let j = extract_first_json_value(strip_code_fence(s)).unwrap();
        let r: BatchReply = serde_json::from_str(j).unwrap();
        assert_eq!(r.items.len(), 1);
        assert_eq!(r.items[0].app, "A");
    }

    #[test]
    fn extracts_plain_object_with_prose_around() {
        let s = "Sure! {\"app\":\"X\",\"class\":\"c\",\"feature\":\"f\",\"confidence\":0.5,\"reason\":\"r\"} done";
        let j = extract_first_json_value(s).unwrap();
        let sug: Suggestion = serde_json::from_str(j).unwrap();
        assert_eq!(sug.app, "X");
    }
}
