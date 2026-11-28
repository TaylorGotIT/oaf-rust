// SPDX-License-Identifier: MIT
//! LLM-assisted signature suggestions for unidentified flows.
//!
//! Talks to any OpenAI-compatible `/chat/completions` endpoint (DeepSeek,
//! OpenAI, vLLM, Ollama, ...) and asks for a JSON signature suggestion per flow.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// One AI suggestion for an unidentified flow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Suggestion {
    pub app: String,
    pub class: String,
    pub feature: String,
    pub confidence: f64,
    pub reason: String,
}

/// A candidate as returned by `GET /v1/candidates` on the signature server.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteCandidate {
    pub id: String,
    pub proto: String,
    pub dport: u16,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub uri_prefix: Option<String>,
    #[serde(default)]
    pub payload_fingerprint: Option<String>,
}

/// OpenAI-compatible chat-completions client.
pub struct AiClient {
    endpoint: String,
    api_key: String,
    model: String,
}

impl AiClient {
    pub fn new(endpoint: &str, api_key: &str, model: &str) -> Self {
        AiClient {
            endpoint: endpoint.to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
        }
    }

    /// Ask the model for a signature suggestion for one flow.
    pub fn analyze_fields(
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
             Reply with JSON only, shape: \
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
        let resp = crate::http_request_h("POST", &self.endpoint, &body, &headers)?;

        let v: serde_json::Value = serde_json::from_slice(&resp)?;
        let content = v["choices"][0]["message"]["content"]
            .as_str()
            .ok_or_else(|| {
                anyhow!(
                    "unexpected LLM response (no choices[0].message.content): {}",
                    String::from_utf8_lossy(&resp)
                )
            })?;
        let content = strip_code_fence(content);
        let suggestion: Suggestion = serde_json::from_str(content)?;
        Ok(suggestion)
    }
}

/// Some models wrap JSON in a ```json fence despite `response_format`.
fn strip_code_fence(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_prefix("```json").unwrap_or(s);
    let s = s.strip_prefix("```").unwrap_or(s);
    let s = s.strip_suffix("```").unwrap_or(s);
    s.trim()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn mock_server(response_body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}/v1/chat/completions")
    }

    #[test]
    fn parses_openai_style_response() {
        let endpoint = mock_server(
            r#"{"choices":[{"message":{"content":"{\"app\":\"Example\",\"class\":\"Tools\",\"feature\":\"tcp:443:example.com:*:*\",\"confidence\":0.9,\"reason\":\"http api\"}"}}]}"#,
        );
        let client = AiClient::new(&endpoint, "test-key", "test-model");
        let sug = client
            .analyze_fields("tcp", 443, Some("example.com"), Some("/api"), Some("abc"))
            .unwrap();
        assert_eq!(sug.app, "Example");
        assert_eq!(sug.class, "Tools");
        assert_eq!(sug.feature, "tcp:443:example.com:*:*");
        assert!(sug.confidence > 0.0);
    }

    #[test]
    fn strip_code_fence_works() {
        assert_eq!(strip_code_fence("```json\n{}\n```"), "{}");
        assert_eq!(strip_code_fence("{\"a\":1}"), "{\"a\":1}");
    }
}
