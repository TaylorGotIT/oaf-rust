// SPDX-License-Identifier: MIT
//! Unified output rendering: table / json / yaml / plain.
//!
//! Table rendering is implemented manually (no terminal/Windows-specific
//! dependencies) so the whole tool builds with a bare GNU/rust-lld toolchain
//! and remains trivially portable to Linux.

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "lower")]
pub enum OutputFormat {
    Table,
    Json,
    Yaml,
    Plain,
}

/// Render a JSON value in the requested format.
pub fn render(value: &Value, fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Json => serde_json::to_string_pretty(value).unwrap_or_else(|e| e.to_string()),
        OutputFormat::Yaml => serde_yaml::to_string(value).unwrap_or_else(|e| e.to_string()),
        OutputFormat::Table => render_table(value),
        OutputFormat::Plain => render_plain(value),
    }
}

/// Longest cell text kept in a table; longer values are elided. Prevents a
/// huge JSON field (e.g. a whole `report` array) from blowing up the table.
const MAX_CELL: usize = 200;

fn truncate_cell(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

fn cell_str(v: &Value) -> String {
    let s = match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(a) => serde_json::to_string(a).unwrap_or_default(),
        Value::Object(o) => serde_json::to_string(o).unwrap_or_default(),
    };
    truncate_cell(&s, MAX_CELL)
}

fn visible_len(s: &str) -> usize {
    s.chars().count()
}

fn render_table(v: &Value) -> String {
    match v {
        Value::Array(items) if !items.is_empty() => {
            let mut keys: Vec<String> = Vec::new();
            for item in items {
                if let Value::Object(map) = item {
                    for k in map.keys() {
                        if !keys.contains(k) {
                            keys.push(k.clone());
                        }
                    }
                }
            }
            if keys.is_empty() {
                return items.iter().map(cell_str).collect::<Vec<_>>().join("\n");
            }
            let mut rows: Vec<Vec<String>> = Vec::new();
            for item in items {
                let mut row = Vec::new();
                if let Value::Object(map) = item {
                    for k in &keys {
                        row.push(cell_str(map.get(k).unwrap_or(&Value::Null)));
                    }
                } else {
                    row.push(cell_str(item));
                }
                rows.push(row);
            }
            render_table_rows(&keys, &rows)
        }
        Value::Object(map) => {
            let keys = vec!["key".to_string(), "value".to_string()];
            let rows: Vec<Vec<String>> = map
                .iter()
                .map(|(k, val)| vec![k.clone(), cell_str(val)])
                .collect();
            render_table_rows(&keys, &rows)
        }
        other => render_plain(other),
    }
}

fn render_table_rows(headers: &[String], rows: &[Vec<String>]) -> String {
    let ncols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| visible_len(h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < ncols {
                widths[i] = widths[i].max(visible_len(cell));
            }
        }
    }
    let mut out = String::new();

    let header_line = headers
        .iter()
        .enumerate()
        .map(|(i, h)| format!("{:<w$}", h, w = widths[i]))
        .collect::<Vec<_>>()
        .join("  ");
    out.push_str(&header_line);
    out.push('\n');

    let sep = widths
        .iter()
        .map(|w| "-".repeat(*w))
        .collect::<Vec<_>>()
        .join("  ");
    out.push_str(&sep);
    out.push('\n');

    for row in rows {
        let line = (0..ncols)
            .map(|i| {
                let cell = row.get(i).map(|s| s.as_str()).unwrap_or("");
                format!("{:<w$}", cell, w = widths[i])
            })
            .collect::<Vec<_>>()
            .join("  ");
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn render_plain(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) => {
            let mut out = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(&render_plain(item));
            }
            out
        }
        Value::Object(map) => {
            let mut out = String::new();
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                match val {
                    Value::Object(_) | Value::Array(_) => {
                        out.push_str(&format!("{k}:\n{}", render_plain(val)));
                    }
                    _ => out.push_str(&format!("{k}: {}", render_plain(val))),
                }
            }
            out
        }
    }
}
