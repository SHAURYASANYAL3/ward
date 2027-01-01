//! Zero-dependency JSON-RPC 2.0 Language Server Protocol (LSP) server over stdio.
//!
//! Supports `initialize`, `shutdown`, `exit`, `didOpen`/`didChange`/`didClose`
//! diagnostics, `textDocument/hover`, and `textDocument/completion`.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, Write};

use crate::vm::Value;
use crate::{checker, json, lexer, parser, vm};

const KEYWORDS: &[&str] = &[
    "allow", "let", "mut", "if", "else", "for", "in", "while", "break", "continue", "try", "catch",
    "fn", "uses", "return", "true", "false", "null", "import",
];

const BUILTINS: &[(&str, &str)] = &[
    ("fs.read", "Read UTF-8 text file (requires `allow fs.read`)"),
    (
        "fs.write",
        "Write UTF-8 text file (requires `allow fs.write`)",
    ),
    (
        "fs.append",
        "Append UTF-8 text to file (requires `allow fs.write`)",
    ),
    (
        "fs.read_chunk",
        "Read binary chunk as byte list (requires `allow fs.read`)",
    ),
    (
        "fs.write_bytes",
        "Write byte list to file (requires `allow fs.write`)",
    ),
    (
        "fs.exists",
        "Check if path exists (requires `allow fs.read`)",
    ),
    (
        "fs.list",
        "List directory entries (requires `allow fs.read`)",
    ),
    (
        "fs.glob",
        "Recursively match files (requires `allow fs.read`)",
    ),
    (
        "env.get",
        "Read environment variable (requires `allow env.read`)",
    ),
    (
        "http.get",
        "HTTP GET with SSRF protection (requires `allow net.get`)",
    ),
    (
        "http.request",
        "HTTP request with SSRF protection (requires `allow net.get`)",
    ),
    (
        "http.serve",
        "Loopback static file server (requires `allow net.serve`)",
    ),
    ("json.parse", "Parse RFC 8259 JSON string into Ward values"),
    ("json.stringify", "Serialize Ward value to JSON string"),
    (
        "regex.match",
        "Check regex match: `regex.match(pattern, text)`",
    ),
    (
        "regex.find",
        "Find first regex match: `regex.find(pattern, text)`",
    ),
    (
        "regex.replace",
        "Replace regex matches: `regex.replace(pattern, text, repl)`",
    ),
    ("crypto.sha256", "Compute lowercase hex SHA-256 digest"),
    ("par.map", "Run function concurrently across list items"),
    (
        "exec",
        "Spawn binary with explicit argv list (requires `allow exec`)",
    ),
    ("print", "Print values to stdout"),
    ("range", "Generate integer range list"),
];

pub fn run_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut docs: HashMap<String, String> = HashMap::new();
    let mut shutdown_requested = false;

    while let Some(body) = read_message(&mut reader)? {
        let Ok(msg) = json::parse(&body) else {
            continue;
        };
        let method = get_str(&msg, "method").unwrap_or_default();
        let id = get_field(&msg, "id");
        let params = get_field(&msg, "params");

        match method.as_str() {
            "initialize" => {
                let result = obj(vec![
                    (
                        "capabilities",
                        obj(vec![
                            ("textDocumentSync", Value::Int(1)),
                            ("hoverProvider", Value::Bool(true)),
                            (
                                "completionProvider",
                                obj(vec![(
                                    "triggerCharacters",
                                    arr(vec![Value::Str(".".into())]),
                                )]),
                            ),
                        ]),
                    ),
                    (
                        "serverInfo",
                        obj(vec![
                            ("name", Value::Str("ward-lsp".into())),
                            ("version", Value::Str(env!("CARGO_PKG_VERSION").into())),
                        ]),
                    ),
                ]);
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, result)?;
                }
            }
            "shutdown" => {
                shutdown_requested = true;
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, Value::Null)?;
                }
            }
            "exit" => {
                return if shutdown_requested {
                    Ok(())
                } else {
                    Err("LSP exited before shutdown request".into())
                };
            }
            "textDocument/didOpen" => {
                if let Some(p) = params {
                    if let Some(td) = get_field(&p, "textDocument") {
                        if let (Some(uri), Some(text)) = (get_str(&td, "uri"), get_str(&td, "text"))
                        {
                            docs.insert(uri.clone(), text.clone());
                            publish_diagnostics(&mut writer, &uri, &text)?;
                        }
                    }
                }
            }
            "textDocument/didChange" => {
                if let Some(p) = params {
                    if let Some(td) = get_field(&p, "textDocument") {
                        if let Some(uri) = get_str(&td, "uri") {
                            if let Some(Value::List(changes)) = get_field(&p, "contentChanges") {
                                if let Some(last) = changes.last() {
                                    if let Some(text) = get_str(last, "text") {
                                        docs.insert(uri.clone(), text.clone());
                                        publish_diagnostics(&mut writer, &uri, &text)?;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "textDocument/didClose" => {
                if let Some(p) = params {
                    if let Some(td) = get_field(&p, "textDocument") {
                        if let Some(uri) = get_str(&td, "uri") {
                            docs.remove(&uri);
                            write_notification(
                                &mut writer,
                                "textDocument/publishDiagnostics",
                                obj(vec![
                                    ("uri", Value::Str(uri)),
                                    ("diagnostics", arr(Vec::new())),
                                ]),
                            )?;
                        }
                    }
                }
            }
            "textDocument/hover" => {
                let mut result = Value::Null;
                if let Some(p) = params {
                    if let (Some(td), Some(pos)) =
                        (get_field(&p, "textDocument"), get_field(&p, "position"))
                    {
                        if let (Some(uri), Some(line), Some(ch)) = (
                            get_str(&td, "uri"),
                            get_int(&pos, "line"),
                            get_int(&pos, "character"),
                        ) {
                            if let Some(text) = docs.get(&uri) {
                                if let Some(word) = word_at(text, line as usize, ch as usize) {
                                    if let Some((_, doc)) =
                                        BUILTINS.iter().find(|(k, _)| *k == word)
                                    {
                                        result = obj(vec![(
                                            "contents",
                                            obj(vec![
                                                ("kind", Value::Str("markdown".into())),
                                                ("value", Value::Str(format!("`{word}` — {doc}"))),
                                            ]),
                                        )]);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, result)?;
                }
            }
            "textDocument/completion" => {
                let mut items = Vec::new();
                for kw in KEYWORDS {
                    items.push(obj(vec![
                        ("label", Value::Str((*kw).into())),
                        ("kind", Value::Int(14)),
                    ]));
                }
                for (name, doc) in BUILTINS {
                    items.push(obj(vec![
                        ("label", Value::Str((*name).into())),
                        ("kind", Value::Int(3)),
                        ("detail", Value::Str((*doc).into())),
                    ]));
                }
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, arr(items))?;
                }
            }
            _ => {
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, Value::Null)?;
                }
            }
        }
    }
    Ok(())
}

fn publish_diagnostics(writer: &mut impl Write, uri: &str, text: &str) -> Result<(), String> {
    let diags = match lexer::tokenize(text).and_then(parser::parse).and_then(|p| {
        checker::check(&p)?;
        vm::check_compile(&p)
    }) {
        Ok(()) => Vec::new(),
        Err(e) => {
            let (line, col) = e
                .span
                .map(|s| (s.line.saturating_sub(1), s.col.saturating_sub(1)))
                .unwrap_or((0, 0));
            vec![obj(vec![
                (
                    "range",
                    obj(vec![
                        (
                            "start",
                            obj(vec![
                                ("line", Value::Int(line as i64)),
                                ("character", Value::Int(col as i64)),
                            ]),
                        ),
                        (
                            "end",
                            obj(vec![
                                ("line", Value::Int(line as i64)),
                                ("character", Value::Int((col + 1) as i64)),
                            ]),
                        ),
                    ]),
                ),
                ("severity", Value::Int(1)),
                ("source", Value::Str("ward".into())),
                ("message", Value::Str(e.to_string())),
            ])]
        }
    };
    write_notification(
        writer,
        "textDocument/publishDiagnostics",
        obj(vec![
            ("uri", Value::Str(uri.to_string())),
            ("diagnostics", arr(diags)),
        ]),
    )
}

fn read_message(reader: &mut impl BufRead) -> Result<Option<String>, String> {
    let mut content_len: Option<usize> = None;
    let mut header = String::new();
    loop {
        header.clear();
        let n = reader.read_line(&mut header).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = header.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(val) = trimmed.strip_prefix("Content-Length:") {
            content_len = Some(
                val.trim()
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length header".to_string())?,
            );
        }
    }
    let len = content_len.ok_or_else(|| "missing Content-Length header".to_string())?;
    if len > 16 * 1024 * 1024 {
        return Err("LSP message exceeds 16 MB limit".into());
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
    String::from_utf8(buf).map(Some).map_err(|e| e.to_string())
}

fn write_frame(writer: &mut impl Write, payload: &Value) -> Result<(), String> {
    let body = json::stringify(payload);
    write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body).map_err(|e| e.to_string())?;
    writer.flush().map_err(|e| e.to_string())
}

fn write_response(writer: &mut impl Write, id: Value, result: Value) -> Result<(), String> {
    let msg = obj(vec![
        ("jsonrpc", Value::Str("2.0".into())),
        ("id", id),
        ("result", result),
    ]);
    write_frame(writer, &msg)
}

fn write_notification(writer: &mut impl Write, method: &str, params: Value) -> Result<(), String> {
    let msg = obj(vec![
        ("jsonrpc", Value::Str("2.0".into())),
        ("method", Value::Str(method.into())),
        ("params", params),
    ]);
    write_frame(writer, &msg)
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    Value::Map(map)
}

fn arr(items: Vec<Value>) -> Value {
    Value::List(items)
}

fn get_field(v: &Value, key: &str) -> Option<Value> {
    match v {
        Value::Map(map) => map.get(key).cloned(),
        _ => None,
    }
}

fn get_str(v: &Value, key: &str) -> Option<String> {
    match get_field(v, key) {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

fn get_int(v: &Value, key: &str) -> Option<i64> {
    match get_field(v, key) {
        Some(Value::Int(n)) => Some(n),
        _ => None,
    }
}

fn word_at(text: &str, line: usize, ch: usize) -> Option<String> {
    let line_str = text.lines().nth(line)?;
    let chars: Vec<char> = line_str.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let idx = ch.min(chars.len().saturating_sub(1));
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '.';
    if !is_word(chars[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_word(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < chars.len() && is_word(chars[end]) {
        end += 1;
    }
    Some(chars[start..end].iter().collect())
}
