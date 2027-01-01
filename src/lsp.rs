//! Zero-dependency JSON-RPC 2.0 Language Server Protocol (LSP) server over stdio.
//!
//! Supports `initialize`, `shutdown`, `exit`, `didOpen`/`didChange`/`didClose`
//! diagnostics (syntax, capability/effect, type and compile checks),
//! `textDocument/hover` with inferred types, type-aware
//! `textDocument/completion` (members after `.`), `textDocument/definition`,
//! `textDocument/references` and `textDocument/rename`.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, Write};

use crate::lexer::TokenKind;
use crate::typecheck::{self, Ty};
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
                            ("definitionProvider", Value::Bool(true)),
                            ("referencesProvider", Value::Bool(true)),
                            ("renameProvider", Value::Bool(true)),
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
                                if let Some(hover) = hover_text(text, line as usize, ch as usize) {
                                    result = obj(vec![(
                                        "contents",
                                        obj(vec![
                                            ("kind", Value::Str("markdown".into())),
                                            ("value", Value::Str(hover)),
                                        ]),
                                    )]);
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
                let mut have_position = false;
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
                                have_position = true;
                                items = completion_items(text, line as usize, ch as usize);
                            }
                        }
                    }
                }
                if !have_position {
                    items = general_completion_items(&typecheck::TypeEnv::default());
                }
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, arr(items))?;
                }
            }
            "textDocument/definition" => {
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
                                result = definition_at(text, &uri, line as usize, ch as usize);
                            }
                        }
                    }
                }
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, result)?;
                }
            }
            "textDocument/references" => {
                let mut result = Value::Null;
                if let Some(p) = params {
                    let include_decl = get_field(&p, "context")
                        .and_then(|c| match get_field(&c, "includeDeclaration") {
                            Some(Value::Bool(b)) => Some(b),
                            _ => None,
                        })
                        .unwrap_or(true);
                    if let (Some(td), Some(pos)) =
                        (get_field(&p, "textDocument"), get_field(&p, "position"))
                    {
                        if let (Some(uri), Some(line), Some(ch)) = (
                            get_str(&td, "uri"),
                            get_int(&pos, "line"),
                            get_int(&pos, "character"),
                        ) {
                            if let Some(text) = docs.get(&uri) {
                                result = references_at(
                                    text,
                                    &uri,
                                    line as usize,
                                    ch as usize,
                                    include_decl,
                                );
                            }
                        }
                    }
                }
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, result)?;
                }
            }
            "textDocument/rename" => {
                let mut result = Value::Null;
                if let Some(p) = params {
                    if let Some(new_name) = get_str(&p, "newName") {
                        if let Some(edit) = rename_edit(&docs, &p, &new_name) {
                            result = edit;
                        }
                    }
                }
                if let Some(id_val) = id {
                    write_response(&mut writer, id_val, result)?;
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

fn collect_diagnostics(text: &str) -> Vec<crate::ast::WardError> {
    let mut out = Vec::new();
    let tokens = match lexer::tokenize(text) {
        Ok(t) => t,
        Err(e) => {
            out.push(e);
            return out;
        }
    };
    let program = match parser::parse(tokens) {
        Ok(p) => p,
        Err(e) => {
            out.push(e);
            return out;
        }
    };
    if let Err(e) = checker::check(&program) {
        out.push(e);
    }
    out.extend(typecheck::check_program(&program));
    if let Err(e) = vm::check_compile(&program) {
        out.push(e);
    }
    out
}

fn error_to_diag(e: &crate::ast::WardError) -> Value {
    let (line, col) = e
        .span
        .map(|s| (s.line.saturating_sub(1), s.col.saturating_sub(1)))
        .unwrap_or((0, 0));
    obj(vec![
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
    ])
}

fn publish_diagnostics(writer: &mut impl Write, uri: &str, text: &str) -> Result<(), String> {
    let diags: Vec<Value> = collect_diagnostics(text)
        .iter()
        .map(error_to_diag)
        .collect();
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

// ---------------------------------------------------------------- symbols

#[derive(Clone, Debug)]
struct IdentTok {
    word: String,
    line: usize,
    col: usize,
    decl: bool,
}

fn ident_tokens(text: &str) -> Vec<IdentTok> {
    let tokens = match lexer::tokenize(text) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut pending_decl = false;
    let mut await_struct_body = false;
    let mut struct_body = false;
    let mut fn_await_paren = false;
    let mut in_params = false;
    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::Fn => {
                pending_decl = true;
                fn_await_paren = true;
            }
            TokenKind::Let | TokenKind::Mut | TokenKind::For | TokenKind::Catch => {
                pending_decl = true;
            }
            TokenKind::Ident(word) => {
                if word == "struct" && !in_params {
                    pending_decl = true;
                    await_struct_body = true;
                    continue;
                }
                let mut decl = pending_decl || in_params;
                if struct_body {
                    if let Some(next) = tokens.get(i + 1) {
                        if matches!(next.kind, TokenKind::Colon) {
                            decl = true;
                        }
                    }
                }
                out.push(IdentTok {
                    word: word.clone(),
                    line: tok.span.line.saturating_sub(1),
                    col: tok.span.col.saturating_sub(1),
                    decl,
                });
                pending_decl = false;
            }
            TokenKind::LParen => {
                if fn_await_paren {
                    in_params = true;
                    fn_await_paren = false;
                }
                pending_decl = false;
            }
            TokenKind::RParen => {
                in_params = false;
                pending_decl = false;
            }
            TokenKind::LBrace => {
                if await_struct_body {
                    struct_body = true;
                    await_struct_body = false;
                }
                pending_decl = false;
            }
            TokenKind::RBrace => {
                struct_body = false;
                pending_decl = false;
            }
            _ => {
                pending_decl = false;
            }
        }
    }
    out
}

fn token_at(toks: &[IdentTok], line: usize, ch: usize) -> Option<usize> {
    toks.iter().position(|t| {
        let len = t.word.chars().count();
        t.line == line && ch >= t.col && ch <= t.col + len
    })
}

fn tok_range(t: &IdentTok) -> Value {
    let len = t.word.chars().count() as i64;
    obj(vec![
        (
            "start",
            obj(vec![
                ("line", Value::Int(t.line as i64)),
                ("character", Value::Int(t.col as i64)),
            ]),
        ),
        (
            "end",
            obj(vec![
                ("line", Value::Int(t.line as i64)),
                ("character", Value::Int(t.col as i64 + len)),
            ]),
        ),
    ])
}

fn location(uri: &str, t: &IdentTok) -> Value {
    obj(vec![
        ("uri", Value::Str(uri.to_string())),
        ("range", tok_range(t)),
    ])
}

fn parse_program(text: &str) -> Option<crate::ast::Program> {
    lexer::tokenize(text)
        .ok()
        .and_then(|t| parser::parse(t).ok())
}

/// Parses `text`, blanking the in-progress line at `line` if the full source
/// is incomplete (e.g. during completion after a trailing `.`).
fn parse_program_lenient(text: &str, line: usize) -> Option<crate::ast::Program> {
    if let Some(p) = parse_program(text) {
        return Some(p);
    }
    let mut lines: Vec<&str> = text.lines().collect();
    if line < lines.len() {
        lines[line] = "";
    }
    parse_program(&lines.join("\n"))
}

fn definition_at(text: &str, uri: &str, line: usize, ch: usize) -> Value {
    let toks = ident_tokens(text);
    let Some(idx) = token_at(&toks, line, ch) else {
        return Value::Null;
    };
    let word = &toks[idx].word;
    if toks[idx].decl {
        return location(uri, &toks[idx]);
    }
    let mut chosen: Option<&IdentTok> = None;
    let mut first: Option<&IdentTok> = None;
    for t in toks.iter().filter(|t| t.decl && &t.word == word) {
        if first.is_none() {
            first = Some(t);
        }
        if t.line <= line {
            chosen = Some(t);
        }
    }
    let chosen = chosen.or(first);
    match chosen {
        Some(t) => location(uri, t),
        None => Value::Null,
    }
}

fn references_at(text: &str, uri: &str, line: usize, ch: usize, include_decl: bool) -> Value {
    let toks = ident_tokens(text);
    let Some(idx) = token_at(&toks, line, ch) else {
        return Value::Null;
    };
    let word = toks[idx].word.clone();
    let locs: Vec<Value> = toks
        .iter()
        .filter(|t| t.word == word && (include_decl || !t.decl))
        .map(|t| location(uri, t))
        .collect();
    arr(locs)
}

fn is_valid_ident(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_alphanumeric() || c == '_') && !KEYWORDS.contains(&name)
}

fn rename_edit(docs: &HashMap<String, String>, params: &Value, new_name: &str) -> Option<Value> {
    if !is_valid_ident(new_name) {
        return None;
    }
    let td = get_field(params, "textDocument")?;
    let pos = get_field(params, "position")?;
    let uri = get_str(&td, "uri")?;
    let line = get_int(&pos, "line")? as usize;
    let ch = get_int(&pos, "character")? as usize;
    let text = docs.get(&uri)?;
    let toks = ident_tokens(text);
    let idx = token_at(&toks, line, ch)?;
    let word = toks[idx].word.clone();
    let has_decl = toks.iter().any(|t| t.decl && t.word == word);
    if !has_decl {
        // Do not rename builtins/keywords/methods without a user declaration.
        return None;
    }
    let edits: Vec<Value> = toks
        .iter()
        .filter(|t| t.word == word)
        .map(|t| {
            obj(vec![
                ("range", tok_range(t)),
                ("newText", Value::Str(new_name.to_string())),
            ])
        })
        .collect();
    let mut changes = BTreeMap::new();
    changes.insert(uri, arr(edits));
    Some(obj(vec![("changes", Value::Map(changes))]))
}

// ---------------------------------------------------------------- hover/completion

const METHOD_DOCS: &[(&str, &str)] = &[
    ("len", "Number of characters / elements (str, list, map)"),
    ("trim", "Trim whitespace (str)"),
    ("lower", "Lowercase string (str)"),
    ("upper", "Uppercase string (str)"),
    ("starts_with", "Prefix test (str)"),
    ("ends_with", "Suffix test (str)"),
    ("contains", "Substring test (str)"),
    ("lines", "Split on line breaks -> list<str> (str)"),
    ("split", "Split by separator -> list<str> (str)"),
    ("replace", "Replace all occurrences (str)"),
    ("join", "Join elements with separator (list)"),
    ("slice", "Sub-list / substring by [start, end) (list, str)"),
    ("push", "Return a new list with an element appended (list)"),
    ("sort", "Return sorted list (list)"),
    ("reverse", "Reverse list or string"),
    ("unique", "Deduplicate list preserving order (list)"),
    ("keys", "Map keys -> list<str> (map)"),
    ("values", "Map values -> list (map)"),
    ("has", "Map key existence test (map)"),
    ("filter", "Filter list with predicate (list)"),
    ("map", "Map function over list (list)"),
];

fn methods_for(ty: &Ty) -> Vec<(&'static str, &'static str)> {
    let all = METHOD_DOCS;
    let pick = |names: &[&str]| -> Vec<(&'static str, &'static str)> {
        names
            .iter()
            .filter_map(|n| all.iter().find(|(m, _)| m == n).copied())
            .collect()
    };
    match ty {
        Ty::Str => pick(&[
            "len",
            "trim",
            "lower",
            "upper",
            "starts_with",
            "ends_with",
            "contains",
            "lines",
            "split",
            "replace",
            "slice",
            "reverse",
        ]),
        Ty::List(_) => pick(&[
            "len", "join", "slice", "push", "sort", "reverse", "unique", "filter", "map",
        ]),
        Ty::Map(_) => pick(&["len", "keys", "values", "has"]),
        Ty::Any => all.to_vec(),
        _ => Vec::new(),
    }
}

fn hover_text(text: &str, line: usize, ch: usize) -> Option<String> {
    if let Some(word) = word_at(text, line, ch) {
        if let Some((_, doc)) = BUILTINS.iter().find(|(k, _)| *k == word) {
            return Some(format!("`{word}` - {doc}"));
        }
        if let Some((_, doc)) = METHOD_DOCS.iter().find(|(k, _)| *k == word) {
            return Some(format!("`{word}` - {doc}"));
        }
    }
    let toks = ident_tokens(text);
    let idx = token_at(&toks, line, ch)?;
    let word = &toks[idx].word;
    let env = parse_program_lenient(text, line)
        .map(|p| typecheck::analyze(&p))
        .unwrap_or_default();
    if let Some((arity, ret)) = env.fns.get(word) {
        return Some(format!("`fn {}({} params) -> {ret}`", word, arity));
    }
    if let Some(ty) = env.vars.get(word) {
        return Some(format!("`let {word}: {ty}`"));
    }
    if let Some(fields) = env.structs.get(word) {
        let rendered: Vec<String> = fields.iter().map(|(n, t)| format!("{n}: {t}")).collect();
        return Some(format!("`struct {word} {{ {} }}`", rendered.join(", ")));
    }
    None
}

fn method_items(ty: &Ty) -> Vec<Value> {
    methods_for(ty)
        .into_iter()
        .map(|(name, doc)| {
            obj(vec![
                ("label", Value::Str(name.to_string())),
                ("kind", Value::Int(2)),
                ("detail", Value::Str(doc.to_string())),
            ])
        })
        .collect()
}

fn general_completion_items(env: &typecheck::TypeEnv) -> Vec<Value> {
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
    for (name, (arity, ret)) in &env.fns {
        items.push(obj(vec![
            ("label", Value::Str(name.clone())),
            ("kind", Value::Int(3)),
            (
                "detail",
                Value::Str(format!("fn {} params -> {}", arity, ret)),
            ),
        ]));
    }
    for (name, ty) in &env.vars {
        items.push(obj(vec![
            ("label", Value::Str(name.clone())),
            ("kind", Value::Int(6)),
            ("detail", Value::Str(format!("let {}: {}", name, ty))),
        ]));
    }
    for (name, fields) in &env.structs {
        let rendered: Vec<String> = fields.iter().map(|(n, t)| format!("{n}: {t}")).collect();
        items.push(obj(vec![
            ("label", Value::Str(name.clone())),
            ("kind", Value::Int(22)),
            (
                "detail",
                Value::Str(format!("struct {{{}}}", rendered.join(", "))),
            ),
        ]));
    }
    items
}

fn completion_items(text: &str, line: usize, ch: usize) -> Vec<Value> {
    let env = parse_program_lenient(text, line)
        .map(|p| typecheck::analyze(&p))
        .unwrap_or_default();
    let line_str = text.lines().nth(line).unwrap_or("");
    let chars: Vec<char> = line_str.chars().collect();
    let pos = ch.min(chars.len());
    // Detect member completion: `receiver.partial` with cursor after partial.
    let mut scan = pos;
    while scan > 0 && (chars[scan - 1].is_alphanumeric() || chars[scan - 1] == '_') {
        scan -= 1;
    }
    if scan > 0 && chars[scan - 1] == '.' {
        let dot = scan - 1;
        let mut rstart = dot;
        while rstart > 0 && (chars[rstart - 1].is_alphanumeric() || chars[rstart - 1] == '_') {
            rstart -= 1;
        }
        let receiver: String = chars[rstart..dot].iter().collect();
        let ty = if receiver.is_empty() {
            Ty::Any
        } else if let Some(t) = env.vars.get(&receiver) {
            t.clone()
        } else if env.structs.contains_key(&receiver) {
            Ty::Struct(receiver.clone())
        } else {
            Ty::Any
        };
        let mut items = method_items(&ty);
        match &ty {
            Ty::Struct(name) => {
                if let Some(fields) = env.structs.get(name) {
                    for (fname, fty) in fields {
                        items.push(obj(vec![
                            ("label", Value::Str(fname.clone())),
                            ("kind", Value::Int(5)),
                            ("detail", Value::Str(format!("{}: {}", fname, fty))),
                        ]));
                    }
                }
            }
            Ty::Any => {
                for (fname, fields) in &env.structs {
                    for (field, fty) in fields {
                        items.push(obj(vec![
                            ("label", Value::Str(field.clone())),
                            ("kind", Value::Int(5)),
                            (
                                "detail",
                                Value::Str(format!("{}.{}: {}", fname, field, fty)),
                            ),
                        ]));
                    }
                }
            }
            Ty::Map(_) => {}
            _ => {}
        }
        return items;
    }
    general_completion_items(&env)
}
