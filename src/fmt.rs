use crate::ast::WardError;
use crate::{lexer, parser};

/// Formats Ward source code canonically using 2-space indentation.
///
/// Validates syntax first so unparseable input is never silently rewritten.
/// Preserves comments, regular strings, and triple-quoted raw strings.
pub fn format_source(src: &str) -> Result<String, WardError> {
    let tokens = lexer::tokenize(src)?;
    let _ = parser::parse(tokens)?;

    let normalized = src.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len());
    let mut indent: usize = 0;
    let mut blank_run: usize = 0;
    let mut in_triple = false;

    for raw_line in normalized.split('\n') {
        if in_triple {
            out.push_str(raw_line);
            out.push('\n');
            if closes_triple(raw_line) {
                in_triple = false;
            }
            blank_run = 0;
            continue;
        }

        let trimmed = raw_line.trim_end_matches([' ', '\t']);
        let stripped = trimmed.trim_start_matches([' ', '\t']);

        if stripped.is_empty() {
            if !out.is_empty() && blank_run == 0 {
                out.push('\n');
                blank_run = 1;
            }
            continue;
        }

        blank_run = 0;

        let leading_closes = count_leading_close_braces(stripped);
        let line_indent = indent.saturating_sub(leading_closes);
        for _ in 0..line_indent {
            out.push_str("  ");
        }
        out.push_str(stripped);
        out.push('\n');

        let (delta, enters_triple) = scan_brace_delta(stripped);
        if delta >= 0 {
            indent = indent.saturating_add(delta as usize);
        } else {
            indent = indent.saturating_sub((-delta) as usize);
        }
        if enters_triple {
            in_triple = true;
        }
    }

    // Trim trailing extra blank lines while keeping one trailing newline.
    while out.ends_with("\n\n") {
        out.pop();
    }
    if out.trim().is_empty() {
        return Ok(String::new());
    }
    Ok(out)
}

fn count_leading_close_braces(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b'}').count()
}

fn closes_triple(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut count = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            count += 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    count % 2 == 1
}

/// Scans a single non-triple-string line for net `{` / `}` change outside
/// string literals and `//` line comments. Returns `(delta, enters_triple)`.
fn scan_brace_delta(line: &str) -> (isize, bool) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut delta: isize = 0;
    let mut in_str = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if b == b'"' && i + 2 < bytes.len() && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
            i += 3;
            let mut closed = false;
            while i + 2 < bytes.len() {
                if bytes[i] == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    i += 3;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return (delta, true);
            }
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'{' {
            delta += 1;
        } else if b == b'}' {
            delta -= 1;
        }
        i += 1;
    }

    (delta, false)
}
