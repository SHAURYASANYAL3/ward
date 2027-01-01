use std::collections::BTreeMap;

use crate::ast::WardError;
use crate::vm::Value;

const MAX_JSON_DEPTH: usize = 64;

pub fn parse(input: &str) -> Result<Value, WardError> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.skip_ws();
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(WardError::runtime(
            "json",
            "trailing characters after JSON value",
        ));
    }
    Ok(val)
}

pub fn stringify(val: &Value) -> String {
    let mut out = String::new();
    write_value(val, &mut out);
    out
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_value(val: &Value, out: &mut String) {
    match val {
        Value::Null | Value::Closure { .. } => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::Float(n) => {
            if n.is_finite() {
                out.push_str(&n.to_string());
            } else {
                out.push_str("null");
            }
        }
        Value::Str(s) => write_str(s, out),
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Map(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(k, out);
                out.push(':');
                write_value(v, out);
            }
            out.push('}');
        }
        Value::Result {
            ok,
            code,
            stdout,
            stderr,
        } => {
            out.push_str("{\"ok\":");
            out.push_str(if *ok { "true" } else { "false" });
            out.push_str(",\"code\":");
            out.push_str(&code.to_string());
            out.push_str(",\"stdout\":");
            write_str(stdout, out);
            out.push_str(",\"stderr\":");
            write_str(stderr, out);
            out.push('}');
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), WardError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(WardError::runtime("json", "invalid JSON literal"))
        }
    }

    fn parse_value(&mut self) -> Result<Value, WardError> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(Value::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'"') => Ok(Value::Str(self.parse_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(WardError::runtime("json", "unexpected token in JSON")),
        }
    }

    fn parse_string(&mut self) -> Result<String, WardError> {
        self.pos += 1; // opening '"'
        let mut s = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(s);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| WardError::runtime("json", "unterminated escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => s.push('"'),
                    b'\\' => s.push('\\'),
                    b'/' => s.push('/'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    b'b' => s.push('\u{0008}'),
                    b'f' => s.push('\u{000C}'),
                    b'u' => {
                        let end = self.pos + 4;
                        if end > self.bytes.len() {
                            return Err(WardError::runtime("json", "short unicode escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..end])
                            .map_err(|_| WardError::runtime("json", "invalid unicode escape"))?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| WardError::runtime("json", "invalid unicode hex"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| WardError::runtime("json", "invalid unicode scalar"))?;
                        s.push(ch);
                        self.pos = end;
                    }
                    _ => return Err(WardError::runtime("json", "unknown escape in JSON string")),
                }
            } else if b < 0x80 {
                s.push(b as char);
                self.pos += 1;
            } else {
                let tail = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| WardError::runtime("json", "invalid UTF-8 in JSON string"))?;
                let ch = tail.chars().next().unwrap();
                s.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(WardError::runtime("json", "unterminated JSON string"))
    }

    fn parse_number(&mut self) -> Result<Value, WardError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let int_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(WardError::runtime(
                        "json",
                        "leading zeros are not allowed in JSON numbers",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while let Some(b'0'..=b'9') = self.peek() {
                    self.pos += 1;
                }
            }
            _ => {}
        }
        if self.pos == int_start {
            return Err(WardError::runtime("json", "invalid number in JSON"));
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(WardError::runtime(
                    "json",
                    "invalid fractional number in JSON",
                ));
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(WardError::runtime("json", "invalid exponent in JSON"));
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| WardError::runtime("json", "invalid number in JSON"))?;
        if is_float {
            let n = s
                .parse::<f64>()
                .map_err(|_| WardError::runtime("json", format!("invalid float in JSON: {}", s)))?;
            if !n.is_finite() {
                return Err(WardError::runtime(
                    "json",
                    format!("non-finite float in JSON: {}", s),
                ));
            }
            Ok(Value::Float(n))
        } else {
            let n = s.parse::<i64>().map_err(|_| {
                WardError::runtime("json", format!("integer overflow in JSON: {}", s))
            })?;
            Ok(Value::Int(n))
        }
    }

    fn parse_array(&mut self) -> Result<Value, WardError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(WardError::runtime("json", "JSON nesting depth exceeded"));
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::List(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Value::List(items));
                }
                _ => return Err(WardError::runtime("json", "expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Value, WardError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(WardError::runtime("json", "JSON nesting depth exceeded"));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Map(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(WardError::runtime("json", "expected string key in object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(WardError::runtime("json", "expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Value::Map(map));
                }
                _ => return Err(WardError::runtime("json", "expected ',' or '}' in object")),
            }
        }
    }
}
