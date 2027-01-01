use crate::ast::{Span, WardError};

#[derive(Clone, Debug, PartialEq)]
pub enum TokenKind {
    // Keywords
    Allow,
    Let,
    Mut,
    If,
    Else,
    For,
    In,
    While,
    Break,
    Continue,
    Try,
    Catch,
    Fn,
    Return,
    True,
    False,
    Null,

    // Literals & identifiers
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),

    // Punctuation
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Dot,
    Colon,
    Pipe,

    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Eq,
    EqEq,
    Bang,
    BangEq,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
    QuestionQuestion,

    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

pub fn tokenize(src: &str) -> Result<Vec<Token>, WardError> {
    let src = src.trim_start_matches('\u{feff}');
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut tokens = Vec::new();

    while i < chars.len() {
        let ch = chars[i];
        let span = Span { line, col };

        // Whitespace
        if ch.is_whitespace() {
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            i += 1;
            continue;
        }

        // Line comment
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
            continue;
        }

        // Two-char operators
        let next = chars.get(i + 1).copied();
        let two = match (ch, next) {
            ('=', Some('=')) => Some(TokenKind::EqEq),
            ('!', Some('=')) => Some(TokenKind::BangEq),
            ('<', Some('=')) => Some(TokenKind::Le),
            ('>', Some('=')) => Some(TokenKind::Ge),
            ('&', Some('&')) => Some(TokenKind::AndAnd),
            ('|', Some('|')) => Some(TokenKind::OrOr),
            ('?', Some('?')) => Some(TokenKind::QuestionQuestion),
            _ => None,
        };
        if let Some(kind) = two {
            tokens.push(Token { kind, span });
            i += 2;
            col += 2;
            continue;
        }

        // Single-char punctuation/operators
        let one = match ch {
            '(' => Some(TokenKind::LParen),
            ')' => Some(TokenKind::RParen),
            '[' => Some(TokenKind::LBracket),
            ']' => Some(TokenKind::RBracket),
            '{' => Some(TokenKind::LBrace),
            '}' => Some(TokenKind::RBrace),
            ',' => Some(TokenKind::Comma),
            '.' => Some(TokenKind::Dot),
            ':' => Some(TokenKind::Colon),
            '|' => Some(TokenKind::Pipe),
            '+' => Some(TokenKind::Plus),
            '-' => Some(TokenKind::Minus),
            '*' => Some(TokenKind::Star),
            '/' => Some(TokenKind::Slash),
            '=' => Some(TokenKind::Eq),
            '!' => Some(TokenKind::Bang),
            '<' => Some(TokenKind::Lt),
            '>' => Some(TokenKind::Gt),
            _ => None,
        };
        if let Some(kind) = one {
            tokens.push(Token { kind, span });
            i += 1;
            col += 1;
            continue;
        }

        // Triple-quoted multi-line string literal (allows unescaped " and newlines).
        if ch == '"' && chars.get(i + 1) == Some(&'"') && chars.get(i + 2) == Some(&'"') {
            i += 3;
            col += 3;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                if chars[i] == '"'
                    && chars.get(i + 1) == Some(&'"')
                    && chars.get(i + 2) == Some(&'"')
                {
                    i += 3;
                    col += 3;
                    closed = true;
                    break;
                }
                let c = chars[i];
                s.push(c);
                if c == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }
            if !closed {
                return Err(WardError::new(
                    span,
                    "lex",
                    "unterminated triple-quoted string literal",
                ));
            }
            tokens.push(Token {
                kind: TokenKind::Str(s),
                span,
            });
            continue;
        }

        // String literal
        if ch == '"' {
            i += 1;
            col += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\n' {
                    return Err(WardError::new(span, "lex", "unterminated string literal"));
                }
                if c == '\\' {
                    i += 1;
                    col += 1;
                    if i >= chars.len() {
                        return Err(WardError::new(span, "lex", "unterminated escape sequence"));
                    }
                    let esc = match chars[i] {
                        '"' => '"',
                        '\\' => '\\',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        other => {
                            return Err(WardError::new(
                                Span { line, col },
                                "lex",
                                format!("unknown escape '\\{}'", other),
                            ));
                        }
                    };
                    s.push(esc);
                    i += 1;
                    col += 1;
                } else {
                    s.push(c);
                    i += 1;
                    col += 1;
                }
            }
            if !closed {
                return Err(WardError::new(span, "lex", "unterminated string literal"));
            }
            tokens.push(Token {
                kind: TokenKind::Str(s),
                span,
            });
            continue;
        }

        // Integer or floating-point literal
        if ch.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
                col += 1;
            }
            let mut is_float = false;
            if chars.get(i) == Some(&'.') && chars.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
                is_float = true;
                i += 1;
                col += 1;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                    col += 1;
                }
            }
            if matches!(chars.get(i), Some('e' | 'E')) {
                is_float = true;
                i += 1;
                col += 1;
                if matches!(chars.get(i), Some('+' | '-')) {
                    i += 1;
                    col += 1;
                }
                let exp_start = i;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                    col += 1;
                }
                if i == exp_start {
                    return Err(WardError::new(
                        span,
                        "lex",
                        "invalid float exponent: expected digits",
                    ));
                }
            }
            let num_str: String = chars[start..i].iter().collect();
            if is_float {
                let val = num_str.parse::<f64>().map_err(|_| {
                    WardError::new(span, "lex", format!("invalid float literal: {}", num_str))
                })?;
                if !val.is_finite() {
                    return Err(WardError::new(
                        span,
                        "lex",
                        format!("float literal overflow: {}", num_str),
                    ));
                }
                tokens.push(Token {
                    kind: TokenKind::Float(val),
                    span,
                });
            } else {
                let val = num_str.parse::<i64>().map_err(|_| {
                    WardError::new(
                        span,
                        "lex",
                        format!("integer literal overflow: {}", num_str),
                    )
                })?;
                tokens.push(Token {
                    kind: TokenKind::Int(val),
                    span,
                });
            }
            continue;
        }

        // Identifier / keyword
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
                col += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let kind = match word.as_str() {
                "allow" => TokenKind::Allow,
                "let" => TokenKind::Let,
                "mut" => TokenKind::Mut,
                "if" => TokenKind::If,
                "else" => TokenKind::Else,
                "for" => TokenKind::For,
                "in" => TokenKind::In,
                "while" => TokenKind::While,
                "break" => TokenKind::Break,
                "continue" => TokenKind::Continue,
                "try" => TokenKind::Try,
                "catch" => TokenKind::Catch,
                "fn" => TokenKind::Fn,
                "return" => TokenKind::Return,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                "null" => TokenKind::Null,
                _ => TokenKind::Ident(word),
            };
            tokens.push(Token { kind, span });
            continue;
        }

        return Err(WardError::new(
            span,
            "lex",
            format!("unexpected character '{}'", ch),
        ));
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span { line, col },
    });
    Ok(tokens)
}
