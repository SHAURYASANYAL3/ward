//! Subset lexer, recursive-descent parser, and purity/fallback classifier for
//! PowerShell `.psm1` / `.ps1` modules.
//!
//! Pure hot-subset constructs (functions, arithmetic, comparisons, loops,
//! `if`/`elseif`/`else`, `return`, and pure pipeline cmdlets) are annotated
//! `AccelTarget::NativeWard`. `.NET` static calls, COM objects, AD/Graph/OS
//! cmdlets, and unsupported constructs are preserved verbatim as fallback nodes
//! annotated `AccelTarget::PsHostFallback { reason }`.

use std::collections::BTreeSet;

/// Maximum nesting depth allowed during recursive-descent parsing to prevent
/// stack overflow on pathological or deeply nested inputs.
pub const MAX_PARSE_DEPTH: usize = 64;

/// Pure cmdlets that can be compiled/executed directly by Ward without falling
/// back to the PowerShell host.
const PURE_CMDLETS: &[&str] = &[
    "where-object",
    "select-object",
    "foreach-object",
    "convertfrom-json",
    "convertto-json",
    "get-content",
    "write-output",
];

fn canonical_pure_cmdlet(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "where-object" | "?" => Some("Where-Object"),
        "select-object" | "select" => Some("Select-Object"),
        "foreach-object" | "%" => Some("ForEach-Object"),
        "convertfrom-json" => Some("ConvertFrom-Json"),
        "convertto-json" => Some("ConvertTo-Json"),
        "get-content" | "gc" | "cat" | "type" => Some("Get-Content"),
        "write-output" | "echo" | "write" => Some("Write-Output"),
        _ => None,
    }
}

fn is_pure_cmdlet_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    PURE_CMDLETS.contains(&lower.as_str()) || canonical_pure_cmdlet(&lower).is_some()
}

// ---------------------------------------------------------------------------
// Public AST & classification types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub span: Span,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}: {}", self.span.line, self.span.col, self.message)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccelTarget {
    NativeWard,
    PsHostFallback { reason: String },
}

impl AccelTarget {
    pub fn is_native(&self) -> bool {
        matches!(self, AccelTarget::NativeWard)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallbackKind {
    DotNetStatic,
    ComObject,
    ExternalCmdlet,
    UnsupportedConstruct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    ModAssign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Pos,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Match,
    Like,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Module {
    pub functions: Vec<Function>,
    pub statements: Vec<AnnotatedStmt>,
    pub report: ModuleAccelReport,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    pub name: String,
    pub params: Vec<Param>,
    pub body: Vec<AnnotatedStmt>,
    pub target: AccelTarget,
    pub span: Span,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub name: String,
    pub type_hint: Option<String>,
    pub default: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnnotatedStmt {
    pub stmt: Stmt,
    pub target: AccelTarget,
    pub span: Span,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Assign {
        name: String,
        op: AssignOp,
        value: Expr,
    },
    If {
        branches: Vec<(Expr, Vec<AnnotatedStmt>)>,
        else_body: Option<Vec<AnnotatedStmt>>,
    },
    For {
        init: Option<Box<AnnotatedStmt>>,
        cond: Option<Expr>,
        step: Option<Box<AnnotatedStmt>>,
        body: Vec<AnnotatedStmt>,
    },
    ForEach {
        var: String,
        iter: Expr,
        body: Vec<AnnotatedStmt>,
    },
    While {
        cond: Expr,
        body: Vec<AnnotatedStmt>,
    },
    Return(Option<Expr>),
    Pipeline(Vec<PipelineStage>),
    Expr(Expr),
    Fallback {
        kind: FallbackKind,
        raw: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct PipelineStage {
    pub cmdlet: String,
    pub args: Vec<StageArg>,
    pub target: AccelTarget,
    pub raw: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StageArg {
    Switch(String),
    Named { name: String, value: Expr },
    ScriptBlock(Vec<AnnotatedStmt>),
    Positional(Expr),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
    Null,
    Var(String),
    Array(Vec<Expr>),
    Hashtable(Vec<(String, Expr)>),
    Member {
        object: Box<Expr>,
        field: String,
    },
    MethodCall {
        object: Box<Expr>,
        method: String,
        args: Vec<Expr>,
        raw: String,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    ScriptBlock(Vec<AnnotatedStmt>),
    Pipeline(Vec<PipelineStage>),
    CmdletCall {
        name: String,
        args: Vec<StageArg>,
        target: AccelTarget,
    },
    DotNetCall {
        type_name: String,
        member: String,
        args: Vec<Expr>,
        raw: String,
    },
    ComObject {
        prog_id: Option<String>,
        raw: String,
    },
    Fallback {
        kind: FallbackKind,
        raw: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleAccelReport {
    pub total_functions: usize,
    pub native_functions: usize,
    pub fallback_functions: usize,
    pub total_statements: usize,
    pub native_statements: usize,
    pub fallback_statements: usize,
    /// Sorted, deduplicated list of external (non-pure) cmdlet dependencies.
    pub cmdlet_dependencies: Vec<String>,
    /// Sorted, deduplicated list of pure subset cmdlets used.
    pub pure_cmdlets_used: Vec<String>,
    /// Sorted, deduplicated list of `.NET` static references (`[Type]::Member`).
    pub dotnet_refs: Vec<String>,
    /// Sorted, deduplicated list of COM ProgIDs referenced via `New-Object -ComObject`.
    pub com_refs: Vec<String>,
}

impl ModuleAccelReport {
    /// Generates Ward `allow ps.cmdlet(...)` capability declarations for every
    /// detected external cmdlet dependency.
    pub fn suggested_allow_headers(&self) -> Vec<String> {
        self.cmdlet_dependencies
            .iter()
            .map(|c| format!("allow ps.cmdlet(\"{c}\")"))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    Ident(String),
    Var(String),
    DashWord(String), // e.g. -eq, -Path, -ComObject (without leading '-')
    Int(i64),
    Float(f64),
    Str(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    AtLParen, // @(
    AtLBrace, // @{
    Pipe,
    Comma,
    Semi,
    Dot,
    ColonColon,
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    ModAssign,
    Plus,
    PlusPlus,
    Minus,
    MinusMinus,
    Star,
    Slash,
    Percent,
    Bang,
    Question,
    Newline,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: Span,
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn make_span(&self, start: usize, line: usize, col: usize) -> Span {
        Span {
            start,
            end: self.pos,
            line,
            col,
        }
    }

    fn tokenize(&mut self) -> Result<Vec<Token>, ParseError> {
        let mut tokens = Vec::new();
        while let Some(b) = self.peek() {
            // Horizontal whitespace
            if b == b' ' || b == b'\t' || b == b'\r' {
                self.bump();
                continue;
            }
            // Backtick line continuation
            if b == b'`'
                && (self.peek_at(1) == Some(b'\n')
                    || (self.peek_at(1) == Some(b'\r') && self.peek_at(2) == Some(b'\n')))
            {
                self.bump();
                if self.peek() == Some(b'\r') {
                    self.bump();
                }
                self.bump();
                continue;
            }
            // Newline
            if b == b'\n' {
                let start = self.pos;
                let (line, col) = (self.line, self.col);
                self.bump();
                tokens.push(Token {
                    kind: TokenKind::Newline,
                    span: self.make_span(start, line, col),
                });
                continue;
            }
            // Single-line comment
            if b == b'#' {
                while let Some(c) = self.peek() {
                    if c == b'\n' {
                        break;
                    }
                    self.bump();
                }
                continue;
            }
            // Block comment <# ... #>
            if b == b'<' && self.peek_at(1) == Some(b'#') {
                let start = self.pos;
                let (line, col) = (self.line, self.col);
                self.bump();
                self.bump();
                let mut closed = false;
                while let Some(c) = self.peek() {
                    if c == b'#' && self.peek_at(1) == Some(b'>') {
                        self.bump();
                        self.bump();
                        closed = true;
                        break;
                    }
                    self.bump();
                }
                if !closed {
                    return Err(ParseError {
                        message: "unterminated block comment".to_string(),
                        span: self.make_span(start, line, col),
                    });
                }
                continue;
            }

            let start = self.pos;
            let (line, col) = (self.line, self.col);

            match b {
                b'(' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::LParen,
                        span: self.make_span(start, line, col),
                    });
                }
                b')' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::RParen,
                        span: self.make_span(start, line, col),
                    });
                }
                b'{' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::LBrace,
                        span: self.make_span(start, line, col),
                    });
                }
                b'}' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::RBrace,
                        span: self.make_span(start, line, col),
                    });
                }
                b'[' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::LBracket,
                        span: self.make_span(start, line, col),
                    });
                }
                b']' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::RBracket,
                        span: self.make_span(start, line, col),
                    });
                }
                b'|' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::Pipe,
                        span: self.make_span(start, line, col),
                    });
                }
                b',' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::Comma,
                        span: self.make_span(start, line, col),
                    });
                }
                b';' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::Semi,
                        span: self.make_span(start, line, col),
                    });
                }
                b'.' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::Dot,
                        span: self.make_span(start, line, col),
                    });
                }
                b'!' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::Bang,
                        span: self.make_span(start, line, col),
                    });
                }
                b'?' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::Question,
                        span: self.make_span(start, line, col),
                    });
                }
                b'@' => {
                    self.bump();
                    if self.peek() == Some(b'(') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::AtLParen,
                            span: self.make_span(start, line, col),
                        });
                    } else if self.peek() == Some(b'{') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::AtLBrace,
                            span: self.make_span(start, line, col),
                        });
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Ident("@".to_string()),
                            span: self.make_span(start, line, col),
                        });
                    }
                }
                b':' => {
                    self.bump();
                    if self.peek() == Some(b':') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::ColonColon,
                            span: self.make_span(start, line, col),
                        });
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Ident(":".to_string()),
                            span: self.make_span(start, line, col),
                        });
                    }
                }
                b'=' => {
                    self.bump();
                    tokens.push(Token {
                        kind: TokenKind::Assign,
                        span: self.make_span(start, line, col),
                    });
                }
                b'+' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::AddAssign,
                            span: self.make_span(start, line, col),
                        });
                    } else if self.peek() == Some(b'+') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::PlusPlus,
                            span: self.make_span(start, line, col),
                        });
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Plus,
                            span: self.make_span(start, line, col),
                        });
                    }
                }
                b'*' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::MulAssign,
                            span: self.make_span(start, line, col),
                        });
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Star,
                            span: self.make_span(start, line, col),
                        });
                    }
                }
                b'/' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::DivAssign,
                            span: self.make_span(start, line, col),
                        });
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Slash,
                            span: self.make_span(start, line, col),
                        });
                    }
                }
                b'%' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::ModAssign,
                            span: self.make_span(start, line, col),
                        });
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Percent,
                            span: self.make_span(start, line, col),
                        });
                    }
                }
                b'-' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::SubAssign,
                            span: self.make_span(start, line, col),
                        });
                    } else if self.peek() == Some(b'-') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::MinusMinus,
                            span: self.make_span(start, line, col),
                        });
                    } else if self.peek().is_some_and(|c| c.is_ascii_alphabetic()) {
                        let wstart = self.pos;
                        while self
                            .peek()
                            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
                        {
                            self.bump();
                        }
                        let word = self.src[wstart..self.pos].to_string();
                        tokens.push(Token {
                            kind: TokenKind::DashWord(word),
                            span: self.make_span(start, line, col),
                        });
                    } else {
                        tokens.push(Token {
                            kind: TokenKind::Minus,
                            span: self.make_span(start, line, col),
                        });
                    }
                }
                b'$' => {
                    self.bump();
                    let vstart = self.pos;
                    if self.peek() == Some(b'{') {
                        self.bump();
                        let inner_start = self.pos;
                        while let Some(c) = self.peek() {
                            if c == b'}' {
                                break;
                            }
                            self.bump();
                        }
                        let name = self.src[inner_start..self.pos].to_string();
                        if self.peek() == Some(b'}') {
                            self.bump();
                        }
                        tokens.push(Token {
                            kind: TokenKind::Var(name),
                            span: self.make_span(start, line, col),
                        });
                    } else if self.peek() == Some(b'?') {
                        self.bump();
                        tokens.push(Token {
                            kind: TokenKind::Var("?".to_string()),
                            span: self.make_span(start, line, col),
                        });
                    } else {
                        while self
                            .peek()
                            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
                        {
                            self.bump();
                        }
                        let name = self.src[vstart..self.pos].to_string();
                        tokens.push(Token {
                            kind: TokenKind::Var(name),
                            span: self.make_span(start, line, col),
                        });
                    }
                }
                b'\'' => {
                    self.bump();
                    let mut out = String::new();
                    let mut closed = false;
                    while let Some(ch) = self.bump_char() {
                        if ch == '\'' {
                            if self.peek() == Some(b'\'') {
                                self.bump();
                                out.push('\'');
                            } else {
                                closed = true;
                                break;
                            }
                        } else {
                            out.push(ch);
                        }
                    }
                    if !closed {
                        return Err(ParseError {
                            message: "unterminated single-quoted string".to_string(),
                            span: self.make_span(start, line, col),
                        });
                    }
                    tokens.push(Token {
                        kind: TokenKind::Str(out),
                        span: self.make_span(start, line, col),
                    });
                }
                b'"' => {
                    self.bump();
                    let mut out = String::new();
                    let mut closed = false;
                    while let Some(ch) = self.bump_char() {
                        if ch == '`' {
                            if let Some(esc) = self.bump_char() {
                                match esc {
                                    'n' => out.push('\n'),
                                    'r' => out.push('\r'),
                                    't' => out.push('\t'),
                                    '0' => out.push('\0'),
                                    other => out.push(other),
                                }
                            }
                        } else if ch == '"' {
                            closed = true;
                            break;
                        } else {
                            out.push(ch);
                        }
                    }
                    if !closed {
                        return Err(ParseError {
                            message: "unterminated double-quoted string".to_string(),
                            span: self.make_span(start, line, col),
                        });
                    }
                    tokens.push(Token {
                        kind: TokenKind::Str(out),
                        span: self.make_span(start, line, col),
                    });
                }
                c if c.is_ascii_digit() => {
                    while self.peek().is_some_and(|d| d.is_ascii_digit()) {
                        self.bump();
                    }
                    let mut is_float = false;
                    if self.peek() == Some(b'.')
                        && self.peek_at(1).is_some_and(|d| d.is_ascii_digit())
                    {
                        is_float = true;
                        self.bump();
                        while self.peek().is_some_and(|d| d.is_ascii_digit()) {
                            self.bump();
                        }
                    }
                    let raw = &self.src[start..self.pos];
                    let span = self.make_span(start, line, col);
                    if is_float {
                        let v = raw.parse::<f64>().map_err(|_| ParseError {
                            message: format!("invalid float literal `{raw}`"),
                            span,
                        })?;
                        tokens.push(Token {
                            kind: TokenKind::Float(v),
                            span,
                        });
                    } else {
                        let v = raw.parse::<i64>().map_err(|_| ParseError {
                            message: format!("invalid integer literal `{raw}`"),
                            span,
                        })?;
                        tokens.push(Token {
                            kind: TokenKind::Int(v),
                            span,
                        });
                    }
                }
                c if c.is_ascii_alphabetic() || c == b'_' => {
                    while let Some(ch) = self.peek() {
                        if ch.is_ascii_alphanumeric()
                            || ch == b'_'
                            || (ch == b'-'
                                && self
                                    .peek_at(1)
                                    .is_some_and(|n| n.is_ascii_alphanumeric() || n == b'_'))
                        {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    let ident = self.src[start..self.pos].to_string();
                    tokens.push(Token {
                        kind: TokenKind::Ident(ident),
                        span: self.make_span(start, line, col),
                    });
                }
                _ => {
                    // Preserve unknown symbols (e.g. &, >, <, ~, \) as single-char Ident so
                    // fallback recovery can retain exact raw source text.
                    let ch = self.bump_char().unwrap();
                    tokens.push(Token {
                        kind: TokenKind::Ident(ch.to_string()),
                        span: self.make_span(start, line, col),
                    });
                }
            }
        }

        tokens.push(Token {
            kind: TokenKind::Eof,
            span: self.make_span(self.pos, self.line, self.col),
        });
        Ok(tokens)
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser<'a> {
    src: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, tokens: Vec<Token>) -> Self {
        Self {
            src,
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn enter_depth(&mut self, span: Span) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            self.depth -= 1;
            return Err(ParseError {
                message: format!("maximum nesting depth ({MAX_PARSE_DEPTH}) exceeded"),
                span,
            });
        }
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn cur(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("EOF token always present"))
    }

    fn peek_kind(&self, offset: usize) -> &TokenKind {
        self.tokens
            .get(self.pos + offset)
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    fn bump(&mut self) -> Token {
        let tok = self.cur().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn skip_newlines(&mut self) {
        while matches!(self.cur().kind, TokenKind::Newline) {
            self.bump();
        }
    }

    fn skip_terminators(&mut self) {
        while matches!(self.cur().kind, TokenKind::Newline | TokenKind::Semi) {
            self.bump();
        }
    }

    fn slice(&self, start: usize, end: usize) -> String {
        let s = start.min(self.src.len());
        let e = end.min(self.src.len()).max(s);
        self.src[s..e].trim().to_string()
    }

    fn is_ident_ci(&self, kw: &str) -> bool {
        matches!(&self.cur().kind, TokenKind::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    fn is_dash_ci(&self, word: &str) -> bool {
        matches!(&self.cur().kind, TokenKind::DashWord(s) if s.eq_ignore_ascii_case(word))
    }

    fn expect(&mut self, expected: &TokenKind) -> Result<Token, ParseError> {
        if &self.cur().kind == expected {
            Ok(self.bump())
        } else {
            Err(ParseError {
                message: format!("expected {expected:?}, found {:?}", self.cur().kind),
                span: self.cur().span,
            })
        }
    }

    fn is_stmt_end(&self) -> bool {
        matches!(
            self.cur().kind,
            TokenKind::Newline | TokenKind::Semi | TokenKind::RBrace | TokenKind::Eof
        )
    }

    fn parse_module(&mut self) -> Result<Module, ParseError> {
        let mut functions = Vec::new();
        let mut statements = Vec::new();
        self.skip_terminators();
        while !matches!(self.cur().kind, TokenKind::Eof) {
            if self.is_ident_ci("function") {
                functions.push(self.parse_function()?);
            } else {
                statements.push(self.parse_stmt()?);
            }
            self.skip_terminators();
        }
        let report = build_report(&functions, &statements);
        Ok(Module {
            functions,
            statements,
            report,
        })
    }

    fn parse_function(&mut self) -> Result<Function, ParseError> {
        let start_tok = self.bump(); // `function`
        let start = start_tok.span.start;
        self.skip_newlines();
        let name = match &self.cur().kind {
            TokenKind::Ident(s) => {
                let n = s.clone();
                self.bump();
                n
            }
            _ => {
                return Err(ParseError {
                    message: format!("expected function name, found {:?}", self.cur().kind),
                    span: self.cur().span,
                });
            }
        };
        self.skip_newlines();
        let header_params = if matches!(self.cur().kind, TokenKind::LParen) {
            self.parse_param_list()?
        } else {
            Vec::new()
        };
        self.skip_newlines();
        self.expect(&TokenKind::LBrace)?;
        self.skip_terminators();

        // Optional [CmdletBinding(...)] attribute before param(...)
        while matches!(self.cur().kind, TokenKind::LBracket) {
            if self.looks_like_dotnet_static() {
                break;
            }
            self.skip_balanced_brackets();
            self.skip_terminators();
        }

        let params = if self.is_ident_ci("param") {
            self.parse_param_block()?
        } else {
            header_params
        };
        self.skip_terminators();

        let body = self.parse_block_inner()?;
        let end_tok = self.expect(&TokenKind::RBrace)?;
        let span = Span {
            start,
            end: end_tok.span.end,
            line: start_tok.span.line,
            col: start_tok.span.col,
        };
        let target = classify_stmts(&body);
        Ok(Function {
            name,
            params,
            body,
            target,
            span,
            raw: self.slice(span.start, span.end),
        })
    }

    fn parse_param_block(&mut self) -> Result<Vec<Param>, ParseError> {
        self.bump(); // `param`
        self.skip_newlines();
        self.parse_param_list()
    }

    fn parse_param_list(&mut self) -> Result<Vec<Param>, ParseError> {
        self.expect(&TokenKind::LParen)?;
        self.skip_newlines();
        let mut params = Vec::new();
        while !matches!(self.cur().kind, TokenKind::RParen | TokenKind::Eof) {
            let p_start = self.cur().span;
            // Skip parameter attributes like [Parameter(Mandatory=$true)] while capturing final type hint
            let mut type_hint = None;
            while matches!(self.cur().kind, TokenKind::LBracket) {
                let raw_attr = self.consume_bracket_text();
                self.skip_newlines();
                if !raw_attr.contains('(') && !raw_attr.is_empty() {
                    type_hint = Some(raw_attr);
                }
            }
            let name = match &self.cur().kind {
                TokenKind::Var(v) => {
                    let n = v.clone();
                    self.bump();
                    n
                }
                _ => {
                    return Err(ParseError {
                        message: format!(
                            "expected parameter variable, found {:?}",
                            self.cur().kind
                        ),
                        span: self.cur().span,
                    });
                }
            };
            self.skip_newlines();
            let default = if matches!(self.cur().kind, TokenKind::Assign) {
                self.bump();
                self.skip_newlines();
                Some(self.parse_expr()?)
            } else {
                None
            };
            let end = self.tokens[self.pos.saturating_sub(1)].span.end;
            params.push(Param {
                name,
                type_hint,
                default,
                span: Span {
                    start: p_start.start,
                    end,
                    line: p_start.line,
                    col: p_start.col,
                },
            });
            self.skip_newlines();
            if matches!(self.cur().kind, TokenKind::Comma) {
                self.bump();
                self.skip_newlines();
            } else {
                break;
            }
        }
        self.expect(&TokenKind::RParen)?;
        Ok(params)
    }

    fn consume_bracket_text(&mut self) -> String {
        let start = self.cur().span.start;
        self.skip_balanced_brackets();
        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let raw = self.slice(start, end);
        raw.trim_start_matches('[')
            .trim_end_matches(']')
            .trim()
            .to_string()
    }

    fn skip_balanced_brackets(&mut self) {
        if !matches!(self.cur().kind, TokenKind::LBracket) {
            return;
        }
        let mut depth = 0usize;
        while !matches!(self.cur().kind, TokenKind::Eof) {
            match self.cur().kind {
                TokenKind::LBracket => {
                    depth += 1;
                    self.bump();
                }
                TokenKind::RBracket => {
                    depth = depth.saturating_sub(1);
                    self.bump();
                    if depth == 0 {
                        break;
                    }
                }
                _ => {
                    self.bump();
                }
            }
        }
    }

    fn looks_like_dotnet_static(&self) -> bool {
        if !matches!(self.cur().kind, TokenKind::LBracket) {
            return false;
        }
        let mut i = self.pos;
        let mut depth = 0usize;
        while i < self.tokens.len() {
            match self.tokens[i].kind {
                TokenKind::LBracket => depth += 1,
                TokenKind::RBracket => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return matches!(
                            self.tokens.get(i + 1).map(|t| &t.kind),
                            Some(TokenKind::ColonColon)
                        );
                    }
                }
                TokenKind::Eof => return false,
                _ => {}
            }
            i += 1;
        }
        false
    }

    fn parse_block(&mut self) -> Result<Vec<AnnotatedStmt>, ParseError> {
        let span = self.cur().span;
        self.enter_depth(span)?;
        let res = (|| {
            self.expect(&TokenKind::LBrace)?;
            let stmts = self.parse_block_inner()?;
            self.expect(&TokenKind::RBrace)?;
            Ok(stmts)
        })();
        self.exit_depth();
        res
    }

    fn parse_block_inner(&mut self) -> Result<Vec<AnnotatedStmt>, ParseError> {
        let mut stmts = Vec::new();
        self.skip_terminators();
        while !matches!(self.cur().kind, TokenKind::RBrace | TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
            self.skip_terminators();
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<AnnotatedStmt, ParseError> {
        let start_span = self.cur().span;
        self.enter_depth(start_span)?;
        let res = self.parse_stmt_inner(start_span);
        self.exit_depth();
        res
    }

    fn parse_stmt_inner(&mut self, start_span: Span) -> Result<AnnotatedStmt, ParseError> {
        // Unsupported keyword constructs preserved verbatim as fallback nodes.
        if let TokenKind::Ident(kw) = &self.cur().kind {
            let lower = kw.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "try" | "switch" | "class" | "using" | "filter" | "trap" | "enum" | "do"
            ) {
                let kw = kw.clone();
                let raw = self.consume_fallback_stmt();
                let end = self.tokens[self.pos.saturating_sub(1)].span.end;
                let span = Span {
                    start: start_span.start,
                    end,
                    line: start_span.line,
                    col: start_span.col,
                };
                let reason = format!("unsupported construct `{kw}`");
                return Ok(AnnotatedStmt {
                    stmt: Stmt::Fallback {
                        kind: FallbackKind::UnsupportedConstruct,
                        raw: raw.clone(),
                    },
                    target: AccelTarget::PsHostFallback { reason },
                    span,
                    raw,
                });
            }
        }

        // if / elseif / else
        if self.is_ident_ci("if") {
            return self.parse_if(start_span);
        }
        // for (init; cond; step) { ... }
        if self.is_ident_ci("for") {
            return self.parse_for(start_span);
        }
        // foreach ($x in $xs) { ... }
        if self.is_ident_ci("foreach") {
            return self.parse_foreach(start_span);
        }
        // while (cond) { ... }
        if self.is_ident_ci("while") {
            return self.parse_while(start_span);
        }
        // return [expr]
        if self.is_ident_ci("return") {
            self.bump();
            let val = if self.is_stmt_end() {
                None
            } else {
                Some(self.parse_expr_or_pipeline()?)
            };
            let end = self.tokens[self.pos.saturating_sub(1)].span.end;
            let span = Span {
                start: start_span.start,
                end,
                line: start_span.line,
                col: start_span.col,
            };
            let target = match &val {
                Some(e) => classify_expr(e),
                None => AccelTarget::NativeWard,
            };
            return Ok(AnnotatedStmt {
                stmt: Stmt::Return(val),
                target,
                span,
                raw: self.slice(span.start, span.end),
            });
        }

        // Variable assignment: `$x = <expr|pipeline>` (also `+=`, `-=`, etc.) and `$x++`/`$x--`.
        if let TokenKind::Var(name) = self.cur().kind.clone() {
            if let Some(op) = match self.peek_kind(1) {
                TokenKind::PlusPlus => Some(AssignOp::AddAssign),
                TokenKind::MinusMinus => Some(AssignOp::SubAssign),
                _ => None,
            } {
                self.bump(); // var
                let op_tok = self.bump(); // ++ / --
                let span = Span {
                    start: start_span.start,
                    end: op_tok.span.end,
                    line: start_span.line,
                    col: start_span.col,
                };
                return Ok(AnnotatedStmt {
                    stmt: Stmt::Assign {
                        name,
                        op,
                        value: Expr::Int(1),
                    },
                    target: AccelTarget::NativeWard,
                    span,
                    raw: self.slice(span.start, span.end),
                });
            }
            let assign_op = match self.peek_kind(1) {
                TokenKind::Assign => Some(AssignOp::Assign),
                TokenKind::AddAssign => Some(AssignOp::AddAssign),
                TokenKind::SubAssign => Some(AssignOp::SubAssign),
                TokenKind::MulAssign => Some(AssignOp::MulAssign),
                TokenKind::DivAssign => Some(AssignOp::DivAssign),
                TokenKind::ModAssign => Some(AssignOp::ModAssign),
                _ => None,
            };
            if let Some(op) = assign_op {
                self.bump(); // var
                self.bump(); // op
                self.skip_newlines();
                let value = self.parse_expr_or_pipeline()?;
                let end = self.tokens[self.pos.saturating_sub(1)].span.end;
                let span = Span {
                    start: start_span.start,
                    end,
                    line: start_span.line,
                    col: start_span.col,
                };
                let target = classify_expr(&value);
                return Ok(AnnotatedStmt {
                    stmt: Stmt::Assign { name, op, value },
                    target,
                    span,
                    raw: self.slice(span.start, span.end),
                });
            }
        }

        // Command/pipeline or expression statement
        if self.starts_cmdlet_call() {
            let stage = self.parse_pipeline_stage()?;
            let stages = self.parse_pipeline_tail(stage)?;
            let end = self.tokens[self.pos.saturating_sub(1)].span.end;
            let span = Span {
                start: start_span.start,
                end,
                line: start_span.line,
                col: start_span.col,
            };
            let target = classify_pipeline(&stages);
            return Ok(AnnotatedStmt {
                stmt: Stmt::Pipeline(stages),
                target,
                span,
                raw: self.slice(span.start, span.end),
            });
        }

        let expr = self.parse_expr_or_pipeline()?;
        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let span = Span {
            start: start_span.start,
            end,
            line: start_span.line,
            col: start_span.col,
        };
        let target = classify_expr(&expr);
        let stmt = match expr {
            Expr::Pipeline(stages) => Stmt::Pipeline(stages),
            Expr::DotNetCall { raw, .. } => Stmt::Fallback {
                kind: FallbackKind::DotNetStatic,
                raw,
            },
            Expr::ComObject { raw, .. } => Stmt::Fallback {
                kind: FallbackKind::ComObject,
                raw,
            },
            other => Stmt::Expr(other),
        };
        Ok(AnnotatedStmt {
            stmt,
            target,
            span,
            raw: self.slice(span.start, span.end),
        })
    }

    fn consume_fallback_stmt(&mut self) -> String {
        let start = self.cur().span.start;
        let mut brace_depth = 0usize;
        let mut paren_depth = 0usize;
        while !matches!(self.cur().kind, TokenKind::Eof) {
            match self.cur().kind {
                TokenKind::LBrace => {
                    brace_depth += 1;
                    self.bump();
                }
                TokenKind::RBrace => {
                    if brace_depth == 0 {
                        break;
                    }
                    brace_depth -= 1;
                    self.bump();
                    if brace_depth == 0 && paren_depth == 0 {
                        // Also consume trailing `catch` / `finally` / `else` blocks belonging to try/catch.
                        let saved = self.pos;
                        self.skip_newlines();
                        if self.is_ident_ci("catch") || self.is_ident_ci("finally") {
                            continue;
                        }
                        self.pos = saved;
                        break;
                    }
                }
                TokenKind::LParen => {
                    paren_depth += 1;
                    self.bump();
                }
                TokenKind::RParen => {
                    paren_depth = paren_depth.saturating_sub(1);
                    self.bump();
                }
                TokenKind::Newline | TokenKind::Semi if brace_depth == 0 && paren_depth == 0 => {
                    break
                }
                _ => {
                    self.bump();
                }
            }
        }
        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        self.slice(start, end)
    }

    fn parse_if(&mut self, start_span: Span) -> Result<AnnotatedStmt, ParseError> {
        self.bump(); // `if`
        let mut branches = Vec::new();
        self.skip_newlines();
        self.expect(&TokenKind::LParen)?;
        let cond = self.parse_expr()?;
        self.expect(&TokenKind::RParen)?;
        self.skip_newlines();
        let body = self.parse_block()?;
        branches.push((cond, body));

        let mut else_body = None;
        loop {
            let saved = self.pos;
            self.skip_newlines();
            if self.is_ident_ci("elseif") {
                self.bump();
                self.skip_newlines();
                self.expect(&TokenKind::LParen)?;
                let c = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                self.skip_newlines();
                let b = self.parse_block()?;
                branches.push((c, b));
            } else if self.is_ident_ci("else") {
                self.bump();
                self.skip_newlines();
                else_body = Some(self.parse_block()?);
                break;
            } else {
                self.pos = saved;
                break;
            }
        }

        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let span = Span {
            start: start_span.start,
            end,
            line: start_span.line,
            col: start_span.col,
        };
        let mut target = AccelTarget::NativeWard;
        for (c, b) in &branches {
            target = merge_target(target, classify_expr(c));
            target = merge_target(target, classify_stmts(b));
        }
        if let Some(eb) = &else_body {
            target = merge_target(target, classify_stmts(eb));
        }
        Ok(AnnotatedStmt {
            stmt: Stmt::If {
                branches,
                else_body,
            },
            target,
            span,
            raw: self.slice(span.start, span.end),
        })
    }

    fn parse_for(&mut self, start_span: Span) -> Result<AnnotatedStmt, ParseError> {
        self.bump(); // `for`
        self.skip_newlines();
        self.expect(&TokenKind::LParen)?;
        self.skip_newlines();
        let init = if matches!(self.cur().kind, TokenKind::Semi) {
            None
        } else {
            Some(Box::new(self.parse_stmt()?))
        };
        self.expect(&TokenKind::Semi)?;
        self.skip_newlines();
        let cond = if matches!(self.cur().kind, TokenKind::Semi) {
            None
        } else {
            Some(self.parse_expr()?)
        };
        self.expect(&TokenKind::Semi)?;
        self.skip_newlines();
        let step = if matches!(self.cur().kind, TokenKind::RParen) {
            None
        } else {
            Some(Box::new(self.parse_stmt()?))
        };
        self.expect(&TokenKind::RParen)?;
        self.skip_newlines();
        let body = self.parse_block()?;

        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let span = Span {
            start: start_span.start,
            end,
            line: start_span.line,
            col: start_span.col,
        };
        let mut target = AccelTarget::NativeWard;
        if let Some(i) = &init {
            target = merge_target(target, i.target.clone());
        }
        if let Some(c) = &cond {
            target = merge_target(target, classify_expr(c));
        }
        if let Some(s) = &step {
            target = merge_target(target, s.target.clone());
        }
        target = merge_target(target, classify_stmts(&body));
        Ok(AnnotatedStmt {
            stmt: Stmt::For {
                init,
                cond,
                step,
                body,
            },
            target,
            span,
            raw: self.slice(span.start, span.end),
        })
    }

    fn parse_foreach(&mut self, start_span: Span) -> Result<AnnotatedStmt, ParseError> {
        self.bump(); // `foreach`
        self.skip_newlines();
        self.expect(&TokenKind::LParen)?;
        self.skip_newlines();
        let var = match self.cur().kind.clone() {
            TokenKind::Var(v) => {
                self.bump();
                v
            }
            _ => {
                return Err(ParseError {
                    message: format!(
                        "expected loop variable in foreach, found {:?}",
                        self.cur().kind
                    ),
                    span: self.cur().span,
                });
            }
        };
        self.skip_newlines();
        if !self.is_ident_ci("in") {
            return Err(ParseError {
                message: format!("expected `in` in foreach, found {:?}", self.cur().kind),
                span: self.cur().span,
            });
        }
        self.bump();
        self.skip_newlines();
        let iter = self.parse_expr_or_pipeline()?;
        self.expect(&TokenKind::RParen)?;
        self.skip_newlines();
        let body = self.parse_block()?;

        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let span = Span {
            start: start_span.start,
            end,
            line: start_span.line,
            col: start_span.col,
        };
        let target = merge_target(classify_expr(&iter), classify_stmts(&body));
        Ok(AnnotatedStmt {
            stmt: Stmt::ForEach { var, iter, body },
            target,
            span,
            raw: self.slice(span.start, span.end),
        })
    }

    fn parse_while(&mut self, start_span: Span) -> Result<AnnotatedStmt, ParseError> {
        self.bump(); // `while`
        self.skip_newlines();
        self.expect(&TokenKind::LParen)?;
        let cond = self.parse_expr()?;
        self.expect(&TokenKind::RParen)?;
        self.skip_newlines();
        let body = self.parse_block()?;

        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let span = Span {
            start: start_span.start,
            end,
            line: start_span.line,
            col: start_span.col,
        };
        let target = merge_target(classify_expr(&cond), classify_stmts(&body));
        Ok(AnnotatedStmt {
            stmt: Stmt::While { cond, body },
            target,
            span,
            raw: self.slice(span.start, span.end),
        })
    }

    fn starts_cmdlet_call(&self) -> bool {
        match &self.cur().kind {
            TokenKind::Ident(s) => {
                // Verb-Noun cmdlet or known pure alias at statement start.
                (s.contains('-') && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic()))
                    || is_pure_cmdlet_name(s)
            }
            TokenKind::Question => true,
            _ => false,
        }
    }

    fn parse_expr_or_pipeline(&mut self) -> Result<Expr, ParseError> {
        let span = self.cur().span;
        self.enter_depth(span)?;
        let res = (|| {
            if self.starts_cmdlet_call() {
                let stage = self.parse_pipeline_stage()?;
                if matches!(self.cur().kind, TokenKind::Pipe) {
                    let stages = self.parse_pipeline_tail(stage)?;
                    return Ok(Expr::Pipeline(stages));
                }
                // Check if this standalone cmdlet call is `New-Object -ComObject ...`
                if let Some(com) = extract_com_object(&stage) {
                    return Ok(com);
                }
                return Ok(Expr::CmdletCall {
                    name: stage.cmdlet,
                    args: stage.args,
                    target: stage.target,
                });
            }

            let left = self.parse_expr()?;
            if matches!(self.cur().kind, TokenKind::Pipe) {
                let first_span = span;
                let first_raw = self.slice(
                    first_span.start,
                    self.tokens[self.pos.saturating_sub(1)].span.end,
                );
                let first_target = classify_expr(&left);
                let first = PipelineStage {
                    cmdlet: "<expr>".to_string(),
                    args: vec![StageArg::Positional(left)],
                    target: first_target,
                    raw: first_raw,
                    span: first_span,
                };
                let stages = self.parse_pipeline_tail(first)?;
                return Ok(Expr::Pipeline(stages));
            }
            Ok(left)
        })();
        self.exit_depth();
        res
    }

    fn parse_pipeline_tail(
        &mut self,
        first: PipelineStage,
    ) -> Result<Vec<PipelineStage>, ParseError> {
        let mut stages = vec![first];
        while matches!(self.cur().kind, TokenKind::Pipe) {
            self.bump(); // `|`
            self.skip_newlines();
            stages.push(self.parse_pipeline_stage()?);
        }
        Ok(stages)
    }

    fn parse_pipeline_stage(&mut self) -> Result<PipelineStage, ParseError> {
        let start_tok = self.cur().clone();
        let start = start_tok.span.start;
        let raw_name = match &start_tok.kind {
            TokenKind::Ident(s) => {
                let n = s.clone();
                self.bump();
                n
            }
            TokenKind::Question => {
                self.bump();
                "?".to_string()
            }
            TokenKind::Percent => {
                self.bump();
                "%".to_string()
            }
            _ => {
                return Err(ParseError {
                    message: format!(
                        "expected cmdlet name in pipeline, found {:?}",
                        start_tok.kind
                    ),
                    span: start_tok.span,
                });
            }
        };

        let mut args = Vec::new();
        while !matches!(
            self.cur().kind,
            TokenKind::Pipe
                | TokenKind::Newline
                | TokenKind::Semi
                | TokenKind::RBrace
                | TokenKind::RParen
                | TokenKind::Eof
        ) {
            if let TokenKind::DashWord(param) = self.cur().kind.clone() {
                self.bump();
                if param.eq_ignore_ascii_case("ComObject") {
                    let prog_expr = self.parse_com_prog_id();
                    args.push(StageArg::Named {
                        name: param,
                        value: prog_expr,
                    });
                } else if matches!(
                    self.cur().kind,
                    TokenKind::DashWord(_)
                        | TokenKind::Pipe
                        | TokenKind::Newline
                        | TokenKind::Semi
                        | TokenKind::RBrace
                        | TokenKind::RParen
                        | TokenKind::Eof
                ) {
                    args.push(StageArg::Switch(param));
                } else {
                    let val = self.parse_stage_value()?;
                    args.push(StageArg::Named {
                        name: param,
                        value: val,
                    });
                }
            } else if matches!(self.cur().kind, TokenKind::LBrace) {
                let stmts = self.parse_block()?;
                args.push(StageArg::ScriptBlock(stmts));
            } else {
                let val = self.parse_stage_value()?;
                args.push(StageArg::Positional(val));
            }
            // Skip optional comma between cmdlet arguments (e.g. `Select-Object Name, Age`)
            if matches!(self.cur().kind, TokenKind::Comma) {
                self.bump();
                self.skip_newlines();
            }
        }

        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let span = Span {
            start,
            end,
            line: start_tok.span.line,
            col: start_tok.span.col,
        };
        let raw = self.slice(start, end);
        let cmdlet = canonical_pure_cmdlet(&raw_name)
            .map(|s| s.to_string())
            .unwrap_or(raw_name);
        let target = classify_stage(&cmdlet, &args);
        Ok(PipelineStage {
            cmdlet,
            args,
            target,
            raw,
            span,
        })
    }

    fn parse_com_prog_id(&mut self) -> Expr {
        match self.cur().kind.clone() {
            TokenKind::Str(s) => {
                self.bump();
                Expr::Str(s)
            }
            TokenKind::Ident(first) => {
                let mut prog = first;
                self.bump();
                while matches!(self.cur().kind, TokenKind::Dot) {
                    if let TokenKind::Ident(next) = self.peek_kind(1) {
                        prog.push('.');
                        prog.push_str(next);
                        self.bump();
                        self.bump();
                    } else {
                        break;
                    }
                }
                Expr::Str(prog)
            }
            _ => Expr::Fallback {
                kind: FallbackKind::ComObject,
                raw: self.slice(self.cur().span.start, self.cur().span.end),
            },
        }
    }

    fn parse_stage_value(&mut self) -> Result<Expr, ParseError> {
        // Wildcard `*` as argument (e.g. `Get-ADUser -Filter *`)
        if matches!(self.cur().kind, TokenKind::Star) {
            self.bump();
            return Ok(Expr::Str("*".to_string()));
        }
        // Bareword identifier as argument (e.g. `Select-Object Name, Age`)
        if let TokenKind::Ident(s) = self.cur().kind.clone() {
            if !s.eq_ignore_ascii_case("true")
                && !s.eq_ignore_ascii_case("false")
                && !matches!(
                    self.peek_kind(1),
                    TokenKind::Dot | TokenKind::LParen | TokenKind::LBracket
                )
            {
                self.bump();
                return Ok(Expr::Str(s));
            }
        }
        self.parse_expr()
    }

    // --- Expressions (precedence climbing / recursive descent) ---

    fn parse_expr(&mut self) -> Result<Expr, ParseError> {
        let span = self.cur().span;
        self.enter_depth(span)?;
        let res = self.parse_or();
        self.exit_depth();
        res
    }

    fn parse_or(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_and()?;
        while self.is_dash_ci("or") {
            self.bump();
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_comparison()?;
        while self.is_dash_ci("and") {
            self.bump();
            let right = self.parse_comparison()?;
            left = Expr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_comparison(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_additive()?;
        while let TokenKind::DashWord(w) = &self.cur().kind {
            let op = match w.to_ascii_lowercase().as_str() {
                "eq" => BinaryOp::Eq,
                "ne" => BinaryOp::Ne,
                "lt" => BinaryOp::Lt,
                "le" => BinaryOp::Le,
                "gt" => BinaryOp::Gt,
                "ge" => BinaryOp::Ge,
                "match" => BinaryOp::Match,
                "like" => BinaryOp::Like,
                _ => break,
            };
            self.bump();
            let right = self.parse_additive()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.cur().kind {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.bump();
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, ParseError> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.cur().kind {
                TokenKind::Star => BinaryOp::Mul,
                TokenKind::Slash => BinaryOp::Div,
                TokenKind::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.bump();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, ParseError> {
        let span = self.cur().span;
        self.enter_depth(span)?;
        let res = self.parse_unary_inner();
        self.exit_depth();
        res
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, ParseError> {
        if self.is_dash_ci("not") || matches!(self.cur().kind, TokenKind::Bang) {
            self.bump();
            let expr = self.parse_unary()?;
            return Ok(Expr::Unary {
                op: UnaryOp::Not,
                expr: Box::new(expr),
            });
        }
        if matches!(self.cur().kind, TokenKind::Minus) {
            self.bump();
            let expr = self.parse_unary()?;
            return Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(expr),
            });
        }
        if matches!(self.cur().kind, TokenKind::Plus) {
            self.bump();
            let expr = self.parse_unary()?;
            return Ok(Expr::Unary {
                op: UnaryOp::Pos,
                expr: Box::new(expr),
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, ParseError> {
        let start = self.cur().span.start;
        let mut expr = self.parse_primary()?;
        loop {
            if matches!(self.cur().kind, TokenKind::Dot) {
                self.bump();
                let field = match self.cur().kind.clone() {
                    TokenKind::Ident(s) => {
                        self.bump();
                        s
                    }
                    _ => {
                        return Err(ParseError {
                            message: format!(
                                "expected field name after `.`, found {:?}",
                                self.cur().kind
                            ),
                            span: self.cur().span,
                        });
                    }
                };
                if matches!(self.cur().kind, TokenKind::LParen) {
                    self.bump();
                    self.skip_newlines();
                    let mut args = Vec::new();
                    while !matches!(self.cur().kind, TokenKind::RParen | TokenKind::Eof) {
                        args.push(self.parse_expr()?);
                        self.skip_newlines();
                        if matches!(self.cur().kind, TokenKind::Comma) {
                            self.bump();
                            self.skip_newlines();
                        } else {
                            break;
                        }
                    }
                    self.expect(&TokenKind::RParen)?;
                    let end = self.tokens[self.pos.saturating_sub(1)].span.end;
                    expr = Expr::MethodCall {
                        object: Box::new(expr),
                        method: field,
                        args,
                        raw: self.slice(start, end),
                    };
                } else {
                    expr = Expr::Member {
                        object: Box::new(expr),
                        field,
                    };
                }
            } else if matches!(self.cur().kind, TokenKind::LBracket) {
                self.bump();
                let index = self.parse_expr()?;
                self.expect(&TokenKind::RBracket)?;
                expr = Expr::Index {
                    object: Box::new(expr),
                    index: Box::new(index),
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, ParseError> {
        let tok = self.cur().clone();
        match tok.kind {
            TokenKind::Int(v) => {
                self.bump();
                Ok(Expr::Int(v))
            }
            TokenKind::Float(v) => {
                self.bump();
                Ok(Expr::Float(v))
            }
            TokenKind::Str(s) => {
                self.bump();
                Ok(Expr::Str(s))
            }
            TokenKind::Var(v) => {
                self.bump();
                match v.to_ascii_lowercase().as_str() {
                    "true" => Ok(Expr::Bool(true)),
                    "false" => Ok(Expr::Bool(false)),
                    "null" => Ok(Expr::Null),
                    _ => Ok(Expr::Var(v)),
                }
            }
            TokenKind::LParen => {
                self.bump();
                self.skip_newlines();
                let inner = self.parse_expr_or_pipeline()?;
                self.skip_newlines();
                self.expect(&TokenKind::RParen)?;
                Ok(inner)
            }
            TokenKind::AtLParen => {
                self.bump();
                self.skip_newlines();
                let mut items = Vec::new();
                while !matches!(self.cur().kind, TokenKind::RParen | TokenKind::Eof) {
                    items.push(self.parse_expr()?);
                    self.skip_newlines();
                    if matches!(self.cur().kind, TokenKind::Comma | TokenKind::Semi) {
                        self.bump();
                        self.skip_newlines();
                    } else {
                        break;
                    }
                }
                self.expect(&TokenKind::RParen)?;
                Ok(Expr::Array(items))
            }
            TokenKind::AtLBrace => {
                self.bump();
                self.skip_terminators();
                let mut entries = Vec::new();
                while !matches!(self.cur().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let key = match self.cur().kind.clone() {
                        TokenKind::Ident(k) | TokenKind::Str(k) => {
                            self.bump();
                            k
                        }
                        _ => {
                            return Err(ParseError {
                                message: format!(
                                    "expected hashtable key, found {:?}",
                                    self.cur().kind
                                ),
                                span: self.cur().span,
                            });
                        }
                    };
                    self.skip_newlines();
                    self.expect(&TokenKind::Assign)?;
                    self.skip_newlines();
                    let val = self.parse_expr()?;
                    entries.push((key, val));
                    self.skip_terminators();
                }
                self.expect(&TokenKind::RBrace)?;
                Ok(Expr::Hashtable(entries))
            }
            TokenKind::LBrace => {
                let stmts = self.parse_block()?;
                Ok(Expr::ScriptBlock(stmts))
            }
            TokenKind::LBracket => {
                if self.looks_like_dotnet_static() {
                    self.parse_dotnet_static()
                } else {
                    let start = tok.span.start;
                    let _ = self.consume_bracket_text();
                    // e.g. [int]"42" cast preserved verbatim as unsupported construct fallback
                    let end = if !self.is_stmt_end() {
                        let _ = self.parse_unary();
                        self.tokens[self.pos.saturating_sub(1)].span.end
                    } else {
                        self.tokens[self.pos.saturating_sub(1)].span.end
                    };
                    Ok(Expr::Fallback {
                        kind: FallbackKind::UnsupportedConstruct,
                        raw: self.slice(start, end),
                    })
                }
            }
            _ => Err(ParseError {
                message: format!("unexpected token in expression: {:?}", tok.kind),
                span: tok.span,
            }),
        }
    }

    fn parse_dotnet_static(&mut self) -> Result<Expr, ParseError> {
        let start = self.cur().span.start;
        let type_name = self.consume_bracket_text();
        self.expect(&TokenKind::ColonColon)?;
        let member = match self.cur().kind.clone() {
            TokenKind::Ident(m) => {
                self.bump();
                m
            }
            _ => {
                return Err(ParseError {
                    message: format!(
                        "expected .NET static member after `::`, found {:?}",
                        self.cur().kind
                    ),
                    span: self.cur().span,
                });
            }
        };
        let mut args = Vec::new();
        if matches!(self.cur().kind, TokenKind::LParen) {
            self.bump();
            self.skip_newlines();
            while !matches!(self.cur().kind, TokenKind::RParen | TokenKind::Eof) {
                args.push(self.parse_expr()?);
                self.skip_newlines();
                if matches!(self.cur().kind, TokenKind::Comma) {
                    self.bump();
                    self.skip_newlines();
                } else {
                    break;
                }
            }
            self.expect(&TokenKind::RParen)?;
        }
        let end = self.tokens[self.pos.saturating_sub(1)].span.end;
        let raw = self.slice(start, end);
        Ok(Expr::DotNetCall {
            type_name,
            member,
            args,
            raw,
        })
    }
}

// ---------------------------------------------------------------------------
// Purity / Fallback Classifier & Report Builder
// ---------------------------------------------------------------------------

fn merge_target(a: AccelTarget, b: AccelTarget) -> AccelTarget {
    match a {
        AccelTarget::PsHostFallback { .. } => a,
        AccelTarget::NativeWard => b,
    }
}

fn extract_com_object(stage: &PipelineStage) -> Option<Expr> {
    if !stage.cmdlet.eq_ignore_ascii_case("New-Object") {
        return None;
    }
    for arg in &stage.args {
        if let StageArg::Named { name, value } = arg {
            if name.eq_ignore_ascii_case("ComObject") {
                let prog_id = match value {
                    Expr::Str(s) => Some(s.clone()),
                    _ => None,
                };
                return Some(Expr::ComObject {
                    prog_id,
                    raw: stage.raw.clone(),
                });
            }
        }
    }
    None
}

fn classify_stmts(stmts: &[AnnotatedStmt]) -> AccelTarget {
    let mut target = AccelTarget::NativeWard;
    for s in stmts {
        target = merge_target(target, s.target.clone());
    }
    target
}

fn classify_pipeline(stages: &[PipelineStage]) -> AccelTarget {
    let mut target = AccelTarget::NativeWard;
    for s in stages {
        target = merge_target(target, s.target.clone());
    }
    target
}

fn classify_stage(cmdlet: &str, args: &[StageArg]) -> AccelTarget {
    if cmdlet == "<expr>" {
        let mut target = AccelTarget::NativeWard;
        for a in args {
            target = merge_target(target, classify_stage_arg(a));
        }
        return target;
    }

    if cmdlet.eq_ignore_ascii_case("New-Object") {
        for a in args {
            if let StageArg::Named { name, value } = a {
                if name.eq_ignore_ascii_case("ComObject") {
                    let id = match value {
                        Expr::Str(s) => s.as_str(),
                        _ => "<dynamic>",
                    };
                    return AccelTarget::PsHostFallback {
                        reason: format!("COM object `{id}`"),
                    };
                }
            }
        }
    }

    if !is_pure_cmdlet_name(cmdlet) {
        return AccelTarget::PsHostFallback {
            reason: format!("external cmdlet `{cmdlet}`"),
        };
    }

    let mut target = AccelTarget::NativeWard;
    for a in args {
        target = merge_target(target, classify_stage_arg(a));
    }
    target
}

fn classify_stage_arg(arg: &StageArg) -> AccelTarget {
    match arg {
        StageArg::Switch(_) => AccelTarget::NativeWard,
        StageArg::Named { value, .. } => classify_expr(value),
        StageArg::Positional(e) => classify_expr(e),
        StageArg::ScriptBlock(stmts) => classify_stmts(stmts),
    }
}

fn classify_expr(expr: &Expr) -> AccelTarget {
    match expr {
        Expr::Int(_)
        | Expr::Float(_)
        | Expr::Str(_)
        | Expr::Bool(_)
        | Expr::Null
        | Expr::Var(_) => AccelTarget::NativeWard,
        Expr::Array(items) => {
            let mut t = AccelTarget::NativeWard;
            for it in items {
                t = merge_target(t, classify_expr(it));
            }
            t
        }
        Expr::Hashtable(entries) => {
            let mut t = AccelTarget::NativeWard;
            for (_, v) in entries {
                t = merge_target(t, classify_expr(v));
            }
            t
        }
        Expr::Member { object, .. } => classify_expr(object),
        Expr::MethodCall { object, method, .. } => {
            if let Expr::DotNetCall {
                type_name, member, ..
            } = object.as_ref()
            {
                AccelTarget::PsHostFallback {
                    reason: format!(".NET static call `[{type_name}]::{member}.{method}(...)`"),
                }
            } else {
                AccelTarget::PsHostFallback {
                    reason: format!("method call `.{method}(...)`"),
                }
            }
        }
        Expr::Index { object, index } => merge_target(classify_expr(object), classify_expr(index)),
        Expr::Unary { expr, .. } => classify_expr(expr),
        Expr::Binary { left, right, .. } => merge_target(classify_expr(left), classify_expr(right)),
        Expr::ScriptBlock(stmts) => classify_stmts(stmts),
        Expr::Pipeline(stages) => classify_pipeline(stages),
        Expr::CmdletCall { target, .. } => target.clone(),
        Expr::DotNetCall {
            type_name, member, ..
        } => AccelTarget::PsHostFallback {
            reason: format!(".NET static call `[{type_name}]::{member}`"),
        },
        Expr::ComObject { prog_id, .. } => AccelTarget::PsHostFallback {
            reason: format!("COM object `{}`", prog_id.as_deref().unwrap_or("<dynamic>")),
        },
        Expr::Fallback { kind, raw } => AccelTarget::PsHostFallback {
            reason: match kind {
                FallbackKind::DotNetStatic => format!(".NET static call `{raw}`"),
                FallbackKind::ComObject => format!("COM object `{raw}`"),
                FallbackKind::ExternalCmdlet => format!("external cmdlet `{raw}`"),
                FallbackKind::UnsupportedConstruct => format!("unsupported construct `{raw}`"),
            },
        },
    }
}

#[derive(Default)]
struct ReportAcc {
    total_statements: usize,
    native_statements: usize,
    fallback_statements: usize,
    cmdlet_deps: BTreeSet<String>,
    pure_cmdlets: BTreeSet<String>,
    dotnet_refs: BTreeSet<String>,
    com_refs: BTreeSet<String>,
}

impl ReportAcc {
    fn visit_stmt(&mut self, s: &AnnotatedStmt) {
        self.total_statements += 1;
        if s.target.is_native() {
            self.native_statements += 1;
        } else {
            self.fallback_statements += 1;
        }
        match &s.stmt {
            Stmt::Assign { value, .. } => self.visit_expr(value),
            Stmt::If {
                branches,
                else_body,
            } => {
                for (c, b) in branches {
                    self.visit_expr(c);
                    for inner in b {
                        self.visit_stmt(inner);
                    }
                }
                if let Some(eb) = else_body {
                    for inner in eb {
                        self.visit_stmt(inner);
                    }
                }
            }
            Stmt::For {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(i) = init {
                    self.visit_stmt(i);
                }
                if let Some(c) = cond {
                    self.visit_expr(c);
                }
                if let Some(st) = step {
                    self.visit_stmt(st);
                }
                for inner in body {
                    self.visit_stmt(inner);
                }
            }
            Stmt::ForEach { iter, body, .. } => {
                self.visit_expr(iter);
                for inner in body {
                    self.visit_stmt(inner);
                }
            }
            Stmt::While { cond, body } => {
                self.visit_expr(cond);
                for inner in body {
                    self.visit_stmt(inner);
                }
            }
            Stmt::Return(Some(e)) | Stmt::Expr(e) => self.visit_expr(e),
            Stmt::Return(None) | Stmt::Fallback { .. } => {}
            Stmt::Pipeline(stages) => {
                for st in stages {
                    self.visit_stage(st);
                }
            }
        }
    }

    fn visit_stage(&mut self, st: &PipelineStage) {
        if st.cmdlet != "<expr>" {
            if is_pure_cmdlet_name(&st.cmdlet) {
                self.pure_cmdlets.insert(st.cmdlet.clone());
            } else {
                self.cmdlet_deps.insert(st.cmdlet.clone());
            }
        }
        for arg in &st.args {
            match arg {
                StageArg::Switch(_) => {}
                StageArg::Named { name, value } => {
                    if st.cmdlet.eq_ignore_ascii_case("New-Object")
                        && name.eq_ignore_ascii_case("ComObject")
                    {
                        let prog = match value {
                            Expr::Str(s) => s.clone(),
                            _ => "<dynamic>".to_string(),
                        };
                        self.com_refs.insert(prog);
                    }
                    self.visit_expr(value);
                }
                StageArg::Positional(e) => self.visit_expr(e),
                StageArg::ScriptBlock(stmts) => {
                    for inner in stmts {
                        self.visit_stmt(inner);
                    }
                }
            }
        }
    }

    fn visit_expr(&mut self, e: &Expr) {
        match e {
            Expr::Int(_)
            | Expr::Float(_)
            | Expr::Str(_)
            | Expr::Bool(_)
            | Expr::Null
            | Expr::Var(_)
            | Expr::Fallback { .. } => {}
            Expr::Array(items) => {
                for it in items {
                    self.visit_expr(it);
                }
            }
            Expr::Hashtable(entries) => {
                for (_, v) in entries {
                    self.visit_expr(v);
                }
            }
            Expr::Member { object, .. } => self.visit_expr(object),
            Expr::MethodCall { object, args, .. } => {
                self.visit_expr(object);
                for a in args {
                    self.visit_expr(a);
                }
            }
            Expr::Index { object, index } => {
                self.visit_expr(object);
                self.visit_expr(index);
            }
            Expr::Unary { expr, .. } => self.visit_expr(expr),
            Expr::Binary { left, right, .. } => {
                self.visit_expr(left);
                self.visit_expr(right);
            }
            Expr::ScriptBlock(stmts) => {
                for inner in stmts {
                    self.visit_stmt(inner);
                }
            }
            Expr::Pipeline(stages) => {
                for st in stages {
                    self.visit_stage(st);
                }
            }
            Expr::CmdletCall { name, args, .. } => {
                if is_pure_cmdlet_name(name) {
                    self.pure_cmdlets.insert(name.clone());
                } else {
                    self.cmdlet_deps.insert(name.clone());
                }
                for arg in args {
                    match arg {
                        StageArg::Switch(_) => {}
                        StageArg::Named { value, .. } | StageArg::Positional(value) => {
                            self.visit_expr(value)
                        }
                        StageArg::ScriptBlock(stmts) => {
                            for inner in stmts {
                                self.visit_stmt(inner);
                            }
                        }
                    }
                }
            }
            Expr::DotNetCall {
                type_name,
                member,
                args,
                ..
            } => {
                self.dotnet_refs.insert(format!("[{type_name}]::{member}"));
                for a in args {
                    self.visit_expr(a);
                }
            }
            Expr::ComObject { prog_id, .. } => {
                self.cmdlet_deps.insert("New-Object".to_string());
                self.com_refs
                    .insert(prog_id.clone().unwrap_or_else(|| "<dynamic>".to_string()));
            }
        }
    }
}

fn build_report(functions: &[Function], top_stmts: &[AnnotatedStmt]) -> ModuleAccelReport {
    let mut acc = ReportAcc::default();
    let mut native_functions = 0usize;
    let mut fallback_functions = 0usize;
    for f in functions {
        if f.target.is_native() {
            native_functions += 1;
        } else {
            fallback_functions += 1;
        }
        for p in &f.params {
            if let Some(d) = &p.default {
                acc.visit_expr(d);
            }
        }
        for s in &f.body {
            acc.visit_stmt(s);
        }
    }
    for s in top_stmts {
        acc.visit_stmt(s);
    }
    ModuleAccelReport {
        total_functions: functions.len(),
        native_functions,
        fallback_functions,
        total_statements: acc.total_statements,
        native_statements: acc.native_statements,
        fallback_statements: acc.fallback_statements,
        cmdlet_dependencies: acc.cmdlet_deps.into_iter().collect(),
        pure_cmdlets_used: acc.pure_cmdlets.into_iter().collect(),
        dotnet_refs: acc.dotnet_refs.into_iter().collect(),
        com_refs: acc.com_refs.into_iter().collect(),
    }
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Lexes, parses, and classifies a `.psm1` / `.ps1` source string into a
/// [`Module`] annotated with [`AccelTarget`] decisions and a summary
/// [`ModuleAccelReport`].
pub fn parse_and_classify(src: &str) -> Result<Module, ParseError> {
    let tokens = Lexer::new(src).tokenize()?;
    Parser::new(src, tokens).parse_module()
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_function_arithmetic_and_control_flow() {
        let src = r#"
function Calc-Score {
    param([int]$a, $b = 10)
    $sum = $a + $b * 2
    if ($sum -gt 50 -and -not ($a -eq 0)) {
        $sum = $sum - 5
    } elseif ($sum -le 10 -or $a -lt 0) {
        $sum = 0
    } else {
        $sum = $sum % 7
    }
    $total = 0
    for ($i = 0; $i -lt 5; $i = $i + 1) {
        $total = $total + $i
    }
    foreach ($x in @(1, 2, 3)) {
        $total = $total + $x
    }
    while ($total -gt 100) {
        $total = $total / 2
    }
    return $total + $sum
}
"#;
        let module = parse_and_classify(src).expect("should parse pure function");
        assert_eq!(module.functions.len(), 1);
        let f = &module.functions[0];
        assert_eq!(f.name, "Calc-Score");
        assert_eq!(f.params.len(), 2);
        assert_eq!(f.params[0].type_hint.as_deref(), Some("int"));
        assert_eq!(f.params[1].default, Some(Expr::Int(10)));
        assert_eq!(f.target, AccelTarget::NativeWard);
        assert_eq!(module.report.native_functions, 1);
        assert_eq!(module.report.fallback_functions, 0);
        assert_eq!(module.report.fallback_statements, 0);
        assert!(module.report.cmdlet_dependencies.is_empty());
    }

    #[test]
    fn pure_pipeline_json_and_file_read() {
        let src = r#"
function Load-ActiveUsers {
    param($path)
    $data = Get-Content -Path $path -Raw |
        ConvertFrom-Json |
        Where-Object { $_.Active -eq $true -and $_.Name -like "A*" -and $_.Role -match "^admin" } |
        Select-Object Name, Role |
        ForEach-Object { $_.Name } |
        ConvertTo-Json -Depth 3
    Write-Output $data
}
"#;
        let module = parse_and_classify(src).expect("should parse pure pipeline");
        assert_eq!(module.functions.len(), 1);
        assert_eq!(module.functions[0].target, AccelTarget::NativeWard);
        assert_eq!(module.report.native_functions, 1);
        assert_eq!(module.report.fallback_statements, 0);
        assert_eq!(
            module.report.pure_cmdlets_used,
            vec![
                "ConvertFrom-Json",
                "ConvertTo-Json",
                "ForEach-Object",
                "Get-Content",
                "Select-Object",
                "Where-Object",
                "Write-Output",
            ]
        );
        assert!(module.report.cmdlet_dependencies.is_empty());
    }

    #[test]
    fn mixed_hybrid_function_classifies_fallback_and_extracts_cmdlets() {
        let src = r#"
function Sync-Report {
    param($ou)
    $threshold = 30
    $users = Get-ADUser -Filter * -SearchBase $ou | Where-Object { $_.Enabled -eq $true } | Select-Object Name, Age
    $mail = Get-MgUser -Top 10
    $combined = [System.IO.Path]::Combine("C:\out", "report.json")
    $shell = New-Object -ComObject WScript.Shell
    $msg = "done"
    return $msg
}
"#;
        let module = parse_and_classify(src).expect("should parse hybrid function");
        assert_eq!(module.functions.len(), 1);
        let f = &module.functions[0];
        assert!(matches!(f.target, AccelTarget::PsHostFallback { .. }));

        // Verify per-statement granularity: pure glue stays NativeWard.
        assert_eq!(f.body[0].target, AccelTarget::NativeWard); // $threshold = 30
        assert!(matches!(
            f.body[1].target,
            AccelTarget::PsHostFallback { .. }
        )); // Get-ADUser | ...
        assert!(matches!(
            f.body[2].target,
            AccelTarget::PsHostFallback { .. }
        )); // Get-MgUser
        assert!(matches!(
            f.body[3].target,
            AccelTarget::PsHostFallback { .. }
        )); // [System.IO.Path]::Combine
        assert!(matches!(
            f.body[4].target,
            AccelTarget::PsHostFallback { .. }
        )); // New-Object -ComObject
        assert_eq!(f.body[5].target, AccelTarget::NativeWard); // $msg = "done"
        assert_eq!(f.body[6].target, AccelTarget::NativeWard); // return $msg

        // Check pipeline preserves pure stage targets even when first stage is fallback.
        if let Stmt::Assign {
            value: Expr::Pipeline(stages),
            ..
        } = &f.body[1].stmt
        {
            assert_eq!(stages.len(), 3);
            assert!(matches!(
                stages[0].target,
                AccelTarget::PsHostFallback { .. }
            ));
            assert_eq!(stages[1].cmdlet, "Where-Object");
            assert_eq!(stages[1].target, AccelTarget::NativeWard);
            assert_eq!(stages[2].cmdlet, "Select-Object");
            assert_eq!(stages[2].target, AccelTarget::NativeWard);
        } else {
            panic!("expected Assign(Pipeline) for Get-ADUser line");
        }

        assert_eq!(
            module.report.cmdlet_dependencies,
            vec!["Get-ADUser", "Get-MgUser", "New-Object"]
        );
        assert_eq!(module.report.dotnet_refs, vec!["[System.IO.Path]::Combine"]);
        assert_eq!(module.report.com_refs, vec!["WScript.Shell"]);
        assert_eq!(
            module.report.suggested_allow_headers(),
            vec![
                "allow ps.cmdlet(\"Get-ADUser\")",
                "allow ps.cmdlet(\"Get-MgUser\")",
                "allow ps.cmdlet(\"New-Object\")",
            ]
        );
    }

    #[test]
    fn unsupported_construct_preserved_and_parsing_continues() {
        let src = r#"
try {
    Get-Process -Name pwsh
} catch {
    Write-Output "err"
}
$ok = 42
"#;
        let module = parse_and_classify(src).expect("should recover from try/catch");
        assert_eq!(module.statements.len(), 2);
        assert!(matches!(
            module.statements[0].stmt,
            Stmt::Fallback {
                kind: FallbackKind::UnsupportedConstruct,
                ..
            }
        ));
        assert!(module.statements[0].raw.contains("Get-Process"));
        assert_eq!(module.statements[1].target, AccelTarget::NativeWard);
        assert_eq!(module.report.native_statements, 1);
        assert_eq!(module.report.fallback_statements, 1);
    }

    #[test]
    fn where_object_with_fallback_inside_scriptblock_becomes_fallback() {
        let src = r#"
$x = @(1, 2, 3) | Where-Object { [Math]::Abs($_) -gt 1 }
"#;
        let module = parse_and_classify(src).expect("should parse");
        assert_eq!(module.statements.len(), 1);
        assert!(matches!(
            module.statements[0].target,
            AccelTarget::PsHostFallback { .. }
        ));
        assert_eq!(module.report.dotnet_refs, vec!["[Math]::Abs"]);
    }

    #[test]
    fn deep_nesting_returns_error_instead_of_stack_overflow() {
        let depth = MAX_PARSE_DEPTH + 20;
        let mut expr_src = String::with_capacity(depth * 2 + 2);
        for _ in 0..depth {
            expr_src.push('(');
        }
        expr_src.push('1');
        for _ in 0..depth {
            expr_src.push(')');
        }
        let err = parse_and_classify(&expr_src).expect_err("deep parens must hit depth limit");
        assert!(err.message.contains("maximum nesting depth"));

        let mut stmt_src = String::new();
        for _ in 0..depth {
            stmt_src.push_str("if ($a) { ");
        }
        stmt_src.push_str("$x = 1");
        for _ in 0..depth {
            stmt_src.push_str(" }");
        }
        let err2 = parse_and_classify(&stmt_src).expect_err("deep blocks must hit depth limit");
        assert!(err2.message.contains("maximum nesting depth"));
    }

    #[test]
    fn comments_strings_and_escapes() {
        let src = r#"
<# block
   comment #>
# single-line comment
$s1 = 'it''s literal'
$s2 = "line1`n`"quoted`""
$n = 3.14
$ok = $true
$nope = $false
$empty = $null
"#;
        let module = parse_and_classify(src).expect("should parse comments and literals");
        assert_eq!(module.statements.len(), 6);
        assert_eq!(module.report.native_statements, 6);
        assert_eq!(module.report.fallback_statements, 0);
        if let Stmt::Assign {
            value: Expr::Str(s),
            ..
        } = &module.statements[0].stmt
        {
            assert_eq!(s, "it's literal");
        } else {
            panic!("expected single-quoted string");
        }
        if let Stmt::Assign {
            value: Expr::Str(s),
            ..
        } = &module.statements[1].stmt
        {
            assert_eq!(s, "line1\n\"quoted\"");
        } else {
            panic!("expected double-quoted string");
        }
    }

    #[test]
    fn unterminated_string_and_comment_error_cleanly() {
        assert!(parse_and_classify("$x = 'abc").is_err());
        assert!(parse_and_classify("$x = \"abc").is_err());
        assert!(parse_and_classify("<# unclosed").is_err());
    }

    #[test]
    fn case_insensitive_keywords_and_operators() {
        let src = r#"
FUNCTION Test-CI {
    PARAM($A)
    IF ($A -EQ 1 -AND $A -NE 2) {
        RETURN $TRUE
    }
    RETURN $FALSE
}
"#;
        let module = parse_and_classify(src).expect("should handle case-insensitive PS");
        assert_eq!(module.functions.len(), 1);
        assert_eq!(module.functions[0].name, "Test-CI");
        assert_eq!(module.functions[0].target, AccelTarget::NativeWard);
    }

    #[test]
    fn cmdlet_aliases_in_pipeline_recognized_as_pure() {
        let src = r#"
$res = Get-Content -Path "a.json" | ConvertFrom-Json | ? { $_.Score -ge 50 } | % { $_.Name }
"#;
        let module = parse_and_classify(src).expect("should parse aliases");
        assert_eq!(module.statements[0].target, AccelTarget::NativeWard);
        assert_eq!(
            module.report.pure_cmdlets_used,
            vec![
                "ConvertFrom-Json",
                "ForEach-Object",
                "Get-Content",
                "Where-Object"
            ]
        );
    }

    #[test]
    fn hashtable_and_index_and_member_access() {
        let src = r#"
$h = @{ name = "ward"; count = 3 }
$x = $h.name
$y = @(10, 20, 30)[1]
"#;
        let module = parse_and_classify(src).expect("should parse hashtable and indexing");
        assert_eq!(module.statements.len(), 3);
        assert_eq!(module.report.native_statements, 3);
    }

    #[test]
    fn deep_unary_chains_hit_depth_limit() {
        let depth = MAX_PARSE_DEPTH + 20;
        let bangs = format!("{}$x", "!".repeat(depth));
        let err = parse_and_classify(&bangs).expect_err("deep ! chain must hit depth limit");
        assert!(err.message.contains("maximum nesting depth"));

        let negs = format!("{}1", "- ".repeat(depth));
        let err2 = parse_and_classify(&negs).expect_err("deep - chain must hit depth limit");
        assert!(err2.message.contains("maximum nesting depth"));

        let nots = format!("{}$flag", "-not ".repeat(depth));
        let err3 = parse_and_classify(&nots).expect_err("deep -not chain must hit depth limit");
        assert!(err3.message.contains("maximum nesting depth"));
    }

    #[test]
    fn whitespace_padded_cast_preserves_exact_raw_text() {
        let src = r#"$a = [  int  ]"42""#;
        let module = parse_and_classify(src).expect("should parse whitespace-padded cast");
        assert_eq!(module.statements.len(), 1);
        assert!(matches!(
            module.statements[0].target,
            AccelTarget::PsHostFallback { .. }
        ));
        if let Stmt::Assign {
            value:
                Expr::Fallback {
                    kind: FallbackKind::UnsupportedConstruct,
                    raw,
                },
            ..
        } = &module.statements[0].stmt
        {
            assert_eq!(raw, r#"[  int  ]"42""#);
        } else {
            panic!("expected UnsupportedConstruct fallback for cast");
        }
    }

    #[test]
    fn chained_dotnet_and_instance_method_calls_do_not_split() {
        let src = r#"
$b = [System.Text.Encoding]::UTF8.GetBytes("hi")
$t = $s.Trim()
"#;
        let module = parse_and_classify(src).expect("should parse method calls");
        assert_eq!(module.statements.len(), 2);
        assert!(matches!(
            module.statements[0].target,
            AccelTarget::PsHostFallback { .. }
        ));
        assert!(matches!(
            module.statements[1].target,
            AccelTarget::PsHostFallback { .. }
        ));
        assert_eq!(
            module.report.dotnet_refs,
            vec!["[System.Text.Encoding]::UTF8"]
        );
        assert!(matches!(
            module.statements[0].stmt,
            Stmt::Assign {
                value: Expr::MethodCall { .. },
                ..
            }
        ));
        assert!(matches!(
            module.statements[1].stmt,
            Stmt::Assign {
                value: Expr::MethodCall { .. },
                ..
            }
        ));
    }

    #[test]
    fn header_params_and_postfix_inc_dec() {
        let src = r#"
function Sum-Range($n) {
    $acc = 0
    for ($i = 0; $i -lt $n; $i++) {
        $acc += $i
    }
    $n--
    return $acc
}
"#;
        let module = parse_and_classify(src).expect("should parse header params and ++/--");
        assert_eq!(module.functions.len(), 1);
        let f = &module.functions[0];
        assert_eq!(f.name, "Sum-Range");
        assert_eq!(f.params.len(), 1);
        assert_eq!(f.params[0].name, "n");
        assert_eq!(f.target, AccelTarget::NativeWard);
        assert_eq!(module.report.fallback_statements, 0);
    }

    #[test]
    fn com_object_piped_extracts_refs_and_fallback() {
        let src = r#"$x = New-Object -ComObject Excel.Application | Select-Object Version"#;
        let module = parse_and_classify(src).expect("should parse piped COM object");
        assert_eq!(module.statements.len(), 1);
        assert!(matches!(
            module.statements[0].target,
            AccelTarget::PsHostFallback { .. }
        ));
        assert_eq!(module.report.com_refs, vec!["Excel.Application"]);
        assert_eq!(module.report.cmdlet_dependencies, vec!["New-Object"]);
        assert_eq!(module.report.pure_cmdlets_used, vec!["Select-Object"]);
    }
}
