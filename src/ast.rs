use std::fmt;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

#[derive(Clone, Debug)]
pub struct WardError {
    pub span: Option<Span>,
    pub kind: &'static str,
    pub message: String,
    pub exit_code: Option<i32>,
}

impl WardError {
    pub fn new(span: Span, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            span: Some(span),
            kind,
            message: message.into(),
            exit_code: None,
        }
    }

    pub fn runtime(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            span: None,
            kind,
            message: message.into(),
            exit_code: None,
        }
    }

    pub fn exit(code: i32) -> Self {
        Self {
            span: None,
            kind: "exit",
            message: String::new(),
            exit_code: Some(code),
        }
    }
}

impl fmt::Display for WardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.span {
            Some(s) => write!(f, "[{}] {}: {}", self.kind, s, self.message),
            None => write!(f, "[{}] {}", self.kind, self.message),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Cap {
    FsRead(String),
    FsWrite(String),
    EnvRead(String),
    EnvPass(String),
    NetGet(String),
    NetServe(String),
    ProcRead,
    ProcKill,
    Exec(String),
    PsCmdlet(String),
    PsModule(String),
}

impl fmt::Display for Cap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cap::FsRead(p) => write!(f, "fs.read(\"{}\")", p),
            Cap::FsWrite(p) => write!(f, "fs.write(\"{}\")", p),
            Cap::EnvRead(k) => write!(f, "env.read(\"{}\")", k),
            Cap::EnvPass(k) => write!(f, "env.pass(\"{}\")", k),
            Cap::NetGet(h) => write!(f, "net.get(\"{}\")", h),
            Cap::NetServe(p) => write!(f, "net.serve(\"{}\")", p),
            Cap::ProcRead => write!(f, "proc.read(\"*\")"),
            Cap::ProcKill => write!(f, "proc.kill(\"*\")"),
            Cap::Exec(b) => write!(f, "exec(\"{}\")", b),
            Cap::PsCmdlet(c) => write!(f, "ps.cmdlet(\"{}\")", c),
            Cap::PsModule(m) => write!(f, "ps.module(\"{}\")", m),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapDecl {
    pub cap: Cap,
}

#[derive(Clone, Debug)]
pub struct Program {
    pub caps: Vec<CapDecl>,
    pub stmts: Vec<Stmt>,
}

#[derive(Clone, Debug)]
pub enum Stmt {
    Let {
        name: String,
        mutable: bool,
        expr: Expr,
    },
    Assign {
        name: String,
        expr: Expr,
        span: Span,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Option<Vec<Stmt>>,
    },
    For {
        var: String,
        iter: Expr,
        body: Vec<Stmt>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    Break(Span),
    Continue(Span),
    Try {
        try_body: Vec<Stmt>,
        err_var: String,
        catch_body: Vec<Stmt>,
    },
    Fn {
        name: String,
        params: Vec<String>,
        effects: Option<Vec<String>>,
        body: Vec<Stmt>,
        span: Span,
    },
    Struct {
        name: String,
        fields: Vec<(String, String)>,
        span: Span,
    },
    Return {
        expr: Option<Expr>,
        span: Span,
    },
    Expr(Expr),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    And,
    Or,
    Coalesce,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnOp {
    Not,
    Neg,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Int(i64, Span),
    Float(f64, Span),
    Bool(bool, Span),
    Str(String, Span),
    Null(Span),
    Var(String, Span),
    List(Vec<Expr>, Span),
    StructInit {
        name: String,
        fields: Vec<(String, Expr)>,
        span: Span,
    },
    Lambda {
        params: Vec<String>,
        body: Vec<Stmt>,
        span: Span,
    },
    Call {
        callee: String,
        args: Vec<Expr>,
        span: Span,
    },
    MethodCall {
        target: Box<Expr>,
        name: String,
        args: Vec<Expr>,
        span: Span,
    },
    Field {
        target: Box<Expr>,
        name: String,
        span: Span,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
        span: Span,
    },
    Unary {
        op: UnOp,
        expr: Box<Expr>,
        span: Span,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Expr::Int(_, s)
            | Expr::Float(_, s)
            | Expr::Bool(_, s)
            | Expr::Str(_, s)
            | Expr::Null(s)
            | Expr::Var(_, s)
            | Expr::List(_, s)
            | Expr::StructInit { span: s, .. }
            | Expr::Lambda { span: s, .. }
            | Expr::Call { span: s, .. }
            | Expr::MethodCall { span: s, .. }
            | Expr::Field { span: s, .. }
            | Expr::Index { span: s, .. }
            | Expr::Unary { span: s, .. }
            | Expr::Binary { span: s, .. } => *s,
        }
    }
}
