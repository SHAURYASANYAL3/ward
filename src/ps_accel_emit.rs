//! Hybrid `.psm1` -> Ward / C99 transpiler IR and emitter.
//!
//! Translates a self-contained intermediate representation (`IrModule`) into:
//! 1. Valid Ward `.ward` source with deduplicated `allow ps.cmdlet(...)` and
//!    `allow fs.read(...)` headers, pure Ward functions for the hot subset, and
//!    explicit `ps.call(...)` dispatch stubs for OS/.NET/COM/AD/Graph fallbacks.
//! 2. Optional C99 fast-path code (`emit_c_hot_fn`) for pure numeric/loop
//!    functions matching `ward build`'s `int64_t`/`double` style.
//! 3. A summary report (`TranspileSummary`) of native Ward, C99 fast-path, and
//!    fallback dispatch counts.

use std::collections::{BTreeSet, HashMap};
use std::fmt::{self, Write as _};

/// A transpiled PowerShell module ready for Ward/C99 emission.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IrModule {
    pub name: String,
    pub allow_cmdlets: Vec<String>,
    pub allow_fs_reads: Vec<String>,
    pub functions: Vec<IrFn>,
}

/// A single function in the hybrid IR.
#[derive(Clone, Debug, PartialEq)]
pub struct IrFn {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<IrStmt>,
}

/// Statements in the hybrid IR.
#[derive(Clone, Debug, PartialEq)]
pub enum IrStmt {
    Let {
        name: String,
        mutable: bool,
        value: IrExpr,
    },
    Assign {
        name: String,
        value: IrExpr,
    },
    If {
        cond: IrExpr,
        then_body: Vec<IrStmt>,
        else_body: Option<Vec<IrStmt>>,
    },
    While {
        cond: IrExpr,
        body: Vec<IrStmt>,
    },
    ForEach {
        var: String,
        iter: IrExpr,
        body: Vec<IrStmt>,
    },
    Return(Option<IrExpr>),
    Break,
    Continue,
    Expr(IrExpr),
}

/// Unary operators in the hybrid IR.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrUnaryOp {
    Neg,
    Not,
}

/// Binary operators in the hybrid IR.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrBinOp {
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
}

impl IrBinOp {
    fn as_str(self) -> &'static str {
        match self {
            IrBinOp::Add => "+",
            IrBinOp::Sub => "-",
            IrBinOp::Mul => "*",
            IrBinOp::Div => "/",
            IrBinOp::Mod => "%",
            IrBinOp::Eq => "==",
            IrBinOp::Ne => "!=",
            IrBinOp::Lt => "<",
            IrBinOp::Le => "<=",
            IrBinOp::Gt => ">",
            IrBinOp::Ge => ">=",
            IrBinOp::And => "&&",
            IrBinOp::Or => "||",
        }
    }
}

/// Category of runtime fallback dispatched to the warm PowerShell Runspace.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FallbackKind {
    Cmdlet,
    DotNet,
    Com,
    ActiveDirectory,
    Graph,
}

/// A call that cannot run natively in Ward/C99 and must dispatch via `ps.call`.
#[derive(Clone, Debug, PartialEq)]
pub struct IrFallback {
    pub kind: FallbackKind,
    pub cmdlet: String,
    pub args: Vec<IrExpr>,
    pub raw_source: Option<String>,
}

/// Expressions in the hybrid IR.
#[derive(Clone, Debug, PartialEq)]
pub enum IrExpr {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Null,
    Var(String),
    List(Vec<IrExpr>),
    Unary {
        op: IrUnaryOp,
        expr: Box<IrExpr>,
    },
    Binary {
        op: IrBinOp,
        left: Box<IrExpr>,
        right: Box<IrExpr>,
    },
    Call {
        callee: String,
        args: Vec<IrExpr>,
    },
    MethodCall {
        target: Box<IrExpr>,
        name: String,
        args: Vec<IrExpr>,
    },
    Field {
        target: Box<IrExpr>,
        name: String,
    },
    Index {
        target: Box<IrExpr>,
        index: Box<IrExpr>,
    },
    /// `Where-Object` lowered to `list.filter(|param| predicate)`.
    Filter {
        list: Box<IrExpr>,
        param: String,
        predicate: Box<IrExpr>,
    },
    /// `ForEach-Object` / `Select-Object` lowered to `list.map(|param| body)`.
    Map {
        list: Box<IrExpr>,
        param: String,
        body: Box<IrExpr>,
    },
    FsRead(Box<IrExpr>),
    JsonParse(Box<IrExpr>),
    JsonStringify(Box<IrExpr>),
    RegexMatch {
        pattern: Box<IrExpr>,
        text: Box<IrExpr>,
    },
    RegexReplace {
        pattern: Box<IrExpr>,
        replacement: Box<IrExpr>,
        text: Box<IrExpr>,
    },
    Fallback(IrFallback),
}

/// Transpilation summary for an `IrModule`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TranspileSummary {
    pub total_functions: usize,
    pub ward_native_functions: usize,
    pub c_fast_path_functions: usize,
    pub fallback_functions: usize,
    pub fallback_calls: usize,
    pub allow_cmdlets: Vec<String>,
    pub allow_fs_reads: Vec<String>,
}

impl fmt::Display for TranspileSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "functions: {} total ({} ward-native, {} c-fast-path, {} with fallback; {} ps.call sites); caps: {} cmdlet, {} fs.read",
            self.total_functions,
            self.ward_native_functions,
            self.c_fast_path_functions,
            self.fallback_functions,
            self.fallback_calls,
            self.allow_cmdlets.len(),
            self.allow_fs_reads.len(),
        )
    }
}

/// Summarize how many functions compile natively to Ward, C99, or emit `ps.call` fallbacks.
pub fn summarize_module(module: &IrModule) -> TranspileSummary {
    let (cmdlets, fs_reads) = collect_caps(module);
    let mut ward_native_functions = 0;
    let mut c_fast_path_functions = 0;
    let mut fallback_functions = 0;
    let mut fallback_calls = 0;

    for func in &module.functions {
        let fb_count = count_fn_fallbacks(func);
        if fb_count == 0 {
            ward_native_functions += 1;
        } else {
            fallback_functions += 1;
            fallback_calls += fb_count;
        }
        if emit_c_hot_fn(func).is_ok() {
            c_fast_path_functions += 1;
        }
    }

    TranspileSummary {
        total_functions: module.functions.len(),
        ward_native_functions,
        c_fast_path_functions,
        fallback_functions,
        fallback_calls,
        allow_cmdlets: cmdlets.into_iter().collect(),
        allow_fs_reads: fs_reads.into_iter().collect(),
    }
}

/// Emit valid Ward `.ward` source for the given `IrModule`.
pub fn emit_ward_source(module: &IrModule) -> String {
    let (cmdlets, fs_reads) = collect_caps(module);
    let mut out = String::new();

    for cmdlet in &cmdlets {
        let _ = writeln!(out, "allow ps.cmdlet({})", escape_ward_str(cmdlet));
    }
    for path in &fs_reads {
        let _ = writeln!(out, "allow fs.read({})", escape_ward_str(path));
    }

    if (!cmdlets.is_empty() || !fs_reads.is_empty()) && !module.functions.is_empty() {
        out.push('\n');
    }

    let mut emitter = WardEmitter { out, indent: 0 };
    for (idx, func) in module.functions.iter().enumerate() {
        if idx > 0 {
            emitter.out.push('\n');
        }
        emitter.emit_fn(func);
    }
    emitter.out
}

/// Emit a standalone C99 fast-path function for a pure numeric/loop `IrFn`.
///
/// Generated C99 assumes the caller includes `<stdint.h>` and `<stdbool.h>`.
/// Returns `Err` if the function uses runtime fallbacks, strings, lists, dynamic
/// calls, or other constructs outside the zero-overhead `int64_t`/`double` subset.
pub fn emit_c_hot_fn(func: &IrFn) -> Result<String, String> {
    let fn_name = c_ident(&func.name);
    if fn_name.is_empty() {
        return Err("function name must not be empty".to_string());
    }

    let mut param_names = Vec::with_capacity(func.params.len());
    let mut seen_params = BTreeSet::new();
    let mut param_types = HashMap::new();
    for param in &func.params {
        let pname = c_ident(param);
        if pname.is_empty() {
            return Err("parameter name must not be empty".to_string());
        }
        if !seen_params.insert(pname.clone()) {
            return Err(format!("duplicate sanitized parameter name '{pname}'"));
        }
        param_types.insert(pname.clone(), CTy::Int);
        param_names.push(pname);
    }

    // Iterate type inference to a fixed point so multi-hop Int -> Float promotions stabilize.
    let mut let_types = HashMap::new();
    let mut ret_ty = None;
    let mut has_bare_return = false;
    const MAX_INFER_PASSES: usize = 16;
    for _pass in 0..MAX_INFER_PASSES {
        let prev_params = param_types.clone();
        let prev_lets = let_types.clone();
        let mut checker = CInfer {
            scopes: vec![HashMap::new()],
            param_types,
            let_types,
            next_let_id: 0,
            loop_depth: 0,
            ret_ty: None,
            has_bare_return: false,
        };
        for pname in &param_names {
            let ty = checker.param_types[pname];
            checker.scopes[0].insert(pname.clone(), (None, ty));
        }
        for stmt in &func.body {
            checker.check_stmt(stmt)?;
        }
        let changed = checker.param_types != prev_params || checker.let_types != prev_lets;
        param_types = checker.param_types;
        let_types = checker.let_types;
        ret_ty = checker.ret_ty;
        has_bare_return = checker.has_bare_return;
        if !changed {
            break;
        }
    }

    let ret_ty = match (ret_ty, has_bare_return) {
        (Some(_), true) => {
            return Err(
                "cannot mix bare `return` with value `return` in C99 fast path".to_string(),
            );
        }
        (Some(ty), false) => {
            if !body_always_returns(&func.body) {
                return Err("non-void function may fall off the end in C99 fast path".to_string());
            }
            ty
        }
        (None, _) => CTy::Void,
    };

    let mut emitter = CEmitter {
        out: String::new(),
        indent: 0,
        scopes: vec![HashMap::new()],
        let_types,
        next_let_id: 0,
    };

    let _ = write!(emitter.out, "static {} {}(", ret_ty.c_name(), fn_name);
    if param_names.is_empty() {
        emitter.out.push_str("void");
    } else {
        for (idx, pname) in param_names.iter().enumerate() {
            if idx > 0 {
                emitter.out.push_str(", ");
            }
            let ty = param_types[pname];
            emitter.scopes[0].insert(pname.clone(), ty);
            let _ = write!(emitter.out, "{} {}", ty.c_name(), pname);
        }
    }
    emitter.out.push_str(") {\n");
    emitter.indent = 1;
    for stmt in &func.body {
        emitter.emit_stmt(stmt)?;
    }
    emitter.indent = 0;
    emitter.out.push_str("}\n");

    Ok(emitter.out)
}

// --- Capability & fallback collection ---

fn collect_caps(module: &IrModule) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut cmdlets = BTreeSet::new();
    let mut fs_reads = BTreeSet::new();

    for c in &module.allow_cmdlets {
        if !c.is_empty() {
            cmdlets.insert(c.clone());
        }
    }
    for p in &module.allow_fs_reads {
        if !p.is_empty() {
            fs_reads.insert(p.clone());
        }
    }

    for func in &module.functions {
        for stmt in &func.body {
            collect_stmt_caps(stmt, &mut cmdlets, &mut fs_reads);
        }
    }

    (cmdlets, fs_reads)
}

fn collect_stmt_caps(
    stmt: &IrStmt,
    cmdlets: &mut BTreeSet<String>,
    fs_reads: &mut BTreeSet<String>,
) {
    match stmt {
        IrStmt::Let { value, .. } | IrStmt::Assign { value, .. } | IrStmt::Expr(value) => {
            collect_expr_caps(value, cmdlets, fs_reads);
        }
        IrStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            collect_expr_caps(cond, cmdlets, fs_reads);
            for s in then_body {
                collect_stmt_caps(s, cmdlets, fs_reads);
            }
            if let Some(eb) = else_body {
                for s in eb {
                    collect_stmt_caps(s, cmdlets, fs_reads);
                }
            }
        }
        IrStmt::While { cond, body } => {
            collect_expr_caps(cond, cmdlets, fs_reads);
            for s in body {
                collect_stmt_caps(s, cmdlets, fs_reads);
            }
        }
        IrStmt::ForEach { iter, body, .. } => {
            collect_expr_caps(iter, cmdlets, fs_reads);
            for s in body {
                collect_stmt_caps(s, cmdlets, fs_reads);
            }
        }
        IrStmt::Return(Some(expr)) => collect_expr_caps(expr, cmdlets, fs_reads),
        IrStmt::Return(None) | IrStmt::Break | IrStmt::Continue => {}
    }
}

fn collect_expr_caps(
    expr: &IrExpr,
    cmdlets: &mut BTreeSet<String>,
    fs_reads: &mut BTreeSet<String>,
) {
    match expr {
        IrExpr::Int(_)
        | IrExpr::Float(_)
        | IrExpr::Bool(_)
        | IrExpr::Str(_)
        | IrExpr::Null
        | IrExpr::Var(_) => {}
        IrExpr::List(items) => {
            for item in items {
                collect_expr_caps(item, cmdlets, fs_reads);
            }
        }
        IrExpr::Unary { expr, .. } => collect_expr_caps(expr, cmdlets, fs_reads),
        IrExpr::Binary { left, right, .. } => {
            collect_expr_caps(left, cmdlets, fs_reads);
            collect_expr_caps(right, cmdlets, fs_reads);
        }
        IrExpr::Call { args, .. } => {
            for arg in args {
                collect_expr_caps(arg, cmdlets, fs_reads);
            }
        }
        IrExpr::MethodCall { target, args, .. } => {
            collect_expr_caps(target, cmdlets, fs_reads);
            for arg in args {
                collect_expr_caps(arg, cmdlets, fs_reads);
            }
        }
        IrExpr::Field { target, .. } => collect_expr_caps(target, cmdlets, fs_reads),
        IrExpr::Index { target, index } => {
            collect_expr_caps(target, cmdlets, fs_reads);
            collect_expr_caps(index, cmdlets, fs_reads);
        }
        IrExpr::Filter {
            list, predicate, ..
        } => {
            collect_expr_caps(list, cmdlets, fs_reads);
            collect_expr_caps(predicate, cmdlets, fs_reads);
        }
        IrExpr::Map { list, body, .. } => {
            collect_expr_caps(list, cmdlets, fs_reads);
            collect_expr_caps(body, cmdlets, fs_reads);
        }
        IrExpr::FsRead(path_expr) => {
            if let IrExpr::Str(path) = path_expr.as_ref() {
                if !path.is_empty() {
                    fs_reads.insert(path.clone());
                }
            }
            collect_expr_caps(path_expr, cmdlets, fs_reads);
        }
        IrExpr::JsonParse(inner) | IrExpr::JsonStringify(inner) => {
            collect_expr_caps(inner, cmdlets, fs_reads);
        }
        IrExpr::RegexMatch { pattern, text } => {
            collect_expr_caps(pattern, cmdlets, fs_reads);
            collect_expr_caps(text, cmdlets, fs_reads);
        }
        IrExpr::RegexReplace {
            pattern,
            replacement,
            text,
        } => {
            collect_expr_caps(pattern, cmdlets, fs_reads);
            collect_expr_caps(replacement, cmdlets, fs_reads);
            collect_expr_caps(text, cmdlets, fs_reads);
        }
        IrExpr::Fallback(fb) => {
            if !fb.cmdlet.is_empty() {
                cmdlets.insert(fb.cmdlet.clone());
            }
            for arg in &fb.args {
                collect_expr_caps(arg, cmdlets, fs_reads);
            }
        }
    }
}

fn count_fn_fallbacks(func: &IrFn) -> usize {
    func.body.iter().map(count_stmt_fallbacks).sum()
}

fn count_stmt_fallbacks(stmt: &IrStmt) -> usize {
    match stmt {
        IrStmt::Let { value, .. } | IrStmt::Assign { value, .. } | IrStmt::Expr(value) => {
            count_expr_fallbacks(value)
        }
        IrStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            count_expr_fallbacks(cond)
                + then_body.iter().map(count_stmt_fallbacks).sum::<usize>()
                + else_body
                    .as_ref()
                    .map(|b| b.iter().map(count_stmt_fallbacks).sum())
                    .unwrap_or(0)
        }
        IrStmt::While { cond, body } => {
            count_expr_fallbacks(cond) + body.iter().map(count_stmt_fallbacks).sum::<usize>()
        }
        IrStmt::ForEach { iter, body, .. } => {
            count_expr_fallbacks(iter) + body.iter().map(count_stmt_fallbacks).sum::<usize>()
        }
        IrStmt::Return(Some(expr)) => count_expr_fallbacks(expr),
        IrStmt::Return(None) | IrStmt::Break | IrStmt::Continue => 0,
    }
}

fn count_expr_fallbacks(expr: &IrExpr) -> usize {
    match expr {
        IrExpr::Int(_)
        | IrExpr::Float(_)
        | IrExpr::Bool(_)
        | IrExpr::Str(_)
        | IrExpr::Null
        | IrExpr::Var(_) => 0,
        IrExpr::List(items) => items.iter().map(count_expr_fallbacks).sum(),
        IrExpr::Unary { expr, .. } => count_expr_fallbacks(expr),
        IrExpr::Binary { left, right, .. } => {
            count_expr_fallbacks(left) + count_expr_fallbacks(right)
        }
        IrExpr::Call { args, .. } => args.iter().map(count_expr_fallbacks).sum(),
        IrExpr::MethodCall { target, args, .. } => {
            count_expr_fallbacks(target) + args.iter().map(count_expr_fallbacks).sum::<usize>()
        }
        IrExpr::Field { target, .. } => count_expr_fallbacks(target),
        IrExpr::Index { target, index } => {
            count_expr_fallbacks(target) + count_expr_fallbacks(index)
        }
        IrExpr::Filter {
            list, predicate, ..
        } => count_expr_fallbacks(list) + count_expr_fallbacks(predicate),
        IrExpr::Map { list, body, .. } => count_expr_fallbacks(list) + count_expr_fallbacks(body),
        IrExpr::FsRead(inner) | IrExpr::JsonParse(inner) | IrExpr::JsonStringify(inner) => {
            count_expr_fallbacks(inner)
        }
        IrExpr::RegexMatch { pattern, text } => {
            count_expr_fallbacks(pattern) + count_expr_fallbacks(text)
        }
        IrExpr::RegexReplace {
            pattern,
            replacement,
            text,
        } => {
            count_expr_fallbacks(pattern)
                + count_expr_fallbacks(replacement)
                + count_expr_fallbacks(text)
        }
        IrExpr::Fallback(fb) => 1 + fb.args.iter().map(count_expr_fallbacks).sum::<usize>(),
    }
}

// --- Shared formatting helpers ---

/// Escape a string literal for Ward `.ward` source.
pub fn escape_ward_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Sanitize a PowerShell function/parameter/variable name into a valid Ward/C identifier.
pub fn sanitize_ident(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(name.len());
    for (i, ch) in name.chars().enumerate() {
        let valid = ch.is_ascii_alphanumeric() || ch == '_';
        if i == 0 && ch.is_ascii_digit() {
            out.push('_');
        }
        out.push(if valid { ch } else { '_' });
    }
    out
}

fn ward_ident(name: &str) -> String {
    let mut id = sanitize_ident(name);
    if matches!(
        id.as_str(),
        "allow"
            | "let"
            | "mut"
            | "if"
            | "else"
            | "for"
            | "in"
            | "while"
            | "break"
            | "continue"
            | "try"
            | "catch"
            | "fn"
            | "return"
            | "true"
            | "false"
            | "null"
            | "struct"
    ) {
        id.push('_');
    }
    id
}

fn c_ident(name: &str) -> String {
    let mut id = sanitize_ident(name);
    if matches!(
        id.as_str(),
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "bool"
            | "_Bool"
            | "_Complex"
            | "_Imaginary"
    ) {
        id.push('_');
    }
    id
}

fn body_always_returns(stmts: &[IrStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            IrStmt::Return(_) => return true,
            IrStmt::If {
                then_body,
                else_body: Some(eb),
                ..
            } if body_always_returns(then_body) && body_always_returns(eb) => return true,
            _ => {}
        }
    }
    false
}

fn format_float(n: f64) -> String {
    let s = format!("{n}");
    if s.contains('.') || s.contains('e') || s.contains('E') || !n.is_finite() {
        s
    } else {
        format!("{s}.0")
    }
}

// --- Ward source emitter ---

struct WardEmitter {
    out: String,
    indent: usize,
}

impl WardEmitter {
    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn emit_fn(&mut self, func: &IrFn) {
        let params: Vec<String> = func.params.iter().map(|p| ward_ident(p)).collect();
        let _ = writeln!(
            self.out,
            "fn {}({}) {{",
            ward_ident(&func.name),
            params.join(", ")
        );
        self.indent += 1;
        for stmt in &func.body {
            self.emit_stmt(stmt);
        }
        self.indent -= 1;
        self.out.push_str("}\n");
    }

    fn emit_stmt(&mut self, stmt: &IrStmt) {
        match stmt {
            IrStmt::Let {
                name,
                mutable,
                value,
            } => {
                self.write_indent();
                let mut_kw = if *mutable { "mut " } else { "" };
                let _ = writeln!(
                    self.out,
                    "let {}{} = {}",
                    mut_kw,
                    ward_ident(name),
                    self.fmt_expr(value)
                );
            }
            IrStmt::Assign { name, value } => {
                self.write_indent();
                let _ = writeln!(self.out, "{} = {}", ward_ident(name), self.fmt_expr(value));
            }
            IrStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.write_indent();
                let _ = writeln!(self.out, "if {} {{", self.fmt_expr(cond));
                self.indent += 1;
                for s in then_body {
                    self.emit_stmt(s);
                }
                self.indent -= 1;
                if let Some(eb) = else_body {
                    self.write_indent();
                    self.out.push_str("} else {\n");
                    self.indent += 1;
                    for s in eb {
                        self.emit_stmt(s);
                    }
                    self.indent -= 1;
                }
                self.write_indent();
                self.out.push_str("}\n");
            }
            IrStmt::While { cond, body } => {
                self.write_indent();
                let _ = writeln!(self.out, "while {} {{", self.fmt_expr(cond));
                self.indent += 1;
                for s in body {
                    self.emit_stmt(s);
                }
                self.indent -= 1;
                self.write_indent();
                self.out.push_str("}\n");
            }
            IrStmt::ForEach { var, iter, body } => {
                self.write_indent();
                let _ = writeln!(
                    self.out,
                    "for {} in {} {{",
                    ward_ident(var),
                    self.fmt_expr(iter)
                );
                self.indent += 1;
                for s in body {
                    self.emit_stmt(s);
                }
                self.indent -= 1;
                self.write_indent();
                self.out.push_str("}\n");
            }
            IrStmt::Return(Some(expr)) => {
                self.write_indent();
                let _ = writeln!(self.out, "return {}", self.fmt_expr(expr));
            }
            IrStmt::Return(None) => {
                self.write_indent();
                self.out.push_str("return\n");
            }
            IrStmt::Break => {
                self.write_indent();
                self.out.push_str("break\n");
            }
            IrStmt::Continue => {
                self.write_indent();
                self.out.push_str("continue\n");
            }
            IrStmt::Expr(expr) => {
                self.write_indent();
                let _ = writeln!(self.out, "{}", self.fmt_expr(expr));
            }
        }
    }

    fn fmt_expr(&self, expr: &IrExpr) -> String {
        match expr {
            IrExpr::Int(n) => n.to_string(),
            IrExpr::Float(n) => format_float(*n),
            IrExpr::Bool(b) => b.to_string(),
            IrExpr::Str(s) => escape_ward_str(s),
            IrExpr::Null => "null".to_string(),
            IrExpr::Var(name) => ward_ident(name),
            IrExpr::List(items) => {
                let parts: Vec<String> = items.iter().map(|i| self.fmt_expr(i)).collect();
                format!("[{}]", parts.join(", "))
            }
            IrExpr::Unary { op, expr } => {
                let sym = match op {
                    IrUnaryOp::Neg => "-",
                    IrUnaryOp::Not => "!",
                };
                format!("{sym}{}", self.fmt_atom(expr))
            }
            IrExpr::Binary { op, left, right } => {
                format!(
                    "({} {} {})",
                    self.fmt_expr(left),
                    op.as_str(),
                    self.fmt_expr(right)
                )
            }
            IrExpr::Call { callee, args } => {
                let parts: Vec<String> = args.iter().map(|a| self.fmt_expr(a)).collect();
                let clean_callee = if callee.contains('.') {
                    callee
                        .split('.')
                        .map(sanitize_ident)
                        .collect::<Vec<_>>()
                        .join(".")
                } else {
                    sanitize_ident(callee)
                };
                format!("{}({})", clean_callee, parts.join(", "))
            }
            IrExpr::MethodCall { target, name, args } => {
                let parts: Vec<String> = args.iter().map(|a| self.fmt_expr(a)).collect();
                format!(
                    "{}.{}({})",
                    self.fmt_atom(target),
                    sanitize_ident(name),
                    parts.join(", ")
                )
            }
            IrExpr::Field { target, name } => {
                format!("{}.{}", self.fmt_atom(target), sanitize_ident(name))
            }
            IrExpr::Index { target, index } => {
                format!("{}[{}]", self.fmt_atom(target), self.fmt_expr(index))
            }
            IrExpr::Filter {
                list,
                param,
                predicate,
            } => {
                format!(
                    "{}.filter(|{}| {})",
                    self.fmt_atom(list),
                    ward_ident(param),
                    self.fmt_expr(predicate)
                )
            }
            IrExpr::Map { list, param, body } => {
                format!(
                    "{}.map(|{}| {})",
                    self.fmt_atom(list),
                    ward_ident(param),
                    self.fmt_expr(body)
                )
            }
            IrExpr::FsRead(path) => format!("fs.read({})", self.fmt_expr(path)),
            IrExpr::JsonParse(inner) => format!("json.parse({})", self.fmt_expr(inner)),
            IrExpr::JsonStringify(inner) => format!("json.stringify({})", self.fmt_expr(inner)),
            IrExpr::RegexMatch { pattern, text } => {
                format!(
                    "regex.match({}, {})",
                    self.fmt_expr(pattern),
                    self.fmt_expr(text)
                )
            }
            IrExpr::RegexReplace {
                pattern,
                replacement,
                text,
            } => {
                format!(
                    "regex.replace({}, {}, {})",
                    self.fmt_expr(pattern),
                    self.fmt_expr(replacement),
                    self.fmt_expr(text)
                )
            }
            IrExpr::Fallback(fb) => {
                let args: Vec<String> = fb.args.iter().map(|a| self.fmt_expr(a)).collect();
                format!(
                    "ps.call({}, [{}])",
                    escape_ward_str(&fb.cmdlet),
                    args.join(", ")
                )
            }
        }
    }

    fn fmt_atom(&self, expr: &IrExpr) -> String {
        match expr {
            IrExpr::Binary { .. } | IrExpr::Unary { .. } => format!("({})", self.fmt_expr(expr)),
            _ => self.fmt_expr(expr),
        }
    }
}

// --- C99 fast-path type inference and emitter ---

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CTy {
    Int,
    Float,
    Bool,
    Void,
}

impl CTy {
    fn c_name(self) -> &'static str {
        match self {
            CTy::Int => "int64_t",
            CTy::Float => "double",
            CTy::Bool => "bool",
            CTy::Void => "void",
        }
    }

    fn is_numeric(self) -> bool {
        matches!(self, CTy::Int | CTy::Float)
    }
}

struct CInfer {
    scopes: Vec<HashMap<String, (Option<usize>, CTy)>>,
    param_types: HashMap<String, CTy>,
    let_types: HashMap<usize, CTy>,
    next_let_id: usize,
    loop_depth: usize,
    ret_ty: Option<CTy>,
    has_bare_return: bool,
}

impl CInfer {
    fn lookup(&self, name: &str) -> Option<CTy> {
        for scope in self.scopes.iter().rev() {
            if let Some((_, ty)) = scope.get(name) {
                return Some(*ty);
            }
        }
        None
    }

    fn promote_var(&mut self, name: &str, to: CTy) {
        if to != CTy::Float {
            return;
        }
        for scope in self.scopes.iter_mut().rev() {
            if let Some((let_id, ty)) = scope.get_mut(name) {
                if *ty == CTy::Int {
                    *ty = CTy::Float;
                    match let_id {
                        Some(id) => {
                            self.let_types.insert(*id, CTy::Float);
                        }
                        None => {
                            if let Some(pty) = self.param_types.get_mut(name) {
                                *pty = CTy::Float;
                            }
                        }
                    }
                }
                break;
            }
        }
    }

    fn check_stmt(&mut self, stmt: &IrStmt) -> Result<(), String> {
        match stmt {
            IrStmt::Let { name, value, .. } => {
                let expr_ty = self.check_expr(value)?;
                if expr_ty == CTy::Void {
                    return Err("cannot bind void expression in C99 fast path".to_string());
                }
                let id = self.next_let_id;
                self.next_let_id += 1;
                let ty = match self.let_types.get(&id).copied() {
                    Some(CTy::Float) if expr_ty == CTy::Int => CTy::Float,
                    _ => expr_ty,
                };
                self.let_types.insert(id, ty);
                let vname = c_ident(name);
                if let Some(scope) = self.scopes.last_mut() {
                    scope.insert(vname, (Some(id), ty));
                }
                Ok(())
            }
            IrStmt::Assign { name, value } => {
                let vname = c_ident(name);
                let val_ty = self.check_expr(value)?;
                let Some(cur_ty) = self.lookup(&vname) else {
                    return Err(format!("assignment to undefined variable '{vname}'"));
                };
                if cur_ty == CTy::Int && val_ty == CTy::Float {
                    self.promote_var(&vname, CTy::Float);
                } else if cur_ty != val_ty && !(cur_ty == CTy::Float && val_ty == CTy::Int) {
                    return Err(format!(
                        "incompatible assignment to '{vname}': expected {}, got {}",
                        cur_ty.c_name(),
                        val_ty.c_name()
                    ));
                }
                Ok(())
            }
            IrStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let cty = self.check_expr(cond)?;
                if cty != CTy::Bool {
                    return Err("if condition must be bool in C99 fast path".to_string());
                }
                self.scopes.push(HashMap::new());
                for s in then_body {
                    self.check_stmt(s)?;
                }
                self.scopes.pop();
                if let Some(eb) = else_body {
                    self.scopes.push(HashMap::new());
                    for s in eb {
                        self.check_stmt(s)?;
                    }
                    self.scopes.pop();
                }
                Ok(())
            }
            IrStmt::While { cond, body } => {
                let cty = self.check_expr(cond)?;
                if cty != CTy::Bool {
                    return Err("while condition must be bool in C99 fast path".to_string());
                }
                self.loop_depth += 1;
                self.scopes.push(HashMap::new());
                let res = body.iter().try_for_each(|s| self.check_stmt(s));
                self.scopes.pop();
                self.loop_depth -= 1;
                res?;
                Ok(())
            }
            IrStmt::Return(Some(expr)) => {
                let ty = self.check_expr(expr)?;
                self.ret_ty = Some(match self.ret_ty {
                    None => ty,
                    Some(prev) if prev == ty => prev,
                    Some(CTy::Int) if ty == CTy::Float => CTy::Float,
                    Some(CTy::Float) if ty == CTy::Int => CTy::Float,
                    Some(prev) => {
                        return Err(format!(
                            "inconsistent return types in C99 fast path: {} vs {}",
                            prev.c_name(),
                            ty.c_name()
                        ));
                    }
                });
                Ok(())
            }
            IrStmt::Return(None) => {
                self.has_bare_return = true;
                Ok(())
            }
            IrStmt::Break | IrStmt::Continue => {
                if self.loop_depth == 0 {
                    return Err("break/continue outside loop in C99 fast path".to_string());
                }
                Ok(())
            }
            IrStmt::Expr(expr) => {
                self.check_expr(expr)?;
                Ok(())
            }
            IrStmt::ForEach { .. } => {
                Err("ForEach loops are not supported in C99 fast path".to_string())
            }
        }
    }

    fn check_expr(&mut self, expr: &IrExpr) -> Result<CTy, String> {
        match expr {
            IrExpr::Int(_) => Ok(CTy::Int),
            IrExpr::Float(n) => {
                if !n.is_finite() {
                    return Err("non-finite float literal in C99 fast path".to_string());
                }
                Ok(CTy::Float)
            }
            IrExpr::Bool(_) => Ok(CTy::Bool),
            IrExpr::Var(name) => {
                let vname = c_ident(name);
                self.lookup(&vname)
                    .ok_or_else(|| format!("undefined variable '{vname}' in C99 fast path"))
            }
            IrExpr::Unary { op, expr } => {
                let ty = self.check_expr(expr)?;
                match op {
                    IrUnaryOp::Neg if ty.is_numeric() => Ok(ty),
                    IrUnaryOp::Not if ty == CTy::Bool => Ok(CTy::Bool),
                    _ => Err("invalid unary operand type in C99 fast path".to_string()),
                }
            }
            IrExpr::Binary { op, left, right } => {
                let lt = self.check_expr(left)?;
                let rt = self.check_expr(right)?;
                match op {
                    IrBinOp::Add | IrBinOp::Sub | IrBinOp::Mul | IrBinOp::Div => {
                        if !lt.is_numeric() || !rt.is_numeric() {
                            return Err(
                                "arithmetic requires numeric operands in C99 fast path".to_string()
                            );
                        }
                        if lt == CTy::Float || rt == CTy::Float {
                            Ok(CTy::Float)
                        } else {
                            Ok(CTy::Int)
                        }
                    }
                    IrBinOp::Mod => {
                        if lt != CTy::Int || rt != CTy::Int {
                            return Err(
                                "modulo requires integer operands in C99 fast path".to_string()
                            );
                        }
                        Ok(CTy::Int)
                    }
                    IrBinOp::Eq | IrBinOp::Ne => {
                        if (lt.is_numeric() && rt.is_numeric())
                            || (lt == CTy::Bool && rt == CTy::Bool)
                        {
                            Ok(CTy::Bool)
                        } else {
                            Err("incompatible equality operand types in C99 fast path".to_string())
                        }
                    }
                    IrBinOp::Lt | IrBinOp::Le | IrBinOp::Gt | IrBinOp::Ge => {
                        if lt.is_numeric() && rt.is_numeric() {
                            Ok(CTy::Bool)
                        } else {
                            Err("comparison requires numeric operands in C99 fast path".to_string())
                        }
                    }
                    IrBinOp::And | IrBinOp::Or => {
                        if lt == CTy::Bool && rt == CTy::Bool {
                            Ok(CTy::Bool)
                        } else {
                            Err("logical operators require bool operands in C99 fast path"
                                .to_string())
                        }
                    }
                }
            }
            IrExpr::Fallback(fb) => Err(format!(
                "fallback cmdlet '{}' is not supported in C99 fast path",
                fb.cmdlet
            )),
            other => Err(format!(
                "expression {} is not supported in C99 fast path",
                expr_kind_name(other)
            )),
        }
    }
}

fn expr_kind_name(expr: &IrExpr) -> &'static str {
    match expr {
        IrExpr::Str(_) => "string",
        IrExpr::Null => "null",
        IrExpr::List(_) => "list",
        IrExpr::Call { .. } => "call",
        IrExpr::MethodCall { .. } => "method call",
        IrExpr::Field { .. } => "field access",
        IrExpr::Index { .. } => "index",
        IrExpr::Filter { .. } => "filter",
        IrExpr::Map { .. } => "map",
        IrExpr::FsRead(_) => "fs.read",
        IrExpr::JsonParse(_) => "json.parse",
        IrExpr::JsonStringify(_) => "json.stringify",
        IrExpr::RegexMatch { .. } => "regex.match",
        IrExpr::RegexReplace { .. } => "regex.replace",
        _ => "unsupported",
    }
}

struct CEmitter {
    out: String,
    indent: usize,
    scopes: Vec<HashMap<String, CTy>>,
    let_types: HashMap<usize, CTy>,
    next_let_id: usize,
}

impl CEmitter {
    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn emit_stmt(&mut self, stmt: &IrStmt) -> Result<(), String> {
        match stmt {
            IrStmt::Let { name, value, .. } => {
                let (expr_s, expr_ty) = self.emit_expr(value)?;
                let id = self.next_let_id;
                self.next_let_id += 1;
                let ty = self.let_types.get(&id).copied().unwrap_or(expr_ty);
                let vname = c_ident(name);
                if let Some(scope) = self.scopes.last_mut() {
                    scope.insert(vname.clone(), ty);
                }
                self.write_indent();
                let _ = writeln!(self.out, "{} {} = {};", ty.c_name(), vname, expr_s);
                Ok(())
            }
            IrStmt::Assign { name, value } => {
                let (expr_s, _) = self.emit_expr(value)?;
                self.write_indent();
                let _ = writeln!(self.out, "{} = {};", c_ident(name), expr_s);
                Ok(())
            }
            IrStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let (cond_s, _) = self.emit_expr(cond)?;
                self.write_indent();
                let _ = writeln!(self.out, "if ({cond_s}) {{");
                self.indent += 1;
                self.scopes.push(HashMap::new());
                for s in then_body {
                    self.emit_stmt(s)?;
                }
                self.scopes.pop();
                self.indent -= 1;
                if let Some(eb) = else_body {
                    self.write_indent();
                    self.out.push_str("} else {\n");
                    self.indent += 1;
                    self.scopes.push(HashMap::new());
                    for s in eb {
                        self.emit_stmt(s)?;
                    }
                    self.scopes.pop();
                    self.indent -= 1;
                }
                self.write_indent();
                self.out.push_str("}\n");
                Ok(())
            }
            IrStmt::While { cond, body } => {
                let (cond_s, _) = self.emit_expr(cond)?;
                self.write_indent();
                let _ = writeln!(self.out, "while ({cond_s}) {{");
                self.indent += 1;
                self.scopes.push(HashMap::new());
                for s in body {
                    self.emit_stmt(s)?;
                }
                self.scopes.pop();
                self.indent -= 1;
                self.write_indent();
                self.out.push_str("}\n");
                Ok(())
            }
            IrStmt::Return(Some(expr)) => {
                let (expr_s, _) = self.emit_expr(expr)?;
                self.write_indent();
                let _ = writeln!(self.out, "return {expr_s};");
                Ok(())
            }
            IrStmt::Return(None) => {
                self.write_indent();
                self.out.push_str("return;\n");
                Ok(())
            }
            IrStmt::Break => {
                self.write_indent();
                self.out.push_str("break;\n");
                Ok(())
            }
            IrStmt::Continue => {
                self.write_indent();
                self.out.push_str("continue;\n");
                Ok(())
            }
            IrStmt::Expr(expr) => {
                let (expr_s, _) = self.emit_expr(expr)?;
                self.write_indent();
                let _ = writeln!(self.out, "{expr_s};");
                Ok(())
            }
            IrStmt::ForEach { .. } => {
                Err("ForEach loops are not supported in C99 fast path".to_string())
            }
        }
    }

    fn lookup(&self, name: &str) -> CTy {
        for scope in self.scopes.iter().rev() {
            if let Some(ty) = scope.get(name) {
                return *ty;
            }
        }
        CTy::Int
    }

    fn emit_expr(&self, expr: &IrExpr) -> Result<(String, CTy), String> {
        match expr {
            IrExpr::Int(n) => {
                let lit = if *n == i64::MIN {
                    "(-9223372036854775807LL - 1LL)".to_string()
                } else {
                    n.to_string()
                };
                Ok((lit, CTy::Int))
            }
            IrExpr::Float(n) => Ok((format_float(*n), CTy::Float)),
            IrExpr::Bool(b) => Ok((b.to_string(), CTy::Bool)),
            IrExpr::Var(name) => {
                let vname = c_ident(name);
                let ty = self.lookup(&vname);
                Ok((vname, ty))
            }
            IrExpr::Unary { op, expr } => {
                let (inner, ty) = self.emit_expr(expr)?;
                let sym = match op {
                    IrUnaryOp::Neg => "-",
                    IrUnaryOp::Not => "!",
                };
                Ok((format!("({sym}{inner})"), ty))
            }
            IrExpr::Binary { op, left, right } => {
                let (ls, lt) = self.emit_expr(left)?;
                let (rs, rt) = self.emit_expr(right)?;
                let ty = match op {
                    IrBinOp::Add | IrBinOp::Sub | IrBinOp::Mul | IrBinOp::Div => {
                        if lt == CTy::Float || rt == CTy::Float {
                            CTy::Float
                        } else {
                            CTy::Int
                        }
                    }
                    IrBinOp::Mod => CTy::Int,
                    IrBinOp::Eq
                    | IrBinOp::Ne
                    | IrBinOp::Lt
                    | IrBinOp::Le
                    | IrBinOp::Gt
                    | IrBinOp::Ge
                    | IrBinOp::And
                    | IrBinOp::Or => CTy::Bool,
                };
                Ok((format!("({ls} {} {rs})", op.as_str()), ty))
            }
            other => Err(format!(
                "expression {} is not supported in C99 fast path",
                expr_kind_name(other)
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum_to_fn() -> IrFn {
        IrFn {
            name: "Get-SumTo".to_string(),
            params: vec!["n".to_string()],
            body: vec![
                IrStmt::Let {
                    name: "acc".to_string(),
                    mutable: true,
                    value: IrExpr::Int(0),
                },
                IrStmt::Let {
                    name: "i".to_string(),
                    mutable: true,
                    value: IrExpr::Int(0),
                },
                IrStmt::While {
                    cond: IrExpr::Binary {
                        op: IrBinOp::Lt,
                        left: Box::new(IrExpr::Var("i".to_string())),
                        right: Box::new(IrExpr::Var("n".to_string())),
                    },
                    body: vec![
                        IrStmt::Assign {
                            name: "acc".to_string(),
                            value: IrExpr::Binary {
                                op: IrBinOp::Add,
                                left: Box::new(IrExpr::Var("acc".to_string())),
                                right: Box::new(IrExpr::Var("i".to_string())),
                            },
                        },
                        IrStmt::Assign {
                            name: "i".to_string(),
                            value: IrExpr::Binary {
                                op: IrBinOp::Add,
                                left: Box::new(IrExpr::Var("i".to_string())),
                                right: Box::new(IrExpr::Int(1)),
                            },
                        },
                    ],
                },
                IrStmt::Return(Some(IrExpr::Var("acc".to_string()))),
            ],
        }
    }

    #[test]
    fn emits_pure_ward_hot_subset_and_dedups_caps() {
        let module = IrModule {
            name: "sample".to_string(),
            allow_cmdlets: vec!["Get-ADUser".to_string()],
            allow_fs_reads: vec!["C:\\cfg\\app.json".to_string()],
            functions: vec![
                sum_to_fn(),
                IrFn {
                    name: "Filter-Users".to_string(),
                    params: vec!["pattern".to_string()],
                    body: vec![
                        IrStmt::Let {
                            name: "raw".to_string(),
                            mutable: false,
                            value: IrExpr::FsRead(Box::new(IrExpr::Str(
                                "C:\\cfg\\app.json".to_string(),
                            ))),
                        },
                        IrStmt::Let {
                            name: "data".to_string(),
                            mutable: false,
                            value: IrExpr::JsonParse(Box::new(IrExpr::Var("raw".to_string()))),
                        },
                        IrStmt::Let {
                            name: "matched".to_string(),
                            mutable: false,
                            value: IrExpr::Filter {
                                list: Box::new(IrExpr::Var("data".to_string())),
                                param: "u".to_string(),
                                predicate: Box::new(IrExpr::RegexMatch {
                                    pattern: Box::new(IrExpr::Var("pattern".to_string())),
                                    text: Box::new(IrExpr::Field {
                                        target: Box::new(IrExpr::Var("u".to_string())),
                                        name: "name".to_string(),
                                    }),
                                }),
                            },
                        },
                        IrStmt::Let {
                            name: "names".to_string(),
                            mutable: false,
                            value: IrExpr::Map {
                                list: Box::new(IrExpr::Var("matched".to_string())),
                                param: "u".to_string(),
                                body: Box::new(IrExpr::Field {
                                    target: Box::new(IrExpr::Var("u".to_string())),
                                    name: "name".to_string(),
                                }),
                            },
                        },
                        IrStmt::Let {
                            name: "ad_user".to_string(),
                            mutable: false,
                            value: IrExpr::Fallback(IrFallback {
                                kind: FallbackKind::ActiveDirectory,
                                cmdlet: "Get-ADUser".to_string(),
                                args: vec![IrExpr::Str("alice".to_string())],
                                raw_source: Some("Get-ADUser -Identity alice".to_string()),
                            }),
                        },
                        IrStmt::Let {
                            name: "mg_user".to_string(),
                            mutable: false,
                            value: IrExpr::Fallback(IrFallback {
                                kind: FallbackKind::Graph,
                                cmdlet: "Get-MgUser".to_string(),
                                args: vec![IrExpr::Str("bob@example.com".to_string())],
                                raw_source: None,
                            }),
                        },
                        IrStmt::Return(Some(IrExpr::JsonStringify(Box::new(IrExpr::List(vec![
                            IrExpr::Var("names".to_string()),
                            IrExpr::Var("ad_user".to_string()),
                            IrExpr::Var("mg_user".to_string()),
                        ]))))),
                    ],
                },
            ],
        };

        let src = emit_ward_source(&module);
        assert_eq!(src.matches("allow ps.cmdlet(\"Get-ADUser\")").count(), 1);
        assert_eq!(src.matches("allow ps.cmdlet(\"Get-MgUser\")").count(), 1);
        assert_eq!(
            src.matches("allow fs.read(\"C:\\\\cfg\\\\app.json\")")
                .count(),
            1
        );
        assert!(src.contains("fn Get_SumTo(n) {"));
        assert!(src.contains("let mut acc = 0"));
        assert!(src.contains("fs.read(\"C:\\\\cfg\\\\app.json\")"));
        assert!(src.contains("json.parse(raw)"));
        assert!(src.contains("data.filter(|u| regex.match(pattern, u.name))"));
        assert!(src.contains("matched.map(|u| u.name)"));
        assert!(src.contains("ps.call(\"Get-ADUser\", [\"alice\"])"));
        assert!(src.contains("ps.call(\"Get-MgUser\", [\"bob@example.com\"])"));
        assert!(src.contains("json.stringify([names, ad_user, mg_user])"));

        let summary = summarize_module(&module);
        assert_eq!(summary.total_functions, 2);
        assert_eq!(summary.ward_native_functions, 1);
        assert_eq!(summary.c_fast_path_functions, 1);
        assert_eq!(summary.fallback_functions, 1);
        assert_eq!(summary.fallback_calls, 2);
        assert_eq!(summary.allow_cmdlets, vec!["Get-ADUser", "Get-MgUser"]);
        assert_eq!(summary.allow_fs_reads, vec!["C:\\cfg\\app.json"]);
        assert!(summary.to_string().contains("1 c-fast-path"));
    }

    #[test]
    fn escapes_ward_strings_thoroughly() {
        let escaped = escape_ward_str("a\"b\\c\nd\re\tf\0");
        assert_eq!(escaped, "\"a\\\"b\\\\c\\nd\\re\\tf\\0\"");
    }

    #[test]
    fn emits_empty_module_cleanly() {
        let module = IrModule::default();
        assert_eq!(emit_ward_source(&module), "");
        let summary = summarize_module(&module);
        assert_eq!(summary.total_functions, 0);
        assert_eq!(summary.fallback_calls, 0);
    }

    #[test]
    fn ignores_empty_capability_targets() {
        let module = IrModule {
            name: "empty_caps".to_string(),
            allow_cmdlets: vec!["".to_string(), "Get-Date".to_string()],
            allow_fs_reads: vec!["".to_string()],
            functions: vec![IrFn {
                name: "f".to_string(),
                params: vec![],
                body: vec![IrStmt::Return(Some(IrExpr::Fallback(IrFallback {
                    kind: FallbackKind::Cmdlet,
                    cmdlet: "".to_string(),
                    args: vec![],
                    raw_source: None,
                })))],
            }],
        };
        let src = emit_ward_source(&module);
        assert!(!src.contains("allow ps.cmdlet(\"\")"));
        assert!(!src.contains("allow fs.read(\"\")"));
        assert!(src.contains("allow ps.cmdlet(\"Get-Date\")"));
    }

    #[test]
    fn emits_c99_hot_int_loop() {
        let c = emit_c_hot_fn(&sum_to_fn()).expect("pure int loop should compile to C99");
        assert!(c.contains("static int64_t Get_SumTo(int64_t n) {"));
        assert!(c.contains("int64_t acc = 0;"));
        assert!(c.contains("while ((i < n)) {"));
        assert!(c.contains("acc = (acc + i);"));
        assert!(c.contains("return acc;"));
    }

    #[test]
    fn emits_c99_hot_float_promotion() {
        let func = IrFn {
            name: "scale".to_string(),
            params: vec!["x".to_string()],
            body: vec![
                IrStmt::Let {
                    name: "v".to_string(),
                    mutable: true,
                    value: IrExpr::Var("x".to_string()),
                },
                IrStmt::Assign {
                    name: "v".to_string(),
                    value: IrExpr::Binary {
                        op: IrBinOp::Mul,
                        left: Box::new(IrExpr::Var("v".to_string())),
                        right: Box::new(IrExpr::Float(3.0)),
                    },
                },
                IrStmt::Return(Some(IrExpr::Var("v".to_string()))),
            ],
        };
        let c = emit_c_hot_fn(&func).expect("float promotion should compile to C99");
        assert!(c.contains("static double scale(int64_t x) {"));
        assert!(c.contains("double v = x;"));
        assert!(c.contains("v = (v * 3.0);"));
        assert!(c.contains("return v;"));
    }

    #[test]
    fn rejects_non_pure_and_invalid_c99_functions() {
        let with_fallback = IrFn {
            name: "uses_ps".to_string(),
            params: vec![],
            body: vec![IrStmt::Return(Some(IrExpr::Fallback(IrFallback {
                kind: FallbackKind::Com,
                cmdlet: "New-Object".to_string(),
                args: vec![],
                raw_source: None,
            })))],
        };
        assert!(emit_c_hot_fn(&with_fallback).is_err());

        let with_float_mod = IrFn {
            name: "bad_mod".to_string(),
            params: vec![],
            body: vec![IrStmt::Return(Some(IrExpr::Binary {
                op: IrBinOp::Mod,
                left: Box::new(IrExpr::Float(5.0)),
                right: Box::new(IrExpr::Float(2.0)),
            }))],
        };
        assert!(emit_c_hot_fn(&with_float_mod).is_err());

        let with_nan = IrFn {
            name: "bad_nan".to_string(),
            params: vec![],
            body: vec![IrStmt::Return(Some(IrExpr::Float(f64::NAN)))],
        };
        assert!(emit_c_hot_fn(&with_nan).is_err());

        let mixed_ret = IrFn {
            name: "mixed_ret".to_string(),
            params: vec!["flag".to_string()],
            body: vec![IrStmt::If {
                cond: IrExpr::Binary {
                    op: IrBinOp::Eq,
                    left: Box::new(IrExpr::Var("flag".to_string())),
                    right: Box::new(IrExpr::Int(0)),
                },
                then_body: vec![IrStmt::Return(None)],
                else_body: Some(vec![IrStmt::Return(Some(IrExpr::Int(1)))]),
            }],
        };
        assert!(emit_c_hot_fn(&mixed_ret).is_err());
    }

    #[test]
    fn emits_foreach_if_else_and_regex_replace_in_ward() {
        let module = IrModule {
            name: "control".to_string(),
            allow_cmdlets: vec![],
            allow_fs_reads: vec![],
            functions: vec![IrFn {
                name: "Clean-Items".to_string(),
                params: vec!["items".to_string()],
                body: vec![
                    IrStmt::ForEach {
                        var: "item".to_string(),
                        iter: IrExpr::Var("items".to_string()),
                        body: vec![IrStmt::If {
                            cond: IrExpr::Unary {
                                op: IrUnaryOp::Not,
                                expr: Box::new(IrExpr::Bool(false)),
                            },
                            then_body: vec![
                                IrStmt::Expr(IrExpr::RegexReplace {
                                    pattern: Box::new(IrExpr::Str("\\s+".to_string())),
                                    replacement: Box::new(IrExpr::Str(" ".to_string())),
                                    text: Box::new(IrExpr::Var("item".to_string())),
                                }),
                                IrStmt::Continue,
                            ],
                            else_body: Some(vec![IrStmt::Break]),
                        }],
                    },
                    IrStmt::Return(Some(IrExpr::Null)),
                ],
            }],
        };

        let src = emit_ward_source(&module);
        assert!(src.contains("for item in items {"));
        assert!(src.contains("if !false {"));
        assert!(src.contains("regex.replace(\"\\\\s+\", \" \", item)"));
        assert!(src.contains("continue"));
        assert!(src.contains("} else {"));
        assert!(src.contains("break"));
        assert!(src.contains("return null"));
    }

    #[test]
    fn sanitizes_leading_digit_and_punctuation_idents() {
        assert_eq!(sanitize_ident("123-abc"), "_123_abc");
        assert_eq!(sanitize_ident("Get-Item"), "Get_Item");
        assert_eq!(sanitize_ident(""), "");
    }

    #[test]
    fn emits_strict_c99_void_params_and_i64_min() {
        let f = IrFn {
            name: "min_i64".to_string(),
            params: vec![],
            body: vec![IrStmt::Return(Some(IrExpr::Int(i64::MIN)))],
        };
        let c = emit_c_hot_fn(&f).expect("zero-arg i64::MIN fn should emit C99");
        assert!(c.contains("static int64_t min_i64(void) {"));
        assert!(c.contains("return (-9223372036854775807LL - 1LL);"));
    }

    #[test]
    fn rejects_break_continue_outside_loop_and_non_exhaustive_return() {
        let bad_break = IrFn {
            name: "bad_break".to_string(),
            params: vec![],
            body: vec![IrStmt::Break],
        };
        assert!(emit_c_hot_fn(&bad_break).is_err());

        let bad_cont = IrFn {
            name: "bad_cont".to_string(),
            params: vec![],
            body: vec![IrStmt::Continue],
        };
        assert!(emit_c_hot_fn(&bad_cont).is_err());

        let maybe_ret = IrFn {
            name: "maybe_ret".to_string(),
            params: vec!["x".to_string()],
            body: vec![IrStmt::If {
                cond: IrExpr::Binary {
                    op: IrBinOp::Gt,
                    left: Box::new(IrExpr::Var("x".to_string())),
                    right: Box::new(IrExpr::Int(0)),
                },
                then_body: vec![IrStmt::Return(Some(IrExpr::Var("x".to_string())))],
                else_body: None,
            }],
        };
        assert!(emit_c_hot_fn(&maybe_ret).is_err());
    }

    #[test]
    fn rejects_duplicate_sanitized_c99_params_and_escapes_keywords() {
        let dup = IrFn {
            name: "collide".to_string(),
            params: vec!["a-b".to_string(), "a_b".to_string()],
            body: vec![IrStmt::Return(Some(IrExpr::Var("a-b".to_string())))],
        };
        assert!(emit_c_hot_fn(&dup).is_err());

        let kw_c = IrFn {
            name: "switch".to_string(),
            params: vec!["int".to_string(), "double".to_string()],
            body: vec![IrStmt::Return(Some(IrExpr::Binary {
                op: IrBinOp::Add,
                left: Box::new(IrExpr::Var("int".to_string())),
                right: Box::new(IrExpr::Var("double".to_string())),
            }))],
        };
        let c = emit_c_hot_fn(&kw_c).expect("keyword-named C99 fn should be escaped");
        assert!(c.contains("static int64_t switch_(int64_t int_, int64_t double_) {"));
        assert!(c.contains("return (int_ + double_);"));

        let kw_ward = IrModule {
            name: "kw".to_string(),
            allow_cmdlets: vec![],
            allow_fs_reads: vec![],
            functions: vec![IrFn {
                name: "Test-Kw".to_string(),
                params: vec!["in".to_string(), "return".to_string()],
                body: vec![IrStmt::Return(Some(IrExpr::Binary {
                    op: IrBinOp::Add,
                    left: Box::new(IrExpr::Var("in".to_string())),
                    right: Box::new(IrExpr::Var("return".to_string())),
                }))],
            }],
        };
        let w = emit_ward_source(&kw_ward);
        assert!(w.contains("fn Test_Kw(in_, return_) {"));
        assert!(w.contains("return (in_ + return_)"));
    }

    #[test]
    fn emits_c99_multi_hop_float_promotion() {
        let f = IrFn {
            name: "chain_promote".to_string(),
            params: vec!["n".to_string()],
            body: vec![
                IrStmt::Let {
                    name: "a".to_string(),
                    mutable: true,
                    value: IrExpr::Int(1),
                },
                IrStmt::Let {
                    name: "b".to_string(),
                    mutable: true,
                    value: IrExpr::Int(2),
                },
                IrStmt::Let {
                    name: "c".to_string(),
                    mutable: true,
                    value: IrExpr::Int(3),
                },
                IrStmt::Let {
                    name: "i".to_string(),
                    mutable: true,
                    value: IrExpr::Int(0),
                },
                IrStmt::While {
                    cond: IrExpr::Binary {
                        op: IrBinOp::Lt,
                        left: Box::new(IrExpr::Var("i".to_string())),
                        right: Box::new(IrExpr::Var("n".to_string())),
                    },
                    body: vec![
                        IrStmt::Assign {
                            name: "a".to_string(),
                            value: IrExpr::Var("b".to_string()),
                        },
                        IrStmt::Assign {
                            name: "b".to_string(),
                            value: IrExpr::Var("c".to_string()),
                        },
                        IrStmt::Assign {
                            name: "c".to_string(),
                            value: IrExpr::Float(1.5),
                        },
                        IrStmt::Assign {
                            name: "i".to_string(),
                            value: IrExpr::Binary {
                                op: IrBinOp::Add,
                                left: Box::new(IrExpr::Var("i".to_string())),
                                right: Box::new(IrExpr::Int(1)),
                            },
                        },
                    ],
                },
                IrStmt::Return(Some(IrExpr::Var("a".to_string()))),
            ],
        };
        let c = emit_c_hot_fn(&f).expect("multi-hop promotion should compile to C99");
        assert!(c.contains("static double chain_promote(int64_t n) {"));
        assert!(c.contains("double a = 1;"));
        assert!(c.contains("double b = 2;"));
        assert!(c.contains("double c = 3;"));
        assert!(c.contains("int64_t i = 0;"));
    }

    #[test]
    fn emits_c99_gcc_smoke_check() {
        // Optional deep check when gcc is present in PATH; does not leave temp files behind.
        let src = format!(
            "#include <stdint.h>\n#include <stdbool.h>\n{}\n{}\n{}\nint main(void) {{ return (Get_SumTo(5) == 10 && min_i64() == (-9223372036854775807LL - 1LL) && switch_(2, 3) == 5) ? 0 : 1; }}\n",
            emit_c_hot_fn(&sum_to_fn()).unwrap(),
            emit_c_hot_fn(&IrFn {
                name: "min_i64".to_string(),
                params: vec![],
                body: vec![IrStmt::Return(Some(IrExpr::Int(i64::MIN)))],
            })
            .unwrap(),
            emit_c_hot_fn(&IrFn {
                name: "switch".to_string(),
                params: vec!["int".to_string(), "double".to_string()],
                body: vec![IrStmt::Return(Some(IrExpr::Binary {
                    op: IrBinOp::Add,
                    left: Box::new(IrExpr::Var("int".to_string())),
                    right: Box::new(IrExpr::Var("double".to_string())),
                }))],
            })
            .unwrap(),
        );
        let c_path = std::env::temp_dir().join("ward_ps_accel_emit_smoke.c");
        let exe_path = std::env::temp_dir().join("ward_ps_accel_emit_smoke.exe");
        std::fs::write(&c_path, src).expect("write temp C file");
        let compiled = std::process::Command::new("gcc")
            .args([
                "-std=c99",
                "-Wall",
                "-Wextra",
                "-Wstrict-prototypes",
                "-Werror",
            ])
            .arg(&c_path)
            .arg("-o")
            .arg(&exe_path)
            .output();
        let _ = std::fs::remove_file(&c_path);
        match compiled {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "gcc failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                let run = std::process::Command::new(&exe_path)
                    .output()
                    .expect("run compiled C99 smoke binary");
                let _ = std::fs::remove_file(&exe_path);
                assert!(run.status.success(), "C99 smoke binary returned non-zero");
            }
            Err(_) => {
                let _ = std::fs::remove_file(&exe_path);
            }
        }
    }
}
