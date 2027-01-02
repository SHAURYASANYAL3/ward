//! Gradual static type checker and compile-time bounds/refinement checks.
//!
//! Ward is dynamically typed, so this checker is deliberately *gradual and
//! conservative*: it infers types for literals, locals, operators, builtins
//! and structs, and only reports a diagnostic when an incompatibility is
//! provable. Values whose type cannot be determined are typed `any` and never
//! produce false positives. It also performs compile-time checks that have
//! statically known answers: division by zero, constant out-of-bounds indexes
//! and struct field/type misuse.

use std::collections::HashMap;
use std::fmt;

use crate::ast::{BinOp, Expr, Program, Span, Stmt, UnOp, WardError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ty {
    Int,
    Float,
    Bool,
    Str,
    Null,
    List(Box<Ty>),
    Map(Box<Ty>),
    Struct(String),
    Result,
    Fn,
    Any,
}

impl Ty {
    pub fn is_any(&self) -> bool {
        matches!(self, Ty::Any)
    }

    fn concrete(&self) -> bool {
        !self.is_any()
    }
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ty::Int => write!(f, "int"),
            Ty::Float => write!(f, "float"),
            Ty::Bool => write!(f, "bool"),
            Ty::Str => write!(f, "str"),
            Ty::Null => write!(f, "null"),
            Ty::List(t) => write!(f, "list<{}>", t),
            Ty::Map(t) => write!(f, "map<{}>", t),
            Ty::Struct(n) => write!(f, "{}", n),
            Ty::Result => write!(f, "result"),
            Ty::Fn => write!(f, "fn"),
            Ty::Any => write!(f, "any"),
        }
    }
}

fn list_of(t: Ty) -> Ty {
    Ty::List(Box::new(t))
}

fn map_of(t: Ty) -> Ty {
    Ty::Map(Box::new(t))
}

/// True when a value of `found` is acceptable where `expected` is required.
/// `Any` unifies with everything (gradual typing).
pub fn compatible(expected: &Ty, found: &Ty) -> bool {
    if expected.is_any() || found.is_any() {
        return true;
    }
    match (expected, found) {
        (Ty::Int, Ty::Float) | (Ty::Float, Ty::Int) => false,
        (Ty::List(a), Ty::List(b)) => compatible(a, b),
        (Ty::Map(a), Ty::Map(b)) => compatible(a, b),
        (Ty::Struct(a), Ty::Struct(b)) => a == b,
        (a, b) => a == b,
    }
}

fn join(a: &Ty, b: &Ty) -> Ty {
    if a.is_any() || b.is_any() {
        return Ty::Any;
    }
    if a == b {
        return a.clone();
    }
    match (a, b) {
        (Ty::Int, Ty::Float) | (Ty::Float, Ty::Int) => Ty::Float,
        (Ty::List(x), Ty::List(y)) => Ty::List(Box::new(join(x, y))),
        (Ty::Map(x), Ty::Map(y)) => Ty::Map(Box::new(join(x, y))),
        _ => Ty::Any,
    }
}

fn is_numeric_literal(ty: &Ty) -> bool {
    matches!(ty, Ty::Int | Ty::Float)
}

pub fn parse_type_name(name: &str, structs: &HashMap<String, Vec<(String, Ty)>>) -> Ty {
    match name {
        "int" => Ty::Int,
        "float" => Ty::Float,
        "bool" => Ty::Bool,
        "str" | "string" => Ty::Str,
        "null" => Ty::Null,
        "list" => list_of(Ty::Any),
        "map" => map_of(Ty::Any),
        "any" => Ty::Any,
        other => {
            if structs.contains_key(other) {
                Ty::Struct(other.to_string())
            } else {
                Ty::Any
            }
        }
    }
}

#[derive(Clone)]
struct VarInfo {
    ty: Ty,
    mutable: bool,
}

struct Checker {
    errors: Vec<WardError>,
    structs: HashMap<String, Vec<(String, Ty)>>,
    fns: HashMap<String, (usize, Ty)>,
    scopes: Vec<HashMap<String, VarInfo>>,
    /// Compile-time constant integer bindings (for bounds/div-by-zero refinement).
    consts: Vec<HashMap<String, i64>>,
    /// Known sequence bindings: (is_string, length).
    seq_lens: Vec<HashMap<String, (bool, usize)>>,
    /// Expected return type for the function whose body is being checked.
    current_ret: Option<Ty>,
    current_fn_name: String,
    /// While inferring a function's return type, collect `return` expression types.
    collect_returns: bool,
    collected_returns: Vec<(Span, Ty)>,
    collect_depth: usize,
    /// Suppress error reporting (used in inference probes).
    quiet: bool,
}

impl Checker {
    fn new(
        structs: &HashMap<String, Vec<(String, Ty)>>,
        fns: &HashMap<String, (usize, Ty)>,
    ) -> Self {
        Self {
            errors: Vec::new(),
            structs: structs.clone(),
            fns: fns.clone(),
            scopes: Vec::new(),
            consts: Vec::new(),
            seq_lens: Vec::new(),
            current_ret: None,
            current_fn_name: String::new(),
            collect_returns: false,
            collected_returns: Vec::new(),
            collect_depth: 0,
            quiet: false,
        }
    }

    fn err(&mut self, span: Span, msg: impl Into<String>) {
        if !self.quiet {
            self.errors.push(WardError::new(span, "type", msg));
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
        self.consts.push(HashMap::new());
        self.seq_lens.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        self.consts.pop();
        self.seq_lens.pop();
    }

    fn define(&mut self, name: &str, ty: Ty, mutable: bool) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), VarInfo { ty, mutable });
        }
    }

    fn define_binding(&mut self, name: &str, expr: &Expr, mutable: bool) {
        if !mutable {
            if let Some(v) = self.const_of(expr) {
                if let Some(c) = self.consts.last_mut() {
                    c.insert(name.to_string(), v);
                }
            }
            let seq = match expr {
                Expr::Str(s, _) => Some((true, s.chars().count())),
                Expr::List(items, _) => Some((false, items.len())),
                _ => None,
            };
            if let Some(seq) = seq {
                if let Some(m) = self.seq_lens.last_mut() {
                    m.insert(name.to_string(), seq);
                }
            }
        }
    }

    fn const_of(&self, expr: &Expr) -> Option<i64> {
        match expr {
            Expr::Var(name, _) => self.consts.iter().rev().find_map(|s| s.get(name).copied()),
            Expr::Unary {
                op: UnOp::Neg,
                expr,
                ..
            } => self.const_of(expr).and_then(i64::checked_neg),
            Expr::Binary {
                op, left, right, ..
            } => {
                let a = self.const_of(left)?;
                let b = self.const_of(right)?;
                match op {
                    BinOp::Add => a.checked_add(b),
                    BinOp::Sub => a.checked_sub(b),
                    BinOp::Mul => a.checked_mul(b),
                    BinOp::Div if b != 0 => a.checked_div(b),
                    _ => None,
                }
            }
            _ => const_int(expr),
        }
    }

    fn seq_len_of(&self, expr: &Expr) -> Option<(bool, usize)> {
        match expr {
            Expr::Str(s, _) => Some((true, s.chars().count())),
            Expr::List(items, _) => Some((false, items.len())),
            Expr::Var(name, _) => self
                .seq_lens
                .iter()
                .rev()
                .find_map(|s| s.get(name).copied()),
            _ => None,
        }
    }

    fn lookup(&self, name: &str) -> Option<&VarInfo> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return Some(v);
            }
        }
        None
    }

    fn expected_ret(&self) -> Option<&Ty> {
        self.current_ret.as_ref()
    }

    fn check_return(&mut self, span: Span, found: &Ty) {
        if self.collect_returns && self.collect_depth == 0 {
            self.collected_returns.push((span, found.clone()));
            return;
        }
        if let Some(expected) = self.expected_ret().cloned() {
            if expected.concrete() && found.concrete() && !compatible(&expected, found) {
                let name = self.current_fn_name.clone();
                self.err(
                    span,
                    format!(
                        "return type mismatch in '{}': expected {}, found {}",
                        name, expected, found
                    ),
                );
            }
        }
    }

    fn check_stmts(&mut self, stmts: &[Stmt]) {
        self.push_scope();
        for s in stmts {
            self.check_stmt(s);
        }
        self.pop_scope();
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                name,
                mutable,
                expr,
            } => {
                let ty = self.infer_expr(expr);
                self.define_binding(name, expr, *mutable);
                self.define(name, ty, *mutable);
            }
            Stmt::Assign { name, expr, span } => {
                let ty = self.infer_expr(expr);
                if let Some(info) = self.lookup(name).cloned() {
                    if !info.mutable {
                        // The capability checker handles immutability diagnostics;
                        // keep only a type-level check here.
                    }
                    if info.ty.concrete() && ty.concrete() && !compatible(&info.ty, &ty) {
                        self.err(
                            *span,
                            format!(
                                "cannot assign value of type {} to variable '{}' of type {}",
                                ty, name, info.ty
                            ),
                        );
                    }
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let ct = self.infer_expr(cond);
                if ct.concrete() && ct != Ty::Bool {
                    self.err(
                        cond.span(),
                        format!("if condition must be bool, found {}", ct),
                    );
                }
                self.check_stmts(then_body);
                if let Some(eb) = else_body {
                    self.check_stmts(eb);
                }
            }
            Stmt::For { var, iter, body } => {
                let it = self.infer_expr(iter);
                let var_ty = match &it {
                    Ty::List(elem) => (**elem).clone(),
                    Ty::Str => Ty::Str,
                    Ty::Any | Ty::Map(_) => Ty::Any,
                    other => {
                        self.err(
                            iter.span(),
                            format!("cannot iterate over value of type {}", other),
                        );
                        Ty::Any
                    }
                };
                self.push_scope();
                self.define(var, var_ty, false);
                for s in body {
                    self.check_stmt(s);
                }
                self.pop_scope();
            }
            Stmt::While { cond, body } => {
                let ct = self.infer_expr(cond);
                if ct.concrete() && ct != Ty::Bool {
                    self.err(
                        cond.span(),
                        format!("while condition must be bool, found {}", ct),
                    );
                }
                self.check_stmts(body);
            }
            Stmt::Break(_) | Stmt::Continue(_) => {}
            Stmt::Try {
                try_body,
                err_var,
                catch_body,
            } => {
                self.check_stmts(try_body);
                self.push_scope();
                self.define(err_var, Ty::Str, false);
                for s in catch_body {
                    self.check_stmt(s);
                }
                self.pop_scope();
            }
            Stmt::Fn {
                name, params, body, ..
            } => {
                let arity = params.len();
                let ret = self
                    .fns
                    .get(name)
                    .map(|(_, r)| r.clone())
                    .unwrap_or(Ty::Any);
                self.fns.insert(name.clone(), (arity, ret.clone()));
                let saved_ret = self.current_ret.take();
                let saved_name = std::mem::take(&mut self.current_fn_name);
                let saved_collect = self.collect_returns;
                let saved_collected = std::mem::take(&mut self.collected_returns);
                self.current_ret = Some(ret);
                self.current_fn_name = name.clone();
                self.collect_returns = false;
                self.push_scope();
                for p in params {
                    self.define(p, Ty::Any, false);
                }
                for s in body {
                    self.check_stmt(s);
                }
                self.pop_scope();
                self.current_ret = saved_ret;
                self.current_fn_name = saved_name;
                self.collect_returns = saved_collect;
                self.collected_returns = saved_collected;
            }
            Stmt::Struct { .. } => {}
            Stmt::Return { expr, span } => {
                let ty = match expr {
                    Some(e) => self.infer_expr(e),
                    None => Ty::Null,
                };
                self.check_return(*span, &ty);
            }
            Stmt::Expr(e) => {
                let _ = self.infer_expr(e);
            }
        }
    }

    fn infer_expr(&mut self, expr: &Expr) -> Ty {
        match expr {
            Expr::Int(_, _) => Ty::Int,
            Expr::Float(_, _) => Ty::Float,
            Expr::Bool(_, _) => Ty::Bool,
            Expr::Str(_, _) => Ty::Str,
            Expr::Null(_) => Ty::Null,
            Expr::Var(name, _) => {
                if name == "args" {
                    return list_of(Ty::Str);
                }
                self.lookup(name).map(|v| v.ty.clone()).unwrap_or(Ty::Any)
            }
            Expr::List(items, _) => {
                let mut acc: Option<Ty> = None;
                for item in items {
                    let t = self.infer_expr(item);
                    acc = Some(match acc {
                        None => t,
                        Some(prev) => join(&prev, &t),
                    });
                }
                list_of(acc.unwrap_or(Ty::Any))
            }
            Expr::StructInit { name, fields, span } => {
                let decl = self.structs.get(name).cloned();
                match decl {
                    None => {
                        self.err(*span, format!("unknown struct '{}'", name));
                    }
                    Some(decl_fields) => {
                        for (fname, fexpr) in fields {
                            let ft = self.infer_expr(fexpr);
                            match decl_fields.iter().find(|(n, _)| n == fname) {
                                None => self.err(
                                    fexpr.span(),
                                    format!("struct '{}' has no field '{}'", name, fname),
                                ),
                                Some((_, want)) => {
                                    if want.concrete() && ft.concrete() && !compatible(want, &ft) {
                                        self.err(
                                            fexpr.span(),
                                            format!(
                                                "field '{}.{}' expects {}, found {}",
                                                name, fname, want, ft
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        for (fname, _) in &decl_fields {
                            if !fields.iter().any(|(n, _)| n == fname) {
                                self.err(
                                    *span,
                                    format!("missing field '{}' in struct '{}'", fname, name),
                                );
                            }
                        }
                    }
                }
                Ty::Struct(name.clone())
            }
            Expr::Lambda { params, body, span } => {
                let saved_ret = self.current_ret.take();
                let saved_name = std::mem::take(&mut self.current_fn_name);
                let saved_collect = self.collect_returns;
                let saved_depth = self.collect_depth;
                self.current_name_reset();
                self.current_ret = None;
                self.collect_returns = false;
                self.collect_depth = saved_depth + 1;
                self.push_scope();
                for p in params {
                    self.define(p, Ty::Any, false);
                }
                for s in body {
                    self.check_stmt(s);
                }
                self.pop_scope();
                self.current_ret = saved_ret;
                self.current_fn_name = saved_name;
                self.collect_returns = saved_collect;
                self.collect_depth = saved_depth;
                let _ = span;
                Ty::Fn
            }
            Expr::Call { callee, args, span } => self.infer_call(callee, args, *span),
            Expr::MethodCall {
                target,
                name,
                args,
                span,
            } => {
                let tt = self.infer_expr(target);
                self.infer_method_call(&tt, name, args, *span)
            }
            Expr::Field { target, name, span } => {
                let tt = self.infer_expr(target);
                match &tt {
                    Ty::Struct(sname) => {
                        if let Some(fields) = self.structs.get(sname) {
                            match fields.iter().find(|(n, _)| n == name) {
                                Some((_, ft)) => ft.clone(),
                                None => {
                                    self.err(
                                        *span,
                                        format!("struct '{}' has no field '{}'", sname, name),
                                    );
                                    Ty::Any
                                }
                            }
                        } else {
                            Ty::Any
                        }
                    }
                    Ty::Map(v) => (**v).clone(),
                    Ty::Any => Ty::Any,
                    Ty::Result => match name.as_str() {
                        "ok" => Ty::Bool,
                        "code" => Ty::Int,
                        "stdout" | "stderr" => Ty::Str,
                        _ => Ty::Any,
                    },
                    other => {
                        self.err(*span, format!("type {} has no field '{}'", other, name));
                        Ty::Any
                    }
                }
            }
            Expr::Index {
                target,
                index,
                span,
            } => {
                let tt = self.infer_expr(target);
                let it = self.infer_expr(index);
                match (&tt, &it) {
                    (Ty::List(_), t) | (Ty::Str, t) if t.concrete() && *t != Ty::Int => {
                        self.err(index.span(), format!("index must be int, found {}", t));
                    }
                    (Ty::Map(_), t) if t.concrete() && *t != Ty::Str => {
                        self.err(index.span(), format!("map key must be str, found {}", t));
                    }
                    _ => {}
                }
                // Compile-time bounds check for constant indexes into known
                // sequences (literals or immutable bindings of literals).
                if let (Some(idx), Some((is_str, len))) =
                    (self.const_of(index), self.seq_len_of(target))
                {
                    if idx < 0 || (idx as usize) >= len {
                        self.err(
                            index.span(),
                            format!(
                                "constant index {} out of bounds for {} of length {}",
                                idx,
                                if is_str { "string" } else { "list" },
                                len
                            ),
                        );
                    }
                }
                if let Ty::List(elem) = tt {
                    *elem
                } else {
                    match tt {
                        Ty::Str | Ty::Map(_) | Ty::Any => match tt {
                            Ty::Map(v) => *v,
                            Ty::Str => Ty::Str,
                            _ => Ty::Any,
                        },
                        other => {
                            self.err(*span, format!("cannot index value of type {}", other));
                            Ty::Any
                        }
                    }
                }
            }
            Expr::Unary { op, expr, span } => {
                let t = self.infer_expr(expr);
                match op {
                    UnOp::Not => {
                        if t.concrete() && t != Ty::Bool {
                            self.err(*span, format!("'!' expects bool, found {}", t));
                        }
                        Ty::Bool
                    }
                    UnOp::Neg => {
                        if t.concrete() && !is_numeric_literal(&t) {
                            self.err(*span, format!("unary '-' expects number, found {}", t));
                            Ty::Any
                        } else {
                            t
                        }
                    }
                }
            }
            Expr::Binary {
                op,
                left,
                right,
                span,
            } => {
                let lt = self.infer_expr(left);
                let rt = self.infer_expr(right);
                self.infer_binary(*op, &lt, &rt, left, right, *span)
            }
        }
    }

    fn current_name_reset(&mut self) {
        self.current_fn_name = "<lambda>".to_string();
    }

    fn infer_binary(
        &mut self,
        op: BinOp,
        lt: &Ty,
        rt: &Ty,
        left: &Expr,
        right: &Expr,
        span: Span,
    ) -> Ty {
        match op {
            BinOp::Add => match (lt, rt) {
                (Ty::Int, Ty::Int) => Ty::Int,
                (Ty::Float, Ty::Float) | (Ty::Int, Ty::Float) | (Ty::Float, Ty::Int) => Ty::Float,
                (Ty::Str, Ty::Str) => Ty::Str,
                (a, b) if a.is_any() || b.is_any() => Ty::Any,
                (a, b) => {
                    self.err(span, format!("cannot add {} and {}", a, b));
                    Ty::Any
                }
            },
            BinOp::Sub | BinOp::Mul | BinOp::Div => {
                if op == BinOp::Div && (is_zero_const(right) || self.const_of(right) == Some(0)) {
                    self.err(span, "division by zero");
                }
                match (lt, rt) {
                    (Ty::Int, Ty::Int) => {
                        if op == BinOp::Div {
                            if let (Some(a), Some(b)) = (self.const_of(left), self.const_of(right))
                            {
                                if b == 0 {
                                    return Ty::Int;
                                }
                                if a == i64::MIN && b == -1 {
                                    self.err(span, "constant integer division overflow");
                                }
                            }
                        }
                        Ty::Int
                    }
                    (Ty::Float, Ty::Float) | (Ty::Int, Ty::Float) | (Ty::Float, Ty::Int) => {
                        Ty::Float
                    }
                    (a, b) if a.is_any() || b.is_any() => Ty::Any,
                    (a, b) => {
                        self.err(span, format!("cannot apply arithmetic to {} and {}", a, b));
                        Ty::Any
                    }
                }
            }
            BinOp::Eq | BinOp::Ne => Ty::Bool,
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let ok = |t: &Ty| matches!(t, Ty::Int | Ty::Float | Ty::Str | Ty::Any);
                if !ok(lt) || !ok(rt) {
                    self.err(span, format!("cannot compare {} and {}", lt, rt));
                }
                Ty::Bool
            }
            BinOp::And | BinOp::Or => {
                for (side, t) in [("left", lt), ("right", rt)] {
                    if t.concrete() && *t != Ty::Bool {
                        self.err(
                            span,
                            format!(
                                "{} operand of logical operator must be bool, found {}",
                                side, t
                            ),
                        );
                    }
                }
                Ty::Bool
            }
            BinOp::Coalesce => match (lt, rt) {
                (Ty::Null, b) => b.clone(),
                (Ty::Any, b) => b.clone(),
                (a, _) => a.clone(),
            },
        }
    }

    fn infer_call(&mut self, callee: &str, args: &[Expr], span: Span) -> Ty {
        let arg_tys: Vec<Ty> = args.iter().map(|a| self.infer_expr(a)).collect();
        if let Some(ret) = self.infer_builtin(callee, &arg_tys, args, span) {
            return ret;
        }
        if let Some((arity, ret)) = self.fns.get(callee).cloned() {
            if args.len() != arity {
                self.err(
                    span,
                    format!(
                        "'{}' expects {} argument(s), got {}",
                        callee,
                        arity,
                        args.len()
                    ),
                );
            }
            return ret;
        }
        if let Some(info) = self.lookup(callee).cloned() {
            if info.ty.concrete() && info.ty != Ty::Fn {
                self.err(span, format!("cannot call value of type {}", info.ty));
            }
            return Ty::Any;
        }
        // Unknown callee: the capability/name checker reports it.
        Ty::Any
    }

    fn expect_arg(&mut self, span: Span, callee: &str, idx: usize, want: &Ty, got: &Ty) {
        if want.is_any() {
            return;
        }
        if got.concrete() && !compatible(want, got) {
            self.err(
                span,
                format!(
                    "argument {} of '{}' expects {}, found {}",
                    idx + 1,
                    callee,
                    want,
                    got
                ),
            );
        }
    }

    fn infer_builtin(
        &mut self,
        callee: &str,
        arg_tys: &[Ty],
        args: &[Expr],
        span: Span,
    ) -> Option<Ty> {
        let str_ty = Ty::Str;
        let int_ty = Ty::Int;
        let list_any = || list_of(Ty::Any);
        let list_int = || list_of(Ty::Int);
        let list_str = || list_of(Ty::Str);
        let map_any = || map_of(Ty::Any);
        let mut want_first = |this: &mut Self, want: &Ty| {
            if let Some(got) = arg_tys.first() {
                this.expect_arg(span, callee, 0, want, got);
            }
        };
        let ret = match callee {
            "print" => {
                let _ = &mut want_first;
                Ty::Null
            }
            "len" => {
                if let Some(got) = arg_tys.first() {
                    let ok = matches!(got, Ty::Str | Ty::List(_) | Ty::Map(_) | Ty::Any);
                    if !ok {
                        self.err(
                            span,
                            format!("'len' expects str, list or map, found {}", got),
                        );
                    }
                }
                Ty::Int
            }
            "exit" => Ty::Null,
            "range" => {
                for (i, got) in arg_tys.iter().enumerate() {
                    self.expect_arg(span, callee, i, &int_ty, got);
                }
                list_int()
            }
            "cwd" => Ty::Str,
            "which" => Ty::Any,
            "fs.read" => {
                want_first(self, &str_ty);
                Ty::Str
            }
            "fs.read_chunk" => {
                want_first(self, &str_ty);
                if arg_tys.len() > 1 {
                    self.expect_arg(span, callee, 1, &int_ty, &arg_tys[1]);
                }
                if arg_tys.len() > 2 {
                    self.expect_arg(span, callee, 2, &int_ty, &arg_tys[2]);
                }
                list_int()
            }
            "fs.write" | "fs.append" => {
                want_first(self, &str_ty);
                if arg_tys.len() > 1 {
                    self.expect_arg(span, callee, 1, &str_ty, &arg_tys[1]);
                }
                Ty::Null
            }
            "fs.write_bytes" => {
                want_first(self, &str_ty);
                Ty::Null
            }
            "fs.exists" => {
                want_first(self, &str_ty);
                Ty::Bool
            }
            "fs.list" | "fs.glob" => {
                want_first(self, &str_ty);
                if callee == "fs.glob" && arg_tys.len() > 1 {
                    self.expect_arg(span, callee, 1, &str_ty, &arg_tys[1]);
                }
                list_str()
            }
            "fs.mkdir" | "fs.copy" | "fs.move" | "fs.delete" => {
                want_first(self, &str_ty);
                if arg_tys.len() > 1 {
                    self.expect_arg(span, callee, 1, &str_ty, &arg_tys[1]);
                }
                Ty::Null
            }
            "fs.stat" => map_any(),
            "env.get" => {
                want_first(self, &str_ty);
                Ty::Any
            }
            "http.get" | "http.post" | "http.put" | "http.delete" => Ty::Result,
            "http.request" => {
                if arg_tys.len() >= 5 {
                    let map_ty = map_of(Ty::Str);
                    self.expect_arg(span, callee, 4, &map_ty, &arg_tys[4]);
                }
                Ty::Result
            }
            "http.serve" => Ty::Null,
            "json.parse" => {
                want_first(self, &str_ty);
                Ty::Any
            }
            "json.stringify" => {
                let _ = args;
                Ty::Str
            }
            "path.join" => {
                for (i, got) in arg_tys.iter().enumerate() {
                    self.expect_arg(span, callee, i, &str_ty, got);
                }
                Ty::Str
            }
            "path.dirname" | "path.basename" | "path.ext" | "path.abs" => {
                want_first(self, &str_ty);
                Ty::Str
            }
            "time.now" => Ty::Int,
            "time.sleep" => {
                want_first(self, &int_ty);
                Ty::Null
            }
            "crypto.sha256" => {
                want_first(self, &str_ty);
                Ty::Str
            }
            "regex.match" => {
                for (i, got) in arg_tys.iter().enumerate() {
                    self.expect_arg(span, callee, i, &str_ty, got);
                }
                Ty::Bool
            }
            "regex.find" => {
                for (i, got) in arg_tys.iter().enumerate() {
                    self.expect_arg(span, callee, i, &str_ty, got);
                }
                Ty::Any
            }
            "regex.find_all" => {
                for (i, got) in arg_tys.iter().enumerate() {
                    self.expect_arg(span, callee, i, &str_ty, got);
                }
                list_str()
            }
            "regex.replace" => {
                for (i, got) in arg_tys.iter().enumerate() {
                    self.expect_arg(span, callee, i, &str_ty, got);
                }
                Ty::Str
            }
            "proc.list" => list_any(),
            "proc.kill" => {
                want_first(self, &int_ty);
                Ty::Bool
            }
            "par.map" | "par.map_limit" | "par.map_timeout" | "par.filter" => {
                if let Some(got) = arg_tys.first() {
                    if !matches!(got, Ty::List(_) | Ty::Any) {
                        self.err(span, format!("'{}' expects list, found {}", callee, got));
                    }
                }
                if arg_tys.len() > 1 {
                    self.expect_arg(span, callee, 1, &str_ty, &arg_tys[1]);
                }
                if (callee == "par.map_limit" || callee == "par.map_timeout") && arg_tys.len() > 2 {
                    self.expect_arg(span, callee, 2, &int_ty, &arg_tys[2]);
                }
                list_any()
            }
            "par.exec" | "exec_timeout" | "exec" => Ty::Result,
            "assert" => Ty::Null,
            "assert_eq" | "assert_ne" => Ty::Null,
            _ => return None,
        };
        Some(ret)
    }

    fn infer_method_call(&mut self, target: &Ty, name: &str, args: &[Expr], span: Span) -> Ty {
        let arg_tys: Vec<Ty> = args.iter().map(|a| self.infer_expr(a)).collect();
        let any = target.is_any();
        let int_t = Ty::Int;
        let str_t = Ty::Str;
        let list_any = || list_of(Ty::Any);
        let list_str = || list_of(Ty::Str);
        let (ok, ret): (bool, Ty) = match name {
            "ends_with" | "starts_with" | "contains" => {
                if let Some(got) = arg_tys.first() {
                    self.expect_arg(span, name, 0, &str_t, got);
                }
                (any || matches!(target, Ty::Str), Ty::Bool)
            }
            "trim" | "lower" | "upper" => (any || matches!(target, Ty::Str), Ty::Str),
            "lines" => (any || matches!(target, Ty::Str), list_str()),
            "replace" => {
                for (i, got) in arg_tys.iter().enumerate() {
                    self.expect_arg(span, name, i, &str_t, got);
                }
                (any || matches!(target, Ty::Str), Ty::Str)
            }
            "split" => {
                if let Some(got) = arg_tys.first() {
                    self.expect_arg(span, name, 0, &str_t, got);
                }
                (any || matches!(target, Ty::Str), list_str())
            }
            "join" => {
                if let Some(got) = arg_tys.first() {
                    self.expect_arg(span, name, 0, &str_t, got);
                }
                (any || matches!(target, Ty::List(_)), Ty::Str)
            }
            "len" => (
                any || matches!(target, Ty::Str | Ty::List(_) | Ty::Map(_)),
                Ty::Int,
            ),
            "sort" | "unique" => {
                let ret = match target {
                    Ty::List(e) => list_of((**e).clone()),
                    _ => Ty::Any,
                };
                (any || matches!(target, Ty::List(_)), ret)
            }
            "reverse" => {
                let ret = match target {
                    Ty::List(e) => list_of((**e).clone()),
                    Ty::Str => Ty::Str,
                    _ => Ty::Any,
                };
                (any || matches!(target, Ty::List(_) | Ty::Str), ret)
            }
            "push" => {
                let ret = match target {
                    Ty::List(e) => list_of((**e).clone()),
                    _ => Ty::Any,
                };
                (any || matches!(target, Ty::List(_)), ret)
            }
            "slice" => {
                for (i, got) in arg_tys.iter().enumerate() {
                    self.expect_arg(span, name, i, &int_t, got);
                }
                let ret = match target {
                    Ty::List(e) => list_of((**e).clone()),
                    Ty::Str => Ty::Str,
                    _ => Ty::Any,
                };
                (any || matches!(target, Ty::List(_) | Ty::Str), ret)
            }
            "keys" => (any || matches!(target, Ty::Map(_)), list_str()),
            "values" => {
                let ret = match target {
                    Ty::Map(v) => list_of((**v).clone()),
                    _ => list_any(),
                };
                (any || matches!(target, Ty::Map(_)), ret)
            }
            "has" => {
                if let Some(got) = arg_tys.first() {
                    self.expect_arg(span, name, 0, &str_t, got);
                }
                (any || matches!(target, Ty::Map(_)), Ty::Bool)
            }
            "filter" => {
                let ret = match target {
                    Ty::List(e) => list_of((**e).clone()),
                    _ => list_any(),
                };
                (any || matches!(target, Ty::List(_)), ret)
            }
            "map" => (any || matches!(target, Ty::List(_)), list_any()),
            _ => (true, Ty::Any),
        };
        if !ok {
            self.err(span, format!("type {} has no method '{}'", target, name));
        }
        ret
    }
}

pub fn const_int(expr: &Expr) -> Option<i64> {
    match expr {
        Expr::Int(v, _) => Some(*v),
        Expr::Unary {
            op: UnOp::Neg,
            expr,
            ..
        } => const_int(expr).and_then(i64::checked_neg),
        Expr::Binary {
            op, left, right, ..
        } => {
            let a = const_int(left)?;
            let b = const_int(right)?;
            match op {
                BinOp::Add => a.checked_add(b),
                BinOp::Sub => a.checked_sub(b),
                BinOp::Mul => a.checked_mul(b),
                BinOp::Div if b != 0 => a.checked_div(b),
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_zero_const(expr: &Expr) -> bool {
    match expr {
        Expr::Int(0, _) => true,
        Expr::Float(f, _) => *f == 0.0,
        _ => const_int(expr) == Some(0),
    }
}

/// Returns true if control flow through `stmts` always ends in a `return`.
fn always_returns(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Return { .. } => return true,
            Stmt::If {
                then_body,
                else_body: Some(eb),
                ..
            } if always_returns(then_body) && always_returns(eb) => return true,
            Stmt::Try {
                try_body,
                catch_body,
                ..
            } if always_returns(try_body) && always_returns(catch_body) => return true,
            _ => {}
        }
    }
    false
}

fn collect_structs(program: &Program) -> HashMap<String, Vec<(String, Ty)>> {
    let mut raw: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for stmt in &program.stmts {
        if let Stmt::Struct { name, fields, .. } = stmt {
            raw.insert(name.clone(), fields.clone());
        }
    }
    let mut structs: HashMap<String, Vec<(String, Ty)>> = HashMap::new();
    for (name, fields) in &raw {
        structs.insert(
            name.clone(),
            fields
                .iter()
                .map(|(fname, fty)| {
                    let ty = match fty.as_str() {
                        "int" => Ty::Int,
                        "float" => Ty::Float,
                        "bool" => Ty::Bool,
                        "str" | "string" => Ty::Str,
                        "null" => Ty::Null,
                        "list" => list_of(Ty::Any),
                        "map" => map_of(Ty::Any),
                        "any" => Ty::Any,
                        other if raw.contains_key(other) => Ty::Struct(other.to_string()),
                        _ => Ty::Any,
                    };
                    (fname.clone(), ty)
                })
                .collect(),
        );
    }
    structs
}

fn initial_fns(program: &Program) -> HashMap<String, (usize, Ty)> {
    let mut fns = HashMap::new();
    for stmt in &program.stmts {
        if let Stmt::Fn { name, params, .. } = stmt {
            fns.insert(name.clone(), (params.len(), Ty::Any));
        }
    }
    fns
}

fn infer_fn_returns(
    fns: &mut HashMap<String, (usize, Ty)>,
    structs: &HashMap<String, Vec<(String, Ty)>>,
    program: &Program,
) {
    for _round in 0..3 {
        let snapshot = fns.clone();
        let mut changed = false;
        for stmt in &program.stmts {
            let Stmt::Fn {
                name, params, body, ..
            } = stmt
            else {
                continue;
            };
            let mut probe = Checker::new(structs, &snapshot);
            probe.quiet = true;
            probe.push_scope();
            probe.define("args", list_of(Ty::Str), false);
            for p in params {
                probe.define(p, Ty::Any, false);
            }
            probe.collect_returns = true;
            probe.current_fn_name = name.clone();
            for s in body {
                probe.check_stmt(s);
            }
            let mut acc: Option<Ty> = None;
            for (_, t) in &probe.collected_returns {
                acc = Some(match acc {
                    None => t.clone(),
                    Some(prev) => join(&prev, t),
                });
            }
            let mut ret = acc.unwrap_or(Ty::Null);
            if !always_returns(body) {
                ret = join(&ret, &Ty::Null);
            }
            if let Some(entry) = fns.get_mut(name) {
                if entry.1 != ret {
                    entry.1 = ret;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

/// Type-checks `program`, returning all diagnostics found (empty means clean).
pub fn check_program(program: &Program) -> Vec<WardError> {
    let structs = collect_structs(program);
    let mut fns = initial_fns(program);
    infer_fn_returns(&mut fns, &structs, program);

    let mut checker = Checker::new(&structs, &fns);
    checker.push_scope();
    checker.define("args", list_of(Ty::Str), false);

    // First check top-level non-function statements, then each function body
    // with its inferred return type.
    for stmt in &program.stmts {
        if matches!(stmt, Stmt::Fn { .. }) {
            continue;
        }
        checker.check_stmt(stmt);
    }
    for stmt in &program.stmts {
        if let Stmt::Fn {
            name, params, body, ..
        } = stmt
        {
            let ret = fns.get(name).map(|(_, r)| r.clone()).unwrap_or(Ty::Any);
            let saved_ret = checker.current_ret.take();
            let saved_name = std::mem::take(&mut checker.current_fn_name);
            checker.current_ret = Some(ret);
            checker.current_fn_name = name.clone();
            checker.push_scope();
            for p in params {
                checker.define(p, Ty::Any, false);
            }
            for s in body {
                checker.check_stmt(s);
            }
            checker.pop_scope();
            checker.current_ret = saved_ret;
            checker.current_fn_name = saved_name;
        }
    }
    checker.errors
}

/// Type-checks a source string, returning diagnostics. Lexer/parser errors
/// are returned as a single diagnostic in the same Vec.
pub fn check_source(source: &str) -> Vec<WardError> {
    match crate::lexer::tokenize(source).and_then(crate::parser::parse) {
        Ok(program) => check_program(&program),
        Err(e) => vec![e],
    }
}

/// Lightweight per-program type environment used by tooling (LSP completion,
/// hover, docs). Variable entries are keyed by name; when a name is reused in
/// several scopes the last analysis context wins.
#[derive(Clone, Debug, Default)]
pub struct TypeEnv {
    pub vars: HashMap<String, Ty>,
    pub fns: HashMap<String, (usize, Ty)>,
    pub structs: HashMap<String, Vec<(String, Ty)>>,
}

pub fn analyze(program: &Program) -> TypeEnv {
    let structs = collect_structs(program);
    let mut fns = initial_fns(program);
    infer_fn_returns(&mut fns, &structs, program);
    let mut vars: HashMap<String, Ty> = HashMap::new();
    let mut checker = Checker::new(&structs, &fns);
    checker.quiet = true;
    checker.push_scope();
    checker.define("args", list_of(Ty::Str), false);
    for stmt in &program.stmts {
        if !matches!(stmt, Stmt::Fn { .. }) {
            checker.check_stmt(stmt);
        }
    }
    for scope in &checker.scopes {
        for (name, info) in scope {
            vars.insert(name.clone(), info.ty.clone());
        }
    }
    for stmt in &program.stmts {
        if let Stmt::Fn {
            name, params, body, ..
        } = stmt
        {
            let ret = fns.get(name).map(|(_, r)| r.clone()).unwrap_or(Ty::Any);
            let mut c = Checker::new(&structs, &fns);
            c.quiet = true;
            c.current_ret = Some(ret);
            c.current_fn_name = name.clone();
            c.push_scope();
            c.define("args", list_of(Ty::Str), false);
            for p in params {
                c.define(p, Ty::Any, false);
            }
            for s in body {
                c.check_stmt(s);
            }
            for scope in &c.scopes {
                for (vname, info) in scope {
                    vars.entry(vname.clone()).or_insert_with(|| info.ty.clone());
                }
            }
        }
    }
    TypeEnv { vars, fns, structs }
}
