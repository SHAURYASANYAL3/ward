//! AOT C99 code generator for `ward build` (zero Cargo dependencies).
//!
//! Translates pure Ward scripts (functions, loops, arithmetic, comparisons,
//! strings, booleans, `print`, `exit`) into clean, portable C that compiles
//! with `cc`/`clang`/`gcc -O3` (or MSVC `cl /O2`) into a standalone native binary.

use std::collections::HashMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ast::{BinOp, Cap, Expr, Program, Stmt, UnOp, WardError};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CTy {
    Int,
    Float,
    Bool,
    Str,
    Void,
}

impl CTy {
    fn c_name(self) -> &'static str {
        match self {
            CTy::Int => "int64_t",
            CTy::Float => "double",
            CTy::Bool => "bool",
            CTy::Str => "const char*",
            CTy::Void => "void",
        }
    }
}

struct FnSig {
    params: Vec<CTy>,
    ret: CTy,
}

struct Emitter {
    out: String,
    indent: usize,
    fn_sigs: HashMap<String, FnSig>,
    scopes: Vec<HashMap<String, CTy>>,
    fs_read_caps: Vec<PathBuf>,
    fs_write_caps: Vec<PathBuf>,
}

impl Emitter {
    fn validate_fs_path(
        &self,
        raw: &str,
        span: crate::ast::Span,
        write: bool,
    ) -> Result<(), WardError> {
        let target = crate::effects::normalize_for_policy(Path::new(raw))?;
        let caps = if write {
            &self.fs_write_caps
        } else {
            &self.fs_read_caps
        };
        if caps.iter().any(|c| target.starts_with(c)) {
            Ok(())
        } else {
            Err(WardError::new(
                span,
                "build",
                format!(
                    "ward build: path '{}' is not covered by any 'allow {}' capability",
                    raw,
                    if write { "fs.write" } else { "fs.read" }
                ),
            ))
        }
    }

    fn emit_fs_call(
        &self,
        callee: &str,
        args: &[Expr],
        span: crate::ast::Span,
    ) -> Result<(String, CTy), WardError> {
        match callee {
            "fs.read" => {
                if args.len() != 1 {
                    return Err(WardError::new(
                        span,
                        "build",
                        "fs.read() expects 1 argument",
                    ));
                }
                let Expr::Str(path, pspan) = &args[0] else {
                    return Err(WardError::new(
                        span,
                        "build",
                        "ward build fs.read() requires a string literal path",
                    ));
                };
                self.validate_fs_path(path, *pspan, false)?;
                Ok((format!("w_fs_read({})", escape_c_str(path)), CTy::Str))
            }
            "fs.write" | "fs.append" => {
                if args.len() != 2 {
                    return Err(WardError::new(
                        span,
                        "build",
                        format!("{}() expects 2 arguments", callee),
                    ));
                }
                let Expr::Str(path, pspan) = &args[0] else {
                    return Err(WardError::new(
                        span,
                        "build",
                        format!("ward build {}() requires a string literal path", callee),
                    ));
                };
                self.validate_fs_path(path, *pspan, true)?;
                let (content, cty) = self.emit_expr(&args[1])?;
                if cty != CTy::Str {
                    return Err(WardError::new(
                        span,
                        "build",
                        format!(
                            "ward build {}() expects a string as second argument",
                            callee
                        ),
                    ));
                }
                let func = if callee == "fs.write" {
                    "w_fs_write"
                } else {
                    "w_fs_append"
                };
                Ok((
                    format!("{}({}, {})", func, escape_c_str(path), content),
                    CTy::Void,
                ))
            }
            "fs.exists" => {
                if args.len() != 1 {
                    return Err(WardError::new(
                        span,
                        "build",
                        "fs.exists() expects 1 argument",
                    ));
                }
                let Expr::Str(path, pspan) = &args[0] else {
                    return Err(WardError::new(
                        span,
                        "build",
                        "ward build fs.exists() requires a string literal path",
                    ));
                };
                self.validate_fs_path(path, *pspan, false)?;
                Ok((format!("w_fs_exists({})", escape_c_str(path)), CTy::Bool))
            }
            "fs.delete" => {
                if args.len() != 1 {
                    return Err(WardError::new(
                        span,
                        "build",
                        "fs.delete() expects 1 argument",
                    ));
                }
                let Expr::Str(path, pspan) = &args[0] else {
                    return Err(WardError::new(
                        span,
                        "build",
                        "ward build fs.delete() requires a string literal path",
                    ));
                };
                self.validate_fs_path(path, *pspan, true)?;
                Ok((format!("w_fs_delete({})", escape_c_str(path)), CTy::Void))
            }
            "fs.mkdir" => {
                if args.len() != 1 {
                    return Err(WardError::new(
                        span,
                        "build",
                        "fs.mkdir() expects 1 argument",
                    ));
                }
                let Expr::Str(path, pspan) = &args[0] else {
                    return Err(WardError::new(
                        span,
                        "build",
                        "ward build fs.mkdir() requires a string literal path",
                    ));
                };
                self.validate_fs_path(path, *pspan, true)?;
                Ok((format!("w_fs_mkdir({})", escape_c_str(path)), CTy::Void))
            }
            _ => Err(WardError::new(
                span,
                "build",
                format!("ward build does not support '{}'", callee),
            )),
        }
    }

    fn push_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn lookup_var(&self, name: &str) -> Option<CTy> {
        for scope in self.scopes.iter().rev() {
            if let Some(&ty) = scope.get(name) {
                return Some(ty);
            }
        }
        None
    }

    fn define_var(&mut self, name: &str, ty: CTy) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), ty);
        }
    }

    fn infer_expr(&self, expr: &Expr) -> Result<CTy, WardError> {
        match expr {
            Expr::Int(_, _) => Ok(CTy::Int),
            Expr::Float(_, _) => Ok(CTy::Float),
            Expr::Bool(_, _) => Ok(CTy::Bool),
            Expr::Str(_, _) => Ok(CTy::Str),
            Expr::Null(_) => Ok(CTy::Void),
            Expr::Var(name, span) => Ok(self.lookup_var(name).unwrap_or_else(|| {
                let _ = span;
                CTy::Int
            })),
            Expr::Unary { op, expr, .. } => match op {
                UnOp::Not => Ok(CTy::Bool),
                UnOp::Neg => self.infer_expr(expr),
            },
            Expr::Binary {
                op, left, right, ..
            } => match op {
                BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or => Ok(CTy::Bool),
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                    let lt = self.infer_expr(left)?;
                    let rt = self.infer_expr(right)?;
                    if lt == CTy::Float || rt == CTy::Float {
                        Ok(CTy::Float)
                    } else if lt == CTy::Str && rt == CTy::Str && *op == BinOp::Add {
                        Ok(CTy::Str)
                    } else {
                        Ok(CTy::Int)
                    }
                }
                BinOp::Coalesce => Err(WardError::runtime(
                    "build",
                    "ward build does not yet support '??'",
                )),
            },
            Expr::Call { callee, args, span } => match callee.as_str() {
                "print" => Ok(CTy::Void),
                "exit" => Ok(CTy::Void),
                "len" => {
                    if args.len() != 1 {
                        return Err(WardError::new(*span, "build", "len() expects 1 argument"));
                    }
                    let t = self.infer_expr(&args[0])?;
                    if t != CTy::Str {
                        return Err(WardError::new(
                            *span,
                            "build",
                            "ward build len() only supports string literals/vars",
                        ));
                    }
                    Ok(CTy::Int)
                }
                "fs.read" => Ok(CTy::Str),
                "fs.write" | "fs.append" | "fs.delete" | "fs.mkdir" => Ok(CTy::Void),
                "fs.exists" => Ok(CTy::Bool),
                "str.upper" | "str.lower" | "str.trim" => Ok(CTy::Str),
                "str.contains" => Ok(CTy::Bool),
                "abs" | "min" | "max" => {
                    if let Some(a0) = args.first() {
                        self.infer_expr(a0)
                    } else {
                        Ok(CTy::Int)
                    }
                }
                "crypto.sha256" => {
                    if args.len() != 1 {
                        return Err(WardError::new(
                            *span,
                            "build",
                            "crypto.sha256() expects 1 argument",
                        ));
                    }
                    if self.infer_expr(&args[0])? != CTy::Str {
                        return Err(WardError::new(
                            *span,
                            "build",
                            "crypto.sha256() expects a string",
                        ));
                    }
                    Ok(CTy::Str)
                }
                other => {
                    if let Some(sig) = self.fn_sigs.get(other) {
                        Ok(sig.ret)
                    } else {
                        Err(WardError::new(
                            *span,
                            "build",
                            format!(
                                "ward build does not support call to '{}'; run with 'ward run'",
                                other
                            ),
                        ))
                    }
                }
            },
            other => Err(WardError::new(
                other.span(),
                "build",
                "ward build only supports pure numeric/bool/string scripts (no lists, maps, structs, closures, or I/O caps); run with 'ward run'",
            )),
        }
    }

    fn emit_expr(&self, expr: &Expr) -> Result<(String, CTy), WardError> {
        match expr {
            Expr::Int(n, _) => {
                if *n == i64::MIN {
                    Ok(("(-9223372036854775807LL - 1LL)".to_string(), CTy::Int))
                } else {
                    Ok((format!("{}LL", n), CTy::Int))
                }
            }
            Expr::Float(f, _) => {
                if !f.is_finite() {
                    return Err(WardError::runtime("build", "non-finite float literal"));
                }
                let mut s = format!("{}", f);
                if !s.contains('.') && !s.contains('e') && !s.contains('E') {
                    s.push_str(".0");
                }
                Ok((s, CTy::Float))
            }
            Expr::Bool(b, _) => Ok(((if *b { "true" } else { "false" }).to_string(), CTy::Bool)),
            Expr::Str(s, _) => Ok((escape_c_str(s), CTy::Str)),
            Expr::Null(_) => Ok(("0".to_string(), CTy::Void)),
            Expr::Var(name, _) => {
                let ty = self.lookup_var(name).unwrap_or(CTy::Int);
                Ok((mangle_var(name), ty))
            }
            Expr::Unary { op, expr, .. } => {
                let (e, ty) = self.emit_expr(expr)?;
                match op {
                    UnOp::Not => Ok((format!("(!({}))", e), CTy::Bool)),
                    UnOp::Neg => Ok((format!("(-({}))", e), ty)),
                }
            }
            Expr::Binary {
                op, left, right, ..
            } => {
                let (l, lt) = self.emit_expr(left)?;
                let (r, rt) = self.emit_expr(right)?;
                let c_op = match op {
                    BinOp::Add => "+",
                    BinOp::Sub => "-",
                    BinOp::Mul => "*",
                    BinOp::Div => "/",
                    BinOp::Eq => "==",
                    BinOp::Ne => "!=",
                    BinOp::Lt => "<",
                    BinOp::Le => "<=",
                    BinOp::Gt => ">",
                    BinOp::Ge => ">=",
                    BinOp::And => "&&",
                    BinOp::Or => "||",
                    BinOp::Coalesce => {
                        return Err(WardError::runtime(
                            "build",
                            "ward build does not yet support '??'",
                        ));
                    }
                };
                if matches!(op, BinOp::Eq | BinOp::Ne) && lt == CTy::Str && rt == CTy::Str {
                    let cmp = if *op == BinOp::Eq { "== 0" } else { "!= 0" };
                    return Ok((format!("(strcmp({}, {}) {})", l, r, cmp), CTy::Bool));
                }
                let ty = match op {
                    BinOp::Eq
                    | BinOp::Ne
                    | BinOp::Lt
                    | BinOp::Le
                    | BinOp::Gt
                    | BinOp::Ge
                    | BinOp::And
                    | BinOp::Or => CTy::Bool,
                    _ if lt == CTy::Float || rt == CTy::Float => CTy::Float,
                    _ => CTy::Int,
                };
                if *op == BinOp::Add && lt == CTy::Str && rt == CTy::Str {
                    return Ok((format!("w_concat({}, {})", l, r), CTy::Str));
                }
                Ok((format!("({} {} {})", l, c_op, r), ty))
            }
            Expr::Call { callee, args, span } => match callee.as_str() {
                "len" => {
                    if args.len() != 1 {
                        return Err(WardError::new(*span, "build", "len() expects 1 argument"));
                    }
                    let (a, ty) = self.emit_expr(&args[0])?;
                    if ty != CTy::Str {
                        return Err(WardError::new(
                            *span,
                            "build",
                            "ward build len() only supports strings",
                        ));
                    }
                    Ok((format!("((int64_t)strlen({}))", a), CTy::Int))
                }
                "exit" => {
                    if args.len() != 1 {
                        return Err(WardError::new(*span, "build", "exit() expects 1 argument"));
                    }
                    let (a, _) = self.emit_expr(&args[0])?;
                    Ok((format!("exit((int)({}))", a), CTy::Void))
                }
                "fs.read" | "fs.write" | "fs.append" | "fs.exists" | "fs.delete" | "fs.mkdir" => {
                    self.emit_fs_call(callee, args, *span)
                }
                "str.upper" | "str.lower" | "str.trim" => {
                    if args.len() != 1 {
                        return Err(WardError::new(
                            *span,
                            "build",
                            format!("{}() expects 1 argument", callee),
                        ));
                    }
                    let (a, ty) = self.emit_expr(&args[0])?;
                    if ty != CTy::Str {
                        return Err(WardError::new(
                            *span,
                            "build",
                            format!("{}() expects a string", callee),
                        ));
                    }
                    let func = match callee.as_str() {
                        "str.upper" => "w_str_upper",
                        "str.lower" => "w_str_lower",
                        _ => "w_str_trim",
                    };
                    Ok((format!("{}({})", func, a), CTy::Str))
                }
                "str.contains" => {
                    if args.len() != 2 {
                        return Err(WardError::new(
                            *span,
                            "build",
                            "str.contains() expects 2 arguments",
                        ));
                    }
                    let (a, aty) = self.emit_expr(&args[0])?;
                    let (b, bty) = self.emit_expr(&args[1])?;
                    if aty != CTy::Str || bty != CTy::Str {
                        return Err(WardError::new(
                            *span,
                            "build",
                            "str.contains() expects two strings",
                        ));
                    }
                    Ok((format!("(strstr({}, {}) != NULL)", a, b), CTy::Bool))
                }
                "abs" => {
                    if args.len() != 1 {
                        return Err(WardError::new(*span, "build", "abs() expects 1 argument"));
                    }
                    let (a, ty) = self.emit_expr(&args[0])?;
                    Ok((format!("((({}) < 0) ? -({}) : ({}))", a, a, a), ty))
                }
                "min" | "max" => {
                    if args.len() != 2 {
                        return Err(WardError::new(
                            *span,
                            "build",
                            format!("{}() expects 2 arguments", callee),
                        ));
                    }
                    let (a, aty) = self.emit_expr(&args[0])?;
                    let (b, bty) = self.emit_expr(&args[1])?;
                    let op = if callee == "min" { "<" } else { ">" };
                    let ty = if aty == CTy::Float || bty == CTy::Float {
                        CTy::Float
                    } else {
                        CTy::Int
                    };
                    Ok((
                        format!("((({}) {} ({})) ? ({}) : ({}))", a, op, b, a, b),
                        ty,
                    ))
                }
                "crypto.sha256" => {
                    if args.len() != 1 {
                        return Err(WardError::new(
                            *span,
                            "build",
                            "crypto.sha256() expects 1 argument",
                        ));
                    }
                    let (a, ty) = self.emit_expr(&args[0])?;
                    if ty != CTy::Str {
                        return Err(WardError::new(
                            *span,
                            "build",
                            "crypto.sha256() expects a string",
                        ));
                    }
                    Ok((format!("w_sha256({})", a), CTy::Str))
                }
                other => {
                    let sig = self.fn_sigs.get(other).ok_or_else(|| {
                        WardError::new(
                            *span,
                            "build",
                            format!(
                                "ward build does not support call to '{}'; run with 'ward run'",
                                other
                            ),
                        )
                    })?;
                    let mut rendered = Vec::with_capacity(args.len());
                    for a in args {
                        let (ea, _) = self.emit_expr(a)?;
                        rendered.push(ea);
                    }
                    Ok((
                        format!("{}({})", mangle_fn(other), rendered.join(", ")),
                        sig.ret,
                    ))
                }
            },
            other => Err(WardError::new(
                other.span(),
                "build",
                "ward build only supports pure numeric/bool/string scripts; run with 'ward run'",
            )),
        }
    }

    fn emit_print(&mut self, args: &[Expr]) -> Result<(), WardError> {
        self.push_indent();
        if args.is_empty() {
            self.out.push_str("putchar('\\n');\n");
            return Ok(());
        }
        let mut fmt_parts = Vec::with_capacity(args.len());
        let mut val_parts = Vec::with_capacity(args.len());
        for arg in args {
            let (code, ty) = self.emit_expr(arg)?;
            match ty {
                CTy::Int => {
                    fmt_parts.push("%\" PRId64 \"");
                    val_parts.push(code);
                }
                CTy::Float => {
                    fmt_parts.push("%g");
                    val_parts.push(code);
                }
                CTy::Bool => {
                    fmt_parts.push("%s");
                    val_parts.push(format!("(({}) ? \"true\" : \"false\")", code));
                }
                CTy::Str => {
                    fmt_parts.push("%s");
                    val_parts.push(code);
                }
                CTy::Void => {
                    fmt_parts.push("null");
                }
            }
        }
        if val_parts.is_empty() {
            let _ = writeln!(self.out, "printf(\"{}\\n\");", fmt_parts.join(" "));
        } else {
            let _ = writeln!(
                self.out,
                "printf(\"{}\\n\", {});",
                fmt_parts.join(" "),
                val_parts.join(", ")
            );
        }
        Ok(())
    }

    fn emit_stmt(&mut self, stmt: &Stmt) -> Result<(), WardError> {
        match stmt {
            Stmt::Let { name, expr, .. } => {
                let (code, ty) = self.emit_expr(expr)?;
                if ty == CTy::Void {
                    return Err(WardError::runtime(
                        "build",
                        format!("cannot bind void expression to '{}'", name),
                    ));
                }
                self.define_var(name, ty);
                self.push_indent();
                let _ = writeln!(self.out, "{} {} = {};", ty.c_name(), mangle_var(name), code);
                Ok(())
            }
            Stmt::Assign { name, expr, .. } => {
                let (code, _) = self.emit_expr(expr)?;
                self.push_indent();
                let _ = writeln!(self.out, "{} = {};", mangle_var(name), code);
                Ok(())
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let (c, _) = self.emit_expr(cond)?;
                self.push_indent();
                let _ = writeln!(self.out, "if ({}) {{", c);
                self.indent += 1;
                self.scopes.push(HashMap::new());
                for s in then_body {
                    self.emit_stmt(s)?;
                }
                self.scopes.pop();
                self.indent -= 1;
                if let Some(eb) = else_body {
                    self.push_indent();
                    self.out.push_str("} else {\n");
                    self.indent += 1;
                    self.scopes.push(HashMap::new());
                    for s in eb {
                        self.emit_stmt(s)?;
                    }
                    self.scopes.pop();
                    self.indent -= 1;
                }
                self.push_indent();
                self.out.push_str("}\n");
                Ok(())
            }
            Stmt::While { cond, body } => {
                let (c, _) = self.emit_expr(cond)?;
                self.push_indent();
                let _ = writeln!(self.out, "while ({}) {{", c);
                self.indent += 1;
                self.scopes.push(HashMap::new());
                for s in body {
                    self.emit_stmt(s)?;
                }
                self.scopes.pop();
                self.indent -= 1;
                self.push_indent();
                self.out.push_str("}\n");
                Ok(())
            }
            Stmt::For { var, iter, body } => {
                if let Expr::Call { callee, args, .. } = iter {
                    if callee == "range" && (args.len() == 1 || args.len() == 2) {
                        let (start_code, end_code) = if args.len() == 1 {
                            let (e, _) = self.emit_expr(&args[0])?;
                            ("0LL".to_string(), e)
                        } else {
                            let (s, _) = self.emit_expr(&args[0])?;
                            let (e, _) = self.emit_expr(&args[1])?;
                            (s, e)
                        };
                        let v = mangle_var(var);
                        self.push_indent();
                        let _ = writeln!(
                            self.out,
                            "for (int64_t {v} = {start_code}; {v} < {end_code}; {v}++) {{"
                        );
                        self.indent += 1;
                        self.scopes.push(HashMap::new());
                        self.define_var(var, CTy::Int);
                        for s in body {
                            self.emit_stmt(s)?;
                        }
                        self.scopes.pop();
                        self.indent -= 1;
                        self.push_indent();
                        self.out.push_str("}\n");
                        return Ok(());
                    }
                }
                Err(WardError::runtime(
                    "build",
                    "ward build 'for' currently supports only range(n) or range(start, end)",
                ))
            }
            Stmt::Break(_) => {
                self.push_indent();
                self.out.push_str("break;\n");
                Ok(())
            }
            Stmt::Continue(_) => {
                self.push_indent();
                self.out.push_str("continue;\n");
                Ok(())
            }
            Stmt::Return { expr, .. } => {
                self.push_indent();
                if let Some(e) = expr {
                    let (code, _) = self.emit_expr(e)?;
                    let _ = writeln!(self.out, "return {};", code);
                } else {
                    self.out.push_str("return;\n");
                }
                Ok(())
            }
            Stmt::Expr(Expr::Call { callee, args, .. }) if callee == "print" => {
                self.emit_print(args)
            }
            Stmt::Expr(e) => {
                let (code, _) = self.emit_expr(e)?;
                self.push_indent();
                let _ = writeln!(self.out, "{};", code);
                Ok(())
            }
            Stmt::Try { .. } => Err(WardError::runtime(
                "build",
                "ward build does not support try/catch; run with 'ward run'",
            )),
            Stmt::Struct { .. } => Err(WardError::runtime(
                "build",
                "ward build does not support structs; run with 'ward run'",
            )),
            Stmt::Fn { .. } => Ok(()),
        }
    }
}

fn mangle_var(name: &str) -> String {
    format!("wv_{}", name)
}

fn mangle_fn(name: &str) -> String {
    format!("wf_{}", name)
}

fn escape_c_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for b in s.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(b as char),
            other => {
                // Octal escapes are strictly at most 3 digits in C, avoiding
                // greedy `\xNN` consumption when followed by a hex digit.
                let _ = write!(out, "\\{:03o}", other);
            }
        }
    }
    out.push('"');
    out
}

fn collect_return_types(stmts: &[Stmt], em: &Emitter, out: &mut Vec<CTy>) {
    for s in stmts {
        match s {
            Stmt::Return { expr: Some(e), .. } => {
                if let Ok(t) = em.infer_expr(e) {
                    out.push(t);
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_return_types(then_body, em, out);
                if let Some(eb) = else_body {
                    collect_return_types(eb, em, out);
                }
            }
            Stmt::While { body, .. } | Stmt::For { body, .. } => {
                collect_return_types(body, em, out);
            }
            _ => {}
        }
    }
}

const C_RUNTIME: &str = r#"
static void w_die(const char *msg, const char *arg) {
    fprintf(stderr, "runtime error: %s%s\n", msg, arg ? arg : "");
    exit(1);
}
static char *w_concat(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    char *out = (char *)malloc(la + lb + 1);
    if (!out) w_die("out of memory", NULL);
    memcpy(out, a, la);
    memcpy(out + la, b, lb + 1);
    return out;
}
#ifdef _WIN32
#include <windows.h>
#include <direct.h>
static wchar_t *w_utf8_to_wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (n <= 0) w_die("invalid UTF-8 path: ", s);
    wchar_t *out = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!out) w_die("out of memory", NULL);
    MultiByteToWideChar(CP_UTF8, 0, s, -1, out, n);
    return out;
}
static FILE *w_fopen(const char *path, const char *mode) {
    wchar_t *wp = w_utf8_to_wide(path);
    wchar_t *wm = w_utf8_to_wide(mode);
    FILE *f = _wfopen(wp, wm);
    free(wp);
    free(wm);
    return f;
}
#else
static FILE *w_fopen(const char *path, const char *mode) {
    return fopen(path, mode);
}
#endif
static char *w_fs_read(const char *path) {
    FILE *f = w_fopen(path, "rb");
    if (!f) w_die("cannot open file: ", path);
    if (fseek(f, 0, SEEK_END) != 0) w_die("cannot seek file: ", path);
    long n = ftell(f);
    if (n < 0) w_die("cannot size file: ", path);
    rewind(f);
    char *buf = (char *)malloc((size_t)n + 1);
    if (!buf) w_die("out of memory", NULL);
    if (n > 0 && fread(buf, 1, (size_t)n, f) != (size_t)n) w_die("read failed: ", path);
    buf[n] = 0;
    fclose(f);
    return buf;
}
static void w_fs_write(const char *path, const char *content) {
    FILE *f = w_fopen(path, "wb");
    if (!f) w_die("cannot open file for writing: ", path);
    size_t n = strlen(content);
    if (n > 0 && fwrite(content, 1, n, f) != n) w_die("write failed: ", path);
    fclose(f);
}
static void w_fs_append(const char *path, const char *content) {
    FILE *f = w_fopen(path, "ab");
    if (!f) w_die("cannot open file for appending: ", path);
    size_t n = strlen(content);
    if (n > 0 && fwrite(content, 1, n, f) != n) w_die("append failed: ", path);
    fclose(f);
}
static bool w_fs_exists(const char *path) {
    FILE *f = w_fopen(path, "rb");
    if (f) { fclose(f); return true; }
    return false;
}
#ifdef _WIN32
static void w_fs_delete(const char *path) {
    wchar_t *wp = w_utf8_to_wide(path);
    int rc = _wremove(wp);
    free(wp);
    if (rc != 0) w_die("cannot delete file: ", path);
}
static void w_fs_mkdir(const char *path) {
    wchar_t *wp = w_utf8_to_wide(path);
    int rc = _wmkdir(wp);
    free(wp);
    if (rc != 0) {
        FILE *f = w_fopen(path, "rb");
        if (f) { fclose(f); return; }
        /* Ignore already-existing directory error (EEXIST) */
    }
}
#else
static void w_fs_delete(const char *path) {
    if (remove(path) != 0) w_die("cannot delete file: ", path);
}
#include <errno.h>
#include <sys/stat.h>
static void w_fs_mkdir(const char *path) {
    if (mkdir(path, 0755) != 0 && errno != EEXIST) w_die("cannot mkdir: ", path);
}
#endif
static char *w_str_upper(const char *s) {
    size_t n = strlen(s);
    char *out = (char *)malloc(n + 1);
    if (!out) w_die("out of memory", NULL);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : (char)c;
    }
    out[n] = 0;
    return out;
}
static char *w_str_lower(const char *s) {
    size_t n = strlen(s);
    char *out = (char *)malloc(n + 1);
    if (!out) w_die("out of memory", NULL);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
    }
    out[n] = 0;
    return out;
}
static char *w_str_trim(const char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) n--;
    char *out = (char *)malloc(n + 1);
    if (!out) w_die("out of memory", NULL);
    memcpy(out, s, n);
    out[n] = 0;
    return out;
}
static uint32_t w_rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
static const uint32_t W_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static void w_sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) | ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = w_rotr(w[i-15], 7) ^ w_rotr(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = w_rotr(w[i-2], 17) ^ w_rotr(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = w_rotr(e, 6) ^ w_rotr(e, 11) ^ w_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + W_K[i] + w[i];
        uint32_t S0 = w_rotr(a, 2) ^ w_rotr(a, 13) ^ w_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}
static char *w_sha256(const char *data) {
    uint32_t h[8] = {0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    size_t len = strlen(data);
    size_t padded = ((len + 9 + 63) / 64) * 64;
    uint8_t *buf = (uint8_t *)calloc(padded, 1);
    if (!buf) w_die("out of memory", NULL);
    memcpy(buf, data, len);
    buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) buf[padded - 1 - i] = (uint8_t)(bits >> (8 * i));
    for (size_t off = 0; off < padded; off += 64) w_sha256_block(h, buf + off);
    free(buf);
    char *hex = (char *)malloc(65);
    if (!hex) w_die("out of memory", NULL);
    for (int i = 0; i < 8; i++) sprintf(hex + i * 8, "%08x", h[i]);
    hex[64] = 0;
    return hex;
}
"#;

/// Generates clean C99 source code from a pure Ward `Program`.
pub fn emit_c(program: &Program) -> Result<String, WardError> {
    let mut fs_read_caps = Vec::new();
    let mut fs_write_caps = Vec::new();
    for decl in &program.caps {
        match &decl.cap {
            Cap::FsRead(p) => {
                fs_read_caps.push(crate::effects::normalize_for_policy(Path::new(p))?);
            }
            Cap::FsWrite(p) => {
                fs_write_caps.push(crate::effects::normalize_for_policy(Path::new(p))?);
            }
            other => {
                return Err(WardError::runtime(
                    "build",
                    format!(
                        "ward build does not yet support capability '{}'; only fs.read/fs.write are supported",
                        other
                    ),
                ));
            }
        }
    }

    let mut fn_sigs: HashMap<String, FnSig> = HashMap::new();
    let mut fn_defs: Vec<(&str, &[String], &[Stmt])> = Vec::new();
    for stmt in &program.stmts {
        if let Stmt::Fn {
            name,
            params,
            body,
            effects,
            ..
        } = stmt
        {
            if effects.as_ref().is_some_and(|e| !e.is_empty()) {
                return Err(WardError::runtime(
                    "build",
                    format!("ward build does not support effectful function '{}'", name),
                ));
            }
            fn_sigs.insert(
                name.clone(),
                FnSig {
                    params: vec![CTy::Int; params.len()],
                    ret: CTy::Int,
                },
            );
            fn_defs.push((name.as_str(), params.as_slice(), body.as_slice()));
        }
    }

    // Refine return types based on body return expressions (fixed-point so
    // functions returning calls to other functions resolve accurately).
    for _ in 0..=fn_defs.len() {
        let mut changed = false;
        for (name, params, body) in &fn_defs {
            let mut probe = Emitter {
                out: String::new(),
                indent: 0,
                fn_sigs: fn_sigs
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            FnSig {
                                params: v.params.clone(),
                                ret: v.ret,
                            },
                        )
                    })
                    .collect(),
                scopes: vec![params
                    .iter()
                    .map(|p| (p.clone(), CTy::Int))
                    .collect::<HashMap<_, _>>()],
                fs_read_caps: fs_read_caps.clone(),
                fs_write_caps: fs_write_caps.clone(),
            };
            for s in *body {
                if let Stmt::Let { name: vn, expr, .. } = s {
                    if let Ok(ty) = probe.infer_expr(expr) {
                        probe.define_var(vn, ty);
                    }
                }
            }
            let mut rets = Vec::new();
            collect_return_types(body, &probe, &mut rets);
            let ret_ty = if rets.is_empty() {
                CTy::Void
            } else if rets.contains(&CTy::Float) {
                CTy::Float
            } else if rets.iter().all(|t| *t == CTy::Bool) {
                CTy::Bool
            } else if rets.iter().all(|t| *t == CTy::Str) {
                CTy::Str
            } else {
                CTy::Int
            };
            if let Some(sig) = fn_sigs.get_mut(*name) {
                if sig.ret != ret_ty {
                    sig.ret = ret_ty;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut em = Emitter {
        out: String::with_capacity(1024),
        indent: 0,
        fn_sigs,
        scopes: Vec::new(),
        fs_read_caps,
        fs_write_caps,
    };

    em.out.push_str(
        "/* Generated by ward build */\n\
         #include <inttypes.h>\n\
         #include <stdbool.h>\n\
         #include <stdint.h>\n\
         #include <stdio.h>\n\
         #include <stdlib.h>\n\
         #include <string.h>\n",
    );
    em.out.push_str(C_RUNTIME);
    em.out.push('\n');

    // Forward declarations so mutually recursive or out-of-order functions work.
    for (name, params, _) in &fn_defs {
        let sig = &em.fn_sigs[*name];
        let p_list: Vec<String> = params
            .iter()
            .zip(&sig.params)
            .map(|(p, ty)| format!("{} {}", ty.c_name(), mangle_var(p)))
            .collect();
        let _ = writeln!(
            em.out,
            "static {} {}({});",
            sig.ret.c_name(),
            mangle_fn(name),
            p_list.join(", ")
        );
    }
    if !fn_defs.is_empty() {
        em.out.push('\n');
    }

    // Function definitions.
    for (name, params, body) in &fn_defs {
        let sig = &em.fn_sigs[*name];
        let p_list: Vec<String> = params
            .iter()
            .zip(&sig.params)
            .map(|(p, ty)| format!("{} {}", ty.c_name(), mangle_var(p)))
            .collect();
        let _ = writeln!(
            em.out,
            "static {} {}({}) {{",
            sig.ret.c_name(),
            mangle_fn(name),
            p_list.join(", ")
        );
        em.indent = 1;
        let mut scope = HashMap::new();
        for (p, ty) in params.iter().zip(&sig.params) {
            scope.insert(p.clone(), *ty);
        }
        em.scopes.push(scope);
        for s in *body {
            em.emit_stmt(s)?;
        }
        em.scopes.pop();
        em.indent = 0;
        em.out.push_str("}\n\n");
    }

    em.out.push_str("int main(void) {\n");
    em.indent = 1;
    em.scopes.push(HashMap::new());
    for s in &program.stmts {
        if matches!(s, Stmt::Fn { .. }) {
            continue;
        }
        em.emit_stmt(s)?;
    }
    em.scopes.pop();
    em.out.push_str("    return 0;\n}\n");

    Ok(em.out)
}

fn find_c_compiler() -> Option<String> {
    if let Ok(cc) = env::var("CC") {
        let t = cc.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    for cand in ["cc", "clang", "gcc", "cl"] {
        if Command::new(cand)
            .arg(if cand == "cl" { "/?" } else { "--version" })
            .output()
            .is_ok()
        {
            return Some(cand.to_string());
        }
    }
    None
}

/// Compiles generated C source to a native executable at `output_path`.
pub fn compile_c_to_binary(c_source: &str, output_path: &Path) -> Result<PathBuf, String> {
    let cc = find_c_compiler()
        .ok_or_else(|| "no C compiler found (tried $CC, cc, clang, gcc, cl)".to_string())?;
    let tmp_dir = env::temp_dir().join(format!("ward_build_{}", std::process::id()));
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("failed to create temp build dir: {}", e))?;
    let c_path = tmp_dir.join("ward_out.c");
    fs::write(&c_path, c_source).map_err(|e| format!("failed to write temp C file: {}", e))?;

    let is_msvc = Path::new(&cc)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("cl"));

    let status = if is_msvc {
        Command::new(&cc)
            .arg("/nologo")
            .arg("/O2")
            .arg(format!("/Fe:{}", output_path.display()))
            .arg(&c_path)
            .status()
    } else {
        Command::new(&cc)
            .arg("-O3")
            .arg("-o")
            .arg(output_path)
            .arg(&c_path)
            .status()
    };

    let _ = fs::remove_dir_all(&tmp_dir);

    match status {
        Ok(s) if s.success() => Ok(output_path.to_path_buf()),
        Ok(s) => Err(format!("C compiler '{}' exited with status {}", cc, s)),
        Err(e) => Err(format!("failed to invoke C compiler '{}': {}", cc, e)),
    }
}
