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

use crate::ast::{BinOp, Expr, Program, Stmt, UnOp, WardError};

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
}

impl Emitter {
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
                        Err(WardError::runtime(
                            "build",
                            "ward build does not yet support runtime string concatenation",
                        ))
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
                    return Err(WardError::runtime(
                        "build",
                        "ward build does not yet support runtime string concatenation",
                    ));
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
                let _ = write!(out, "\\x{:02x}", other);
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

/// Generates clean C99 source code from a pure Ward `Program`.
pub fn emit_c(program: &Program) -> Result<String, WardError> {
    if !program.caps.is_empty() {
        return Err(WardError::runtime(
            "build",
            "ward build does not yet support scripts with capability declarations ('allow ...'); run with 'ward run'",
        ));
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
    };

    em.out.push_str(
        "/* Generated by ward build */\n\
         #include <inttypes.h>\n\
         #include <stdbool.h>\n\
         #include <stdint.h>\n\
         #include <stdio.h>\n\
         #include <stdlib.h>\n\
         #include <string.h>\n\n",
    );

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
