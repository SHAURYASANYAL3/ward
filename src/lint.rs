use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::ast::{Cap, Expr, Program, Span, Stmt};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Severity {
    Warn,
    Info,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Warn => write!(f, "warn"),
            Severity::Info => write!(f, "info"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    pub span: Option<Span>,
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.span {
            Some(s) => write!(
                f,
                "{}[{}] {}: {}",
                self.severity, self.code, s, self.message
            ),
            None => write!(f, "{}[{}]: {}", self.severity, self.code, self.message),
        }
    }
}

/// Runs static lint checks over a parsed Ward program.
pub fn lint_program(program: &Program) -> Vec<Finding> {
    let mut findings = Vec::new();

    // W001: duplicate allow declarations; W002: broad proc.* grants.
    let mut seen_caps = HashSet::new();
    for decl in &program.caps {
        if !seen_caps.insert(&decl.cap) {
            findings.push(Finding {
                code: "W001",
                severity: Severity::Warn,
                span: None,
                message: format!("duplicate capability declaration: {}", decl.cap),
            });
        }
        match decl.cap {
            Cap::ProcRead | Cap::ProcKill => {
                findings.push(Finding {
                    code: "W002",
                    severity: Severity::Info,
                    span: None,
                    message: format!("broad process capability granted: {}", decl.cap),
                });
            }
            _ => {}
        }
    }

    let mut assigned: HashSet<String> = HashSet::new();
    let mut called_fns: HashSet<String> = HashSet::new();
    let mut mut_bindings: Vec<(String, Span)> = Vec::new();
    let mut top_fns: HashMap<String, Span> = HashMap::new();

    for stmt in &program.stmts {
        if let Stmt::Fn { name, span, .. } = stmt {
            top_fns.insert(name.clone(), *span);
        }
        lint_stmt(
            stmt,
            &mut findings,
            &mut assigned,
            &mut called_fns,
            &mut mut_bindings,
        );
    }

    check_block_unreachable(&program.stmts, &mut findings);

    // W003: mutable binding never reassigned.
    for (name, span) in mut_bindings {
        if !assigned.contains(&name) {
            findings.push(Finding {
                code: "W003",
                severity: Severity::Warn,
                span: Some(span),
                message: format!("mutable variable '{}' is never reassigned", name),
            });
        }
    }

    // W006: unused top-level function.
    for (name, span) in top_fns {
        if !name.starts_with('_') && !called_fns.contains(&name) {
            findings.push(Finding {
                code: "W006",
                severity: Severity::Info,
                span: Some(span),
                message: format!("function '{}' is defined but never called", name),
            });
        }
    }

    findings
}

fn check_block_unreachable(stmts: &[Stmt], findings: &mut Vec<Finding>) {
    let mut terminated = false;
    for stmt in stmts {
        if terminated {
            findings.push(Finding {
                code: "W005",
                severity: Severity::Warn,
                span: stmt_span(stmt),
                message: "unreachable statement after control-flow transfer".into(),
            });
            break;
        }
        if matches!(
            stmt,
            Stmt::Return { .. } | Stmt::Break(_) | Stmt::Continue(_)
        ) {
            terminated = true;
        }
    }
}

fn stmt_span(stmt: &Stmt) -> Option<Span> {
    match stmt {
        Stmt::Let { expr, .. } | Stmt::Expr(expr) => Some(expr.span()),
        Stmt::Assign { span, .. }
        | Stmt::Break(span)
        | Stmt::Continue(span)
        | Stmt::Fn { span, .. }
        | Stmt::Struct { span, .. }
        | Stmt::Return { span, .. } => Some(*span),
        Stmt::If { cond, .. } | Stmt::While { cond, .. } => Some(cond.span()),
        Stmt::For { iter, .. } => Some(iter.span()),
        Stmt::Try { .. } => None,
    }
}

fn lint_stmt(
    stmt: &Stmt,
    findings: &mut Vec<Finding>,
    assigned: &mut HashSet<String>,
    called_fns: &mut HashSet<String>,
    mut_bindings: &mut Vec<(String, Span)>,
) {
    match stmt {
        Stmt::Let {
            name,
            mutable,
            expr,
        } => {
            if *mutable && !name.starts_with('_') {
                mut_bindings.push((name.clone(), expr.span()));
            }
            lint_expr(expr, called_fns);
        }
        Stmt::Assign { name, expr, .. } => {
            assigned.insert(name.clone());
            lint_expr(expr, called_fns);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
        } => {
            lint_expr(cond, called_fns);
            check_block_unreachable(then_body, findings);
            for s in then_body {
                lint_stmt(s, findings, assigned, called_fns, mut_bindings);
            }
            if let Some(eb) = else_body {
                check_block_unreachable(eb, findings);
                for s in eb {
                    lint_stmt(s, findings, assigned, called_fns, mut_bindings);
                }
            }
        }
        Stmt::For { iter, body, .. } => {
            lint_expr(iter, called_fns);
            check_block_unreachable(body, findings);
            for s in body {
                lint_stmt(s, findings, assigned, called_fns, mut_bindings);
            }
        }
        Stmt::While { cond, body } => {
            lint_expr(cond, called_fns);
            check_block_unreachable(body, findings);
            for s in body {
                lint_stmt(s, findings, assigned, called_fns, mut_bindings);
            }
        }
        Stmt::Try {
            try_body,
            catch_body,
            ..
        } => {
            if catch_body.is_empty() {
                findings.push(Finding {
                    code: "W004",
                    severity: Severity::Warn,
                    span: None,
                    message: "empty catch block silently ignores errors".into(),
                });
            }
            check_block_unreachable(try_body, findings);
            for s in try_body {
                lint_stmt(s, findings, assigned, called_fns, mut_bindings);
            }
            check_block_unreachable(catch_body, findings);
            for s in catch_body {
                lint_stmt(s, findings, assigned, called_fns, mut_bindings);
            }
        }
        Stmt::Fn { body, .. } => {
            check_block_unreachable(body, findings);
            for s in body {
                lint_stmt(s, findings, assigned, called_fns, mut_bindings);
            }
        }
        Stmt::Struct { .. } => {}
        Stmt::Return { expr: Some(e), .. } | Stmt::Expr(e) => lint_expr(e, called_fns),
        Stmt::Return { expr: None, .. } | Stmt::Break(_) | Stmt::Continue(_) => {}
    }
}

fn lint_expr(expr: &Expr, called_fns: &mut HashSet<String>) {
    match expr {
        Expr::Call { callee, args, .. } => {
            called_fns.insert(callee.clone());
            // Capture function names passed to par.map / par.map_timeout.
            if (callee == "par.map" || callee == "par.map_timeout") && args.len() >= 2 {
                if let Expr::Var(fn_name, _) = &args[1] {
                    called_fns.insert(fn_name.clone());
                }
            }
            for a in args {
                lint_expr(a, called_fns);
            }
        }
        Expr::MethodCall { target, args, .. } => {
            lint_expr(target, called_fns);
            for a in args {
                lint_expr(a, called_fns);
            }
        }
        Expr::List(items, _) => {
            for item in items {
                lint_expr(item, called_fns);
            }
        }
        Expr::StructInit { fields, .. } => {
            for (_, v) in fields {
                lint_expr(v, called_fns);
            }
        }
        Expr::Lambda { body, .. } => {
            for s in body {
                if let Stmt::Return { expr: Some(e), .. } | Stmt::Expr(e) = s {
                    lint_expr(e, called_fns);
                }
            }
        }
        Expr::Field { target, .. } | Expr::Unary { expr: target, .. } => {
            lint_expr(target, called_fns);
        }
        Expr::Index { target, index, .. } => {
            lint_expr(target, called_fns);
            lint_expr(index, called_fns);
        }
        Expr::Binary { left, right, .. } => {
            lint_expr(left, called_fns);
            lint_expr(right, called_fns);
        }
        Expr::Int(_, _)
        | Expr::Float(_, _)
        | Expr::Bool(_, _)
        | Expr::Str(_, _)
        | Expr::Null(_)
        | Expr::Var(_, _) => {}
    }
}
