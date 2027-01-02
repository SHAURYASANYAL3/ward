use std::collections::HashMap;

use crate::ast::{Cap, Expr, Program, Span, Stmt, WardError};

pub fn check(program: &Program) -> Result<(), WardError> {
    check_with_mode(program, false)
}

/// Checks a program. When `test_mode` is true, capabilities and `uses [...]`
/// effect lists are not enforced so `ward test` can mock all effects automatically.
pub fn check_with_mode(program: &Program, test_mode: bool) -> Result<(), WardError> {
    let mut has_fs_read = false;
    let mut has_fs_write = false;
    let mut has_env_read = false;
    let mut has_net_get = false;
    let mut has_net_serve = false;
    let mut has_proc_read = false;
    let mut has_proc_kill = false;
    let mut allowed_exec: Vec<&str> = Vec::new();
    let mut allowed_ps_cmdlets: Vec<&str> = Vec::new();

    if test_mode {
        has_fs_read = true;
        has_fs_write = true;
        has_env_read = true;
        has_net_get = true;
        has_net_serve = true;
        has_proc_read = true;
        has_proc_kill = true;
        allowed_exec.push("*");
        allowed_ps_cmdlets.push("*");
    }

    for decl in &program.caps {
        match &decl.cap {
            Cap::FsRead(_) => has_fs_read = true,
            Cap::FsWrite(_) => has_fs_write = true,
            Cap::EnvRead(_) => has_env_read = true,
            Cap::EnvPass(_) => {}
            Cap::NetGet(_) => has_net_get = true,
            Cap::NetServe(_) => has_net_serve = true,
            Cap::ProcRead => has_proc_read = true,
            Cap::ProcKill => has_proc_kill = true,
            Cap::Exec(bin) => allowed_exec.push(bin.as_str()),
            Cap::PsCmdlet(cmdlet) => allowed_ps_cmdlets.push(cmdlet.as_str()),
            Cap::PsModule(_) => {}
        }
    }

    let mut user_fns: HashMap<&str, usize> = HashMap::new();
    let mut fn_effects: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut closure_vars: HashMap<String, Option<usize>> = HashMap::new();
    for stmt in &program.stmts {
        collect_callable_bindings(stmt, &mut closure_vars);
        if let Stmt::Fn {
            name,
            params,
            effects,
            span,
            ..
        } = stmt
        {
            if user_fns.insert(name.as_str(), params.len()).is_some() {
                return Err(WardError::new(
                    *span,
                    "check",
                    format!("duplicate function definition '{}'", name),
                ));
            }
            if let Some(effs) = effects {
                fn_effects.insert(name.as_str(), effs.iter().map(|s| s.as_str()).collect());
            }
        }
    }

    let ctx = CheckCtx {
        has_fs_read,
        has_fs_write,
        has_env_read,
        has_net_get,
        has_net_serve,
        has_proc_read,
        has_proc_kill,
        allowed_exec,
        allowed_ps_cmdlets,
        user_fns,
        fn_effects,
        closure_vars,
        active_effects: None,
        mock_effects: test_mode,
        in_fn: false,
        in_loop: false,
    };

    for stmt in &program.stmts {
        ctx.check_stmt(stmt)?;
    }
    Ok(())
}

fn collect_callable_bindings(stmt: &Stmt, out: &mut HashMap<String, Option<usize>>) {
    match stmt {
        Stmt::Let { name, expr, .. } => {
            let arity = match expr {
                Expr::Lambda { params, .. } => Some(params.len()),
                _ => None,
            };
            out.insert(name.clone(), arity);
            collect_callable_bindings_expr(expr, out);
        }
        Stmt::Assign { expr, .. }
        | Stmt::Expr(expr)
        | Stmt::Return {
            expr: Some(expr), ..
        } => {
            collect_callable_bindings_expr(expr, out);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
        } => {
            collect_callable_bindings_expr(cond, out);
            for s in then_body {
                collect_callable_bindings(s, out);
            }
            if let Some(eb) = else_body {
                for s in eb {
                    collect_callable_bindings(s, out);
                }
            }
        }
        Stmt::For { iter, body, .. } => {
            collect_callable_bindings_expr(iter, out);
            for s in body {
                collect_callable_bindings(s, out);
            }
        }
        Stmt::While { cond, body } => {
            collect_callable_bindings_expr(cond, out);
            for s in body {
                collect_callable_bindings(s, out);
            }
        }
        Stmt::Try {
            try_body,
            catch_body,
            ..
        } => {
            for s in try_body {
                collect_callable_bindings(s, out);
            }
            for s in catch_body {
                collect_callable_bindings(s, out);
            }
        }
        Stmt::Fn { body, .. } => {
            for s in body {
                collect_callable_bindings(s, out);
            }
        }
        Stmt::Return { expr: None, .. }
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::Struct { .. } => {}
    }
}

fn collect_callable_bindings_expr(expr: &Expr, out: &mut HashMap<String, Option<usize>>) {
    match expr {
        Expr::Lambda { body, .. } => {
            for s in body {
                collect_callable_bindings(s, out);
            }
        }
        Expr::List(items, _) => {
            for e in items {
                collect_callable_bindings_expr(e, out);
            }
        }
        Expr::StructInit { fields, .. } => {
            for (_, e) in fields {
                collect_callable_bindings_expr(e, out);
            }
        }
        Expr::Call { args, .. } => {
            for e in args {
                collect_callable_bindings_expr(e, out);
            }
        }
        Expr::MethodCall { target, args, .. } => {
            collect_callable_bindings_expr(target, out);
            for e in args {
                collect_callable_bindings_expr(e, out);
            }
        }
        Expr::Field { target, .. } | Expr::Unary { expr: target, .. } => {
            collect_callable_bindings_expr(target, out);
        }
        Expr::Index { target, index, .. } => {
            collect_callable_bindings_expr(target, out);
            collect_callable_bindings_expr(index, out);
        }
        Expr::Binary { left, right, .. } => {
            collect_callable_bindings_expr(left, out);
            collect_callable_bindings_expr(right, out);
        }
        Expr::Int(_, _)
        | Expr::Float(_, _)
        | Expr::Bool(_, _)
        | Expr::Str(_, _)
        | Expr::Null(_)
        | Expr::Var(_, _) => {}
    }
}

struct CheckCtx<'a> {
    has_fs_read: bool,
    has_fs_write: bool,
    has_env_read: bool,
    has_net_get: bool,
    has_net_serve: bool,
    has_proc_read: bool,
    has_proc_kill: bool,
    allowed_exec: Vec<&'a str>,
    allowed_ps_cmdlets: Vec<&'a str>,
    user_fns: HashMap<&'a str, usize>,
    fn_effects: HashMap<&'a str, Vec<&'a str>>,
    closure_vars: HashMap<String, Option<usize>>,
    active_effects: Option<Vec<&'a str>>,
    mock_effects: bool,
    in_fn: bool,
    in_loop: bool,
}

impl<'a> CheckCtx<'a> {
    fn child(&self, in_fn: bool, in_loop: bool) -> CheckCtx<'a> {
        self.child_with_effects(in_fn, in_loop, self.active_effects.clone())
    }

    fn child_with_effects(
        &self,
        in_fn: bool,
        in_loop: bool,
        active_effects: Option<Vec<&'a str>>,
    ) -> CheckCtx<'a> {
        CheckCtx {
            has_fs_read: self.has_fs_read,
            has_fs_write: self.has_fs_write,
            has_env_read: self.has_env_read,
            has_net_get: self.has_net_get,
            has_net_serve: self.has_net_serve,
            has_proc_read: self.has_proc_read,
            has_proc_kill: self.has_proc_kill,
            allowed_exec: self.allowed_exec.clone(),
            allowed_ps_cmdlets: self.allowed_ps_cmdlets.clone(),
            user_fns: self.user_fns.clone(),
            fn_effects: self.fn_effects.clone(),
            closure_vars: self.closure_vars.clone(),
            active_effects,
            mock_effects: self.mock_effects,
            in_fn,
            in_loop,
        }
    }

    fn require_effect(&self, effect: &str, callee: &str, span: Span) -> Result<(), WardError> {
        if self.mock_effects {
            return Ok(());
        }
        if let Some(ref allowed) = self.active_effects {
            if !allowed.contains(&effect) {
                return Err(WardError::new(
                    span,
                    "effect",
                    format!(
                        "'{}' requires effect '{}' not listed in function's uses [...] clause",
                        callee, effect
                    ),
                ));
            }
        }
        Ok(())
    }

    fn check_stmt(&self, stmt: &Stmt) -> Result<(), WardError> {
        match stmt {
            Stmt::Let { expr, .. } | Stmt::Assign { expr, .. } => self.check_expr(expr),
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.check_expr(cond)?;
                for s in then_body {
                    self.check_stmt(s)?;
                }
                if let Some(eb) = else_body {
                    for s in eb {
                        self.check_stmt(s)?;
                    }
                }
                Ok(())
            }
            Stmt::For { iter, body, .. } => {
                self.check_expr(iter)?;
                let inner = self.child(self.in_fn, true);
                for s in body {
                    inner.check_stmt(s)?;
                }
                Ok(())
            }
            Stmt::While { cond, body } => {
                self.check_expr(cond)?;
                let inner = self.child(self.in_fn, true);
                for s in body {
                    inner.check_stmt(s)?;
                }
                Ok(())
            }
            Stmt::Break(span) => {
                if !self.in_loop {
                    return Err(WardError::new(
                        *span,
                        "check",
                        "'break' can only be used inside a loop",
                    ));
                }
                Ok(())
            }
            Stmt::Continue(span) => {
                if !self.in_loop {
                    return Err(WardError::new(
                        *span,
                        "check",
                        "'continue' can only be used inside a loop",
                    ));
                }
                Ok(())
            }
            Stmt::Try {
                try_body,
                catch_body,
                ..
            } => {
                for s in try_body {
                    self.check_stmt(s)?;
                }
                for s in catch_body {
                    self.check_stmt(s)?;
                }
                Ok(())
            }
            Stmt::Fn {
                effects,
                params,
                body,
                ..
            } => {
                let eff_override = effects
                    .as_ref()
                    .map(|v| v.iter().map(|s| s.as_str()).collect::<Vec<_>>());
                let mut inner = self.child_with_effects(true, false, eff_override);
                for p in params {
                    inner.closure_vars.insert(p.clone(), None);
                }
                for s in body {
                    inner.check_stmt(s)?;
                }
                Ok(())
            }
            Stmt::Struct { .. } => Ok(()),
            Stmt::Return { expr, span } => {
                if !self.in_fn {
                    return Err(WardError::new(
                        *span,
                        "check",
                        "'return' can only be used inside a function",
                    ));
                }
                if let Some(e) = expr {
                    self.check_expr(e)?;
                }
                Ok(())
            }
            Stmt::Expr(e) => self.check_expr(e),
        }
    }

    fn require_arity(
        &self,
        name: &str,
        got: usize,
        want: usize,
        span: Span,
    ) -> Result<(), WardError> {
        if got != want {
            return Err(WardError::new(
                span,
                "check",
                format!("'{}' expects {} argument(s), got {}", name, want, got),
            ));
        }
        Ok(())
    }

    fn check_expr(&self, expr: &Expr) -> Result<(), WardError> {
        match expr {
            Expr::List(items, _) => {
                for item in items {
                    self.check_expr(item)?;
                }
                Ok(())
            }
            Expr::StructInit { fields, .. } => {
                for (_, val) in fields {
                    self.check_expr(val)?;
                }
                Ok(())
            }
            Expr::Lambda { params, body, .. } => {
                let mut inner = self.child(true, false);
                for p in params {
                    inner.closure_vars.insert(p.clone(), None);
                }
                for s in body {
                    inner.check_stmt(s)?;
                }
                Ok(())
            }
            Expr::Unary { expr, .. } => self.check_expr(expr),
            Expr::Binary { left, right, .. } => {
                self.check_expr(left)?;
                self.check_expr(right)
            }
            Expr::Field { target, .. } => self.check_expr(target),
            Expr::Index { target, index, .. } => {
                self.check_expr(target)?;
                self.check_expr(index)
            }
            Expr::MethodCall {
                target,
                name,
                args,
                span,
            } => {
                self.check_expr(target)?;
                for a in args {
                    self.check_expr(a)?;
                }
                match name.as_str() {
                    "ends_with" | "starts_with" | "contains" | "split" | "join" | "push"
                    | "has" | "filter" | "map" => {
                        self.require_arity(name, args.len(), 1, *span)?;
                    }
                    "replace" | "slice" => {
                        self.require_arity(name, args.len(), 2, *span)?;
                    }
                    "len" | "trim" | "lower" | "upper" | "lines" | "sort" | "reverse"
                    | "unique" | "keys" | "values" => {
                        self.require_arity(name, args.len(), 0, *span)?;
                    }
                    _ => {
                        return Err(WardError::new(
                            *span,
                            "check",
                            format!("unknown method '{}'", name),
                        ));
                    }
                }
                Ok(())
            }
            Expr::Call { callee, args, span } => {
                for a in args {
                    self.check_expr(a)?;
                }
                match callee.as_str() {
                    "print" => Ok(()),
                    "range" => {
                        if args.len() != 1 && args.len() != 2 {
                            return Err(WardError::new(
                                *span,
                                "check",
                                format!("'range' expects 1 or 2 argument(s), got {}", args.len()),
                            ));
                        }
                        Ok(())
                    }
                    "cwd" | "time.now" => self.require_arity(callee, args.len(), 0, *span),
                    "len" | "exit" | "json.parse" | "json.stringify" | "which" | "path.dirname"
                    | "path.basename" | "path.ext" | "path.abs" | "time.sleep"
                    | "crypto.sha256" => self.require_arity(callee, args.len(), 1, *span),
                    "path.join" | "regex.match" | "regex.find" | "regex.find_all" => {
                        self.require_arity(callee, args.len(), 2, *span)
                    }
                    "regex.replace" => self.require_arity(callee, args.len(), 3, *span),
                    "fs.read" | "fs.list" | "fs.exists" | "fs.stat" => {
                        self.require_arity(callee, args.len(), 1, *span)?;
                        self.require_effect("fs.read", callee, *span)?;
                        if !self.has_fs_read {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                format!("'{}' requires an allow fs.read(...) declaration", callee),
                            ));
                        }
                        Ok(())
                    }
                    "fs.glob" => {
                        self.require_arity(callee, args.len(), 2, *span)?;
                        self.require_effect("fs.read", callee, *span)?;
                        if !self.has_fs_read {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'fs.glob' requires an allow fs.read(...) declaration",
                            ));
                        }
                        Ok(())
                    }
                    "fs.read_chunk" => {
                        self.require_arity(callee, args.len(), 3, *span)?;
                        self.require_effect("fs.read", callee, *span)?;
                        if !self.has_fs_read {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'fs.read_chunk' requires an allow fs.read(...) declaration",
                            ));
                        }
                        Ok(())
                    }
                    "fs.write" | "fs.append" | "fs.write_bytes" => {
                        self.require_arity(callee, args.len(), 2, *span)?;
                        self.require_effect("fs.write", callee, *span)?;
                        if !self.has_fs_write {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                format!("'{}' requires an allow fs.write(...) declaration", callee),
                            ));
                        }
                        Ok(())
                    }
                    "fs.mkdir" | "fs.delete" => {
                        self.require_arity(callee, args.len(), 1, *span)?;
                        self.require_effect("fs.write", callee, *span)?;
                        if !self.has_fs_write {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                format!("'{}' requires an allow fs.write(...) declaration", callee),
                            ));
                        }
                        Ok(())
                    }
                    "fs.copy" => {
                        self.require_arity(callee, args.len(), 2, *span)?;
                        self.require_effect("fs.read", callee, *span)?;
                        self.require_effect("fs.write", callee, *span)?;
                        if !self.has_fs_read || !self.has_fs_write {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'fs.copy' requires allow fs.read(...) and allow fs.write(...)",
                            ));
                        }
                        Ok(())
                    }
                    "fs.move" => {
                        self.require_arity(callee, args.len(), 2, *span)?;
                        self.require_effect("fs.write", callee, *span)?;
                        if !self.has_fs_write {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'fs.move' requires an allow fs.write(...) declaration",
                            ));
                        }
                        Ok(())
                    }
                    "env.get" => {
                        self.require_arity(callee, args.len(), 1, *span)?;
                        self.require_effect("env.read", callee, *span)?;
                        if !self.has_env_read {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'env.get' requires an allow env.read(...) declaration",
                            ));
                        }
                        Ok(())
                    }
                    "http.get" => {
                        self.require_arity(callee, args.len(), 1, *span)?;
                        self.require_effect("net.get", callee, *span)?;
                        if !self.has_net_get {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'http.get' requires an allow net.get(...) declaration",
                            ));
                        }
                        Ok(())
                    }
                    "http.post" | "http.put" => {
                        self.require_arity(callee, args.len(), 2, *span)?;
                        self.require_effect("net.get", callee, *span)?;
                        if !self.has_net_get {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                format!("'{}' requires an allow net.get(...) declaration", callee),
                            ));
                        }
                        Ok(())
                    }
                    "http.delete" => {
                        self.require_arity(callee, args.len(), 1, *span)?;
                        self.require_effect("net.get", callee, *span)?;
                        if !self.has_net_get {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'http.delete' requires an allow net.get(...) declaration",
                            ));
                        }
                        Ok(())
                    }
                    "http.request" => {
                        if args.len() != 4 && args.len() != 5 {
                            return Err(WardError::new(
                                *span,
                                "type",
                                format!(
                                    "'{}' expects 4 or 5 argument(s), got {}",
                                    callee,
                                    args.len()
                                ),
                            ));
                        }
                        self.require_effect("net.get", callee, *span)?;
                        if !self.has_net_get {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'http.request' requires an allow net.get(...) declaration",
                            ));
                        }
                        Ok(())
                    }
                    "http.serve" => {
                        self.require_arity(callee, args.len(), 2, *span)?;
                        self.require_effect("net.serve", callee, *span)?;
                        self.require_effect("fs.read", callee, *span)?;
                        if !self.has_net_serve || !self.has_fs_read {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'http.serve' requires allow net.serve(\"<port>\") and allow fs.read(\"<dir>\")",
                            ));
                        }
                        Ok(())
                    }
                    "proc.list" => {
                        self.require_arity(callee, args.len(), 0, *span)?;
                        self.require_effect("proc.read", callee, *span)?;
                        if !self.has_proc_read {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'proc.list' requires allow proc.read(\"*\")",
                            ));
                        }
                        Ok(())
                    }
                    "proc.kill" => {
                        self.require_arity(callee, args.len(), 1, *span)?;
                        self.require_effect("proc.kill", callee, *span)?;
                        if !self.has_proc_kill {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'proc.kill' requires allow proc.kill(\"*\")",
                            ));
                        }
                        Ok(())
                    }
                    "assert" => {
                        if args.is_empty() || args.len() > 2 {
                            return Err(WardError::new(
                                *span,
                                "check",
                                format!("'assert' expects 1 or 2 argument(s), got {}", args.len()),
                            ));
                        }
                        Ok(())
                    }
                    "assert_eq" | "assert_ne" => {
                        if args.len() < 2 || args.len() > 3 {
                            return Err(WardError::new(
                                *span,
                                "check",
                                format!(
                                    "'{}' expects 2 or 3 argument(s), got {}",
                                    callee,
                                    args.len()
                                ),
                            ));
                        }
                        Ok(())
                    }
                    "par.map" | "par.filter" => self.require_arity(callee, args.len(), 2, *span),
                    "par.map_limit" | "par.map_timeout" => {
                        self.require_arity(callee, args.len(), 3, *span)
                    }
                    "par.exec" => {
                        self.require_arity(callee, args.len(), 1, *span)?;
                        self.require_effect("exec", callee, *span)?;
                        if !self.mock_effects && self.allowed_exec.is_empty() {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'par.exec' requires at least one allow exec(\"...\") declaration",
                            ));
                        }
                        Ok(())
                    }
                    "ps.call" => {
                        if args.len() != 1 && args.len() != 2 {
                            return Err(WardError::new(
                                *span,
                                "check",
                                format!("'ps.call' expects 1 or 2 argument(s), got {}", args.len()),
                            ));
                        }
                        self.require_effect("ps.cmdlet", callee, *span)?;
                        if !self.mock_effects && self.allowed_ps_cmdlets.is_empty() {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'ps.call' requires an allow ps.cmdlet(...) declaration",
                            ));
                        }
                        if let Some(Expr::Str(cmdlet, cmd_span)) = args.first() {
                            if !self.mock_effects {
                                #[cfg(feature = "ps-host")]
                                {
                                    let policy = crate::ps_firewall::PsPolicy {
                                        allow_cmdlets: self
                                            .allowed_ps_cmdlets
                                            .iter()
                                            .map(|s| s.to_string())
                                            .collect(),
                                        ..crate::ps_firewall::PsPolicy::default()
                                    };
                                    if let Err(msg) = policy.check_cmdlet(cmdlet) {
                                        return Err(WardError::new(*cmd_span, "cap", msg));
                                    }
                                }
                                #[cfg(not(feature = "ps-host"))]
                                {
                                    if !self
                                        .allowed_ps_cmdlets
                                        .iter()
                                        .any(|p| p.eq_ignore_ascii_case(cmdlet))
                                    {
                                        return Err(WardError::new(
                                            *cmd_span,
                                            "cap",
                                            format!(
                                                "'ps.call(\"{}\")' is not declared in allow ps.cmdlet(...) headers",
                                                cmdlet
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                        Ok(())
                    }
                    "exec_timeout" => {
                        self.require_arity(callee, args.len(), 3, *span)?;
                        self.require_effect("exec", callee, *span)?;
                        if !self.mock_effects && self.allowed_exec.is_empty() {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'exec_timeout' requires an allow exec(\"...\") declaration",
                            ));
                        }
                        if let Some(Expr::Str(bin, bin_span)) = args.first() {
                            if !self.mock_effects && !self.allowed_exec.contains(&bin.as_str()) {
                                return Err(WardError::new(
                                    *bin_span,
                                    "cap",
                                    format!(
                                        "'exec_timeout(\"{}\")' is not declared in allow headers",
                                        bin
                                    ),
                                ));
                            }
                        }
                        Ok(())
                    }
                    "exec" => {
                        self.require_arity(callee, args.len(), 2, *span)?;
                        self.require_effect("exec", callee, *span)?;
                        if !self.mock_effects && self.allowed_exec.is_empty() {
                            return Err(WardError::new(
                                *span,
                                "cap",
                                "'exec' requires an allow exec(\"...\") declaration",
                            ));
                        }
                        if let Some(Expr::Str(bin, bin_span)) = args.first() {
                            if !self.mock_effects && !self.allowed_exec.contains(&bin.as_str()) {
                                return Err(WardError::new(
                                    *bin_span,
                                    "cap",
                                    format!("'exec(\"{}\")' is not declared in allow headers", bin),
                                ));
                            }
                        }
                        Ok(())
                    }
                    other => {
                        if let Some(&want) = self.user_fns.get(other) {
                            self.require_arity(other, args.len(), want, *span)?;
                            if let Some(callee_effs) = self.fn_effects.get(other) {
                                for eff in callee_effs {
                                    self.require_effect(eff, other, *span)?;
                                }
                            }
                            Ok(())
                        } else if let Some(want) = self.closure_vars.get(other) {
                            match want {
                                Some(w) => self.require_arity(other, args.len(), *w, *span),
                                None => Ok(()),
                            }
                        } else {
                            Err(WardError::new(
                                *span,
                                "check",
                                format!("unknown function '{}'", other),
                            ))
                        }
                    }
                }
            }
            Expr::Int(_, _)
            | Expr::Float(_, _)
            | Expr::Bool(_, _)
            | Expr::Str(_, _)
            | Expr::Null(_)
            | Expr::Var(_, _) => Ok(()),
        }
    }
}
