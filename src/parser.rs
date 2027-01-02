use crate::ast::{BinOp, Cap, CapDecl, Expr, Program, Span, Stmt, UnOp, WardError};
use crate::lexer::{Token, TokenKind};

/// Hard cap on nested expressions / statements in the hand-written parser so
/// pathological input returns a `[limit]` error instead of overflowing the
/// native stack.
const MAX_PARSE_DEPTH: usize = 128;

pub fn parse(tokens: Vec<Token>) -> Result<Program, WardError> {
    let mut p = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    p.parse_program()
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_at(&self, offset: usize) -> &Token {
        &self.tokens[(self.pos + offset).min(self.tokens.len() - 1)]
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() - 1 {
            self.pos += 1;
        }
        tok
    }

    fn check(&self, kind: &TokenKind) -> bool {
        &self.peek().kind == kind
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.check(kind) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind, what: &str) -> Result<Token, WardError> {
        if self.check(kind) {
            Ok(self.advance())
        } else {
            let tok = self.peek();
            Err(WardError::new(
                tok.span,
                "parse",
                format!("expected {}, found {:?}", what, tok.kind),
            ))
        }
    }

    fn expect_ident(&mut self, what: &str) -> Result<(String, Span), WardError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(s) => {
                self.advance();
                Ok((s, tok.span))
            }
            _ => Err(WardError::new(
                tok.span,
                "parse",
                format!("expected {}, found {:?}", what, tok.kind),
            )),
        }
    }

    fn expect_str(&mut self, what: &str) -> Result<(String, Span), WardError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Str(s) => {
                self.advance();
                Ok((s, tok.span))
            }
            _ => Err(WardError::new(
                tok.span,
                "parse",
                format!("expected {}, found {:?}", what, tok.kind),
            )),
        }
    }

    fn parse_program(&mut self) -> Result<Program, WardError> {
        let mut caps = Vec::new();
        while self.check(&TokenKind::Allow) {
            caps.push(self.parse_cap_decl()?);
        }

        let mut stmts = Vec::new();
        while !self.check(&TokenKind::Eof) {
            if self.check(&TokenKind::Allow) {
                return Err(WardError::new(
                    self.peek().span,
                    "parse",
                    "allow declarations must appear at the top of the file",
                ));
            }
            stmts.push(self.parse_stmt()?);
        }
        let mut struct_names: Vec<(String, crate::ast::Span)> = Vec::new();
        for stmt in &stmts {
            if let Stmt::Struct { name, span, .. } = stmt {
                if struct_names.iter().any(|(n, _)| n == name) {
                    return Err(WardError::new(
                        *span,
                        "parse",
                        format!("duplicate struct definition '{}'", name),
                    ));
                }
                struct_names.push((name.clone(), *span));
            }
        }
        Ok(Program { caps, stmts })
    }

    fn parse_cap_decl(&mut self) -> Result<CapDecl, WardError> {
        self.expect(&TokenKind::Allow, "'allow'")?;
        let (first, first_span) = self.expect_ident("capability name")?;
        let cap = if self.eat(&TokenKind::Dot) {
            let (second, _) = self.expect_ident("capability action")?;
            self.expect(&TokenKind::LParen, "'('")?;
            let (arg, arg_span) = self.expect_str("string literal")?;
            self.expect(&TokenKind::RParen, "')'")?;
            if arg.is_empty() {
                return Err(WardError::new(
                    arg_span,
                    "parse",
                    "capability target must not be empty",
                ));
            }
            match (first.as_str(), second.as_str()) {
                ("fs", "read") => Cap::FsRead(arg),
                ("fs", "write") => Cap::FsWrite(arg),
                ("env", "read") => Cap::EnvRead(arg),
                ("env", "pass") => Cap::EnvPass(arg),
                ("net", "get") => Cap::NetGet(arg),
                ("net", "serve") => Cap::NetServe(arg),
                ("proc", "read") => {
                    if arg != "*" {
                        return Err(WardError::new(
                            arg_span,
                            "parse",
                            "proc.read only supports \"*\" (per-process scoping is not yet implemented)",
                        ));
                    }
                    Cap::ProcRead
                }
                ("proc", "kill") => {
                    if arg != "*" {
                        return Err(WardError::new(
                            arg_span,
                            "parse",
                            "proc.kill only supports \"*\" (per-process scoping is not yet implemented)",
                        ));
                    }
                    Cap::ProcKill
                }
                ("ps", "cmdlet") => Cap::PsCmdlet(arg),
                ("ps", "module") => Cap::PsModule(arg),
                _ => {
                    return Err(WardError::new(
                        first_span,
                        "parse",
                        format!("unknown capability '{}.{}'", first, second),
                    ));
                }
            }
        } else {
            self.expect(&TokenKind::LParen, "'('")?;
            let (arg, arg_span) = self.expect_str("string literal")?;
            self.expect(&TokenKind::RParen, "')'")?;
            if arg.is_empty() {
                return Err(WardError::new(
                    arg_span,
                    "parse",
                    "capability target must not be empty",
                ));
            }
            match first.as_str() {
                "exec" => Cap::Exec(arg),
                _ => {
                    return Err(WardError::new(
                        first_span,
                        "parse",
                        format!("unknown capability '{}'", first),
                    ));
                }
            }
        };

        Ok(CapDecl { cap })
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, WardError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(WardError::new(
                self.peek().span,
                "limit",
                format!("parse nesting depth limit ({}) exceeded", MAX_PARSE_DEPTH),
            ));
        }
        self.depth += 1;
        let result = self.parse_block_inner();
        self.depth -= 1;
        result
    }

    fn parse_block_inner(&mut self) -> Result<Vec<Stmt>, WardError> {
        self.expect(&TokenKind::LBrace, "'{'")?;
        let mut stmts = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
            stmts.push(self.parse_stmt()?);
        }
        self.expect(&TokenKind::RBrace, "'}'")?;
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, WardError> {
        match self.peek().kind.clone() {
            TokenKind::Let => {
                self.advance();
                let mutable = self.eat(&TokenKind::Mut);
                let (name, _) = self.expect_ident("variable name")?;
                self.expect(&TokenKind::Eq, "'='")?;
                let expr = self.parse_expr()?;
                Ok(Stmt::Let {
                    name,
                    mutable,
                    expr,
                })
            }
            TokenKind::Ident(ref kw_name)
                if kw_name == "struct" && matches!(self.peek_at(1).kind, TokenKind::Ident(_)) =>
            {
                let kw = self.advance();
                let (name, _) = self.expect_ident("struct name")?;
                self.expect(&TokenKind::LBrace, "'{'")?;
                let mut fields: Vec<(String, String)> = Vec::new();
                while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
                    let (fname, fsp) = self.expect_ident("field name")?;
                    if fields.iter().any(|(existing, _)| existing == &fname) {
                        return Err(WardError::new(
                            fsp,
                            "parse",
                            format!("duplicate field '{}' in struct '{}'", fname, name),
                        ));
                    }
                    self.expect(&TokenKind::Colon, "':'")?;
                    let (ftype, _) = self.expect_ident("field type")?;
                    fields.push((fname, ftype));
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RBrace, "'}'")?;
                Ok(Stmt::Struct {
                    name,
                    fields,
                    span: kw.span,
                })
            }
            TokenKind::Ident(name) if self.peek_at(1).kind == TokenKind::Eq => {
                let tok = self.advance();
                self.advance(); // '='
                let expr = self.parse_expr()?;
                Ok(Stmt::Assign {
                    name,
                    expr,
                    span: tok.span,
                })
            }
            TokenKind::If => {
                self.advance();
                let cond = self.parse_expr()?;
                let then_body = self.parse_block()?;
                let else_body = if self.eat(&TokenKind::Else) {
                    if self.check(&TokenKind::If) {
                        Some(vec![self.parse_stmt()?])
                    } else {
                        Some(self.parse_block()?)
                    }
                } else {
                    None
                };
                Ok(Stmt::If {
                    cond,
                    then_body,
                    else_body,
                })
            }
            TokenKind::For => {
                self.advance();
                let (var, _) = self.expect_ident("loop variable")?;
                self.expect(&TokenKind::In, "'in'")?;
                let iter = self.parse_expr()?;
                let body = self.parse_block()?;
                Ok(Stmt::For { var, iter, body })
            }
            TokenKind::While => {
                self.advance();
                let cond = self.parse_expr()?;
                let body = self.parse_block()?;
                Ok(Stmt::While { cond, body })
            }
            TokenKind::Break => {
                let tok = self.advance();
                Ok(Stmt::Break(tok.span))
            }
            TokenKind::Continue => {
                let tok = self.advance();
                Ok(Stmt::Continue(tok.span))
            }
            TokenKind::Try => {
                self.advance();
                let try_body = self.parse_block()?;
                self.expect(&TokenKind::Catch, "'catch'")?;
                let (err_var, _) = self.expect_ident("error variable")?;
                let catch_body = self.parse_block()?;
                Ok(Stmt::Try {
                    try_body,
                    err_var,
                    catch_body,
                })
            }
            TokenKind::Fn => {
                let kw = self.advance();
                let (name, _) = self.expect_ident("function name")?;
                self.expect(&TokenKind::LParen, "'('")?;
                let mut params = Vec::new();
                if !self.check(&TokenKind::RParen) {
                    loop {
                        let (p, _) = self.expect_ident("parameter name")?;
                        params.push(p);
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                }
                self.expect(&TokenKind::RParen, "')'")?;
                // Optional function-level effect signature: `uses [fs.read, exec]` (or `uses []` for pure).
                let effects = if matches!(
                    self.peek().kind,
                    TokenKind::Ident(ref s) if s == "uses"
                ) {
                    self.advance();
                    self.expect(&TokenKind::LBracket, "'[' after uses")?;
                    let mut effs = Vec::new();
                    if !self.check(&TokenKind::RBracket) {
                        loop {
                            let (first, _) = self.expect_ident("effect name")?;
                            let eff_name = if self.eat(&TokenKind::Dot) {
                                let (sub, _) = self.expect_ident("effect sub-name")?;
                                format!("{first}.{sub}")
                            } else {
                                first
                            };
                            effs.push(eff_name);
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                        }
                    }
                    self.expect(&TokenKind::RBracket, "']'")?;
                    Some(effs)
                } else {
                    None
                };
                let body = self.parse_block()?;
                Ok(Stmt::Fn {
                    name,
                    params,
                    effects,
                    body,
                    span: kw.span,
                })
            }
            TokenKind::Return => {
                let kw = self.advance();
                let expr = if self.check(&TokenKind::RBrace) || self.check(&TokenKind::Eof) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                Ok(Stmt::Return {
                    expr,
                    span: kw.span,
                })
            }
            _ => Ok(Stmt::Expr(self.parse_expr()?)),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, WardError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(WardError::new(
                self.peek().span,
                "limit",
                format!("parse nesting depth limit ({}) exceeded", MAX_PARSE_DEPTH),
            ));
        }
        self.depth += 1;
        let result = self.parse_coalesce();
        self.depth -= 1;
        result
    }

    fn parse_coalesce(&mut self) -> Result<Expr, WardError> {
        let mut left = self.parse_or()?;
        while self.eat(&TokenKind::QuestionQuestion) {
            let span = left.span();
            let right = self.parse_or()?;
            left = Expr::Binary {
                op: BinOp::Coalesce,
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_or(&mut self) -> Result<Expr, WardError> {
        let mut left = self.parse_and()?;
        while self.eat(&TokenKind::OrOr) {
            let span = left.span();
            let right = self.parse_and()?;
            left = Expr::Binary {
                op: BinOp::Or,
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, WardError> {
        let mut left = self.parse_equality()?;
        while self.eat(&TokenKind::AndAnd) {
            let span = left.span();
            let right = self.parse_equality()?;
            left = Expr::Binary {
                op: BinOp::And,
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<Expr, WardError> {
        let mut left = self.parse_comparison()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::BangEq => BinOp::Ne,
                _ => break,
            };
            self.advance();
            let span = left.span();
            let right = self.parse_comparison()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_comparison(&mut self) -> Result<Expr, WardError> {
        let mut left = self.parse_term()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::Le => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::Ge => BinOp::Ge,
                _ => break,
            };
            self.advance();
            let span = left.span();
            let right = self.parse_term()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_term(&mut self) -> Result<Expr, WardError> {
        let mut left = self.parse_factor()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            self.advance();
            let span = left.span();
            let right = self.parse_factor()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_factor(&mut self) -> Result<Expr, WardError> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                _ => break,
            };
            self.advance();
            let span = left.span();
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, WardError> {
        if self.depth >= MAX_PARSE_DEPTH {
            return Err(WardError::new(
                self.peek().span,
                "limit",
                format!("parse nesting depth limit ({}) exceeded", MAX_PARSE_DEPTH),
            ));
        }
        self.depth += 1;
        let result = match self.peek().kind {
            TokenKind::Bang => {
                let tok = self.advance();
                match self.parse_unary() {
                    Ok(expr) => Ok(Expr::Unary {
                        op: UnOp::Not,
                        expr: Box::new(expr),
                        span: tok.span,
                    }),
                    Err(e) => Err(e),
                }
            }
            TokenKind::Minus => {
                let tok = self.advance();
                match self.parse_unary() {
                    Ok(expr) => Ok(Expr::Unary {
                        op: UnOp::Neg,
                        expr: Box::new(expr),
                        span: tok.span,
                    }),
                    Err(e) => Err(e),
                }
            }
            _ => self.parse_postfix(),
        };
        self.depth -= 1;
        result
    }

    fn parse_args(&mut self) -> Result<Vec<Expr>, WardError> {
        self.expect(&TokenKind::LParen, "'('")?;
        let mut args = Vec::new();
        if !self.check(&TokenKind::RParen) {
            loop {
                args.push(self.parse_expr()?);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
                if self.check(&TokenKind::RParen) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen, "')'")?;
        Ok(args)
    }

    fn parse_postfix(&mut self) -> Result<Expr, WardError> {
        let mut expr = self.parse_primary()?;
        loop {
            if self.eat(&TokenKind::Dot) {
                let (name, span) = self.expect_ident("field or method name")?;
                if self.check(&TokenKind::LParen) {
                    let args = self.parse_args()?;
                    // Treat module namespaces as qualified calls for static capability checking.
                    if let Expr::Var(ref module, mod_span) = expr {
                        let is_ns_call = matches!(
                            module.as_str(),
                            "fs" | "env"
                                | "json"
                                | "http"
                                | "path"
                                | "time"
                                | "crypto"
                                | "regex"
                                | "par"
                                | "proc"
                        ) || (module == "ps" && name == "call");
                        if is_ns_call {
                            expr = Expr::Call {
                                callee: format!("{}.{}", module, name),
                                args,
                                span: mod_span,
                            };
                            continue;
                        }
                    }
                    expr = Expr::MethodCall {
                        target: Box::new(expr),
                        name,
                        args,
                        span,
                    };
                } else {
                    expr = Expr::Field {
                        target: Box::new(expr),
                        name,
                        span,
                    };
                }
            } else if self.eat(&TokenKind::LBracket) {
                let span = expr.span();
                let index = self.parse_expr()?;
                self.expect(&TokenKind::RBracket, "']'")?;
                expr = Expr::Index {
                    target: Box::new(expr),
                    index: Box::new(index),
                    span,
                };
            } else if self.check(&TokenKind::LParen) {
                let args = self.parse_args()?;
                if let Expr::Var(callee, span) = expr {
                    expr = Expr::Call { callee, args, span };
                } else {
                    return Err(WardError::new(
                        expr.span(),
                        "parse",
                        "only named functions can be called",
                    ));
                }
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, WardError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Ok(Expr::Int(n, tok.span))
            }
            TokenKind::Float(n) => {
                self.advance();
                Ok(Expr::Float(n, tok.span))
            }
            TokenKind::True => {
                self.advance();
                Ok(Expr::Bool(true, tok.span))
            }
            TokenKind::False => {
                self.advance();
                Ok(Expr::Bool(false, tok.span))
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Expr::Str(s, tok.span))
            }
            TokenKind::Null => {
                self.advance();
                Ok(Expr::Null(tok.span))
            }
            TokenKind::Ident(s) => {
                self.advance();
                if s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    && self.check(&TokenKind::LBrace)
                {
                    self.advance(); // '{'
                    let mut fields = Vec::new();
                    while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
                        let (fname, fsp) = self.expect_ident("struct field name")?;
                        if fields.iter().any(|(existing, _)| existing == &fname) {
                            return Err(WardError::new(
                                fsp,
                                "parse",
                                format!("duplicate field '{}' in struct initializer", fname),
                            ));
                        }
                        self.expect(&TokenKind::Colon, "':'")?;
                        let val = self.parse_expr()?;
                        fields.push((fname, val));
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    self.expect(&TokenKind::RBrace, "'}'")?;
                    Ok(Expr::StructInit {
                        name: s,
                        fields,
                        span: tok.span,
                    })
                } else {
                    Ok(Expr::Var(s, tok.span))
                }
            }
            TokenKind::Pipe | TokenKind::OrOr => {
                let is_empty = tok.kind == TokenKind::OrOr;
                self.advance();
                let mut params = Vec::new();
                if !is_empty {
                    if !self.check(&TokenKind::Pipe) {
                        loop {
                            let (p, _) = self.expect_ident("lambda parameter")?;
                            params.push(p);
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                        }
                    }
                    self.expect(&TokenKind::Pipe, "'|'")?;
                }
                let body = if self.check(&TokenKind::LBrace) {
                    self.parse_block()?
                } else {
                    let expr = self.parse_expr()?;
                    let sp = expr.span();
                    vec![Stmt::Return {
                        expr: Some(expr),
                        span: sp,
                    }]
                };
                Ok(Expr::Lambda {
                    params,
                    body,
                    span: tok.span,
                })
            }
            TokenKind::LBracket => {
                self.advance();
                let mut items = Vec::new();
                if !self.check(&TokenKind::RBracket) {
                    loop {
                        items.push(self.parse_expr()?);
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                        if self.check(&TokenKind::RBracket) {
                            break;
                        }
                    }
                }
                self.expect(&TokenKind::RBracket, "']'")?;
                Ok(Expr::List(items, tok.span))
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "')'")?;
                Ok(inner)
            }
            _ => Err(WardError::new(
                tok.span,
                "parse",
                format!("unexpected token {:?}", tok.kind),
            )),
        }
    }
}
