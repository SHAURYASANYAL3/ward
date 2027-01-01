use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ast::{BinOp, Expr, Program, Stmt, UnOp, WardError};
use crate::crypto;
use crate::effects::Effects;
use crate::json;
use crate::regex;

const MAX_STEPS: u64 = 5_000_000;
const MAX_CALL_DEPTH: usize = 64;
const MAX_RANGE_LEN: i64 = 1_000_000;
const MAX_SLEEP_MS: i64 = 60_000;
const MAX_TIMEOUT_MS: i64 = 600_000;
const MAX_WORKERS_CAP: usize = 64;
const MAX_STRING_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub enum Value {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    List(Vec<Value>),
    Map(BTreeMap<String, Value>),
    Result {
        ok: bool,
        code: i64,
        stdout: String,
        stderr: String,
    },
    Closure {
        fn_idx: usize,
        arity: usize,
        captures: Vec<Value>,
    },
    Null,
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Int(n) => write!(f, "{}", n),
            Value::Float(n) => write!(f, "{}", n),
            Value::Bool(b) => write!(f, "{}", b),
            Value::Str(s) => write!(f, "{}", s),
            Value::List(items) => {
                let parts: Vec<String> = items.iter().map(|v| v.to_string()).collect();
                write!(f, "[{}]", parts.join(", "))
            }
            Value::Map(_) => write!(f, "{}", json::stringify(self)),
            Value::Result {
                ok,
                code,
                stdout,
                stderr,
            } => write!(
                f,
                "{{ok: {}, code: {}, stdout: {:?}, stderr: {:?}}}",
                ok, code, stdout, stderr
            ),
            Value::Closure { fn_idx, arity, .. } => {
                write!(f, "<closure#{}({} args)>", fn_idx, arity)
            }
            Value::Null => write!(f, "null"),
        }
    }
}

impl Value {
    fn type_name(&self) -> &'static str {
        match self {
            Value::Int(_) => "int",
            Value::Float(_) => "float",
            Value::Bool(_) => "bool",
            Value::Str(_) => "string",
            Value::List(_) => "list",
            Value::Map(_) => "map",
            Value::Result { .. } => "result",
            Value::Closure { .. } => "closure",
            Value::Null => "null",
        }
    }

    fn eq_val(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Float(a), Value::Float(b)) => a == b,
            (Value::Int(a), Value::Float(b)) => {
                cmp_int_float(*a, *b) == Some(std::cmp::Ordering::Equal)
            }
            (Value::Float(a), Value::Int(b)) => {
                cmp_int_float(*b, *a) == Some(std::cmp::Ordering::Equal)
            }
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Null, Value::Null) => true,
            (Value::List(a), Value::List(b)) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.eq_val(y))
            }
            (Value::Map(a), Value::Map(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(k, v)| b.get(k).is_some_and(|bv| v.eq_val(bv)))
            }
            _ => false,
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum Builtin {
    Print,
    Len,
    Exit,
    Range,
    Cwd,
    Which,
    FsRead,
    FsReadChunk,
    FsWrite,
    FsWriteBytes,
    FsList,
    FsExists,
    FsMkdir,
    FsCopy,
    FsMove,
    FsDelete,
    FsAppend,
    FsStat,
    FsGlob,
    EnvGet,
    HttpGet,
    HttpPost,
    HttpPut,
    HttpDelete,
    HttpRequest,
    HttpServe,
    JsonParse,
    JsonStringify,
    PathJoin,
    PathDirname,
    PathBasename,
    PathExt,
    PathAbs,
    TimeNow,
    TimeSleep,
    CryptoSha256,
    RegexMatch,
    RegexFind,
    RegexFindAll,
    RegexReplace,
    ProcList,
    ProcKill,
    ParMap,
    ParMapLimit,
    ParMapTimeout,
    ParFilter,
    ParExec,
    ExecTimeout,
    Exec,
    MethodEndsWith,
    MethodStartsWith,
    MethodContains,
    MethodTrim,
    MethodLower,
    MethodUpper,
    MethodLines,
    MethodReplace,
    MethodLen,
    MethodSplit,
    MethodJoin,
    MethodSort,
    MethodReverse,
    MethodUnique,
    MethodPush,
    MethodSlice,
    MethodKeys,
    MethodValues,
    MethodHas,
    MethodFilter,
    MethodMap,
}

#[derive(Clone, Debug)]
enum Op {
    Const(Value),
    LoadLocal(usize),
    StoreLocal(usize),
    LoadGlobal(usize),
    StoreGlobal(usize),
    Pop,
    BuildList(usize),
    MakeStruct(String, Vec<String>),
    MakeClosure {
        fn_idx: usize,
        arity: usize,
        capture_count: usize,
    },
    CallClosure(usize),
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Not,
    Neg,
    Jump(usize),
    JumpIfFalse(usize),
    JumpIfFalseKeep(usize),
    JumpIfTrueKeep(usize),
    JumpIfNotNull(usize),
    EnterTry {
        catch_ip: usize,
        err_slot: usize,
    },
    LeaveTry,
    IterInit {
        iter_slot: usize,
        idx_slot: usize,
    },
    IterNext {
        iter_slot: usize,
        idx_slot: usize,
        item_slot: usize,
        exit: usize,
    },
    GetField(String),
    IndexGet,
    CallBuiltin(Builtin, usize),
    CallFn(usize, usize),
    Return,
}

struct CompiledFn {
    code: Vec<Op>,
    num_locals: usize,
    arity: usize,
}

type PendingLambda = (Vec<String>, Vec<String>, Vec<Stmt>);

struct Compiler {
    fn_indices: HashMap<String, usize>,
    global_indices: HashMap<String, (usize, bool)>,
    structs: HashMap<String, Vec<(String, String)>>,
    num_globals: usize,
    fns: Vec<CompiledFn>,
    first_lambda_idx: usize,
    pending_lambdas: std::sync::Mutex<Vec<PendingLambda>>,
}

struct LoopCtx {
    continue_target: usize,
    break_jumps: Vec<usize>,
    try_depth_at_entry: usize,
}

struct FnBuilder<'c> {
    compiler: &'c Compiler,
    is_main: bool,
    code: Vec<Op>,
    scopes: Vec<HashMap<String, (usize, bool)>>,
    loops: Vec<LoopCtx>,
    try_depth: usize,
    next_local: usize,
    max_locals: usize,
}

impl<'c> FnBuilder<'c> {
    fn new(compiler: &'c Compiler, is_main: bool) -> Self {
        Self {
            compiler,
            is_main,
            code: Vec::new(),
            scopes: vec![HashMap::new()],
            loops: Vec::new(),
            try_depth: 0,
            next_local: 0,
            max_locals: 0,
        }
    }

    fn alloc_local(&mut self, name: Option<String>, mutable: bool) -> usize {
        let slot = self.next_local;
        self.next_local += 1;
        if self.next_local > self.max_locals {
            self.max_locals = self.next_local;
        }
        if let Some(n) = name {
            if let Some(scope) = self.scopes.last_mut() {
                scope.insert(n, (slot, mutable));
            }
        }
        slot
    }

    fn resolve_local(&self, name: &str) -> Option<(usize, bool)> {
        for scope in self.scopes.iter().rev() {
            if let Some(&entry) = scope.get(name) {
                return Some(entry);
            }
        }
        None
    }

    fn emit(&mut self, op: Op) -> usize {
        let idx = self.code.len();
        self.code.push(op);
        idx
    }

    fn patch(&mut self, idx: usize, target: usize) {
        match &mut self.code[idx] {
            Op::Jump(t)
            | Op::JumpIfFalse(t)
            | Op::JumpIfFalseKeep(t)
            | Op::JumpIfTrueKeep(t)
            | Op::JumpIfNotNull(t)
            | Op::EnterTry { catch_ip: t, .. }
            | Op::IterNext { exit: t, .. } => *t = target,
            _ => unreachable!("patch called on non-jump op"),
        }
    }

    fn compile_block(&mut self, stmts: &[Stmt]) -> Result<(), WardError> {
        let saved_next = self.next_local;
        self.scopes.push(HashMap::new());
        for s in stmts {
            self.compile_stmt(s)?;
        }
        self.scopes.pop();
        self.next_local = saved_next;
        Ok(())
    }

    fn compile_stmt(&mut self, stmt: &Stmt) -> Result<(), WardError> {
        match stmt {
            Stmt::Let {
                name,
                mutable,
                expr,
            } => {
                self.compile_expr(expr)?;
                if self.is_main && self.scopes.len() == 1 {
                    if let Some(&(gidx, _)) = self.compiler.global_indices.get(name) {
                        self.emit(Op::StoreGlobal(gidx));
                        return Ok(());
                    }
                }
                let slot = self.alloc_local(Some(name.clone()), *mutable);
                self.emit(Op::StoreLocal(slot));
                Ok(())
            }
            Stmt::Assign { name, expr, span } => {
                self.compile_expr(expr)?;
                if let Some((slot, mutable)) = self.resolve_local(name) {
                    if !mutable {
                        return Err(WardError::new(
                            *span,
                            "check",
                            format!(
                                "cannot reassign immutable variable '{}' (use 'let mut')",
                                name
                            ),
                        ));
                    }
                    self.emit(Op::StoreLocal(slot));
                    Ok(())
                } else if let Some(&(gidx, mutable)) = self.compiler.global_indices.get(name) {
                    if !mutable {
                        return Err(WardError::new(
                            *span,
                            "check",
                            format!(
                                "cannot reassign immutable variable '{}' (use 'let mut')",
                                name
                            ),
                        ));
                    }
                    self.emit(Op::StoreGlobal(gidx));
                    Ok(())
                } else {
                    Err(WardError::new(
                        *span,
                        "runtime",
                        format!("cannot assign to undefined variable '{}'", name),
                    ))
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.compile_expr(cond)?;
                let j_else = self.emit(Op::JumpIfFalse(0));
                self.compile_block(then_body)?;
                if let Some(eb) = else_body {
                    let j_end = self.emit(Op::Jump(0));
                    let else_start = self.code.len();
                    self.patch(j_else, else_start);
                    self.compile_block(eb)?;
                    let end = self.code.len();
                    self.patch(j_end, end);
                } else {
                    let end = self.code.len();
                    self.patch(j_else, end);
                }
                Ok(())
            }
            Stmt::For { var, iter, body } => {
                self.compile_expr(iter)?;
                let saved_next = self.next_local;
                self.scopes.push(HashMap::new());
                let iter_slot = self.alloc_local(None, false);
                let idx_slot = self.alloc_local(None, true);
                let item_slot = self.alloc_local(Some(var.clone()), false);
                self.emit(Op::IterInit {
                    iter_slot,
                    idx_slot,
                });
                let loop_start = self.emit(Op::IterNext {
                    iter_slot,
                    idx_slot,
                    item_slot,
                    exit: 0,
                });
                self.loops.push(LoopCtx {
                    continue_target: loop_start,
                    break_jumps: Vec::new(),
                    try_depth_at_entry: self.try_depth,
                });
                for s in body {
                    self.compile_stmt(s)?;
                }
                let lctx = self.loops.pop().unwrap();
                self.emit(Op::Jump(loop_start));
                let loop_end = self.code.len();
                self.patch(loop_start, loop_end);
                for bj in lctx.break_jumps {
                    self.patch(bj, loop_end);
                }
                self.scopes.pop();
                self.next_local = saved_next;
                Ok(())
            }
            Stmt::While { cond, body } => {
                let loop_start = self.code.len();
                self.compile_expr(cond)?;
                let j_exit = self.emit(Op::JumpIfFalse(0));
                self.loops.push(LoopCtx {
                    continue_target: loop_start,
                    break_jumps: Vec::new(),
                    try_depth_at_entry: self.try_depth,
                });
                self.compile_block(body)?;
                let lctx = self.loops.pop().unwrap();
                self.emit(Op::Jump(loop_start));
                let loop_end = self.code.len();
                self.patch(j_exit, loop_end);
                for bj in lctx.break_jumps {
                    self.patch(bj, loop_end);
                }
                Ok(())
            }
            Stmt::Break(span) => {
                if let Some(entry_depth) = self.loops.last().map(|l| l.try_depth_at_entry) {
                    for _ in entry_depth..self.try_depth {
                        self.emit(Op::LeaveTry);
                    }
                    let j = self.emit(Op::Jump(0));
                    self.loops.last_mut().unwrap().break_jumps.push(j);
                    Ok(())
                } else {
                    Err(WardError::new(*span, "check", "'break' outside loop"))
                }
            }
            Stmt::Continue(span) => {
                if let Some(lctx) = self.loops.last() {
                    let entry_depth = lctx.try_depth_at_entry;
                    let target = lctx.continue_target;
                    for _ in entry_depth..self.try_depth {
                        self.emit(Op::LeaveTry);
                    }
                    self.emit(Op::Jump(target));
                    Ok(())
                } else {
                    Err(WardError::new(*span, "check", "'continue' outside loop"))
                }
            }
            Stmt::Try {
                try_body,
                err_var,
                catch_body,
            } => {
                let saved_next = self.next_local;
                self.scopes.push(HashMap::new());
                let err_slot = self.alloc_local(Some(err_var.clone()), false);
                let enter = self.emit(Op::EnterTry {
                    catch_ip: 0,
                    err_slot,
                });
                self.try_depth += 1;
                for s in try_body {
                    self.compile_stmt(s)?;
                }
                self.try_depth -= 1;
                self.emit(Op::LeaveTry);
                let j_end = self.emit(Op::Jump(0));
                let catch_ip = self.code.len();
                self.patch(enter, catch_ip);
                self.compile_block(catch_body)?;
                let end_ip = self.code.len();
                self.patch(j_end, end_ip);
                self.scopes.pop();
                self.next_local = saved_next;
                Ok(())
            }
            Stmt::Fn { .. } | Stmt::Struct { .. } => Ok(()),
            Stmt::Return { expr, .. } => {
                match expr {
                    Some(e) => self.compile_expr(e)?,
                    None => {
                        self.emit(Op::Const(Value::Null));
                    }
                }
                for _ in 0..self.try_depth {
                    self.emit(Op::LeaveTry);
                }
                self.emit(Op::Return);
                Ok(())
            }
            Stmt::Expr(e) => {
                self.compile_expr(e)?;
                self.emit(Op::Pop);
                Ok(())
            }
        }
    }

    fn compile_expr(&mut self, expr: &Expr) -> Result<(), WardError> {
        match expr {
            Expr::Int(n, _) => {
                self.emit(Op::Const(Value::Int(*n)));
                Ok(())
            }
            Expr::Float(n, _) => {
                self.emit(Op::Const(Value::Float(*n)));
                Ok(())
            }
            Expr::Bool(b, _) => {
                self.emit(Op::Const(Value::Bool(*b)));
                Ok(())
            }
            Expr::Str(s, _) => {
                self.emit(Op::Const(Value::Str(s.clone())));
                Ok(())
            }
            Expr::Null(_) => {
                self.emit(Op::Const(Value::Null));
                Ok(())
            }
            Expr::Var(name, span) => {
                if let Some((slot, _)) = self.resolve_local(name) {
                    self.emit(Op::LoadLocal(slot));
                    Ok(())
                } else if let Some(&(gidx, _)) = self.compiler.global_indices.get(name) {
                    self.emit(Op::LoadGlobal(gidx));
                    Ok(())
                } else {
                    Err(WardError::new(
                        *span,
                        "runtime",
                        format!("undefined variable '{}'", name),
                    ))
                }
            }
            Expr::List(items, _) => {
                for item in items {
                    self.compile_expr(item)?;
                }
                self.emit(Op::BuildList(items.len()));
                Ok(())
            }
            Expr::StructInit { name, fields, span } => {
                if !self.compiler.structs.contains_key(name) {
                    return Err(WardError::new(
                        *span,
                        "type",
                        format!("unknown struct '{}'", name),
                    ));
                }
                let mut fnames = Vec::with_capacity(fields.len());
                for (fname, fexpr) in fields {
                    self.compile_expr(fexpr)?;
                    fnames.push(fname.clone());
                }
                self.emit(Op::MakeStruct(name.clone(), fnames));
                Ok(())
            }
            Expr::Lambda { params, body, .. } => {
                // Capture any outer local variables referenced inside the lambda body (snapshot by value).
                let mut free_vars: Vec<String> = Vec::new();
                collect_free_vars(body, params, &mut free_vars);
                let mut cap_names: Vec<String> = Vec::new();
                for name in free_vars {
                    if let Some((slot, _)) = self.resolve_local(&name) {
                        self.emit(Op::LoadLocal(slot));
                        cap_names.push(name);
                    }
                }
                let mut pend = self.compiler.pending_lambdas.lock().unwrap();
                let fidx = self.compiler.first_lambda_idx + pend.len();
                let arity = params.len();
                let cap_count = cap_names.len();
                pend.push((params.clone(), cap_names, body.clone()));
                drop(pend);
                self.emit(Op::MakeClosure {
                    fn_idx: fidx,
                    arity,
                    capture_count: cap_count,
                });
                Ok(())
            }
            Expr::Unary { op, expr, .. } => {
                self.compile_expr(expr)?;
                self.emit(match op {
                    UnOp::Not => Op::Not,
                    UnOp::Neg => Op::Neg,
                });
                Ok(())
            }
            Expr::Binary {
                op, left, right, ..
            } => {
                if *op == BinOp::Coalesce {
                    self.compile_expr(left)?;
                    let j = self.emit(Op::JumpIfNotNull(0));
                    self.emit(Op::Pop);
                    self.compile_expr(right)?;
                    let end = self.code.len();
                    self.patch(j, end);
                    return Ok(());
                }
                if *op == BinOp::And {
                    self.compile_expr(left)?;
                    let j = self.emit(Op::JumpIfFalseKeep(0));
                    self.emit(Op::Pop);
                    self.compile_expr(right)?;
                    let end = self.code.len();
                    self.patch(j, end);
                    return Ok(());
                }
                if *op == BinOp::Or {
                    self.compile_expr(left)?;
                    let j = self.emit(Op::JumpIfTrueKeep(0));
                    self.emit(Op::Pop);
                    self.compile_expr(right)?;
                    let end = self.code.len();
                    self.patch(j, end);
                    return Ok(());
                }

                self.compile_expr(left)?;
                self.compile_expr(right)?;
                let op_code = match op {
                    BinOp::Add => Op::Add,
                    BinOp::Sub => Op::Sub,
                    BinOp::Mul => Op::Mul,
                    BinOp::Div => Op::Div,
                    BinOp::Eq => Op::Eq,
                    BinOp::Ne => Op::Ne,
                    BinOp::Lt => Op::Lt,
                    BinOp::Le => Op::Le,
                    BinOp::Gt => Op::Gt,
                    BinOp::Ge => Op::Ge,
                    _ => unreachable!(),
                };
                self.emit(op_code);
                Ok(())
            }
            Expr::Field { target, name, .. } => {
                self.compile_expr(target)?;
                self.emit(Op::GetField(name.clone()));
                Ok(())
            }
            Expr::Index { target, index, .. } => {
                self.compile_expr(target)?;
                self.compile_expr(index)?;
                self.emit(Op::IndexGet);
                Ok(())
            }
            Expr::MethodCall {
                target,
                name,
                args,
                span,
            } => {
                self.compile_expr(target)?;
                for a in args {
                    self.compile_expr(a)?;
                }
                let b = match name.as_str() {
                    "ends_with" => Builtin::MethodEndsWith,
                    "starts_with" => Builtin::MethodStartsWith,
                    "contains" => Builtin::MethodContains,
                    "trim" => Builtin::MethodTrim,
                    "lower" => Builtin::MethodLower,
                    "upper" => Builtin::MethodUpper,
                    "lines" => Builtin::MethodLines,
                    "replace" => Builtin::MethodReplace,
                    "len" => Builtin::MethodLen,
                    "split" => Builtin::MethodSplit,
                    "join" => Builtin::MethodJoin,
                    "sort" => Builtin::MethodSort,
                    "reverse" => Builtin::MethodReverse,
                    "unique" => Builtin::MethodUnique,
                    "push" => Builtin::MethodPush,
                    "slice" => Builtin::MethodSlice,
                    "keys" => Builtin::MethodKeys,
                    "values" => Builtin::MethodValues,
                    "has" => Builtin::MethodHas,
                    "filter" => Builtin::MethodFilter,
                    "map" => Builtin::MethodMap,
                    other => {
                        return Err(WardError::new(
                            *span,
                            "type",
                            format!("unknown method '{}'", other),
                        ));
                    }
                };
                self.emit(Op::CallBuiltin(b, args.len() + 1));
                Ok(())
            }
            Expr::Call { callee, args, span } => {
                for a in args {
                    self.compile_expr(a)?;
                }
                let b = match callee.as_str() {
                    "print" => Some(Builtin::Print),
                    "len" => Some(Builtin::Len),
                    "exit" => Some(Builtin::Exit),
                    "range" => Some(Builtin::Range),
                    "cwd" => Some(Builtin::Cwd),
                    "which" => Some(Builtin::Which),
                    "fs.read" => Some(Builtin::FsRead),
                    "fs.read_chunk" => Some(Builtin::FsReadChunk),
                    "fs.write" => Some(Builtin::FsWrite),
                    "fs.write_bytes" => Some(Builtin::FsWriteBytes),
                    "fs.list" => Some(Builtin::FsList),
                    "fs.exists" => Some(Builtin::FsExists),
                    "fs.mkdir" => Some(Builtin::FsMkdir),
                    "fs.copy" => Some(Builtin::FsCopy),
                    "fs.move" => Some(Builtin::FsMove),
                    "fs.delete" => Some(Builtin::FsDelete),
                    "fs.append" => Some(Builtin::FsAppend),
                    "fs.stat" => Some(Builtin::FsStat),
                    "fs.glob" => Some(Builtin::FsGlob),
                    "env.get" => Some(Builtin::EnvGet),
                    "http.get" => Some(Builtin::HttpGet),
                    "http.post" => Some(Builtin::HttpPost),
                    "http.put" => Some(Builtin::HttpPut),
                    "http.delete" => Some(Builtin::HttpDelete),
                    "http.request" => Some(Builtin::HttpRequest),
                    "http.serve" => Some(Builtin::HttpServe),
                    "json.parse" => Some(Builtin::JsonParse),
                    "json.stringify" => Some(Builtin::JsonStringify),
                    "path.join" => Some(Builtin::PathJoin),
                    "path.dirname" => Some(Builtin::PathDirname),
                    "path.basename" => Some(Builtin::PathBasename),
                    "path.ext" => Some(Builtin::PathExt),
                    "path.abs" => Some(Builtin::PathAbs),
                    "time.now" => Some(Builtin::TimeNow),
                    "time.sleep" => Some(Builtin::TimeSleep),
                    "crypto.sha256" => Some(Builtin::CryptoSha256),
                    "regex.match" => Some(Builtin::RegexMatch),
                    "regex.find" => Some(Builtin::RegexFind),
                    "regex.find_all" => Some(Builtin::RegexFindAll),
                    "regex.replace" => Some(Builtin::RegexReplace),
                    "proc.list" => Some(Builtin::ProcList),
                    "proc.kill" => Some(Builtin::ProcKill),
                    "par.map" => Some(Builtin::ParMap),
                    "par.map_limit" => Some(Builtin::ParMapLimit),
                    "par.map_timeout" => Some(Builtin::ParMapTimeout),
                    "par.filter" => Some(Builtin::ParFilter),
                    "par.exec" => Some(Builtin::ParExec),
                    "exec_timeout" => Some(Builtin::ExecTimeout),
                    "exec" => Some(Builtin::Exec),
                    _ => None,
                };
                if let Some(builtin) = b {
                    self.emit(Op::CallBuiltin(builtin, args.len()));
                    Ok(())
                } else if let Some(&fidx) = self.compiler.fn_indices.get(callee) {
                    self.emit(Op::CallFn(fidx, args.len()));
                    Ok(())
                } else if let Some((slot, _)) = self.resolve_local(callee) {
                    self.emit(Op::LoadLocal(slot));
                    self.emit(Op::CallClosure(args.len()));
                    Ok(())
                } else if let Some(&(gidx, _)) = self.compiler.global_indices.get(callee) {
                    self.emit(Op::LoadGlobal(gidx));
                    self.emit(Op::CallClosure(args.len()));
                    Ok(())
                } else {
                    Err(WardError::new(
                        *span,
                        "runtime",
                        format!("unknown function '{}'", callee),
                    ))
                }
            }
        }
    }
}

fn compile_program(program: &Program) -> Result<Compiler, WardError> {
    let mut fn_indices = HashMap::new();
    let mut fn_defs = Vec::new();
    let mut global_indices = HashMap::new();
    // Global slot 0 is reserved for immutable `args`.
    global_indices.insert("args".to_string(), (0, false));
    let mut num_globals = 1usize;

    for stmt in &program.stmts {
        match stmt {
            Stmt::Fn {
                name, params, body, ..
            } => {
                let idx = fn_defs.len() + 1;
                fn_indices.insert(name.clone(), idx);
                fn_defs.push((params.clone(), body.clone()));
            }
            Stmt::Let { name, mutable, .. } => {
                if name == "args" {
                    return Err(WardError::runtime(
                        "check",
                        "cannot redeclare built-in immutable global 'args'",
                    ));
                }
                if let Some(&(_, prev_mut)) = global_indices.get(name) {
                    if !prev_mut {
                        return Err(WardError::runtime(
                            "check",
                            format!("cannot redeclare immutable top-level variable '{}'", name),
                        ));
                    }
                } else {
                    global_indices.insert(name.clone(), (num_globals, *mutable));
                    num_globals += 1;
                }
            }
            _ => {}
        }
    }

    let mut structs: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for stmt in &program.stmts {
        if let Stmt::Struct { name, fields, .. } = stmt {
            structs.insert(name.clone(), fields.clone());
        }
    }

    let first_lambda_idx = 1 + fn_defs.len();
    let mut compiler = Compiler {
        fn_indices,
        global_indices,
        structs,
        num_globals,
        fns: Vec::with_capacity(first_lambda_idx),
        first_lambda_idx,
        pending_lambdas: std::sync::Mutex::new(Vec::new()),
    };

    let main_fn = {
        let mut b = FnBuilder::new(&compiler, true);
        for stmt in &program.stmts {
            if matches!(stmt, Stmt::Fn { .. } | Stmt::Struct { .. }) {
                continue;
            }
            b.compile_stmt(stmt)?;
        }
        b.emit(Op::Const(Value::Null));
        b.emit(Op::Return);
        CompiledFn {
            code: b.code,
            num_locals: b.max_locals,
            arity: 0,
        }
    };
    compiler.fns.push(main_fn);

    for (params, body) in fn_defs {
        let arity = params.len();
        let mut b = FnBuilder::new(&compiler, false);
        for p in params {
            b.alloc_local(Some(p), true);
        }
        for s in &body {
            b.compile_stmt(s)?;
        }
        b.emit(Op::Const(Value::Null));
        b.emit(Op::Return);
        compiler.fns.push(CompiledFn {
            code: b.code,
            num_locals: b.max_locals,
            arity,
        });
    }

    // Drain and compile all lambdas (including nested lambdas emitted while compiling lambdas).
    let mut next_lambda = 0usize;
    loop {
        let next = compiler
            .pending_lambdas
            .lock()
            .unwrap()
            .get(next_lambda)
            .cloned();
        let Some((params, cap_names, body)) = next else {
            break;
        };
        next_lambda += 1;
        let arity = params.len();
        let mut b = FnBuilder::new(&compiler, false);
        for p in params {
            b.alloc_local(Some(p), true);
        }
        for cap in cap_names {
            b.alloc_local(Some(cap), false);
        }
        for s in &body {
            b.compile_stmt(s)?;
        }
        b.emit(Op::Const(Value::Null));
        b.emit(Op::Return);
        compiler.fns.push(CompiledFn {
            code: b.code,
            num_locals: b.max_locals,
            arity,
        });
    }

    Ok(compiler)
}

struct Frame {
    fn_idx: usize,
    ip: usize,
    base: usize,
}

struct TryHandler {
    catch_ip: usize,
    err_slot: usize,
    frame_depth: usize,
    stack_len: usize,
}

/// Dispatch a catchable error to the active try/catch handler; never catches cap/limit/exit.
fn handle_error(
    err: WardError,
    handlers: &mut Vec<TryHandler>,
    frames: &mut Vec<Frame>,
    stack: &mut Vec<Value>,
) -> Result<(), WardError> {
    if err.exit_code.is_some() || matches!(err.kind, "cap" | "limit") {
        return Err(err);
    }
    if let Some(h) = handlers.pop() {
        frames.truncate(h.frame_depth);
        stack.truncate(h.stack_len);
        let frame = frames.last_mut().unwrap();
        stack[frame.base + h.err_slot] = Value::Str(err.message);
        frame.ip = h.catch_ip;
        Ok(())
    } else {
        Err(err)
    }
}

pub fn check_compile(program: &Program) -> Result<(), WardError> {
    let _ = compile_program(program)?;
    Ok(())
}

pub fn eval_program(
    program: &Program,
    effects: &Effects,
    script_args: &[String],
) -> Result<(), WardError> {
    let compiled = compile_program(program)?;
    let mut globals = vec![Value::Null; compiled.num_globals];
    globals[0] = Value::List(script_args.iter().cloned().map(Value::Str).collect());
    let cancel = AtomicBool::new(false);
    let _ = run_vm(
        &compiled,
        effects,
        &mut globals,
        0,
        Vec::new(),
        &cancel,
        None,
    )?;
    Ok(())
}

fn default_workers() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
}

fn clamp_workers(n: i64) -> Result<usize, WardError> {
    if n < 1 {
        return Err(WardError::runtime("limit", "max_workers must be >= 1"));
    }
    Ok((n as usize).min(MAX_WORKERS_CAP))
}

fn par_run_map(
    items: Vec<Value>,
    fn_name: &str,
    max_workers: usize,
    timeout_ms: Option<u64>,
    compiled: &Compiler,
    effects: &Effects,
    globals_snap: &[Value],
) -> Result<Vec<Value>, WardError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let &fidx = compiled.fn_indices.get(fn_name).ok_or_else(|| {
        WardError::runtime(
            "par",
            format!("unknown function '{}' for par call", fn_name),
        )
    })?;
    if compiled.fns[fidx].arity != 1 {
        return Err(WardError::runtime(
            "par",
            format!(
                "par function '{}' must take exactly 1 argument, got {}",
                fn_name, compiled.fns[fidx].arity
            ),
        ));
    }
    let total = items.len();
    let workers = max_workers.min(total).max(1);
    let next_idx = AtomicUsize::new(0);
    let cancel = AtomicBool::new(false);
    let deadline = timeout_ms.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    if timeout_ms.is_some() && deadline.is_none() {
        return Err(WardError::runtime("limit", "timeout_ms overflow"));
    }
    let out_slots: Mutex<Vec<Option<Value>>> = Mutex::new(vec![None; total]);
    let first_err: Mutex<Option<(usize, WardError)>> = Mutex::new(None);

    thread::scope(|s| {
        for _ in 0..workers {
            let items_ref = &items;
            let next_ref = &next_idx;
            let cancel_ref = &cancel;
            let out_ref = &out_slots;
            let err_ref = &first_err;
            s.spawn(move || loop {
                if cancel_ref.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        cancel_ref.store(true, Ordering::Relaxed);
                        let mut guard = err_ref.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some((
                                0,
                                WardError::runtime(
                                    "par",
                                    format!(
                                        "parallel task timed out after {} ms",
                                        timeout_ms.unwrap_or(0)
                                    ),
                                ),
                            ));
                        }
                        break;
                    }
                }
                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                if idx >= total {
                    break;
                }
                // Fresh globals snapshot per task so one task cannot leak state to the next.
                let mut local_globals = globals_snap.to_vec();
                match run_vm(
                    compiled,
                    effects,
                    &mut local_globals,
                    fidx,
                    vec![items_ref[idx].clone()],
                    cancel_ref,
                    deadline,
                ) {
                    Ok(val) => {
                        out_ref.lock().unwrap()[idx] = Some(val);
                    }
                    Err(e) => {
                        cancel_ref.store(true, Ordering::Relaxed);
                        let mut guard = err_ref.lock().unwrap();
                        let e_uncatchable =
                            matches!(e.kind, "cap" | "limit") || e.exit_code.is_some();
                        let should_replace = match &*guard {
                            None => true,
                            Some((_, prev)) => {
                                let prev_uncatchable = matches!(prev.kind, "cap" | "limit")
                                    || prev.exit_code.is_some();
                                if e_uncatchable && !prev_uncatchable {
                                    true
                                } else {
                                    prev.message == "task cancelled"
                                        && e.message != "task cancelled"
                                }
                            }
                        };
                        if should_replace {
                            *guard = Some((idx, e));
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some((idx, err)) = first_err.into_inner().unwrap() {
        // Preserve cap/limit error kinds so they stay uncatchable by try/catch.
        if matches!(err.kind, "cap" | "limit") || err.exit_code.is_some() {
            return Err(err);
        }
        return Err(WardError::runtime(
            "par",
            format!("task {} failed: {}", idx, err.message),
        ));
    }

    let slots = out_slots.into_inner().unwrap();
    Ok(slots
        .into_iter()
        .map(|s| s.unwrap_or(Value::Null))
        .collect())
}

fn par_run_exec(cmds_val: Value, effects: &Effects) -> Result<Vec<Value>, WardError> {
    let items = match cmds_val {
        Value::List(v) => v,
        other => {
            return Err(WardError::runtime(
                "type",
                format!(
                    "par.exec() expects list of command lists, got {}",
                    other.type_name()
                ),
            ));
        }
    };
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let mut cmds: Vec<(String, Vec<String>)> = Vec::with_capacity(items.len());
    for item in items {
        let parts = match item {
            Value::List(p) if !p.is_empty() => p,
            _ => {
                return Err(WardError::runtime(
                    "type",
                    "par.exec() command entry must be a non-empty list [bin, args...]",
                ));
            }
        };
        let bin = expect_str(&parts[0])?.to_string();
        let mut args = Vec::with_capacity(parts.len() - 1);
        for a in &parts[1..] {
            args.push(expect_str(a)?.to_string());
        }
        cmds.push((bin, args));
    }

    let total = cmds.len();
    let workers = default_workers().min(total).max(1);
    let next_idx = AtomicUsize::new(0);
    let cancel = AtomicBool::new(false);
    let out_slots: Mutex<Vec<Option<Value>>> = Mutex::new(vec![None; total]);
    let first_err: Mutex<Option<(usize, WardError)>> = Mutex::new(None);

    thread::scope(|s| {
        for _ in 0..workers {
            let cmds_ref = &cmds;
            let next_ref = &next_idx;
            let cancel_ref = &cancel;
            let out_ref = &out_slots;
            let err_ref = &first_err;
            s.spawn(move || loop {
                if cancel_ref.load(Ordering::Relaxed) {
                    break;
                }
                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                if idx >= total {
                    break;
                }
                let (ref bin, ref args) = cmds_ref[idx];
                match effects.exec(bin, args) {
                    Ok(res) => {
                        out_ref.lock().unwrap()[idx] = Some(Value::Result {
                            ok: res.ok,
                            code: res.code,
                            stdout: res.stdout,
                            stderr: res.stderr,
                        });
                    }
                    Err(e) => {
                        cancel_ref.store(true, Ordering::Relaxed);
                        let mut guard = err_ref.lock().unwrap();
                        let e_uncatchable =
                            matches!(e.kind, "cap" | "limit") || e.exit_code.is_some();
                        let should_replace = match &*guard {
                            None => true,
                            Some((_, prev)) => {
                                let prev_uncatchable = matches!(prev.kind, "cap" | "limit")
                                    || prev.exit_code.is_some();
                                e_uncatchable && !prev_uncatchable
                            }
                        };
                        if should_replace {
                            *guard = Some((idx, e));
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some((idx, err)) = first_err.into_inner().unwrap() {
        if matches!(err.kind, "cap" | "limit") || err.exit_code.is_some() {
            return Err(err);
        }
        return Err(WardError::runtime(
            "par",
            format!("exec task {} failed: {}", idx, err.message),
        ));
    }

    let slots = out_slots.into_inner().unwrap();
    Ok(slots
        .into_iter()
        .map(|s| s.unwrap_or(Value::Null))
        .collect())
}

fn run_vm(
    compiled: &Compiler,
    effects: &Effects,
    globals: &mut [Value],
    start_fn: usize,
    init_args: Vec<Value>,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
) -> Result<Value, WardError> {
    let mut stack: Vec<Value> = Vec::with_capacity(256);
    let init_locals = compiled.fns[start_fn].num_locals;
    for a in &init_args {
        stack.push(a.clone());
    }
    if init_locals > init_args.len() {
        stack.resize(init_locals, Value::Null);
    }
    let mut frames: Vec<Frame> = Vec::with_capacity(MAX_CALL_DEPTH);
    frames.push(Frame {
        fn_idx: start_fn,
        ip: 0,
        base: 0,
    });
    let mut handlers: Vec<TryHandler> = Vec::new();
    let mut steps: u64 = 0;

    loop {
        steps += 1;
        if steps > MAX_STEPS {
            return Err(WardError::runtime(
                "limit",
                format!("execution step limit ({}) exceeded", MAX_STEPS),
            ));
        }
        if steps & 1023 == 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err(WardError::runtime("par", "task cancelled"));
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    cancel.store(true, Ordering::Relaxed);
                    return Err(WardError::runtime("par", "parallel task timed out"));
                }
            }
        }

        let (fn_idx, ip, base) = {
            let f = frames.last_mut().unwrap();
            let old_ip = f.ip;
            f.ip += 1;
            (f.fn_idx, old_ip, f.base)
        };
        let op = &compiled.fns[fn_idx].code[ip];
        let mut finished: Option<Value> = None;

        let step_res: Result<(), WardError> = (|| match op {
            Op::Const(v) => {
                stack.push(v.clone());
                Ok(())
            }
            Op::LoadLocal(slot) => {
                stack.push(stack[base + *slot].clone());
                Ok(())
            }
            Op::StoreLocal(slot) => {
                let v = stack.pop().unwrap();
                stack[base + *slot] = v;
                Ok(())
            }
            Op::LoadGlobal(idx) => {
                stack.push(globals[*idx].clone());
                Ok(())
            }
            Op::StoreGlobal(idx) => {
                let v = stack.pop().unwrap();
                globals[*idx] = v;
                Ok(())
            }
            Op::Pop => {
                stack.pop();
                Ok(())
            }
            Op::BuildList(n) => {
                let start = stack.len() - *n;
                let items: Vec<Value> = stack.drain(start..).collect();
                stack.push(Value::List(items));
                Ok(())
            }
            Op::Not => match stack.pop().unwrap() {
                Value::Bool(b) => {
                    stack.push(Value::Bool(!b));
                    Ok(())
                }
                other => Err(WardError::runtime(
                    "type",
                    format!("'!' expects bool, got {}", other.type_name()),
                )),
            },
            Op::Neg => match stack.pop().unwrap() {
                Value::Int(n) => {
                    let v = n
                        .checked_neg()
                        .ok_or_else(|| WardError::runtime("math", "integer negation overflow"))?;
                    stack.push(Value::Int(v));
                    Ok(())
                }
                Value::Float(n) => {
                    stack.push(Value::Float(-n));
                    Ok(())
                }
                other => Err(WardError::runtime(
                    "type",
                    format!("unary '-' expects int or float, got {}", other.type_name()),
                )),
            },
            Op::Add => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                match (l, r) {
                    (Value::Int(a), Value::Int(b)) => {
                        let v = a.checked_add(b).ok_or_else(|| {
                            WardError::runtime("math", "integer addition overflow")
                        })?;
                        stack.push(Value::Int(v));
                        Ok(())
                    }
                    (Value::Float(a), Value::Float(b)) => {
                        stack.push(Value::Float(a + b));
                        Ok(())
                    }
                    (Value::Int(a), Value::Float(b)) => {
                        stack.push(Value::Float(a as f64 + b));
                        Ok(())
                    }
                    (Value::Float(a), Value::Int(b)) => {
                        stack.push(Value::Float(a + b as f64));
                        Ok(())
                    }
                    (Value::Str(a), Value::Str(b)) => {
                        if a.len().saturating_add(b.len()) > MAX_STRING_BYTES {
                            return Err(WardError::runtime(
                                "limit",
                                format!(
                                    "string length exceeded limit ({} bytes)",
                                    MAX_STRING_BYTES
                                ),
                            ));
                        }
                        stack.push(Value::Str(a + &b));
                        Ok(())
                    }
                    (a, b) => Err(WardError::runtime(
                        "type",
                        format!("cannot add {} and {}", a.type_name(), b.type_name()),
                    )),
                }
            }
            Op::Sub => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                match (l, r) {
                    (Value::Int(a), Value::Int(b)) => {
                        let v = a.checked_sub(b).ok_or_else(|| {
                            WardError::runtime("math", "integer subtraction overflow")
                        })?;
                        stack.push(Value::Int(v));
                        Ok(())
                    }
                    (Value::Float(a), Value::Float(b)) => {
                        stack.push(Value::Float(a - b));
                        Ok(())
                    }
                    (Value::Int(a), Value::Float(b)) => {
                        stack.push(Value::Float(a as f64 - b));
                        Ok(())
                    }
                    (Value::Float(a), Value::Int(b)) => {
                        stack.push(Value::Float(a - b as f64));
                        Ok(())
                    }
                    (a, b) => Err(WardError::runtime(
                        "type",
                        format!("cannot subtract {} and {}", a.type_name(), b.type_name()),
                    )),
                }
            }
            Op::Mul => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                match (l, r) {
                    (Value::Int(a), Value::Int(b)) => {
                        let v = a.checked_mul(b).ok_or_else(|| {
                            WardError::runtime("math", "integer multiplication overflow")
                        })?;
                        stack.push(Value::Int(v));
                        Ok(())
                    }
                    (Value::Float(a), Value::Float(b)) => {
                        stack.push(Value::Float(a * b));
                        Ok(())
                    }
                    (Value::Int(a), Value::Float(b)) => {
                        stack.push(Value::Float(a as f64 * b));
                        Ok(())
                    }
                    (Value::Float(a), Value::Int(b)) => {
                        stack.push(Value::Float(a * b as f64));
                        Ok(())
                    }
                    (a, b) => Err(WardError::runtime(
                        "type",
                        format!("cannot multiply {} and {}", a.type_name(), b.type_name()),
                    )),
                }
            }
            Op::Div => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                match (l, r) {
                    (Value::Int(a), Value::Int(b)) => {
                        if b == 0 {
                            return Err(WardError::runtime("math", "division by zero"));
                        }
                        let v = a.checked_div(b).ok_or_else(|| {
                            WardError::runtime("math", "integer division overflow")
                        })?;
                        stack.push(Value::Int(v));
                        Ok(())
                    }
                    (Value::Float(a), Value::Float(b)) => {
                        if b == 0.0 {
                            return Err(WardError::runtime("math", "division by zero"));
                        }
                        stack.push(Value::Float(a / b));
                        Ok(())
                    }
                    (Value::Int(a), Value::Float(b)) => {
                        if b == 0.0 {
                            return Err(WardError::runtime("math", "division by zero"));
                        }
                        stack.push(Value::Float(a as f64 / b));
                        Ok(())
                    }
                    (Value::Float(a), Value::Int(b)) => {
                        if b == 0 {
                            return Err(WardError::runtime("math", "division by zero"));
                        }
                        stack.push(Value::Float(a / b as f64));
                        Ok(())
                    }
                    (a, b) => Err(WardError::runtime(
                        "type",
                        format!("cannot divide {} and {}", a.type_name(), b.type_name()),
                    )),
                }
            }
            Op::Eq => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                stack.push(Value::Bool(l.eq_val(&r)));
                Ok(())
            }
            Op::Ne => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                stack.push(Value::Bool(!l.eq_val(&r)));
                Ok(())
            }
            Op::Lt => int_cmp(&mut stack, |a, b| a < b, "<"),
            Op::Le => int_cmp(&mut stack, |a, b| a <= b, "<="),
            Op::Gt => int_cmp(&mut stack, |a, b| a > b, ">"),
            Op::Ge => int_cmp(&mut stack, |a, b| a >= b, ">="),
            Op::Jump(target) => {
                frames.last_mut().unwrap().ip = *target;
                Ok(())
            }
            Op::JumpIfFalse(target) => match stack.pop().unwrap() {
                Value::Bool(false) => {
                    frames.last_mut().unwrap().ip = *target;
                    Ok(())
                }
                Value::Bool(true) => Ok(()),
                other => Err(WardError::runtime(
                    "type",
                    format!("if/while condition must be bool, got {}", other.type_name()),
                )),
            },
            Op::JumpIfFalseKeep(target) => match stack.last().unwrap() {
                Value::Bool(false) => {
                    frames.last_mut().unwrap().ip = *target;
                    Ok(())
                }
                Value::Bool(true) => Ok(()),
                other => Err(WardError::runtime(
                    "type",
                    format!("'&&' expects bool, got {}", other.type_name()),
                )),
            },
            Op::JumpIfTrueKeep(target) => match stack.last().unwrap() {
                Value::Bool(true) => {
                    frames.last_mut().unwrap().ip = *target;
                    Ok(())
                }
                Value::Bool(false) => Ok(()),
                other => Err(WardError::runtime(
                    "type",
                    format!("'||' expects bool, got {}", other.type_name()),
                )),
            },
            Op::JumpIfNotNull(target) => {
                if !matches!(stack.last().unwrap(), Value::Null) {
                    frames.last_mut().unwrap().ip = *target;
                }
                Ok(())
            }
            Op::EnterTry { catch_ip, err_slot } => {
                handlers.push(TryHandler {
                    catch_ip: *catch_ip,
                    err_slot: *err_slot,
                    frame_depth: frames.len(),
                    stack_len: stack.len(),
                });
                Ok(())
            }
            Op::LeaveTry => {
                handlers.pop();
                Ok(())
            }
            Op::IterInit {
                iter_slot,
                idx_slot,
            } => {
                let val = stack.pop().unwrap();
                match val {
                    Value::List(_) => {
                        stack[base + *iter_slot] = val;
                        stack[base + *idx_slot] = Value::Int(0);
                        Ok(())
                    }
                    other => Err(WardError::runtime(
                        "type",
                        format!("for loop expects list, got {}", other.type_name()),
                    )),
                }
            }
            Op::IterNext {
                iter_slot,
                idx_slot,
                item_slot,
                exit,
            } => {
                let idx = match stack[base + *idx_slot] {
                    Value::Int(i) => i as usize,
                    _ => unreachable!(),
                };
                let next_item = match &stack[base + *iter_slot] {
                    Value::List(items) => items.get(idx).cloned(),
                    _ => unreachable!(),
                };
                match next_item {
                    Some(v) => {
                        stack[base + *item_slot] = v;
                        stack[base + *idx_slot] = Value::Int((idx + 1) as i64);
                    }
                    None => frames.last_mut().unwrap().ip = *exit,
                }
                Ok(())
            }
            Op::GetField(field) => {
                let val = stack.pop().unwrap();
                let res = match (val, field.as_str()) {
                    (Value::Result { ok, .. }, "ok") => Value::Bool(ok),
                    (Value::Result { code, .. }, "code") => Value::Int(code),
                    (Value::Result { stdout, .. }, "stdout") => Value::Str(stdout),
                    (Value::Result { stderr, .. }, "stderr") => Value::Str(stderr),
                    (Value::Map(map), key) => map.get(key).cloned().unwrap_or(Value::Null),
                    (other, key) => {
                        return Err(WardError::runtime(
                            "type",
                            format!("type {} has no field '{}'", other.type_name(), key),
                        ));
                    }
                };
                stack.push(res);
                Ok(())
            }
            Op::IndexGet => {
                let idx = stack.pop().unwrap();
                let target = stack.pop().unwrap();
                let res = match (target, idx) {
                    (Value::List(items), Value::Int(i)) => {
                        if i < 0 || (i as usize) >= items.len() {
                            return Err(WardError::runtime(
                                "bounds",
                                format!("list index {} out of range (len {})", i, items.len()),
                            ));
                        }
                        items[i as usize].clone()
                    }
                    (Value::Str(s), Value::Int(i)) => {
                        if i < 0 {
                            return Err(WardError::runtime(
                                "bounds",
                                format!("string index {} out of range", i),
                            ));
                        }
                        match s.chars().nth(i as usize) {
                            Some(ch) => Value::Str(ch.to_string()),
                            None => {
                                return Err(WardError::runtime(
                                    "bounds",
                                    format!("string index {} out of range", i),
                                ));
                            }
                        }
                    }
                    (Value::Map(m), Value::Str(k)) => m.get(&k).cloned().unwrap_or(Value::Null),
                    (t, k) => {
                        return Err(WardError::runtime(
                            "type",
                            format!("cannot index {} with {}", t.type_name(), k.type_name()),
                        ));
                    }
                };
                stack.push(res);
                Ok(())
            }
            Op::CallBuiltin(b, argc) => {
                let start = stack.len() - *argc;
                let args: Vec<Value> = stack.drain(start..).collect();
                let ret = match b {
                    Builtin::ParMap => {
                        let items = match &args[0] {
                            Value::List(v) => v.clone(),
                            other => {
                                return Err(WardError::runtime(
                                    "type",
                                    format!("par.map() expects list, got {}", other.type_name()),
                                ));
                            }
                        };
                        let fn_name = expect_str(&args[1])?;
                        let res = par_run_map(
                            items,
                            fn_name,
                            default_workers(),
                            None,
                            compiled,
                            effects,
                            globals,
                        )?;
                        Value::List(res)
                    }
                    Builtin::ParMapLimit => {
                        let items = match &args[0] {
                            Value::List(v) => v.clone(),
                            other => {
                                return Err(WardError::runtime(
                                    "type",
                                    format!(
                                        "par.map_limit() expects list, got {}",
                                        other.type_name()
                                    ),
                                ));
                            }
                        };
                        let fn_name = expect_str(&args[1])?;
                        let limit = clamp_workers(expect_int(&args[2])?)?;
                        let res =
                            par_run_map(items, fn_name, limit, None, compiled, effects, globals)?;
                        Value::List(res)
                    }
                    Builtin::ParMapTimeout => {
                        let items = match &args[0] {
                            Value::List(v) => v.clone(),
                            other => {
                                return Err(WardError::runtime(
                                    "type",
                                    format!(
                                        "par.map_timeout() expects list, got {}",
                                        other.type_name()
                                    ),
                                ));
                            }
                        };
                        let fn_name = expect_str(&args[1])?;
                        let ms = expect_int(&args[2])?;
                        if !(1..=MAX_TIMEOUT_MS).contains(&ms) {
                            return Err(WardError::runtime(
                                "limit",
                                format!("timeout_ms must be between 1 and {} ms", MAX_TIMEOUT_MS),
                            ));
                        }
                        let res = par_run_map(
                            items,
                            fn_name,
                            default_workers(),
                            Some(ms as u64),
                            compiled,
                            effects,
                            globals,
                        )?;
                        Value::List(res)
                    }
                    Builtin::ParFilter => {
                        let items = match &args[0] {
                            Value::List(v) => v.clone(),
                            other => {
                                return Err(WardError::runtime(
                                    "type",
                                    format!("par.filter() expects list, got {}", other.type_name()),
                                ));
                            }
                        };
                        let fn_name = expect_str(&args[1])?;
                        let preds = par_run_map(
                            items.clone(),
                            fn_name,
                            default_workers(),
                            None,
                            compiled,
                            effects,
                            globals,
                        )?;
                        let mut kept = Vec::new();
                        for (item, pred) in items.into_iter().zip(preds) {
                            match pred {
                                Value::Bool(true) => kept.push(item),
                                Value::Bool(false) => {}
                                other => {
                                    return Err(WardError::runtime(
                                        "type",
                                        format!(
                                            "par.filter() predicate must return bool, got {}",
                                            other.type_name()
                                        ),
                                    ));
                                }
                            }
                        }
                        Value::List(kept)
                    }
                    Builtin::ParExec => Value::List(par_run_exec(args[0].clone(), effects)?),
                    Builtin::TimeSleep => {
                        let ms = expect_int(&args[0])?;
                        if !(0..=MAX_SLEEP_MS).contains(&ms) {
                            return Err(WardError::runtime(
                                "limit",
                                format!(
                                    "time.sleep({}) must be between 0 and {} ms",
                                    ms, MAX_SLEEP_MS
                                ),
                            ));
                        }
                        let sleep_end = Instant::now() + Duration::from_millis(ms as u64);
                        loop {
                            if cancel.load(Ordering::Relaxed) {
                                return Err(WardError::runtime("par", "task cancelled"));
                            }
                            if let Some(dl) = deadline {
                                if Instant::now() >= dl {
                                    cancel.store(true, Ordering::Relaxed);
                                    return Err(WardError::runtime(
                                        "par",
                                        "parallel task timed out",
                                    ));
                                }
                            }
                            let now = Instant::now();
                            if now >= sleep_end {
                                break;
                            }
                            let rem = sleep_end - now;
                            thread::sleep(rem.min(Duration::from_millis(10)));
                        }
                        Value::Null
                    }
                    Builtin::MethodFilter => {
                        if args.len() != 2 {
                            return Err(WardError::runtime("type", "filter() expects 1 callback"));
                        }
                        let list = match &args[0] {
                            Value::List(l) => l.clone(),
                            other => {
                                return Err(WardError::runtime(
                                    "type",
                                    format!("filter() expects a list, got {}", other.type_name()),
                                ));
                            }
                        };
                        let (fidx, arity, caps) = match &args[1] {
                            Value::Closure {
                                fn_idx,
                                arity,
                                captures,
                            } => (*fn_idx, *arity, captures.clone()),
                            other => {
                                return Err(WardError::runtime(
                                    "type",
                                    format!(
                                        "filter() expects a closure, got {}",
                                        other.type_name()
                                    ),
                                ));
                            }
                        };
                        if arity != 1 {
                            return Err(WardError::runtime(
                                "type",
                                format!("filter() closure must take 1 argument, got {arity}"),
                            ));
                        }
                        let mut out = Vec::new();
                        for item in list {
                            let mut call_args = vec![item.clone()];
                            call_args.extend(caps.iter().cloned());
                            let res = run_vm(
                                compiled, effects, globals, fidx, call_args, cancel, deadline,
                            )?;
                            if !matches!(res, Value::Bool(false) | Value::Null) {
                                out.push(item);
                            }
                        }
                        Value::List(out)
                    }
                    Builtin::MethodMap => {
                        if args.len() != 2 {
                            return Err(WardError::runtime("type", "map() expects 1 callback"));
                        }
                        let list = match &args[0] {
                            Value::List(l) => l.clone(),
                            other => {
                                return Err(WardError::runtime(
                                    "type",
                                    format!("map() expects a list, got {}", other.type_name()),
                                ));
                            }
                        };
                        let (fidx, arity, caps) = match &args[1] {
                            Value::Closure {
                                fn_idx,
                                arity,
                                captures,
                            } => (*fn_idx, *arity, captures.clone()),
                            other => {
                                return Err(WardError::runtime(
                                    "type",
                                    format!("map() expects a closure, got {}", other.type_name()),
                                ));
                            }
                        };
                        if arity != 1 {
                            return Err(WardError::runtime(
                                "type",
                                format!("map() closure must take 1 argument, got {arity}"),
                            ));
                        }
                        let mut out = Vec::with_capacity(list.len());
                        for item in list {
                            let mut call_args = vec![item];
                            call_args.extend(caps.iter().cloned());
                            let res = run_vm(
                                compiled, effects, globals, fidx, call_args, cancel, deadline,
                            )?;
                            out.push(res);
                        }
                        Value::List(out)
                    }
                    other => call_builtin(*other, args, effects)?,
                };
                stack.push(ret);
                Ok(())
            }
            Op::MakeStruct(name, fnames) => {
                let start = stack.len() - fnames.len();
                let vals: Vec<Value> = stack.drain(start..).collect();
                let Some(def) = compiled.structs.get(name) else {
                    return Err(WardError::runtime(
                        "type",
                        format!("unknown struct '{}'", name),
                    ));
                };
                if fnames.len() != def.len() {
                    return Err(WardError::runtime(
                        "type",
                        format!(
                            "struct '{}' expects {} fields, got {}",
                            name,
                            def.len(),
                            fnames.len()
                        ),
                    ));
                }
                let mut map = BTreeMap::new();
                map.insert("__type__".to_string(), Value::Str(name.clone()));
                for (fname, val) in fnames.iter().zip(vals) {
                    let Some((_, want_ty)) = def.iter().find(|(dn, _)| dn == fname) else {
                        return Err(WardError::runtime(
                            "type",
                            format!("unknown field '{}' on struct '{}'", fname, name),
                        ));
                    };
                    if !struct_type_matches(want_ty, &val) {
                        return Err(WardError::runtime(
                            "type",
                            format!(
                                "struct '{}.{}' expects {}, got {}",
                                name,
                                fname,
                                want_ty,
                                val.type_name()
                            ),
                        ));
                    }
                    map.insert(fname.clone(), val);
                }
                stack.push(Value::Map(map));
                Ok(())
            }
            Op::MakeClosure {
                fn_idx,
                arity,
                capture_count,
            } => {
                let start = stack.len() - *capture_count;
                let captures: Vec<Value> = stack.drain(start..).collect();
                stack.push(Value::Closure {
                    fn_idx: *fn_idx,
                    arity: *arity,
                    captures,
                });
                Ok(())
            }
            Op::CallClosure(argc) => {
                let callee = stack.pop().unwrap();
                let (fidx, arity, caps) = match callee {
                    Value::Closure {
                        fn_idx,
                        arity,
                        captures,
                    } => (fn_idx, arity, captures),
                    other => {
                        return Err(WardError::runtime(
                            "type",
                            format!("value of type '{}' is not callable", other.type_name()),
                        ));
                    }
                };
                if *argc != arity {
                    return Err(WardError::runtime(
                        "type",
                        format!("closure expects {} argument(s), got {}", arity, argc),
                    ));
                }
                if frames.len() >= MAX_CALL_DEPTH {
                    return Err(WardError::runtime(
                        "limit",
                        format!("recursion depth limit ({}) exceeded", MAX_CALL_DEPTH),
                    ));
                }
                let new_base = stack.len() - *argc;
                stack.extend(caps);
                let need = compiled.fns[fidx].num_locals;
                if stack.len() - new_base < need {
                    stack.resize(new_base + need, Value::Null);
                }
                frames.push(Frame {
                    fn_idx: fidx,
                    ip: 0,
                    base: new_base,
                });
                Ok(())
            }
            Op::CallFn(fidx, argc) => {
                if frames.len() >= MAX_CALL_DEPTH {
                    return Err(WardError::runtime(
                        "limit",
                        format!("recursion depth limit ({}) exceeded", MAX_CALL_DEPTH),
                    ));
                }
                let new_base = stack.len() - *argc;
                let need = compiled.fns[*fidx].num_locals;
                if need > *argc {
                    stack.resize(new_base + need, Value::Null);
                }
                frames.push(Frame {
                    fn_idx: *fidx,
                    ip: 0,
                    base: new_base,
                });
                Ok(())
            }
            Op::Return => {
                let ret = stack.pop().unwrap();
                let popped = frames.pop().unwrap();
                stack.truncate(popped.base);
                if frames.is_empty() {
                    finished = Some(ret);
                } else {
                    stack.push(ret);
                }
                Ok(())
            }
        })();

        if let Some(val) = finished {
            return Ok(val);
        }
        if let Err(err) = step_res {
            handle_error(err, &mut handlers, &mut frames, &mut stack)?;
        }
    }
}

/// Exact ordering between an `i64` and an `f64` without precision loss on large integers.
fn cmp_int_float(i: i64, f: f64) -> Option<std::cmp::Ordering> {
    if f.is_nan() {
        return None;
    }
    // i64::MIN (-2^63) is exact in f64; i64::MAX + 1 (2^63) is exact in f64.
    const MIN_F: f64 = -9223372036854775808.0; // -2^63
    const MAX_EXCL_F: f64 = 9223372036854775808.0; // 2^63
    if f < MIN_F {
        return Some(std::cmp::Ordering::Greater);
    }
    if f >= MAX_EXCL_F {
        return Some(std::cmp::Ordering::Less);
    }
    let trunc = f.trunc() as i64;
    match i.cmp(&trunc) {
        std::cmp::Ordering::Equal => {
            let frac = f - f.trunc();
            if frac > 0.0 {
                Some(std::cmp::Ordering::Less)
            } else if frac < 0.0 {
                Some(std::cmp::Ordering::Greater)
            } else {
                Some(std::cmp::Ordering::Equal)
            }
        }
        ord => Some(ord),
    }
}

fn int_cmp<F: Fn(f64, f64) -> bool>(
    stack: &mut Vec<Value>,
    f: F,
    op: &str,
) -> Result<(), WardError> {
    let r = stack.pop().unwrap();
    let l = stack.pop().unwrap();
    let ord_res = |ord: Option<std::cmp::Ordering>| -> bool {
        match ord {
            Some(o) => match op {
                "<" => o.is_lt(),
                "<=" => o.is_le(),
                ">" => o.is_gt(),
                ">=" => o.is_ge(),
                _ => false,
            },
            None => false,
        }
    };
    match (l, r) {
        (Value::Int(a), Value::Int(b)) => {
            stack.push(Value::Bool(ord_res(Some(a.cmp(&b)))));
            Ok(())
        }
        (Value::Float(a), Value::Float(b)) => {
            stack.push(Value::Bool(f(a, b)));
            Ok(())
        }
        (Value::Int(a), Value::Float(b)) => {
            stack.push(Value::Bool(ord_res(cmp_int_float(a, b))));
            Ok(())
        }
        (Value::Float(a), Value::Int(b)) => {
            stack.push(Value::Bool(ord_res(
                cmp_int_float(b, a).map(|o| o.reverse()),
            )));
            Ok(())
        }
        (a, b) => Err(WardError::runtime(
            "type",
            format!(
                "cannot apply '{}' to {} and {}",
                op,
                a.type_name(),
                b.type_name()
            ),
        )),
    }
}

fn expect_str(val: &Value) -> Result<&str, WardError> {
    match val {
        Value::Str(s) => Ok(s.as_str()),
        other => Err(WardError::runtime(
            "type",
            format!("expected string, got {}", other.type_name()),
        )),
    }
}

fn expect_int(val: &Value) -> Result<i64, WardError> {
    match val {
        Value::Int(n) => Ok(*n),
        other => Err(WardError::runtime(
            "type",
            format!("expected int, got {}", other.type_name()),
        )),
    }
}

fn call_builtin(b: Builtin, args: Vec<Value>, effects: &Effects) -> Result<Value, WardError> {
    match b {
        Builtin::Print => {
            let parts: Vec<String> = args.iter().map(|v| v.to_string()).collect();
            println!("{}", parts.join(" "));
            Ok(Value::Null)
        }
        Builtin::Len => match &args[0] {
            Value::Str(s) => Ok(Value::Int(s.chars().count() as i64)),
            Value::List(l) => Ok(Value::Int(l.len() as i64)),
            Value::Map(m) => Ok(Value::Int(m.len() as i64)),
            other => Err(WardError::runtime(
                "type",
                format!(
                    "len() expects string, list, or map, got {}",
                    other.type_name()
                ),
            )),
        },
        Builtin::Exit => match args[0] {
            Value::Int(code) => Err(WardError::exit(code as i32)),
            ref other => Err(WardError::runtime(
                "type",
                format!("exit() expects int, got {}", other.type_name()),
            )),
        },
        Builtin::Range => {
            let (start, end) = if args.len() == 1 {
                (0, expect_int(&args[0])?)
            } else {
                (expect_int(&args[0])?, expect_int(&args[1])?)
            };
            let count = (end as i128) - (start as i128);
            if count > (MAX_RANGE_LEN as i128) {
                return Err(WardError::runtime(
                    "limit",
                    format!("range size {} exceeds limit {}", count, MAX_RANGE_LEN),
                ));
            }
            if count <= 0 {
                return Ok(Value::List(Vec::new()));
            }
            let out: Vec<Value> = (start..end).map(Value::Int).collect();
            Ok(Value::List(out))
        }
        Builtin::Cwd => {
            let dir = env::current_dir()
                .map_err(|e| WardError::runtime("io", format!("cwd() failed: {}", e)))?;
            Ok(Value::Str(dir.to_string_lossy().into_owned()))
        }
        Builtin::Which => match crate::effects::which_bin(expect_str(&args[0])?) {
            Some(p) => Ok(Value::Str(p)),
            None => Ok(Value::Null),
        },
        Builtin::FsRead => Ok(Value::Str(effects.fs_read(expect_str(&args[0])?)?)),
        Builtin::FsReadChunk => {
            let bytes = effects.fs_read_chunk(
                expect_str(&args[0])?,
                expect_int(&args[1])?,
                expect_int(&args[2])?,
            )?;
            Ok(Value::List(
                bytes.into_iter().map(|b| Value::Int(b as i64)).collect(),
            ))
        }
        Builtin::FsWriteBytes => {
            let list = match &args[1] {
                Value::List(items) => items,
                other => {
                    return Err(WardError::runtime(
                        "type",
                        format!(
                            "fs.write_bytes expects list of byte ints, got {}",
                            other.type_name()
                        ),
                    ));
                }
            };
            let mut bytes = Vec::with_capacity(list.len());
            for item in list {
                let n = expect_int(item)?;
                if !(0..=255).contains(&n) {
                    return Err(WardError::runtime(
                        "value",
                        format!("fs.write_bytes byte out of range 0..=255: {n}"),
                    ));
                }
                bytes.push(n as u8);
            }
            effects.fs_write_bytes(expect_str(&args[0])?, &bytes)?;
            Ok(Value::Null)
        }
        Builtin::FsExists => Ok(Value::Bool(effects.fs_exists(expect_str(&args[0])?)?)),
        Builtin::FsList => {
            let list = effects.fs_list(expect_str(&args[0])?)?;
            Ok(Value::List(list.into_iter().map(Value::Str).collect()))
        }
        Builtin::FsWrite => {
            effects.fs_write(expect_str(&args[0])?, expect_str(&args[1])?)?;
            Ok(Value::Null)
        }
        Builtin::FsMkdir => {
            effects.fs_mkdir(expect_str(&args[0])?)?;
            Ok(Value::Null)
        }
        Builtin::FsCopy => {
            effects.fs_copy(expect_str(&args[0])?, expect_str(&args[1])?)?;
            Ok(Value::Null)
        }
        Builtin::FsMove => {
            effects.fs_move(expect_str(&args[0])?, expect_str(&args[1])?)?;
            Ok(Value::Null)
        }
        Builtin::FsDelete => {
            effects.fs_delete(expect_str(&args[0])?)?;
            Ok(Value::Null)
        }
        Builtin::FsAppend => {
            effects.fs_append(expect_str(&args[0])?, expect_str(&args[1])?)?;
            Ok(Value::Null)
        }
        Builtin::FsStat => {
            let st = effects.fs_stat(expect_str(&args[0])?)?;
            let mut m = BTreeMap::new();
            m.insert("is_file".to_string(), Value::Bool(st.is_file));
            m.insert("is_dir".to_string(), Value::Bool(st.is_dir));
            m.insert("size".to_string(), Value::Int(st.size));
            Ok(Value::Map(m))
        }
        Builtin::FsGlob => {
            let list = effects.fs_glob(expect_str(&args[0])?, expect_str(&args[1])?)?;
            Ok(Value::List(list.into_iter().map(Value::Str).collect()))
        }
        Builtin::EnvGet => Ok(match effects.env_get(expect_str(&args[0])?)? {
            Some(v) => Value::Str(v),
            None => Value::Null,
        }),
        Builtin::HttpGet => {
            let res = effects.http_get(expect_str(&args[0])?)?;
            Ok(Value::Result {
                ok: res.ok,
                code: res.code,
                stdout: res.stdout,
                stderr: res.stderr,
            })
        }
        Builtin::HttpPost => {
            let res = effects.http_request(
                "POST",
                expect_str(&args[0])?,
                expect_str(&args[1])?,
                "application/json",
            )?;
            Ok(Value::Result {
                ok: res.ok,
                code: res.code,
                stdout: res.stdout,
                stderr: res.stderr,
            })
        }
        Builtin::HttpPut => {
            let res = effects.http_request(
                "PUT",
                expect_str(&args[0])?,
                expect_str(&args[1])?,
                "application/json",
            )?;
            Ok(Value::Result {
                ok: res.ok,
                code: res.code,
                stdout: res.stdout,
                stderr: res.stderr,
            })
        }
        Builtin::HttpDelete => {
            let res = effects.http_request("DELETE", expect_str(&args[0])?, "", "")?;
            Ok(Value::Result {
                ok: res.ok,
                code: res.code,
                stdout: res.stdout,
                stderr: res.stderr,
            })
        }
        Builtin::HttpRequest => {
            let res = effects.http_request(
                expect_str(&args[0])?,
                expect_str(&args[1])?,
                expect_str(&args[2])?,
                expect_str(&args[3])?,
            )?;
            Ok(Value::Result {
                ok: res.ok,
                code: res.code,
                stdout: res.stdout,
                stderr: res.stderr,
            })
        }
        Builtin::HttpServe => {
            let dir = expect_str(&args[0])?;
            let port = expect_int(&args[1])?;
            if !(1..=65535).contains(&port) {
                return Err(WardError::runtime(
                    "limit",
                    format!("http.serve port {} must be in 1..=65535", port),
                ));
            }
            effects.http_serve(dir, port as u16)?;
            Ok(Value::Null)
        }
        Builtin::JsonParse => json::parse(expect_str(&args[0])?),
        Builtin::JsonStringify => Ok(Value::Str(json::stringify(&args[0]))),
        Builtin::PathJoin => {
            let p = PathBuf::from(expect_str(&args[0])?).join(expect_str(&args[1])?);
            Ok(Value::Str(p.to_string_lossy().into_owned()))
        }
        Builtin::PathDirname => {
            let p = Path::new(expect_str(&args[0])?);
            Ok(Value::Str(
                p.parent()
                    .map(|x| x.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            ))
        }
        Builtin::PathBasename => {
            let p = Path::new(expect_str(&args[0])?);
            Ok(Value::Str(
                p.file_name()
                    .map(|x| x.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            ))
        }
        Builtin::PathExt => {
            let p = Path::new(expect_str(&args[0])?);
            Ok(Value::Str(
                p.extension()
                    .map(|x| x.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            ))
        }
        Builtin::PathAbs => {
            let p = crate::effects::normalize_for_policy(Path::new(expect_str(&args[0])?))?;
            Ok(Value::Str(p.to_string_lossy().into_owned()))
        }
        Builtin::TimeNow => {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;
            Ok(Value::Int(ms))
        }
        Builtin::TimeSleep => {
            let ms = expect_int(&args[0])?;
            if !(0..=MAX_SLEEP_MS).contains(&ms) {
                return Err(WardError::runtime(
                    "limit",
                    format!(
                        "time.sleep({}) must be between 0 and {} ms",
                        ms, MAX_SLEEP_MS
                    ),
                ));
            }
            thread::sleep(Duration::from_millis(ms as u64));
            Ok(Value::Null)
        }
        Builtin::CryptoSha256 => Ok(Value::Str(crypto::sha256_hex(expect_str(&args[0])?))),
        Builtin::RegexMatch => {
            let pat = expect_str(&args[0])?;
            let text = expect_str(&args[1])?;
            let re = regex::Regex::compile(pat).map_err(|e| WardError::runtime("regex", e))?;
            Ok(Value::Bool(re.is_match(text)))
        }
        Builtin::RegexFind => {
            let pat = expect_str(&args[0])?;
            let text = expect_str(&args[1])?;
            let re = regex::Regex::compile(pat).map_err(|e| WardError::runtime("regex", e))?;
            Ok(match re.find(text) {
                Some(s) => Value::Str(s),
                None => Value::Null,
            })
        }
        Builtin::RegexFindAll => {
            let pat = expect_str(&args[0])?;
            let text = expect_str(&args[1])?;
            let re = regex::Regex::compile(pat).map_err(|e| WardError::runtime("regex", e))?;
            Ok(Value::List(
                re.find_all(text).into_iter().map(Value::Str).collect(),
            ))
        }
        Builtin::RegexReplace => {
            let pat = expect_str(&args[0])?;
            let text = expect_str(&args[1])?;
            let repl = expect_str(&args[2])?;
            let re = regex::Regex::compile(pat).map_err(|e| WardError::runtime("regex", e))?;
            let out = re
                .replace_all(text, repl, MAX_STRING_BYTES)
                .map_err(|e| WardError::runtime("limit", e))?;
            Ok(Value::Str(out))
        }
        Builtin::ProcList => {
            let procs = effects.proc_list()?;
            let items = procs
                .into_iter()
                .map(|(pid, name)| {
                    let mut m = BTreeMap::new();
                    m.insert("pid".to_string(), Value::Int(pid));
                    m.insert("name".to_string(), Value::Str(name));
                    Value::Map(m)
                })
                .collect();
            Ok(Value::List(items))
        }
        Builtin::ProcKill => Ok(Value::Bool(effects.proc_kill(expect_int(&args[0])?)?)),
        Builtin::ExecTimeout => {
            let bin = expect_str(&args[0])?;
            let raw_args = match &args[1] {
                Value::List(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        out.push(expect_str(item)?.to_string());
                    }
                    out
                }
                other => {
                    return Err(WardError::runtime(
                        "type",
                        format!(
                            "exec_timeout() args must be a list of strings, got {}",
                            other.type_name()
                        ),
                    ));
                }
            };
            let ms = expect_int(&args[2])?;
            if !(1..=MAX_TIMEOUT_MS).contains(&ms) {
                return Err(WardError::runtime(
                    "limit",
                    format!("timeout_ms must be between 1 and {} ms", MAX_TIMEOUT_MS),
                ));
            }
            let res = effects.exec_with_timeout(bin, &raw_args, Some(ms as u64))?;
            Ok(Value::Result {
                ok: res.ok,
                code: res.code,
                stdout: res.stdout,
                stderr: res.stderr,
            })
        }
        Builtin::ParMap
        | Builtin::ParMapLimit
        | Builtin::ParMapTimeout
        | Builtin::ParFilter
        | Builtin::ParExec => unreachable!("handled in VM loop"),
        Builtin::Exec => {
            let bin = expect_str(&args[0])?;
            let raw_args = match &args[1] {
                Value::List(items) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        out.push(expect_str(item)?.to_string());
                    }
                    out
                }
                other => {
                    return Err(WardError::runtime(
                        "type",
                        format!(
                            "exec() args must be a list of strings, got {}",
                            other.type_name()
                        ),
                    ));
                }
            };
            let res = effects.exec(bin, &raw_args)?;
            Ok(Value::Result {
                ok: res.ok,
                code: res.code,
                stdout: res.stdout,
                stderr: res.stderr,
            })
        }
        Builtin::MethodEndsWith => Ok(Value::Bool(
            expect_str(&args[0])?.ends_with(expect_str(&args[1])?),
        )),
        Builtin::MethodStartsWith => Ok(Value::Bool(
            expect_str(&args[0])?.starts_with(expect_str(&args[1])?),
        )),
        Builtin::MethodContains => Ok(Value::Bool(
            expect_str(&args[0])?.contains(expect_str(&args[1])?),
        )),
        Builtin::MethodTrim => Ok(Value::Str(expect_str(&args[0])?.trim().to_string())),
        Builtin::MethodLower => Ok(Value::Str(expect_str(&args[0])?.to_lowercase())),
        Builtin::MethodUpper => Ok(Value::Str(expect_str(&args[0])?.to_uppercase())),
        Builtin::MethodLines => Ok(Value::List(
            expect_str(&args[0])?
                .lines()
                .map(|l| Value::Str(l.to_string()))
                .collect(),
        )),
        Builtin::MethodReplace => Ok(Value::Str(
            expect_str(&args[0])?.replace(expect_str(&args[1])?, expect_str(&args[2])?),
        )),
        Builtin::MethodLen => match &args[0] {
            Value::Str(s) => Ok(Value::Int(s.chars().count() as i64)),
            Value::List(l) => Ok(Value::Int(l.len() as i64)),
            Value::Map(m) => Ok(Value::Int(m.len() as i64)),
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'len'", other.type_name()),
            )),
        },
        Builtin::MethodSplit => {
            let s = expect_str(&args[0])?;
            let sep = expect_str(&args[1])?;
            Ok(Value::List(
                s.split(sep).map(|p| Value::Str(p.to_string())).collect(),
            ))
        }
        Builtin::MethodJoin => match &args[0] {
            Value::List(items) => {
                let sep = expect_str(&args[1])?;
                let parts: Vec<String> = items.iter().map(|v| v.to_string()).collect();
                Ok(Value::Str(parts.join(sep)))
            }
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'join'", other.type_name()),
            )),
        },
        Builtin::MethodSort => match &args[0] {
            Value::List(items) => {
                let mut out = items.clone();
                if out.iter().all(|v| matches!(v, Value::Int(_))) {
                    out.sort_by_key(|v| match v {
                        Value::Int(n) => *n,
                        _ => 0,
                    });
                } else {
                    out.sort_by_key(|v| v.to_string());
                }
                Ok(Value::List(out))
            }
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'sort'", other.type_name()),
            )),
        },
        Builtin::MethodReverse => match &args[0] {
            Value::List(items) => {
                let mut out = items.clone();
                out.reverse();
                Ok(Value::List(out))
            }
            Value::Str(s) => Ok(Value::Str(s.chars().rev().collect())),
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'reverse'", other.type_name()),
            )),
        },
        Builtin::MethodUnique => match &args[0] {
            Value::List(items) => {
                let mut out: Vec<Value> = Vec::new();
                for item in items {
                    if !out.iter().any(|x| x.eq_val(item)) {
                        out.push(item.clone());
                    }
                }
                Ok(Value::List(out))
            }
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'unique'", other.type_name()),
            )),
        },
        Builtin::MethodPush => match &args[0] {
            Value::List(items) => {
                let mut out = items.clone();
                out.push(args[1].clone());
                Ok(Value::List(out))
            }
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'push'", other.type_name()),
            )),
        },
        Builtin::MethodSlice => {
            let start = expect_int(&args[1])?.max(0) as usize;
            let end = expect_int(&args[2])?.max(0) as usize;
            match &args[0] {
                Value::List(items) => {
                    let s = start.min(items.len());
                    let e = end.min(items.len()).max(s);
                    Ok(Value::List(items[s..e].to_vec()))
                }
                Value::Str(text) => {
                    let chars: Vec<char> = text.chars().collect();
                    let s = start.min(chars.len());
                    let e = end.min(chars.len()).max(s);
                    Ok(Value::Str(chars[s..e].iter().collect()))
                }
                other => Err(WardError::runtime(
                    "type",
                    format!("type {} has no method 'slice'", other.type_name()),
                )),
            }
        }
        Builtin::MethodKeys => match &args[0] {
            Value::Map(m) => Ok(Value::List(m.keys().cloned().map(Value::Str).collect())),
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'keys'", other.type_name()),
            )),
        },
        Builtin::MethodValues => match &args[0] {
            Value::Map(m) => Ok(Value::List(m.values().cloned().collect())),
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'values'", other.type_name()),
            )),
        },
        Builtin::MethodHas => match &args[0] {
            Value::Map(m) => Ok(Value::Bool(m.contains_key(expect_str(&args[1])?))),
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'has'", other.type_name()),
            )),
        },
        Builtin::MethodFilter | Builtin::MethodMap => unreachable!(),
    }
}

fn struct_type_matches(want: &str, val: &Value) -> bool {
    match want {
        "any" => true,
        "int" => matches!(val, Value::Int(_)),
        "float" => matches!(val, Value::Float(_) | Value::Int(_)),
        "str" | "string" => matches!(val, Value::Str(_)),
        "bool" => matches!(val, Value::Bool(_)),
        "list" => matches!(val, Value::List(_)),
        "map" => matches!(val, Value::Map(_)),
        "null" => matches!(val, Value::Null),
        other => match val {
            Value::Map(m) => matches!(m.get("__type__"), Some(Value::Str(t)) if t == other),
            _ => false,
        },
    }
}

fn collect_free_vars(stmts: &[Stmt], params: &[String], out: &mut Vec<String>) {
    let mut bound: Vec<String> = params.to_vec();
    for s in stmts {
        collect_free_vars_stmt(s, &mut bound, out);
    }
}

fn collect_free_vars_stmt(stmt: &Stmt, bound: &mut Vec<String>, out: &mut Vec<String>) {
    match stmt {
        Stmt::Let { name, expr, .. } => {
            collect_free_vars_expr(expr, bound, out);
            bound.push(name.clone());
        }
        Stmt::Assign { name, expr, .. } => {
            if !bound.contains(name) && !out.contains(name) {
                out.push(name.clone());
            }
            collect_free_vars_expr(expr, bound, out);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
        } => {
            collect_free_vars_expr(cond, bound, out);
            for s in then_body {
                collect_free_vars_stmt(s, bound, out);
            }
            if let Some(eb) = else_body {
                for s in eb {
                    collect_free_vars_stmt(s, bound, out);
                }
            }
        }
        Stmt::For { var, iter, body } => {
            collect_free_vars_expr(iter, bound, out);
            let mut inner = bound.clone();
            inner.push(var.clone());
            for s in body {
                collect_free_vars_stmt(s, &mut inner, out);
            }
        }
        Stmt::While { cond, body } => {
            collect_free_vars_expr(cond, bound, out);
            for s in body {
                collect_free_vars_stmt(s, bound, out);
            }
        }
        Stmt::Try {
            try_body,
            err_var,
            catch_body,
        } => {
            for s in try_body {
                collect_free_vars_stmt(s, bound, out);
            }
            let mut inner = bound.clone();
            inner.push(err_var.clone());
            for s in catch_body {
                collect_free_vars_stmt(s, &mut inner, out);
            }
        }
        Stmt::Return { expr: Some(e), .. } | Stmt::Expr(e) => {
            collect_free_vars_expr(e, bound, out);
        }
        Stmt::Return { expr: None, .. }
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::Fn { .. }
        | Stmt::Struct { .. } => {}
    }
}

fn collect_free_vars_expr(expr: &Expr, bound: &[String], out: &mut Vec<String>) {
    match expr {
        Expr::Var(name, _) => {
            if !bound.contains(name) && !out.contains(name) {
                out.push(name.clone());
            }
        }
        Expr::List(items, _) => {
            for e in items {
                collect_free_vars_expr(e, bound, out);
            }
        }
        Expr::StructInit { fields, .. } => {
            for (_, e) in fields {
                collect_free_vars_expr(e, bound, out);
            }
        }
        Expr::Lambda { params, body, .. } => {
            let mut inner = bound.to_vec();
            inner.extend(params.iter().cloned());
            for s in body {
                collect_free_vars_stmt(s, &mut inner, out);
            }
        }
        Expr::Call { callee, args, .. } => {
            if !bound.contains(callee) && !out.contains(callee) && !callee.contains('.') {
                out.push(callee.clone());
            }
            for e in args {
                collect_free_vars_expr(e, bound, out);
            }
        }
        Expr::MethodCall { target, args, .. } => {
            collect_free_vars_expr(target, bound, out);
            for e in args {
                collect_free_vars_expr(e, bound, out);
            }
        }
        Expr::Field { target, .. } | Expr::Unary { expr: target, .. } => {
            collect_free_vars_expr(target, bound, out);
        }
        Expr::Index { target, index, .. } => {
            collect_free_vars_expr(target, bound, out);
            collect_free_vars_expr(index, bound, out);
        }
        Expr::Binary { left, right, .. } => {
            collect_free_vars_expr(left, bound, out);
            collect_free_vars_expr(right, bound, out);
        }
        Expr::Int(_, _)
        | Expr::Float(_, _)
        | Expr::Bool(_, _)
        | Expr::Str(_, _)
        | Expr::Null(_) => {}
    }
}
