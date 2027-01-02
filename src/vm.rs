use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ast::{BinOp, Expr, Program, Stmt, UnOp, WardError};
use crate::crypto;
use crate::effects::Effects;
use crate::json;
use crate::regex;

pub const DEFAULT_MAX_STEPS: u64 = 5_000_000;
/// Upper bound on configurable step limit (`--max-steps`) to keep runs bounded.
pub const HARD_MAX_STEPS: u64 = 5_000_000_000;
/// Default wall-clock budget for one Ward evaluation (`--max-wall-ms` overrides).
pub const DEFAULT_MAX_WALL_MS: u64 = 60_000;
pub const HARD_MAX_WALL_MS: u64 = 86_400_000;
const MAX_CALL_DEPTH: usize = 64;
const MAX_VALUE_DEPTH: usize = 128;
const MAX_VALUE_NODES: usize = 100_000;
const MAX_PAR_ACTIVE_WORKERS: usize = 64;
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
        self.fmt_limited(f, 0)
    }
}

impl Value {
    fn fmt_limited(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        if depth > MAX_VALUE_DEPTH {
            return write!(f, "...");
        }
        match self {
            Value::Int(n) => write!(f, "{}", n),
            Value::Float(n) => write!(f, "{:?}", n),
            Value::Bool(b) => write!(f, "{}", b),
            Value::Str(s) => write!(f, "{}", s),
            Value::List(items) => {
                let parts: Vec<String> =
                    items.iter().map(|v| v.fmt_limited_str(depth + 1)).collect();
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

    fn fmt_limited_str(&self, depth: usize) -> String {
        if depth > MAX_VALUE_DEPTH {
            return "...".to_string();
        }
        match self {
            Value::List(items) => {
                let parts: Vec<String> =
                    items.iter().map(|v| v.fmt_limited_str(depth + 1)).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Map(_) => {
                if depth >= 16 {
                    "{...}".to_string()
                } else {
                    json::stringify(self)
                }
            }
            other => other.to_string(),
        }
    }
}

/// Shared absolute execution budget for a single Ward evaluation. The same
/// instance is threaded through `map`/`filter` callbacks and every `par.*`
/// worker so step and wall-clock limits cannot be reset by recursion.
struct RunBudget {
    steps: AtomicU64,
    max_steps: u64,
    wall_limit_ms: u64,
    deadline: Instant,
}

impl RunBudget {
    fn new(max_steps: u64, wall_limit_ms: u64) -> Self {
        let bounded_steps = max_steps.min(HARD_MAX_STEPS);
        let bounded_wall = wall_limit_ms.clamp(1, HARD_MAX_WALL_MS);
        RunBudget {
            steps: AtomicU64::new(0),
            max_steps: bounded_steps,
            wall_limit_ms: bounded_wall,
            deadline: Instant::now() + Duration::from_millis(bounded_wall),
        }
    }

    #[inline]
    fn step(&self) -> Result<(), WardError> {
        let used = self.steps.fetch_add(1, Ordering::Relaxed) + 1;
        if used > self.max_steps {
            return Err(WardError::runtime(
                "limit",
                format!("execution step limit ({}) exceeded", self.max_steps),
            ));
        }
        Ok(())
    }

    fn check_wall(&self) -> Result<(), WardError> {
        if Instant::now() >= self.deadline {
            return Err(WardError::runtime(
                "limit",
                format!(
                    "execution wall-clock limit ({} ms) exceeded",
                    self.wall_limit_ms
                ),
            ));
        }
        Ok(())
    }

    fn remaining_wall_ms(&self) -> Result<u64, WardError> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(WardError::runtime(
                "limit",
                format!(
                    "execution wall-clock limit ({} ms) exceeded",
                    self.wall_limit_ms
                ),
            ));
        }
        Ok((self.deadline - now).as_millis().max(1) as u64)
    }
}

const MAX_CALLBACK_REENTRY_DEPTH: usize = 16;

thread_local! {
    static CALLBACK_REENTRY_DEPTH: Cell<usize> = const { Cell::new(0) };
    static PAR_CALL_DEPTH: Cell<usize> = const { Cell::new(0) };
}

static ACTIVE_PAR_WORKERS: AtomicUsize = AtomicUsize::new(0);

struct ActiveWorkersGuard(usize);

impl Drop for ActiveWorkersGuard {
    fn drop(&mut self) {
        ACTIVE_PAR_WORKERS.fetch_sub(self.0, Ordering::SeqCst);
    }
}

/// Iterative nesting-depth and total-node-count check so hostile deeply-nested
/// or exponentially-duplicated values cannot exhaust stack or RAM.
fn check_value_limits(
    root: &Value,
    max_depth: usize,
    max_nodes: usize,
) -> Result<usize, WardError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 0)];
    let mut nodes: usize = 0;
    while let Some((v, d)) = stack.pop() {
        if d > max_depth {
            return Err(WardError::runtime(
                "limit",
                format!("value nesting depth limit ({}) exceeded", MAX_VALUE_DEPTH),
            ));
        }
        nodes += 1;
        if nodes > max_nodes {
            return Err(WardError::runtime(
                "limit",
                format!("value node count limit ({}) exceeded", MAX_VALUE_NODES),
            ));
        }
        match v {
            Value::List(items) => {
                for item in items {
                    stack.push((item, d + 1));
                }
            }
            Value::Map(map) => {
                for item in map.values() {
                    stack.push((item, d + 1));
                }
            }
            Value::Closure { captures, .. } => {
                for item in captures {
                    stack.push((item, d + 1));
                }
            }
            _ => {}
        }
    }
    Ok(nodes)
}

/// Builds a canonical hash key for `unique()` that agrees with `Value::eq_val`
/// (including int/float equality) in amortized O(size) per element. Returns
/// `None` for values whose `eq_val` is always false (closures/results/NaN), so
/// callers always keep them just like the previous linear scan did.
fn unique_key(v: &Value, out: &mut String) -> bool {
    match v {
        Value::Int(n) => {
            out.push_str("n:");
            out.push_str(&n.to_string());
            out.push(';');
            true
        }
        Value::Float(f) => {
            if f.is_nan() {
                return false;
            }
            if *f == 0.0 {
                out.push_str("n:0;");
                return true;
            }
            if f.is_finite()
                && f.fract() == 0.0
                && *f >= -9_223_372_036_854_775_808.0
                && *f < 9_223_372_036_854_775_808.0
            {
                out.push_str("n:");
                out.push_str(&(*f as i64).to_string());
                out.push(';');
            } else {
                out.push_str("f:");
                out.push_str(&format!("{:016x}", f.to_bits()));
                out.push(';');
            }
            true
        }
        Value::Bool(b) => {
            out.push_str(if *b { "b:1;" } else { "b:0;" });
            true
        }
        Value::Str(s) => {
            out.push('s');
            out.push_str(&s.len().to_string());
            out.push(':');
            out.push_str(s);
            out.push(';');
            true
        }
        Value::Null => {
            out.push_str("z;");
            true
        }
        Value::List(items) => {
            out.push_str("l[");
            for item in items {
                if !unique_key(item, out) {
                    return false;
                }
            }
            out.push_str("];");
            true
        }
        Value::Map(map) => {
            out.push_str("m{");
            for (k, val) in map {
                out.push('s');
                out.push_str(&k.len().to_string());
                out.push(':');
                out.push_str(k);
                out.push(';');
                if !unique_key(val, out) {
                    return false;
                }
            }
            out.push_str("};");
            true
        }
        Value::Result { .. } | Value::Closure { .. } => false,
    }
}

fn numeric_cmp(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Some(x.cmp(y)),
        (Value::Float(x), Value::Float(y)) => Some(x.total_cmp(y)),
        (Value::Int(x), Value::Float(y)) => {
            Some(cmp_int_float(*x, *y).unwrap_or_else(|| (*x as f64).total_cmp(y)))
        }
        (Value::Float(x), Value::Int(y)) => Some(
            cmp_int_float(*y, *x)
                .map(|o| o.reverse())
                .unwrap_or_else(|| x.total_cmp(&(*y as f64))),
        ),
        _ => None,
    }
}

fn push_bounded(out: &mut String, s: &str, max: usize) -> Result<(), WardError> {
    if out.len().saturating_add(s.len()) > max {
        return Err(WardError::runtime(
            "limit",
            format!("string result exceeds limit ({} bytes)", max),
        ));
    }
    out.push_str(s);
    Ok(())
}

fn replace_bounded(
    hay: &str,
    needle: &str,
    replacement: &str,
    max: usize,
) -> Result<String, WardError> {
    let mut out = String::new();
    if needle.is_empty() {
        for ch in hay.chars() {
            push_bounded(&mut out, replacement, max)?;
            let mut buf = [0u8; 4];
            push_bounded(&mut out, ch.encode_utf8(&mut buf), max)?;
        }
        push_bounded(&mut out, replacement, max)?;
        return Ok(out);
    }
    let mut last = 0usize;
    for (idx, _) in hay.match_indices(needle) {
        push_bounded(&mut out, &hay[last..idx], max)?;
        push_bounded(&mut out, replacement, max)?;
        last = idx + needle.len();
    }
    push_bounded(&mut out, &hay[last..], max)?;
    Ok(out)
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

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum CmpOp {
    Lt = 0,
    Le = 1,
    Gt = 2,
    Ge = 3,
    Eq = 4,
    Ne = 5,
}

impl CmpOp {
    pub(crate) fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Lt),
            1 => Some(Self::Le),
            2 => Some(Self::Gt),
            3 => Some(Self::Ge),
            4 => Some(Self::Eq),
            5 => Some(Self::Ne),
            _ => None,
        }
    }

    #[inline(always)]
    fn eval_i64(self, a: i64, b: i64) -> bool {
        match self {
            Self::Lt => a < b,
            Self::Le => a <= b,
            Self::Gt => a > b,
            Self::Ge => a >= b,
            Self::Eq => a == b,
            Self::Ne => a != b,
        }
    }

    fn eval_val(self, a: &Value, b: i64) -> Result<bool, WardError> {
        match (self, a) {
            (cmp, Value::Int(x)) => Ok(cmp.eval_i64(*x, b)),
            (Self::Eq, other) => Ok(other.eq_val(&Value::Int(b))),
            (Self::Ne, other) => Ok(!other.eq_val(&Value::Int(b))),
            (cmp, Value::Float(x)) => {
                let ord = cmp_int_float(b, *x).map(|o| o.reverse());
                Ok(match ord {
                    Some(o) => match cmp {
                        Self::Lt => o.is_lt(),
                        Self::Le => o.is_le(),
                        Self::Gt => o.is_gt(),
                        Self::Ge => o.is_ge(),
                        _ => false,
                    },
                    None => false,
                })
            }
            (cmp, other) => {
                let op_str = match cmp {
                    Self::Lt => "<",
                    Self::Le => "<=",
                    Self::Gt => ">",
                    Self::Ge => ">=",
                    _ => "==",
                };
                Err(WardError::runtime(
                    "type",
                    format!("cannot apply '{}' to {} and int", op_str, other.type_name()),
                ))
            }
        }
    }
}

#[derive(Copy, Clone, Debug)]
#[repr(u8)]
pub(crate) enum Builtin {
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
    Assert,
    AssertEq,
    AssertNe,
    PsCall,
}

impl Builtin {
    pub(crate) fn to_u8(self) -> u8 {
        self as u8
    }

    pub(crate) fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            x if x == Self::Print as u8 => Self::Print,
            x if x == Self::Len as u8 => Self::Len,
            x if x == Self::Exit as u8 => Self::Exit,
            x if x == Self::Range as u8 => Self::Range,
            x if x == Self::Cwd as u8 => Self::Cwd,
            x if x == Self::Which as u8 => Self::Which,
            x if x == Self::FsRead as u8 => Self::FsRead,
            x if x == Self::FsReadChunk as u8 => Self::FsReadChunk,
            x if x == Self::FsWrite as u8 => Self::FsWrite,
            x if x == Self::FsWriteBytes as u8 => Self::FsWriteBytes,
            x if x == Self::FsList as u8 => Self::FsList,
            x if x == Self::FsExists as u8 => Self::FsExists,
            x if x == Self::FsMkdir as u8 => Self::FsMkdir,
            x if x == Self::FsCopy as u8 => Self::FsCopy,
            x if x == Self::FsMove as u8 => Self::FsMove,
            x if x == Self::FsDelete as u8 => Self::FsDelete,
            x if x == Self::FsAppend as u8 => Self::FsAppend,
            x if x == Self::FsStat as u8 => Self::FsStat,
            x if x == Self::FsGlob as u8 => Self::FsGlob,
            x if x == Self::EnvGet as u8 => Self::EnvGet,
            x if x == Self::HttpGet as u8 => Self::HttpGet,
            x if x == Self::HttpPost as u8 => Self::HttpPost,
            x if x == Self::HttpPut as u8 => Self::HttpPut,
            x if x == Self::HttpDelete as u8 => Self::HttpDelete,
            x if x == Self::HttpRequest as u8 => Self::HttpRequest,
            x if x == Self::HttpServe as u8 => Self::HttpServe,
            x if x == Self::JsonParse as u8 => Self::JsonParse,
            x if x == Self::JsonStringify as u8 => Self::JsonStringify,
            x if x == Self::PathJoin as u8 => Self::PathJoin,
            x if x == Self::PathDirname as u8 => Self::PathDirname,
            x if x == Self::PathBasename as u8 => Self::PathBasename,
            x if x == Self::PathExt as u8 => Self::PathExt,
            x if x == Self::PathAbs as u8 => Self::PathAbs,
            x if x == Self::TimeNow as u8 => Self::TimeNow,
            x if x == Self::TimeSleep as u8 => Self::TimeSleep,
            x if x == Self::CryptoSha256 as u8 => Self::CryptoSha256,
            x if x == Self::RegexMatch as u8 => Self::RegexMatch,
            x if x == Self::RegexFind as u8 => Self::RegexFind,
            x if x == Self::RegexFindAll as u8 => Self::RegexFindAll,
            x if x == Self::RegexReplace as u8 => Self::RegexReplace,
            x if x == Self::ProcList as u8 => Self::ProcList,
            x if x == Self::ProcKill as u8 => Self::ProcKill,
            x if x == Self::ParMap as u8 => Self::ParMap,
            x if x == Self::ParMapLimit as u8 => Self::ParMapLimit,
            x if x == Self::ParMapTimeout as u8 => Self::ParMapTimeout,
            x if x == Self::ParFilter as u8 => Self::ParFilter,
            x if x == Self::ParExec as u8 => Self::ParExec,
            x if x == Self::ExecTimeout as u8 => Self::ExecTimeout,
            x if x == Self::Exec as u8 => Self::Exec,
            x if x == Self::MethodEndsWith as u8 => Self::MethodEndsWith,
            x if x == Self::MethodStartsWith as u8 => Self::MethodStartsWith,
            x if x == Self::MethodContains as u8 => Self::MethodContains,
            x if x == Self::MethodTrim as u8 => Self::MethodTrim,
            x if x == Self::MethodLower as u8 => Self::MethodLower,
            x if x == Self::MethodUpper as u8 => Self::MethodUpper,
            x if x == Self::MethodLines as u8 => Self::MethodLines,
            x if x == Self::MethodReplace as u8 => Self::MethodReplace,
            x if x == Self::MethodLen as u8 => Self::MethodLen,
            x if x == Self::MethodSplit as u8 => Self::MethodSplit,
            x if x == Self::MethodJoin as u8 => Self::MethodJoin,
            x if x == Self::MethodSort as u8 => Self::MethodSort,
            x if x == Self::MethodReverse as u8 => Self::MethodReverse,
            x if x == Self::MethodUnique as u8 => Self::MethodUnique,
            x if x == Self::MethodPush as u8 => Self::MethodPush,
            x if x == Self::MethodSlice as u8 => Self::MethodSlice,
            x if x == Self::MethodKeys as u8 => Self::MethodKeys,
            x if x == Self::MethodValues as u8 => Self::MethodValues,
            x if x == Self::MethodHas as u8 => Self::MethodHas,
            x if x == Self::MethodFilter as u8 => Self::MethodFilter,
            x if x == Self::MethodMap as u8 => Self::MethodMap,
            x if x == Self::Assert as u8 => Self::Assert,
            x if x == Self::AssertEq as u8 => Self::AssertEq,
            x if x == Self::AssertNe as u8 => Self::AssertNe,
            x if x == Self::PsCall as u8 => Self::PsCall,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Op {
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
    // Superinstructions for tight loops and recursive functions.
    IncLocal(usize, i64),
    IncGlobal(usize, i64),
    AddLocalLocal(usize, usize),
    AddGlobalGlobal(usize, usize),
    AddLocalConst(usize, i64),
    SubLocalConst(usize, i64),
    JumpIfLocalCmpFalse {
        slot: usize,
        cmp: CmpOp,
        val: i64,
        target: usize,
    },
    JumpIfGlobalCmpFalse {
        idx: usize,
        cmp: CmpOp,
        val: i64,
        target: usize,
    },
    ReturnLocal(usize),
}

pub(crate) struct CompiledFn {
    pub(crate) code: Vec<Op>,
    pub(crate) num_locals: usize,
    pub(crate) arity: usize,
}

type PendingLambda = (Vec<String>, Vec<String>, Vec<Stmt>);

pub struct CompiledProgram {
    pub(crate) fn_indices: HashMap<String, usize>,
    pub(crate) structs: HashMap<String, Vec<(String, String)>>,
    pub(crate) num_globals: usize,
    pub(crate) fns: Vec<CompiledFn>,
}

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
            | Op::JumpIfLocalCmpFalse { target: t, .. }
            | Op::JumpIfGlobalCmpFalse { target: t, .. }
            | Op::EnterTry { catch_ip: t, .. }
            | Op::IterNext { exit: t, .. } => *t = target,
            _ => unreachable!("patch called on non-jump op"),
        }
    }

    fn emit_jump_if_false(&mut self, cond: &Expr) -> Result<usize, WardError> {
        if let Expr::Binary {
            op, left, right, ..
        } = cond
        {
            let cmp = match op {
                BinOp::Lt => Some(CmpOp::Lt),
                BinOp::Le => Some(CmpOp::Le),
                BinOp::Gt => Some(CmpOp::Gt),
                BinOp::Ge => Some(CmpOp::Ge),
                BinOp::Eq => Some(CmpOp::Eq),
                BinOp::Ne => Some(CmpOp::Ne),
                _ => None,
            };
            if let (Some(cmp), Expr::Var(name, _), Expr::Int(val, _)) =
                (cmp, left.as_ref(), right.as_ref())
            {
                if let Some((slot, _)) = self.resolve_local(name) {
                    return Ok(self.emit(Op::JumpIfLocalCmpFalse {
                        slot,
                        cmp,
                        val: *val,
                        target: 0,
                    }));
                } else if let Some(&(idx, _)) = self.compiler.global_indices.get(name) {
                    return Ok(self.emit(Op::JumpIfGlobalCmpFalse {
                        idx,
                        cmp,
                        val: *val,
                        target: 0,
                    }));
                }
            }
        }
        self.compile_expr(cond)?;
        Ok(self.emit(Op::JumpIfFalse(0)))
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
                // Check mutability & resolve target before emitting superinstructions.
                let target_loc = if let Some((slot, mutable)) = self.resolve_local(name) {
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
                    Some((true, slot))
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
                    Some((false, gidx))
                } else {
                    None
                };

                let Some((is_local, dst)) = target_loc else {
                    return Err(WardError::new(
                        *span,
                        "runtime",
                        format!("cannot assign to undefined variable '{}'", name),
                    ));
                };

                // Superinstructions: x = x + const, x = x - const, x = x + y
                if let Expr::Binary {
                    op, left, right, ..
                } = expr
                {
                    if let Expr::Var(lhs, _) = left.as_ref() {
                        if lhs == name {
                            if let Expr::Int(k, _) = right.as_ref() {
                                if *op == BinOp::Add {
                                    self.emit(if is_local {
                                        Op::IncLocal(dst, *k)
                                    } else {
                                        Op::IncGlobal(dst, *k)
                                    });
                                    return Ok(());
                                }
                                if *op == BinOp::Sub && *k != i64::MIN {
                                    self.emit(if is_local {
                                        Op::IncLocal(dst, -*k)
                                    } else {
                                        Op::IncGlobal(dst, -*k)
                                    });
                                    return Ok(());
                                }
                            } else if let Expr::Var(rhs, _) = right.as_ref() {
                                if *op == BinOp::Add {
                                    if is_local {
                                        if let Some((src, _)) = self.resolve_local(rhs) {
                                            self.emit(Op::AddLocalLocal(dst, src));
                                            return Ok(());
                                        }
                                    } else if self.resolve_local(rhs).is_none() {
                                        if let Some(&(src, _)) =
                                            self.compiler.global_indices.get(rhs)
                                        {
                                            self.emit(Op::AddGlobalGlobal(dst, src));
                                            return Ok(());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                self.compile_expr(expr)?;
                self.emit(if is_local {
                    Op::StoreLocal(dst)
                } else {
                    Op::StoreGlobal(dst)
                });
                Ok(())
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let j_else = self.emit_jump_if_false(cond)?;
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
                let j_exit = self.emit_jump_if_false(cond)?;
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
                if self.try_depth == 0 {
                    if let Some(Expr::Var(name, _)) = expr {
                        if let Some((slot, _)) = self.resolve_local(name) {
                            self.emit(Op::ReturnLocal(slot));
                            return Ok(());
                        }
                    }
                }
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
                match (op, expr.as_ref()) {
                    (UnOp::Not, Expr::Bool(b, _)) => {
                        self.emit(Op::Const(Value::Bool(!*b)));
                        return Ok(());
                    }
                    (UnOp::Neg, Expr::Int(n, _)) => {
                        if let Some(v) = n.checked_neg() {
                            self.emit(Op::Const(Value::Int(v)));
                            return Ok(());
                        }
                    }
                    (UnOp::Neg, Expr::Float(f, _)) => {
                        self.emit(Op::Const(Value::Float(-*f)));
                        return Ok(());
                    }
                    _ => {}
                }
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
                // Constant folding for literal integer / bool expressions (overflow-safe).
                if let (Expr::Int(a, _), Expr::Int(b, _)) = (left.as_ref(), right.as_ref()) {
                    let folded = match op {
                        BinOp::Add => a.checked_add(*b).map(Value::Int),
                        BinOp::Sub => a.checked_sub(*b).map(Value::Int),
                        BinOp::Mul => a.checked_mul(*b).map(Value::Int),
                        BinOp::Div if *b != 0 => a.checked_div(*b).map(Value::Int),
                        BinOp::Eq => Some(Value::Bool(a == b)),
                        BinOp::Ne => Some(Value::Bool(a != b)),
                        BinOp::Lt => Some(Value::Bool(a < b)),
                        BinOp::Le => Some(Value::Bool(a <= b)),
                        BinOp::Gt => Some(Value::Bool(a > b)),
                        BinOp::Ge => Some(Value::Bool(a >= b)),
                        _ => None,
                    };
                    if let Some(v) = folded {
                        self.emit(Op::Const(v));
                        return Ok(());
                    }
                }
                if let (Expr::Bool(a, _), Expr::Bool(b, _)) = (left.as_ref(), right.as_ref()) {
                    let folded = match op {
                        BinOp::Eq => Some(Value::Bool(a == b)),
                        BinOp::Ne => Some(Value::Bool(a != b)),
                        BinOp::And => Some(Value::Bool(*a && *b)),
                        BinOp::Or => Some(Value::Bool(*a || *b)),
                        _ => None,
                    };
                    if let Some(v) = folded {
                        self.emit(Op::Const(v));
                        return Ok(());
                    }
                }

                // Superinstructions for local +/- int constant (e.g. `n - 1` in `fib(n - 1)`).
                if let (Expr::Var(name, _), Expr::Int(k, _)) = (left.as_ref(), right.as_ref()) {
                    if *op == BinOp::Add {
                        if let Some((slot, _)) = self.resolve_local(name) {
                            self.emit(Op::AddLocalConst(slot, *k));
                            return Ok(());
                        }
                    } else if *op == BinOp::Sub {
                        if let Some((slot, _)) = self.resolve_local(name) {
                            self.emit(Op::SubLocalConst(slot, *k));
                            return Ok(());
                        }
                    }
                }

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
                    "ps.call" => Some(Builtin::PsCall),
                    "assert" => Some(Builtin::Assert),
                    "assert_eq" => Some(Builtin::AssertEq),
                    "assert_ne" => Some(Builtin::AssertNe),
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
                if let Some(&mut (_, ref mut prev_mut)) = global_indices.get_mut(name) {
                    if !*prev_mut {
                        return Err(WardError::runtime(
                            "check",
                            format!("cannot redeclare immutable top-level variable '{}'", name),
                        ));
                    }
                    // Redeclaring a mutable global with `let x = ...` makes it immutable.
                    *prev_mut = *mutable;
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

/// Dispatch a catchable error to the active try/catch handler; never catches
/// `cap`, `limit`, `assert`, or `exit` errors.
fn handle_error(
    err: WardError,
    handlers: &mut Vec<TryHandler>,
    frames: &mut Vec<Frame>,
    stack: &mut Vec<Value>,
) -> Result<(), WardError> {
    if err.exit_code.is_some() || matches!(err.kind, "cap" | "limit" | "assert") {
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

pub fn compile_to_bytecode(program: &Program) -> Result<CompiledProgram, WardError> {
    let c = compile_program(program)?;
    Ok(CompiledProgram {
        fn_indices: c.fn_indices,
        structs: c.structs,
        num_globals: c.num_globals,
        fns: c.fns,
    })
}

pub fn eval_compiled(
    compiled: &CompiledProgram,
    effects: &Effects,
    script_args: &[String],
) -> Result<(), WardError> {
    eval_compiled_with_steps(compiled, effects, script_args, DEFAULT_MAX_STEPS)
}

/// Evaluates compiled bytecode with an explicit per-run step budget and the
/// default wall-clock budget.
pub fn eval_compiled_with_steps(
    compiled: &CompiledProgram,
    effects: &Effects,
    script_args: &[String],
    max_steps: u64,
) -> Result<(), WardError> {
    eval_compiled_with_limits(
        compiled,
        effects,
        script_args,
        max_steps,
        DEFAULT_MAX_WALL_MS,
    )
}

/// Evaluates compiled bytecode with explicit absolute step and wall-clock
/// budgets shared across callbacks and parallel workers.
pub fn eval_compiled_with_limits(
    compiled: &CompiledProgram,
    effects: &Effects,
    script_args: &[String],
    max_steps: u64,
    max_wall_ms: u64,
) -> Result<(), WardError> {
    let mut globals = vec![Value::Null; compiled.num_globals];
    if !globals.is_empty() {
        globals[0] = Value::List(script_args.iter().cloned().map(Value::Str).collect());
    }
    let cancel = AtomicBool::new(false);
    let budget = RunBudget::new(max_steps, max_wall_ms);
    let _ = run_vm(
        compiled,
        effects,
        &mut globals,
        0,
        Vec::new(),
        &cancel,
        None,
        &budget,
    )?;
    Ok(())
}

/// Calls a top-level function by name after running the implicit top-level
/// initializer, returning its value. Used by `ward test` and embedding APIs.
pub fn call_function_with_steps(
    compiled: &CompiledProgram,
    effects: &Effects,
    fn_name: &str,
    args: Vec<Value>,
    max_steps: u64,
) -> Result<Value, WardError> {
    call_function_with_limits(
        compiled,
        effects,
        fn_name,
        args,
        max_steps,
        DEFAULT_MAX_WALL_MS,
    )
}

/// Like [`call_function_with_steps`] with an explicit wall-clock budget. The
/// initializer and the called function share one absolute budget.
pub fn call_function_with_limits(
    compiled: &CompiledProgram,
    effects: &Effects,
    fn_name: &str,
    args: Vec<Value>,
    max_steps: u64,
    max_wall_ms: u64,
) -> Result<Value, WardError> {
    let &fidx = compiled
        .fn_indices
        .get(fn_name)
        .ok_or_else(|| WardError::runtime("check", format!("unknown function '{}'", fn_name)))?;
    let mut globals = vec![Value::Null; compiled.num_globals];
    if !globals.is_empty() {
        globals[0] = Value::List(Vec::new());
    }
    let cancel = AtomicBool::new(false);
    let budget = RunBudget::new(max_steps, max_wall_ms);
    let _ = run_vm(
        compiled,
        effects,
        &mut globals,
        0,
        Vec::new(),
        &cancel,
        None,
        &budget,
    )?;
    run_vm(
        compiled,
        effects,
        &mut globals,
        fidx,
        args,
        &cancel,
        None,
        &budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn call_closure_reentrant(
    compiled: &CompiledProgram,
    effects: &Effects,
    globals: &mut [Value],
    fidx: usize,
    call_args: Vec<Value>,
    cancel: &AtomicBool,
    par_deadline: Option<Instant>,
    budget: &RunBudget,
) -> Result<Value, WardError> {
    let depth = CALLBACK_REENTRY_DEPTH.with(|d| {
        let next = d.get() + 1;
        d.set(next);
        next
    });
    let result = if depth > MAX_CALLBACK_REENTRY_DEPTH {
        Err(WardError::runtime(
            "limit",
            format!(
                "callback nesting depth limit ({}) exceeded",
                MAX_CALLBACK_REENTRY_DEPTH
            ),
        ))
    } else {
        run_vm(
            compiled,
            effects,
            globals,
            fidx,
            call_args,
            cancel,
            par_deadline,
            budget,
        )
    };
    CALLBACK_REENTRY_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    result
}

pub fn eval_program(
    program: &Program,
    effects: &Effects,
    script_args: &[String],
) -> Result<(), WardError> {
    let compiled = compile_to_bytecode(program)?;
    eval_compiled(&compiled, effects, script_args)
}

/// Evaluates a program with an explicit step budget.
pub fn eval_program_with_steps(
    program: &Program,
    effects: &Effects,
    script_args: &[String],
    max_steps: u64,
) -> Result<(), WardError> {
    let compiled = compile_to_bytecode(program)?;
    eval_compiled_with_steps(&compiled, effects, script_args, max_steps)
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

#[allow(clippy::too_many_arguments)]
fn par_run_map(
    items: Vec<Value>,
    fn_name: &str,
    max_workers: usize,
    timeout_ms: Option<u64>,
    compiled: &CompiledProgram,
    effects: &Effects,
    globals_snap: &[Value],
    budget: &RunBudget,
) -> Result<Vec<Value>, WardError> {
    if PAR_CALL_DEPTH.with(|d| d.get()) > 0 {
        return Err(WardError::runtime(
            "limit",
            "nested par.* calls are not allowed (parallel work cannot spawn more workers)",
        ));
    }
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
    // Reserve a bounded slice of the global worker pool so concurrent par
    // invocations (e.g. from embedding threads) cannot spawn unbounded threads.
    let reserved = loop {
        let cur = ACTIVE_PAR_WORKERS.load(Ordering::SeqCst);
        if cur + workers > MAX_PAR_ACTIVE_WORKERS {
            return Err(WardError::runtime(
                "limit",
                format!(
                    "parallel worker limit ({}) exceeded",
                    MAX_PAR_ACTIVE_WORKERS
                ),
            ));
        }
        if ACTIVE_PAR_WORKERS
            .compare_exchange(cur, cur + workers, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            break workers;
        }
    };
    let _workers_guard = ActiveWorkersGuard(reserved);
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
            s.spawn(move || {
                // Mark this thread as a par worker so nested par.* calls fail closed.
                PAR_CALL_DEPTH.with(|d| d.set(d.get() + 1));
                loop {
                    if cancel_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Err(e) = budget.check_wall() {
                        cancel_ref.store(true, Ordering::Relaxed);
                        let mut guard = err_ref.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some((0, e));
                        }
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
                        budget,
                    ) {
                        Ok(val) => {
                            out_ref.lock().unwrap()[idx] = Some(val);
                        }
                        Err(e) => {
                            cancel_ref.store(true, Ordering::Relaxed);
                            let mut guard = err_ref.lock().unwrap();
                            let e_uncatchable = matches!(e.kind, "cap" | "limit" | "assert")
                                || e.exit_code.is_some();
                            let should_replace = match &*guard {
                                None => true,
                                Some((_, prev)) => {
                                    let prev_uncatchable =
                                        matches!(prev.kind, "cap" | "limit" | "assert")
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
                }
            });
        }
    });

    if let Some((idx, err)) = first_err.into_inner().unwrap() {
        // Preserve cap/limit error kinds so they stay uncatchable by try/catch.
        if matches!(err.kind, "cap" | "limit" | "assert") || err.exit_code.is_some() {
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
                            matches!(e.kind, "cap" | "limit" | "assert") || e.exit_code.is_some();
                        let should_replace = match &*guard {
                            None => true,
                            Some((_, prev)) => {
                                let prev_uncatchable =
                                    matches!(prev.kind, "cap" | "limit" | "assert")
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
        if matches!(err.kind, "cap" | "limit" | "assert") || err.exit_code.is_some() {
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

#[allow(clippy::too_many_arguments)]
fn run_vm(
    compiled: &CompiledProgram,
    effects: &Effects,
    globals: &mut [Value],
    start_fn: usize,
    init_args: Vec<Value>,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
    budget: &RunBudget,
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
    let mut ticks: u64 = 0;

    // Hot dispatch registers cached outside the loop (re-synced only on call/return/catch).
    let mut cur_ip = 0usize;
    let mut cur_base = 0usize;
    let mut code: &[Op] = &compiled.fns[start_fn].code;

    macro_rules! vm_err {
        ($err:expr) => {{
            frames.last_mut().unwrap().ip = cur_ip;
            handle_error($err, &mut handlers, &mut frames, &mut stack)?;
            let f = frames.last().unwrap();
            cur_ip = f.ip;
            cur_base = f.base;
            code = &compiled.fns[f.fn_idx].code;
            continue;
        }};
    }

    macro_rules! vm_try {
        ($expr:expr) => {
            match $expr {
                Ok(v) => v,
                Err(e) => vm_err!(e),
            }
        };
    }

    loop {
        budget.step()?;
        ticks = ticks.wrapping_add(1);
        if ticks & 1023 == 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err(WardError::runtime("par", "task cancelled"));
            }
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    cancel.store(true, Ordering::Relaxed);
                    return Err(WardError::runtime("par", "parallel task timed out"));
                }
            }
            budget.check_wall()?;
        }

        let op = &code[cur_ip];
        cur_ip += 1;

        match op {
            Op::Const(v) => {
                stack.push(v.clone());
            }
            Op::LoadLocal(slot) => {
                stack.push(stack[cur_base + *slot].clone());
            }
            Op::StoreLocal(slot) => {
                let v = stack.pop().unwrap();
                stack[cur_base + *slot] = v;
            }
            Op::LoadGlobal(idx) => {
                stack.push(globals[*idx].clone());
            }
            Op::StoreGlobal(idx) => {
                let v = stack.pop().unwrap();
                globals[*idx] = v;
            }
            Op::Pop => {
                stack.pop();
            }
            Op::IncLocal(slot, delta) => {
                let idx = cur_base + *slot;
                match &mut stack[idx] {
                    Value::Int(n) => match n.checked_add(*delta) {
                        Some(v) => *n = v,
                        None => vm_err!(WardError::runtime("math", "integer addition overflow")),
                    },
                    Value::Float(n) => {
                        *n += *delta as f64;
                    }
                    other => {
                        let tn = other.type_name();
                        vm_err!(WardError::runtime(
                            "type",
                            format!("cannot add {} and int", tn)
                        ));
                    }
                }
            }
            Op::IncGlobal(gidx, delta) => match &mut globals[*gidx] {
                Value::Int(n) => match n.checked_add(*delta) {
                    Some(v) => *n = v,
                    None => vm_err!(WardError::runtime("math", "integer addition overflow")),
                },
                Value::Float(n) => {
                    *n += *delta as f64;
                }
                other => {
                    let tn = other.type_name();
                    vm_err!(WardError::runtime(
                        "type",
                        format!("cannot add {} and int", tn)
                    ));
                }
            },
            Op::AddLocalLocal(dst, src) => {
                let d_idx = cur_base + *dst;
                let s_idx = cur_base + *src;
                match (&stack[d_idx], &stack[s_idx]) {
                    (Value::Int(a), Value::Int(b)) => match a.checked_add(*b) {
                        Some(v) => stack[d_idx] = Value::Int(v),
                        None => vm_err!(WardError::runtime("math", "integer addition overflow")),
                    },
                    _ => {
                        let r = stack[s_idx].clone();
                        let l = stack[d_idx].clone();
                        match (l, r) {
                            (Value::Float(a), Value::Float(b)) => {
                                stack[d_idx] = Value::Float(a + b);
                            }
                            (Value::Int(a), Value::Float(b)) => {
                                stack[d_idx] = Value::Float(a as f64 + b);
                            }
                            (Value::Float(a), Value::Int(b)) => {
                                stack[d_idx] = Value::Float(a + b as f64);
                            }
                            (Value::Str(a), Value::Str(b)) => {
                                if a.len().saturating_add(b.len()) > MAX_STRING_BYTES {
                                    vm_err!(WardError::runtime(
                                        "limit",
                                        format!(
                                            "string length exceeded limit ({} bytes)",
                                            MAX_STRING_BYTES
                                        ),
                                    ));
                                }
                                stack[d_idx] = Value::Str(a + &b);
                            }
                            (a, b) => vm_err!(WardError::runtime(
                                "type",
                                format!("cannot add {} and {}", a.type_name(), b.type_name()),
                            )),
                        }
                    }
                }
            }
            Op::AddGlobalGlobal(dst, src) => match (&globals[*dst], &globals[*src]) {
                (Value::Int(a), Value::Int(b)) => match a.checked_add(*b) {
                    Some(v) => globals[*dst] = Value::Int(v),
                    None => vm_err!(WardError::runtime("math", "integer addition overflow")),
                },
                _ => {
                    let r = globals[*src].clone();
                    let l = globals[*dst].clone();
                    match (l, r) {
                        (Value::Float(a), Value::Float(b)) => {
                            globals[*dst] = Value::Float(a + b);
                        }
                        (Value::Int(a), Value::Float(b)) => {
                            globals[*dst] = Value::Float(a as f64 + b);
                        }
                        (Value::Float(a), Value::Int(b)) => {
                            globals[*dst] = Value::Float(a + b as f64);
                        }
                        (Value::Str(a), Value::Str(b)) => {
                            if a.len().saturating_add(b.len()) > MAX_STRING_BYTES {
                                vm_err!(WardError::runtime(
                                    "limit",
                                    format!(
                                        "string length exceeded limit ({} bytes)",
                                        MAX_STRING_BYTES
                                    ),
                                ));
                            }
                            globals[*dst] = Value::Str(a + &b);
                        }
                        (a, b) => vm_err!(WardError::runtime(
                            "type",
                            format!("cannot add {} and {}", a.type_name(), b.type_name()),
                        )),
                    }
                }
            },
            Op::AddLocalConst(slot, k) => match &stack[cur_base + *slot] {
                Value::Int(a) => match a.checked_add(*k) {
                    Some(v) => stack.push(Value::Int(v)),
                    None => vm_err!(WardError::runtime("math", "integer addition overflow")),
                },
                Value::Float(a) => stack.push(Value::Float(a + *k as f64)),
                other => {
                    let tn = other.type_name();
                    vm_err!(WardError::runtime(
                        "type",
                        format!("cannot add {} and int", tn)
                    ));
                }
            },
            Op::SubLocalConst(slot, k) => match &stack[cur_base + *slot] {
                Value::Int(a) => match a.checked_sub(*k) {
                    Some(v) => stack.push(Value::Int(v)),
                    None => vm_err!(WardError::runtime("math", "integer subtraction overflow")),
                },
                Value::Float(a) => stack.push(Value::Float(a - *k as f64)),
                other => {
                    let tn = other.type_name();
                    vm_err!(WardError::runtime(
                        "type",
                        format!("cannot subtract {} and int", tn)
                    ));
                }
            },
            Op::JumpIfLocalCmpFalse {
                slot,
                cmp,
                val,
                target,
            } => {
                let cond = match &stack[cur_base + *slot] {
                    Value::Int(a) => cmp.eval_i64(*a, *val),
                    other => vm_try!(cmp.eval_val(other, *val)),
                };
                if !cond {
                    cur_ip = *target;
                }
            }
            Op::JumpIfGlobalCmpFalse {
                idx,
                cmp,
                val,
                target,
            } => {
                let cond = match &globals[*idx] {
                    Value::Int(a) => cmp.eval_i64(*a, *val),
                    other => vm_try!(cmp.eval_val(other, *val)),
                };
                if !cond {
                    cur_ip = *target;
                }
            }
            Op::ReturnLocal(slot) => {
                let ret = stack[cur_base + *slot].clone();
                let popped = frames.pop().unwrap();
                stack.truncate(popped.base);
                if frames.is_empty() {
                    return Ok(ret);
                }
                stack.push(ret);
                let f = frames.last().unwrap();
                cur_ip = f.ip;
                cur_base = f.base;
                code = &compiled.fns[f.fn_idx].code;
            }
            Op::BuildList(n) => {
                let start = stack.len() - *n;
                let items: Vec<Value> = stack.drain(start..).collect();
                let mut total_nodes: usize = 1;
                for v in &items {
                    let count =
                        vm_try!(check_value_limits(v, MAX_VALUE_DEPTH - 1, MAX_VALUE_NODES));
                    total_nodes = total_nodes.saturating_add(count);
                    if total_nodes > MAX_VALUE_NODES {
                        vm_err!(WardError::runtime(
                            "limit",
                            format!("value node count limit ({}) exceeded", MAX_VALUE_NODES),
                        ));
                    }
                }
                stack.push(Value::List(items));
            }
            Op::Not => match stack.pop().unwrap() {
                Value::Bool(b) => stack.push(Value::Bool(!b)),
                other => vm_err!(WardError::runtime(
                    "type",
                    format!("'!' expects bool, got {}", other.type_name()),
                )),
            },
            Op::Neg => match stack.pop().unwrap() {
                Value::Int(n) => match n.checked_neg() {
                    Some(v) => stack.push(Value::Int(v)),
                    None => vm_err!(WardError::runtime("math", "integer negation overflow")),
                },
                Value::Float(n) => stack.push(Value::Float(-n)),
                other => vm_err!(WardError::runtime(
                    "type",
                    format!("unary '-' expects int or float, got {}", other.type_name()),
                )),
            },
            Op::Add => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                match (l, r) {
                    (Value::Int(a), Value::Int(b)) => match a.checked_add(b) {
                        Some(v) => stack.push(Value::Int(v)),
                        None => vm_err!(WardError::runtime("math", "integer addition overflow")),
                    },
                    (Value::Float(a), Value::Float(b)) => stack.push(Value::Float(a + b)),
                    (Value::Int(a), Value::Float(b)) => stack.push(Value::Float(a as f64 + b)),
                    (Value::Float(a), Value::Int(b)) => stack.push(Value::Float(a + b as f64)),
                    (Value::Str(a), Value::Str(b)) => {
                        if a.len().saturating_add(b.len()) > MAX_STRING_BYTES {
                            vm_err!(WardError::runtime(
                                "limit",
                                format!(
                                    "string length exceeded limit ({} bytes)",
                                    MAX_STRING_BYTES
                                ),
                            ));
                        }
                        stack.push(Value::Str(a + &b));
                    }
                    (a, b) => vm_err!(WardError::runtime(
                        "type",
                        format!("cannot add {} and {}", a.type_name(), b.type_name()),
                    )),
                }
            }
            Op::Sub => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                match (l, r) {
                    (Value::Int(a), Value::Int(b)) => match a.checked_sub(b) {
                        Some(v) => stack.push(Value::Int(v)),
                        None => {
                            vm_err!(WardError::runtime("math", "integer subtraction overflow"))
                        }
                    },
                    (Value::Float(a), Value::Float(b)) => stack.push(Value::Float(a - b)),
                    (Value::Int(a), Value::Float(b)) => stack.push(Value::Float(a as f64 - b)),
                    (Value::Float(a), Value::Int(b)) => stack.push(Value::Float(a - b as f64)),
                    (a, b) => vm_err!(WardError::runtime(
                        "type",
                        format!("cannot subtract {} and {}", a.type_name(), b.type_name()),
                    )),
                }
            }
            Op::Mul => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                match (l, r) {
                    (Value::Int(a), Value::Int(b)) => match a.checked_mul(b) {
                        Some(v) => stack.push(Value::Int(v)),
                        None => vm_err!(WardError::runtime(
                            "math",
                            "integer multiplication overflow"
                        )),
                    },
                    (Value::Float(a), Value::Float(b)) => stack.push(Value::Float(a * b)),
                    (Value::Int(a), Value::Float(b)) => stack.push(Value::Float(a as f64 * b)),
                    (Value::Float(a), Value::Int(b)) => stack.push(Value::Float(a * b as f64)),
                    (a, b) => vm_err!(WardError::runtime(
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
                            vm_err!(WardError::runtime("math", "division by zero"));
                        }
                        match a.checked_div(b) {
                            Some(v) => stack.push(Value::Int(v)),
                            None => {
                                vm_err!(WardError::runtime("math", "integer division overflow"))
                            }
                        }
                    }
                    (Value::Float(a), Value::Float(b)) => {
                        if b == 0.0 {
                            vm_err!(WardError::runtime("math", "division by zero"));
                        }
                        stack.push(Value::Float(a / b));
                    }
                    (Value::Int(a), Value::Float(b)) => {
                        if b == 0.0 {
                            vm_err!(WardError::runtime("math", "division by zero"));
                        }
                        stack.push(Value::Float(a as f64 / b));
                    }
                    (Value::Float(a), Value::Int(b)) => {
                        if b == 0 {
                            vm_err!(WardError::runtime("math", "division by zero"));
                        }
                        stack.push(Value::Float(a / b as f64));
                    }
                    (a, b) => vm_err!(WardError::runtime(
                        "type",
                        format!("cannot divide {} and {}", a.type_name(), b.type_name()),
                    )),
                }
            }
            Op::Eq => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                stack.push(Value::Bool(l.eq_val(&r)));
            }
            Op::Ne => {
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                stack.push(Value::Bool(!l.eq_val(&r)));
            }
            Op::Lt => {
                let len = stack.len();
                if let (Value::Int(a), Value::Int(b)) = (&stack[len - 2], &stack[len - 1]) {
                    let res = *a < *b;
                    stack.truncate(len - 2);
                    stack.push(Value::Bool(res));
                } else {
                    vm_try!(int_cmp(&mut stack, |a, b| a < b, "<"));
                }
            }
            Op::Le => {
                let len = stack.len();
                if let (Value::Int(a), Value::Int(b)) = (&stack[len - 2], &stack[len - 1]) {
                    let res = *a <= *b;
                    stack.truncate(len - 2);
                    stack.push(Value::Bool(res));
                } else {
                    vm_try!(int_cmp(&mut stack, |a, b| a <= b, "<="));
                }
            }
            Op::Gt => {
                let len = stack.len();
                if let (Value::Int(a), Value::Int(b)) = (&stack[len - 2], &stack[len - 1]) {
                    let res = *a > *b;
                    stack.truncate(len - 2);
                    stack.push(Value::Bool(res));
                } else {
                    vm_try!(int_cmp(&mut stack, |a, b| a > b, ">"));
                }
            }
            Op::Ge => {
                let len = stack.len();
                if let (Value::Int(a), Value::Int(b)) = (&stack[len - 2], &stack[len - 1]) {
                    let res = *a >= *b;
                    stack.truncate(len - 2);
                    stack.push(Value::Bool(res));
                } else {
                    vm_try!(int_cmp(&mut stack, |a, b| a >= b, ">="));
                }
            }
            Op::Jump(target) => {
                cur_ip = *target;
            }
            Op::JumpIfFalse(target) => match stack.pop().unwrap() {
                Value::Bool(false) => cur_ip = *target,
                Value::Bool(true) => {}
                other => vm_err!(WardError::runtime(
                    "type",
                    format!("if/while condition must be bool, got {}", other.type_name()),
                )),
            },
            Op::JumpIfFalseKeep(target) => match stack.last().unwrap() {
                Value::Bool(false) => cur_ip = *target,
                Value::Bool(true) => {}
                other => vm_err!(WardError::runtime(
                    "type",
                    format!("'&&' expects bool, got {}", other.type_name()),
                )),
            },
            Op::JumpIfTrueKeep(target) => match stack.last().unwrap() {
                Value::Bool(true) => cur_ip = *target,
                Value::Bool(false) => {}
                other => vm_err!(WardError::runtime(
                    "type",
                    format!("'||' expects bool, got {}", other.type_name()),
                )),
            },
            Op::JumpIfNotNull(target) => {
                if !matches!(stack.last().unwrap(), Value::Null) {
                    cur_ip = *target;
                }
            }
            Op::EnterTry { catch_ip, err_slot } => {
                handlers.push(TryHandler {
                    catch_ip: *catch_ip,
                    err_slot: *err_slot,
                    frame_depth: frames.len(),
                    stack_len: stack.len(),
                });
            }
            Op::LeaveTry => {
                handlers.pop();
            }
            Op::IterInit {
                iter_slot,
                idx_slot,
            } => {
                let val = stack.pop().unwrap();
                match val {
                    Value::List(_) => {
                        stack[cur_base + *iter_slot] = val;
                        stack[cur_base + *idx_slot] = Value::Int(0);
                    }
                    other => vm_err!(WardError::runtime(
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
                let idx = match stack[cur_base + *idx_slot] {
                    Value::Int(i) => i as usize,
                    _ => unreachable!(),
                };
                let next_item = match &stack[cur_base + *iter_slot] {
                    Value::List(items) => items.get(idx).cloned(),
                    _ => unreachable!(),
                };
                match next_item {
                    Some(v) => {
                        stack[cur_base + *item_slot] = v;
                        stack[cur_base + *idx_slot] = Value::Int((idx + 1) as i64);
                    }
                    None => cur_ip = *exit,
                }
            }
            Op::GetField(field) => {
                let val = stack.pop().unwrap();
                let res = match (val, field.as_str()) {
                    (Value::Result { ok, .. }, "ok") => Value::Bool(ok),
                    (Value::Result { code, .. }, "code") => Value::Int(code),
                    (Value::Result { stdout, .. }, "stdout") => Value::Str(stdout),
                    (Value::Result { stderr, .. }, "stderr") => Value::Str(stderr),
                    (Value::Map(map), key) => map.get(key).cloned().unwrap_or(Value::Null),
                    (other, key) => vm_err!(WardError::runtime(
                        "type",
                        format!("type {} has no field '{}'", other.type_name(), key),
                    )),
                };
                stack.push(res);
            }
            Op::IndexGet => {
                let idx = stack.pop().unwrap();
                let target = stack.pop().unwrap();
                let res = match (target, idx) {
                    (Value::List(items), Value::Int(i)) => {
                        if i < 0 || (i as usize) >= items.len() {
                            vm_err!(WardError::runtime(
                                "bounds",
                                format!("list index {} out of range (len {})", i, items.len()),
                            ));
                        }
                        items[i as usize].clone()
                    }
                    (Value::Str(s), Value::Int(i)) => {
                        if i < 0 {
                            vm_err!(WardError::runtime(
                                "bounds",
                                format!("string index {} out of range", i),
                            ));
                        }
                        match s.chars().nth(i as usize) {
                            Some(ch) => Value::Str(ch.to_string()),
                            None => vm_err!(WardError::runtime(
                                "bounds",
                                format!("string index {} out of range", i),
                            )),
                        }
                    }
                    (Value::Map(m), Value::Str(k)) => m.get(&k).cloned().unwrap_or(Value::Null),
                    (t, k) => vm_err!(WardError::runtime(
                        "type",
                        format!("cannot index {} with {}", t.type_name(), k.type_name()),
                    )),
                };
                stack.push(res);
            }
            Op::CallBuiltin(b, argc) => {
                let start = stack.len() - *argc;
                let args: Vec<Value> = stack.drain(start..).collect();
                let ret = match b {
                    Builtin::ParMap => {
                        let items = match &args[0] {
                            Value::List(v) => v.clone(),
                            other => vm_err!(WardError::runtime(
                                "type",
                                format!("par.map() expects list, got {}", other.type_name()),
                            )),
                        };
                        let fn_name = vm_try!(expect_str(&args[1]));
                        let res = vm_try!(par_run_map(
                            items,
                            fn_name,
                            default_workers(),
                            None,
                            compiled,
                            effects,
                            globals,
                            budget,
                        ));
                        Value::List(res)
                    }
                    Builtin::ParMapLimit => {
                        let items = match &args[0] {
                            Value::List(v) => v.clone(),
                            other => vm_err!(WardError::runtime(
                                "type",
                                format!("par.map_limit() expects list, got {}", other.type_name()),
                            )),
                        };
                        let fn_name = vm_try!(expect_str(&args[1]));
                        let limit = vm_try!(clamp_workers(vm_try!(expect_int(&args[2]))));
                        let res = vm_try!(par_run_map(
                            items, fn_name, limit, None, compiled, effects, globals, budget
                        ));
                        Value::List(res)
                    }
                    Builtin::ParMapTimeout => {
                        let items = match &args[0] {
                            Value::List(v) => v.clone(),
                            other => vm_err!(WardError::runtime(
                                "type",
                                format!(
                                    "par.map_timeout() expects list, got {}",
                                    other.type_name()
                                ),
                            )),
                        };
                        let fn_name = vm_try!(expect_str(&args[1]));
                        let ms = vm_try!(expect_int(&args[2]));
                        if !(1..=MAX_TIMEOUT_MS).contains(&ms) {
                            vm_err!(WardError::runtime(
                                "limit",
                                format!("timeout_ms must be between 1 and {} ms", MAX_TIMEOUT_MS),
                            ));
                        }
                        let res = vm_try!(par_run_map(
                            items,
                            fn_name,
                            default_workers(),
                            Some(ms as u64),
                            compiled,
                            effects,
                            globals,
                            budget,
                        ));
                        Value::List(res)
                    }
                    Builtin::ParFilter => {
                        let items = match &args[0] {
                            Value::List(v) => v.clone(),
                            other => vm_err!(WardError::runtime(
                                "type",
                                format!("par.filter() expects list, got {}", other.type_name()),
                            )),
                        };
                        let fn_name = vm_try!(expect_str(&args[1]));
                        let preds = vm_try!(par_run_map(
                            items.clone(),
                            fn_name,
                            default_workers(),
                            None,
                            compiled,
                            effects,
                            globals,
                            budget,
                        ));
                        let mut kept = Vec::new();
                        for (item, pred) in items.into_iter().zip(preds) {
                            match pred {
                                Value::Bool(true) => kept.push(item),
                                Value::Bool(false) => {}
                                other => vm_err!(WardError::runtime(
                                    "type",
                                    format!(
                                        "par.filter() predicate must return bool, got {}",
                                        other.type_name()
                                    ),
                                )),
                            }
                        }
                        Value::List(kept)
                    }
                    Builtin::ParExec => {
                        if PAR_CALL_DEPTH.with(|d| d.get()) > 0 {
                            vm_err!(WardError::runtime(
                                "limit",
                                "nested par.* calls are not allowed (parallel work cannot spawn more workers)",
                            ));
                        }
                        Value::List(vm_try!(par_run_exec(args[0].clone(), effects)))
                    }
                    Builtin::TimeSleep => {
                        let ms = vm_try!(expect_int(&args[0]));
                        if !(0..=MAX_SLEEP_MS).contains(&ms) {
                            vm_err!(WardError::runtime(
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
                                vm_err!(WardError::runtime("par", "task cancelled"));
                            }
                            if let Some(dl) = deadline {
                                if Instant::now() >= dl {
                                    cancel.store(true, Ordering::Relaxed);
                                    vm_err!(WardError::runtime("par", "parallel task timed out",));
                                }
                            }
                            budget.check_wall()?;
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
                            vm_err!(WardError::runtime("type", "filter() expects 1 callback"));
                        }
                        let list = match &args[0] {
                            Value::List(l) => l.clone(),
                            other => vm_err!(WardError::runtime(
                                "type",
                                format!("filter() expects a list, got {}", other.type_name()),
                            )),
                        };
                        let (fidx, arity, caps) = match &args[1] {
                            Value::Closure {
                                fn_idx,
                                arity,
                                captures,
                            } => (*fn_idx, *arity, captures.clone()),
                            other => vm_err!(WardError::runtime(
                                "type",
                                format!("filter() expects a closure, got {}", other.type_name()),
                            )),
                        };
                        if arity != 1 {
                            vm_err!(WardError::runtime(
                                "type",
                                format!("filter() closure must take 1 argument, got {arity}"),
                            ));
                        }
                        let mut out = Vec::new();
                        for item in list {
                            let mut call_args = vec![item.clone()];
                            call_args.extend(caps.iter().cloned());
                            let res = vm_try!(call_closure_reentrant(
                                compiled, effects, globals, fidx, call_args, cancel, deadline,
                                budget,
                            ));
                            match res {
                                Value::Bool(true) => out.push(item),
                                Value::Bool(false) => {}
                                other => vm_err!(WardError::runtime(
                                    "type",
                                    format!(
                                        "filter() predicate must return bool, got {}",
                                        other.type_name()
                                    ),
                                )),
                            }
                        }
                        Value::List(out)
                    }
                    Builtin::MethodMap => {
                        if args.len() != 2 {
                            vm_err!(WardError::runtime("type", "map() expects 1 callback"));
                        }
                        let list = match &args[0] {
                            Value::List(l) => l.clone(),
                            other => vm_err!(WardError::runtime(
                                "type",
                                format!("map() expects a list, got {}", other.type_name()),
                            )),
                        };
                        let (fidx, arity, caps) = match &args[1] {
                            Value::Closure {
                                fn_idx,
                                arity,
                                captures,
                            } => (*fn_idx, *arity, captures.clone()),
                            other => vm_err!(WardError::runtime(
                                "type",
                                format!("map() expects a closure, got {}", other.type_name()),
                            )),
                        };
                        if arity != 1 {
                            vm_err!(WardError::runtime(
                                "type",
                                format!("map() closure must take 1 argument, got {arity}"),
                            ));
                        }
                        let mut out = Vec::with_capacity(list.len());
                        for item in list {
                            let mut call_args = vec![item];
                            call_args.extend(caps.iter().cloned());
                            let res = vm_try!(call_closure_reentrant(
                                compiled, effects, globals, fidx, call_args, cancel, deadline,
                                budget,
                            ));
                            out.push(res);
                        }
                        Value::List(out)
                    }
                    Builtin::Exec => {
                        let rem = vm_try!(budget.remaining_wall_ms());
                        let bin = vm_try!(expect_str(&args[0]));
                        let raw_args = match &args[1] {
                            Value::List(items) => {
                                let mut out = Vec::with_capacity(items.len());
                                for item in items {
                                    out.push(vm_try!(expect_str(item)).to_string());
                                }
                                out
                            }
                            other => {
                                vm_try!(Err(WardError::runtime(
                                    "type",
                                    format!(
                                        "exec() args must be a list of strings, got {}",
                                        other.type_name()
                                    ),
                                )))
                            }
                        };
                        let capped = effects.exec_timeout_ms().min(rem);
                        let res = vm_try!(effects.exec_with_timeout(bin, &raw_args, Some(capped)));
                        Value::Result {
                            ok: res.ok,
                            code: res.code,
                            stdout: res.stdout,
                            stderr: res.stderr,
                        }
                    }
                    Builtin::ExecTimeout => {
                        let rem = vm_try!(budget.remaining_wall_ms());
                        let bin = vm_try!(expect_str(&args[0]));
                        let raw_args = match &args[1] {
                            Value::List(items) => {
                                let mut out = Vec::with_capacity(items.len());
                                for item in items {
                                    out.push(vm_try!(expect_str(item)).to_string());
                                }
                                out
                            }
                            other => {
                                vm_try!(Err(WardError::runtime(
                                    "type",
                                    format!(
                                        "exec_timeout() args must be a list of strings, got {}",
                                        other.type_name()
                                    ),
                                )))
                            }
                        };
                        let ms = vm_try!(expect_int(&args[2]));
                        if !(1..=MAX_TIMEOUT_MS).contains(&ms) {
                            vm_try!(Err(WardError::runtime(
                                "type",
                                format!(
                                    "exec_timeout() ms must be between 1 and {}",
                                    MAX_TIMEOUT_MS
                                ),
                            )));
                        }
                        let capped = (ms as u64).min(rem);
                        let res = vm_try!(effects.exec_with_timeout(bin, &raw_args, Some(capped)));
                        Value::Result {
                            ok: res.ok,
                            code: res.code,
                            stdout: res.stdout,
                            stderr: res.stderr,
                        }
                    }
                    Builtin::HttpGet => {
                        let rem = vm_try!(budget.remaining_wall_ms());
                        let url = vm_try!(expect_str(&args[0]));
                        let res = vm_try!(effects.http_request_with_timeout(
                            "GET",
                            url,
                            "",
                            "",
                            Some(rem),
                        ));
                        Value::Result {
                            ok: res.ok,
                            code: res.code,
                            stdout: res.stdout,
                            stderr: res.stderr,
                        }
                    }
                    Builtin::HttpPost | Builtin::HttpPut => {
                        let rem = vm_try!(budget.remaining_wall_ms());
                        let method = if matches!(b, Builtin::HttpPost) {
                            "POST"
                        } else {
                            "PUT"
                        };
                        let url = vm_try!(expect_str(&args[0]));
                        let body = vm_try!(expect_str(&args[1]));
                        let res = vm_try!(effects.http_request_with_timeout(
                            method,
                            url,
                            body,
                            "application/json",
                            Some(rem),
                        ));
                        Value::Result {
                            ok: res.ok,
                            code: res.code,
                            stdout: res.stdout,
                            stderr: res.stderr,
                        }
                    }
                    Builtin::HttpDelete => {
                        let rem = vm_try!(budget.remaining_wall_ms());
                        let url = vm_try!(expect_str(&args[0]));
                        let res = vm_try!(effects.http_request_with_timeout(
                            "DELETE",
                            url,
                            "",
                            "",
                            Some(rem),
                        ));
                        Value::Result {
                            ok: res.ok,
                            code: res.code,
                            stdout: res.stdout,
                            stderr: res.stderr,
                        }
                    }
                    Builtin::HttpRequest => {
                        let rem = vm_try!(budget.remaining_wall_ms());
                        let method = vm_try!(expect_str(&args[0]));
                        let url = vm_try!(expect_str(&args[1]));
                        let body = vm_try!(expect_str(&args[2]));
                        let ctype = vm_try!(expect_str(&args[3]));
                        let owned_headers = if args.len() >= 5 {
                            vm_try!(extract_http_headers(&args[4]))
                        } else {
                            Vec::new()
                        };
                        let header_refs: Vec<(&str, &str)> = owned_headers
                            .iter()
                            .map(|(k, v)| (k.as_str(), v.as_str()))
                            .collect();
                        let res = vm_try!(effects.http_request_with_headers(
                            method,
                            url,
                            body,
                            ctype,
                            &header_refs,
                            Some(rem),
                        ));
                        Value::Result {
                            ok: res.ok,
                            code: res.code,
                            stdout: res.stdout,
                            stderr: res.stderr,
                        }
                    }
                    other => vm_try!(call_builtin(*other, args, effects)),
                };
                stack.push(ret);
            }
            Op::MakeStruct(name, fnames) => {
                let start = stack.len() - fnames.len();
                let vals: Vec<Value> = stack.drain(start..).collect();
                let mut total_nodes: usize = 1;
                for v in &vals {
                    let count =
                        vm_try!(check_value_limits(v, MAX_VALUE_DEPTH - 1, MAX_VALUE_NODES));
                    total_nodes = total_nodes.saturating_add(count);
                    if total_nodes > MAX_VALUE_NODES {
                        vm_err!(WardError::runtime(
                            "limit",
                            format!("value node count limit ({}) exceeded", MAX_VALUE_NODES),
                        ));
                    }
                }
                let Some(def) = compiled.structs.get(name) else {
                    vm_err!(WardError::runtime(
                        "type",
                        format!("unknown struct '{}'", name),
                    ));
                };
                if fnames.len() != def.len() {
                    vm_err!(WardError::runtime(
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
                        vm_err!(WardError::runtime(
                            "type",
                            format!("unknown field '{}' on struct '{}'", fname, name),
                        ));
                    };
                    if !struct_type_matches(want_ty, &val) {
                        vm_err!(WardError::runtime(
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
            }
            Op::CallClosure(argc) => {
                let callee = stack.pop().unwrap();
                let (fidx, arity, caps) = match callee {
                    Value::Closure {
                        fn_idx,
                        arity,
                        captures,
                    } => (fn_idx, arity, captures),
                    other => vm_err!(WardError::runtime(
                        "type",
                        format!("value of type '{}' is not callable", other.type_name()),
                    )),
                };
                if *argc != arity {
                    vm_err!(WardError::runtime(
                        "type",
                        format!("closure expects {} argument(s), got {}", arity, argc),
                    ));
                }
                if frames.len() >= MAX_CALL_DEPTH {
                    vm_err!(WardError::runtime(
                        "limit",
                        format!("recursion depth limit ({}) exceeded", MAX_CALL_DEPTH),
                    ));
                }
                frames.last_mut().unwrap().ip = cur_ip;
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
                cur_ip = 0;
                cur_base = new_base;
                code = &compiled.fns[fidx].code;
            }
            Op::CallFn(fidx, argc) => {
                if frames.len() >= MAX_CALL_DEPTH {
                    vm_err!(WardError::runtime(
                        "limit",
                        format!("recursion depth limit ({}) exceeded", MAX_CALL_DEPTH),
                    ));
                }
                frames.last_mut().unwrap().ip = cur_ip;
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
                cur_ip = 0;
                cur_base = new_base;
                code = &compiled.fns[*fidx].code;
            }
            Op::Return => {
                let ret = stack.pop().unwrap();
                let popped = frames.pop().unwrap();
                stack.truncate(popped.base);
                if frames.is_empty() {
                    return Ok(ret);
                }
                stack.push(ret);
                let f = frames.last().unwrap();
                cur_ip = f.ip;
                cur_base = f.base;
                code = &compiled.fns[f.fn_idx].code;
            }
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

fn extract_http_headers(val: &Value) -> Result<Vec<(String, String)>, WardError> {
    match val {
        Value::Map(map) => {
            let mut out = Vec::with_capacity(map.len());
            for (k, v) in map {
                match v {
                    Value::Str(s) => out.push((k.clone(), s.clone())),
                    other => {
                        return Err(WardError::runtime(
                            "type",
                            format!(
                                "http.request header '{}' value must be string, got {}",
                                k,
                                other.type_name()
                            ),
                        ));
                    }
                }
            }
            Ok(out)
        }
        other => Err(WardError::runtime(
            "type",
            format!(
                "http.request headers must be a map, got {}",
                other.type_name()
            ),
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
            Value::Int(code) => {
                if !(0..=255).contains(&code) {
                    return Err(WardError::runtime(
                        "limit",
                        format!("exit() code {} must be between 0 and 255", code),
                    ));
                }
                Err(WardError::exit(code as i32))
            }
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
            let owned_headers = if args.len() >= 5 {
                extract_http_headers(&args[4])?
            } else {
                Vec::new()
            };
            let header_refs: Vec<(&str, &str)> = owned_headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let res = effects.http_request_with_headers(
                expect_str(&args[0])?,
                expect_str(&args[1])?,
                expect_str(&args[2])?,
                expect_str(&args[3])?,
                &header_refs,
                None,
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
        Builtin::PsCall => {
            let cmdlet = expect_str(&args[0])?;
            let args_json = if args.len() >= 2 {
                expect_str(&args[1])?
            } else {
                ""
            };
            let out = effects.ps_call(cmdlet, args_json)?;
            Ok(Value::Result {
                ok: out.ok,
                code: out.code,
                stdout: out.stdout,
                stderr: out.stderr,
            })
        }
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
        Builtin::Assert => {
            let ok = match &args[0] {
                Value::Bool(b) => *b,
                other => {
                    return Err(WardError::runtime(
                        "type",
                        format!("assert() expects bool, got {}", other.type_name()),
                    ));
                }
            };
            if ok {
                Ok(Value::Null)
            } else {
                let msg = match args.get(1) {
                    Some(Value::Str(s)) => s.clone(),
                    Some(other) => other.to_string(),
                    None => "assertion failed".to_string(),
                };
                Err(WardError::runtime("assert", msg))
            }
        }
        Builtin::AssertEq | Builtin::AssertNe => {
            let want_eq = matches!(b, Builtin::AssertEq);
            if args[0].eq_val(&args[1]) == want_eq {
                Ok(Value::Null)
            } else {
                let op = if want_eq { "==" } else { "!=" };
                let label = match args.get(2) {
                    Some(Value::Str(s)) if !s.is_empty() => format!("{}: ", s),
                    _ => String::new(),
                };
                Err(WardError::runtime(
                    "assert",
                    format!(
                        "{}assertion failed: left {} right ({} {} {})",
                        label, op, args[0], op, args[1]
                    ),
                ))
            }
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
        Builtin::MethodReplace => Ok(Value::Str(replace_bounded(
            expect_str(&args[0])?,
            expect_str(&args[1])?,
            expect_str(&args[2])?,
            MAX_STRING_BYTES,
        )?)),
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
                let mut out = String::new();
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        push_bounded(&mut out, sep, MAX_STRING_BYTES)?;
                    }
                    let rendered = item.to_string();
                    push_bounded(&mut out, &rendered, MAX_STRING_BYTES)?;
                }
                Ok(Value::Str(out))
            }
            other => Err(WardError::runtime(
                "type",
                format!("type {} has no method 'join'", other.type_name()),
            )),
        },
        Builtin::MethodSort => match &args[0] {
            Value::List(items) => {
                let mut out = items.clone();
                if out
                    .iter()
                    .all(|v| matches!(v, Value::Int(_) | Value::Float(_)))
                {
                    out.sort_by(|a, b| numeric_cmp(a, b).unwrap_or(std::cmp::Ordering::Equal));
                } else {
                    out.sort_by_key(|a| a.to_string());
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
                // O(n) average via canonical keys; unsupported values (never
                // equal to anything per eq_val) are always retained.
                let mut out: Vec<Value> = Vec::new();
                let mut seen: HashSet<String> = HashSet::new();
                for item in items {
                    let mut key = String::new();
                    if unique_key(item, &mut key) {
                        if seen.insert(key) {
                            out.push(item.clone());
                        }
                    } else {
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
                let n0 = check_value_limits(&args[0], MAX_VALUE_DEPTH - 1, MAX_VALUE_NODES)?;
                let n1 = check_value_limits(&args[1], MAX_VALUE_DEPTH - 1, MAX_VALUE_NODES)?;
                if n0.saturating_add(n1).saturating_add(1) > MAX_VALUE_NODES {
                    return Err(WardError::runtime(
                        "limit",
                        format!("value node count limit ({}) exceeded", MAX_VALUE_NODES),
                    ));
                }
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
            let mut then_bound = bound.clone();
            for s in then_body {
                collect_free_vars_stmt(s, &mut then_bound, out);
            }
            if let Some(eb) = else_body {
                let mut else_bound = bound.clone();
                for s in eb {
                    collect_free_vars_stmt(s, &mut else_bound, out);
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
            let mut body_bound = bound.clone();
            for s in body {
                collect_free_vars_stmt(s, &mut body_bound, out);
            }
        }
        Stmt::Try {
            try_body,
            err_var,
            catch_body,
        } => {
            let mut try_bound = bound.clone();
            for s in try_body {
                collect_free_vars_stmt(s, &mut try_bound, out);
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
