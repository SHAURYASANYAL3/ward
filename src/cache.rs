//! Integrity-checked `.wardc` compiled bytecode cache keyed strictly on source SHA-256.
//!
//! Never trusts stale or tampered cache entries:
//! - File name is `<cache_dir>/<source_sha256>.wardc`.
//! - Header stores magic, format version, Ward package version, and `source_sha256`.
//! - Trailer stores an HMAC-SHA256 tag (per-user cache key) over the preceding bytes.
//! - The runtime also re-derives capabilities from source and rejects any cached
//!   capability list that does not match exactly.
//! - Any mismatch, truncation, or decode error cleanly falls back to recompilation.

use std::collections::HashMap;
use std::env;
use std::fs;
#[cfg(unix)]
use std::io::Read;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ast::{Cap, CapDecl};
use crate::crypto;
use crate::vm::{Builtin, CmpOp, CompiledFn, CompiledProgram, Op, Value};

const MAGIC: &[u8; 6] = b"WARDC\x01";
const FORMAT_VERSION: u32 = 1;
const MAX_CACHE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ITEMS: usize = 1_000_000;

fn cache_dir() -> PathBuf {
    if let Some(d) = env::var_os("WARD_CACHE_DIR") {
        return PathBuf::from(d);
    }
    #[cfg(windows)]
    {
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("ward").join("cache");
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env::var_os("XDG_CACHE_HOME") {
            return PathBuf::from(xdg).join("ward");
        }
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).join(".cache").join("ward");
        }
    }
    env::temp_dir().join("ward-cache")
}

pub fn cache_path(source_sha256: &str) -> PathBuf {
    cache_dir().join(format!("{}.wardc", source_sha256))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_key_hex(s: &str) -> Option<[u8; 32]> {
    let bytes = s.trim().as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_val(bytes[i * 2])?;
        let lo = hex_val(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn encode_key_hex(key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in key {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

#[cfg(unix)]
fn fill_random(out: &mut [u8; 32]) -> bool {
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(out))
        .is_ok()
}

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut core::ffi::c_void,
        buffer: *mut u8,
        len: u32,
        flags: u32,
    ) -> i32;
}

#[cfg(windows)]
fn fill_random(out: &mut [u8; 32]) -> bool {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 2;
    // SAFETY: buffer points to 32 writable bytes and the system RNG handle is null.
    unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            out.as_mut_ptr(),
            out.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        ) == 0
    }
}

#[cfg(not(any(unix, windows)))]
fn fill_random(_out: &mut [u8; 32]) -> bool {
    false
}

fn new_random_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    if fill_random(&mut key) {
        return key;
    }
    // Last-resort fallback: mix available process/clock entropy through SHA-256.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!(
        "{}:{}:{}:{:p}",
        std::process::id(),
        nanos,
        key[0],
        &key as *const _
    );
    let hex = crypto::sha256_bytes(seed.as_bytes());
    decode_key_hex(&hex).unwrap_or([0x5au8; 32])
}

/// Loads the per-user cache authentication key, creating it with restricted
/// permissions on first use. Returns `None` when the cache directory cannot be
/// prepared or the key file is malformed (cache then fails closed to compile).
fn load_or_create_key() -> Option<[u8; 32]> {
    let dir = cache_dir();
    fs::create_dir_all(&dir).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let key_path = dir.join(".cache-key");
    if let Ok(existing) = fs::read_to_string(&key_path) {
        return decode_key_hex(&existing);
    }
    let key = new_random_key();
    let hex = encode_key_hex(&key);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&key_path) {
        Ok(mut f) => {
            if f.write_all(hex.as_bytes()).is_err() {
                return None;
            }
            let _ = f.sync_all();
            Some(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = fs::read_to_string(&key_path).ok()?;
            decode_key_hex(&existing)
        }
        Err(_) => None,
    }
}

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

pub fn load(source_sha256: &str) -> Option<(Vec<CapDecl>, CompiledProgram)> {
    if source_sha256.len() != 64 || !source_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let path = cache_path(source_sha256);
    let meta = fs::metadata(&path).ok()?;
    if meta.len() > MAX_CACHE_BYTES || meta.len() < (MAGIC.len() + 4 + 64 + 64) as u64 {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    decode(&bytes, source_sha256)
}

pub fn store(source_sha256: &str, caps: &[CapDecl], compiled: &CompiledProgram) {
    if source_sha256.len() != 64 || !source_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    let Some(bytes) = encode(source_sha256, caps, compiled) else {
        return;
    };
    let dir = cache_dir();
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let final_path = dir.join(format!("{}.wardc", source_sha256));
    let tmp_path = dir.join(format!(
        "{}.wardc.tmp.{}",
        source_sha256,
        std::process::id()
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let written = match opts.open(&tmp_path) {
        Ok(mut f) => f.write_all(&bytes).and_then(|_| f.sync_all()).is_ok(),
        Err(_) => false,
    };
    if written {
        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
    } else {
        let _ = fs::remove_file(&tmp_path);
    }
}

pub fn encode(
    source_sha256: &str,
    caps: &[CapDecl],
    compiled: &CompiledProgram,
) -> Option<Vec<u8>> {
    let key = load_or_create_key()?;
    encode_with_key(source_sha256, caps, compiled, &key)
}

fn encode_with_key(
    source_sha256: &str,
    caps: &[CapDecl],
    compiled: &CompiledProgram,
    key: &[u8; 32],
) -> Option<Vec<u8>> {
    if source_sha256.len() != 64 {
        return None;
    }
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(MAGIC);
    put_u32(&mut buf, FORMAT_VERSION);
    put_str(&mut buf, env!("CARGO_PKG_VERSION"));
    buf.extend_from_slice(source_sha256.as_bytes());

    put_u32(&mut buf, caps.len().try_into().ok()?);
    for decl in caps {
        match &decl.cap {
            Cap::FsRead(s) => {
                buf.push(0);
                put_str(&mut buf, s);
            }
            Cap::FsWrite(s) => {
                buf.push(1);
                put_str(&mut buf, s);
            }
            Cap::EnvRead(s) => {
                buf.push(2);
                put_str(&mut buf, s);
            }
            Cap::EnvPass(s) => {
                buf.push(3);
                put_str(&mut buf, s);
            }
            Cap::NetGet(s) => {
                buf.push(4);
                put_str(&mut buf, s);
            }
            Cap::NetServe(s) => {
                buf.push(5);
                put_str(&mut buf, s);
            }
            Cap::ProcRead => buf.push(6),
            Cap::ProcKill => buf.push(7),
            Cap::Exec(s) => {
                buf.push(8);
                put_str(&mut buf, s);
            }
            Cap::PsCmdlet(s) => {
                buf.push(9);
                put_str(&mut buf, s);
            }
            Cap::PsModule(s) => {
                buf.push(10);
                put_str(&mut buf, s);
            }
        }
    }

    put_u32(&mut buf, compiled.num_globals.try_into().ok()?);

    put_u32(&mut buf, compiled.fn_indices.len().try_into().ok()?);
    for (name, idx) in &compiled.fn_indices {
        put_str(&mut buf, name);
        put_u32(&mut buf, (*idx).try_into().ok()?);
    }

    put_u32(&mut buf, compiled.structs.len().try_into().ok()?);
    for (name, fields) in &compiled.structs {
        put_str(&mut buf, name);
        put_u32(&mut buf, fields.len().try_into().ok()?);
        for (fname, fty) in fields {
            put_str(&mut buf, fname);
            put_str(&mut buf, fty);
        }
    }

    put_u32(&mut buf, compiled.fns.len().try_into().ok()?);
    for f in &compiled.fns {
        put_u32(&mut buf, f.num_locals.try_into().ok()?);
        put_u32(&mut buf, f.arity.try_into().ok()?);
        put_u32(&mut buf, f.code.len().try_into().ok()?);
        for op in &f.code {
            encode_op(&mut buf, op)?;
        }
    }

    let tag = crypto::hmac_sha256_hex(key, &buf);
    buf.extend_from_slice(tag.as_bytes());
    Some(buf)
}

pub fn decode(
    bytes: &[u8],
    expected_source_sha256: &str,
) -> Option<(Vec<CapDecl>, CompiledProgram)> {
    let key = load_or_create_key()?;
    decode_with_key(bytes, expected_source_sha256, &key)
}

fn decode_with_key(
    bytes: &[u8],
    expected_source_sha256: &str,
    key: &[u8; 32],
) -> Option<(Vec<CapDecl>, CompiledProgram)> {
    if expected_source_sha256.len() != 64 || bytes.len() < MAGIC.len() + 4 + 64 + 64 {
        return None;
    }
    let split = bytes.len() - 64;
    let payload = &bytes[..split];
    let trailer = &bytes[split..];
    let actual_tag = crypto::hmac_sha256_hex(key, payload);
    if !ct_eq(actual_tag.as_bytes(), trailer) {
        return None;
    }

    let mut cur = Cursor {
        data: payload,
        pos: 0,
    };
    if cur.take(MAGIC.len())? != MAGIC {
        return None;
    }
    if cur.get_u32()? != FORMAT_VERSION {
        return None;
    }
    let ver = cur.get_str()?;
    if ver != env!("CARGO_PKG_VERSION") {
        return None;
    }
    let embedded_hash = cur.take(64)?;
    if !ct_eq(embedded_hash, expected_source_sha256.as_bytes()) {
        return None;
    }

    let cap_count = cur.get_len()?;
    let mut caps = Vec::with_capacity(cap_count);
    for _ in 0..cap_count {
        let cap = match cur.get_u8()? {
            0 => Cap::FsRead(cur.get_str()?),
            1 => Cap::FsWrite(cur.get_str()?),
            2 => Cap::EnvRead(cur.get_str()?),
            3 => Cap::EnvPass(cur.get_str()?),
            4 => Cap::NetGet(cur.get_str()?),
            5 => Cap::NetServe(cur.get_str()?),
            6 => Cap::ProcRead,
            7 => Cap::ProcKill,
            8 => Cap::Exec(cur.get_str()?),
            9 => Cap::PsCmdlet(cur.get_str()?),
            10 => Cap::PsModule(cur.get_str()?),
            _ => return None,
        };
        caps.push(CapDecl { cap });
    }

    let num_globals = cur.get_u32()? as usize;

    let fn_idx_count = cur.get_len()?;
    let mut fn_indices = HashMap::with_capacity(fn_idx_count);
    for _ in 0..fn_idx_count {
        let name = cur.get_str()?;
        let idx = cur.get_u32()? as usize;
        fn_indices.insert(name, idx);
    }

    let struct_count = cur.get_len()?;
    let mut structs = HashMap::with_capacity(struct_count);
    for _ in 0..struct_count {
        let name = cur.get_str()?;
        let fcount = cur.get_len()?;
        let mut fields = Vec::with_capacity(fcount);
        for _ in 0..fcount {
            fields.push((cur.get_str()?, cur.get_str()?));
        }
        structs.insert(name, fields);
    }

    let fn_count = cur.get_len()?;
    if fn_count == 0 {
        return None;
    }
    let mut fns = Vec::with_capacity(fn_count);
    for _ in 0..fn_count {
        let num_locals = cur.get_u32()? as usize;
        let arity = cur.get_u32()? as usize;
        let code_len = cur.get_len()?;
        let mut code = Vec::with_capacity(code_len);
        for _ in 0..code_len {
            code.push(decode_op(&mut cur)?);
        }
        fns.push(CompiledFn {
            code,
            num_locals,
            arity,
        });
    }

    if cur.pos != cur.data.len() {
        return None;
    }

    // Validate jump targets and function indices don't go out of bounds on a crafted file.
    for f in &fns {
        let clen = f.code.len();
        for op in &f.code {
            match op {
                Op::Jump(t)
                | Op::JumpIfFalse(t)
                | Op::JumpIfFalseKeep(t)
                | Op::JumpIfTrueKeep(t)
                | Op::JumpIfNotNull(t)
                | Op::JumpIfLocalCmpFalse { target: t, .. }
                | Op::JumpIfGlobalCmpFalse { target: t, .. }
                | Op::EnterTry { catch_ip: t, .. }
                | Op::IterNext { exit: t, .. }
                    if *t > clen =>
                {
                    return None;
                }
                Op::CallFn(fidx, _) if *fidx >= fn_count => return None,
                Op::MakeClosure { fn_idx, .. } if *fn_idx >= fn_count => return None,
                Op::LoadGlobal(idx)
                | Op::StoreGlobal(idx)
                | Op::IncGlobal(idx, _)
                | Op::JumpIfGlobalCmpFalse { idx, .. }
                    if *idx >= num_globals =>
                {
                    return None;
                }
                Op::AddGlobalGlobal(a, b) if *a >= num_globals || *b >= num_globals => return None,
                _ => {}
            }
        }
    }

    Some((
        caps,
        CompiledProgram {
            fn_indices,
            structs,
            num_globals,
            fns,
        },
    ))
}

fn encode_op(buf: &mut Vec<u8>, op: &Op) -> Option<()> {
    match op {
        Op::Const(v) => {
            buf.push(0);
            match v {
                Value::Int(n) => {
                    buf.push(0);
                    put_i64(buf, *n);
                }
                Value::Float(f) => {
                    buf.push(1);
                    buf.extend_from_slice(&f.to_le_bytes());
                }
                Value::Bool(b) => {
                    buf.push(2);
                    buf.push(u8::from(*b));
                }
                Value::Str(s) => {
                    buf.push(3);
                    put_str(buf, s);
                }
                Value::Null => {
                    buf.push(4);
                }
                _ => return None,
            }
        }
        Op::LoadLocal(a) => {
            buf.push(1);
            put_u32(buf, (*a).try_into().ok()?);
        }
        Op::StoreLocal(a) => {
            buf.push(2);
            put_u32(buf, (*a).try_into().ok()?);
        }
        Op::LoadGlobal(a) => {
            buf.push(3);
            put_u32(buf, (*a).try_into().ok()?);
        }
        Op::StoreGlobal(a) => {
            buf.push(4);
            put_u32(buf, (*a).try_into().ok()?);
        }
        Op::Pop => buf.push(5),
        Op::BuildList(a) => {
            buf.push(6);
            put_u32(buf, (*a).try_into().ok()?);
        }
        Op::MakeStruct(name, fields) => {
            buf.push(7);
            put_str(buf, name);
            put_u32(buf, fields.len().try_into().ok()?);
            for f in fields {
                put_str(buf, f);
            }
        }
        Op::MakeClosure {
            fn_idx,
            arity,
            capture_count,
        } => {
            buf.push(8);
            put_u32(buf, (*fn_idx).try_into().ok()?);
            put_u32(buf, (*arity).try_into().ok()?);
            put_u32(buf, (*capture_count).try_into().ok()?);
        }
        Op::CallClosure(a) => {
            buf.push(9);
            put_u32(buf, (*a).try_into().ok()?);
        }
        Op::Add => buf.push(10),
        Op::Sub => buf.push(11),
        Op::Mul => buf.push(12),
        Op::Div => buf.push(13),
        Op::Eq => buf.push(14),
        Op::Ne => buf.push(15),
        Op::Lt => buf.push(16),
        Op::Le => buf.push(17),
        Op::Gt => buf.push(18),
        Op::Ge => buf.push(19),
        Op::Not => buf.push(20),
        Op::Neg => buf.push(21),
        Op::Jump(t) => {
            buf.push(22);
            put_u32(buf, (*t).try_into().ok()?);
        }
        Op::JumpIfFalse(t) => {
            buf.push(23);
            put_u32(buf, (*t).try_into().ok()?);
        }
        Op::JumpIfFalseKeep(t) => {
            buf.push(24);
            put_u32(buf, (*t).try_into().ok()?);
        }
        Op::JumpIfTrueKeep(t) => {
            buf.push(25);
            put_u32(buf, (*t).try_into().ok()?);
        }
        Op::JumpIfNotNull(t) => {
            buf.push(26);
            put_u32(buf, (*t).try_into().ok()?);
        }
        Op::EnterTry { catch_ip, err_slot } => {
            buf.push(27);
            put_u32(buf, (*catch_ip).try_into().ok()?);
            put_u32(buf, (*err_slot).try_into().ok()?);
        }
        Op::LeaveTry => buf.push(28),
        Op::IterInit {
            iter_slot,
            idx_slot,
        } => {
            buf.push(29);
            put_u32(buf, (*iter_slot).try_into().ok()?);
            put_u32(buf, (*idx_slot).try_into().ok()?);
        }
        Op::IterNext {
            iter_slot,
            idx_slot,
            item_slot,
            exit,
        } => {
            buf.push(30);
            put_u32(buf, (*iter_slot).try_into().ok()?);
            put_u32(buf, (*idx_slot).try_into().ok()?);
            put_u32(buf, (*item_slot).try_into().ok()?);
            put_u32(buf, (*exit).try_into().ok()?);
        }
        Op::GetField(s) => {
            buf.push(31);
            put_str(buf, s);
        }
        Op::IndexGet => buf.push(32),
        Op::CallBuiltin(b, argc) => {
            buf.push(33);
            buf.push(b.to_u8());
            put_u32(buf, (*argc).try_into().ok()?);
        }
        Op::CallFn(fidx, argc) => {
            buf.push(34);
            put_u32(buf, (*fidx).try_into().ok()?);
            put_u32(buf, (*argc).try_into().ok()?);
        }
        Op::Return => buf.push(35),
        Op::IncLocal(slot, delta) => {
            buf.push(36);
            put_u32(buf, (*slot).try_into().ok()?);
            put_i64(buf, *delta);
        }
        Op::IncGlobal(idx, delta) => {
            buf.push(37);
            put_u32(buf, (*idx).try_into().ok()?);
            put_i64(buf, *delta);
        }
        Op::AddLocalLocal(d, s) => {
            buf.push(38);
            put_u32(buf, (*d).try_into().ok()?);
            put_u32(buf, (*s).try_into().ok()?);
        }
        Op::AddGlobalGlobal(d, s) => {
            buf.push(39);
            put_u32(buf, (*d).try_into().ok()?);
            put_u32(buf, (*s).try_into().ok()?);
        }
        Op::AddLocalConst(slot, k) => {
            buf.push(40);
            put_u32(buf, (*slot).try_into().ok()?);
            put_i64(buf, *k);
        }
        Op::SubLocalConst(slot, k) => {
            buf.push(41);
            put_u32(buf, (*slot).try_into().ok()?);
            put_i64(buf, *k);
        }
        Op::JumpIfLocalCmpFalse {
            slot,
            cmp,
            val,
            target,
        } => {
            buf.push(42);
            put_u32(buf, (*slot).try_into().ok()?);
            buf.push(*cmp as u8);
            put_i64(buf, *val);
            put_u32(buf, (*target).try_into().ok()?);
        }
        Op::JumpIfGlobalCmpFalse {
            idx,
            cmp,
            val,
            target,
        } => {
            buf.push(43);
            put_u32(buf, (*idx).try_into().ok()?);
            buf.push(*cmp as u8);
            put_i64(buf, *val);
            put_u32(buf, (*target).try_into().ok()?);
        }
        Op::ReturnLocal(slot) => {
            buf.push(44);
            put_u32(buf, (*slot).try_into().ok()?);
        }
    }
    Some(())
}

fn decode_op(cur: &mut Cursor<'_>) -> Option<Op> {
    Some(match cur.get_u8()? {
        0 => {
            let v = match cur.get_u8()? {
                0 => Value::Int(cur.get_i64()?),
                1 => Value::Float(f64::from_le_bytes(cur.take(8)?.try_into().ok()?)),
                2 => match cur.get_u8()? {
                    0 => Value::Bool(false),
                    1 => Value::Bool(true),
                    _ => return None,
                },
                3 => Value::Str(cur.get_str()?),
                4 => Value::Null,
                _ => return None,
            };
            Op::Const(v)
        }
        1 => Op::LoadLocal(cur.get_u32()? as usize),
        2 => Op::StoreLocal(cur.get_u32()? as usize),
        3 => Op::LoadGlobal(cur.get_u32()? as usize),
        4 => Op::StoreGlobal(cur.get_u32()? as usize),
        5 => Op::Pop,
        6 => Op::BuildList(cur.get_u32()? as usize),
        7 => {
            let name = cur.get_str()?;
            let n = cur.get_len()?;
            let mut fields = Vec::with_capacity(n);
            for _ in 0..n {
                fields.push(cur.get_str()?);
            }
            Op::MakeStruct(name, fields)
        }
        8 => Op::MakeClosure {
            fn_idx: cur.get_u32()? as usize,
            arity: cur.get_u32()? as usize,
            capture_count: cur.get_u32()? as usize,
        },
        9 => Op::CallClosure(cur.get_u32()? as usize),
        10 => Op::Add,
        11 => Op::Sub,
        12 => Op::Mul,
        13 => Op::Div,
        14 => Op::Eq,
        15 => Op::Ne,
        16 => Op::Lt,
        17 => Op::Le,
        18 => Op::Gt,
        19 => Op::Ge,
        20 => Op::Not,
        21 => Op::Neg,
        22 => Op::Jump(cur.get_u32()? as usize),
        23 => Op::JumpIfFalse(cur.get_u32()? as usize),
        24 => Op::JumpIfFalseKeep(cur.get_u32()? as usize),
        25 => Op::JumpIfTrueKeep(cur.get_u32()? as usize),
        26 => Op::JumpIfNotNull(cur.get_u32()? as usize),
        27 => Op::EnterTry {
            catch_ip: cur.get_u32()? as usize,
            err_slot: cur.get_u32()? as usize,
        },
        28 => Op::LeaveTry,
        29 => Op::IterInit {
            iter_slot: cur.get_u32()? as usize,
            idx_slot: cur.get_u32()? as usize,
        },
        30 => Op::IterNext {
            iter_slot: cur.get_u32()? as usize,
            idx_slot: cur.get_u32()? as usize,
            item_slot: cur.get_u32()? as usize,
            exit: cur.get_u32()? as usize,
        },
        31 => Op::GetField(cur.get_str()?),
        32 => Op::IndexGet,
        33 => {
            let b = Builtin::from_u8(cur.get_u8()?)?;
            let argc = cur.get_u32()? as usize;
            Op::CallBuiltin(b, argc)
        }
        34 => Op::CallFn(cur.get_u32()? as usize, cur.get_u32()? as usize),
        35 => Op::Return,
        36 => Op::IncLocal(cur.get_u32()? as usize, cur.get_i64()?),
        37 => Op::IncGlobal(cur.get_u32()? as usize, cur.get_i64()?),
        38 => Op::AddLocalLocal(cur.get_u32()? as usize, cur.get_u32()? as usize),
        39 => Op::AddGlobalGlobal(cur.get_u32()? as usize, cur.get_u32()? as usize),
        40 => Op::AddLocalConst(cur.get_u32()? as usize, cur.get_i64()?),
        41 => Op::SubLocalConst(cur.get_u32()? as usize, cur.get_i64()?),
        42 => Op::JumpIfLocalCmpFalse {
            slot: cur.get_u32()? as usize,
            cmp: CmpOp::from_u8(cur.get_u8()?)?,
            val: cur.get_i64()?,
            target: cur.get_u32()? as usize,
        },
        43 => Op::JumpIfGlobalCmpFalse {
            idx: cur.get_u32()? as usize,
            cmp: CmpOp::from_u8(cur.get_u8()?)?,
            val: cur.get_i64()?,
            target: cur.get_u32()? as usize,
        },
        44 => Op::ReturnLocal(cur.get_u32()? as usize),
        _ => return None,
    })
}

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_i64(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    put_u32(buf, b.len() as u32);
    buf.extend_from_slice(b);
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.data.len() {
            return None;
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Some(s)
    }

    fn get_u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn get_u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn get_i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn get_len(&mut self) -> Option<usize> {
        let n = self.get_u32()? as usize;
        if n > MAX_ITEMS || n > self.data.len().saturating_sub(self.pos) {
            return None;
        }
        Some(n)
    }

    fn get_str(&mut self) -> Option<String> {
        let n = self.get_u32()? as usize;
        let bytes = self.take(n)?;
        std::str::from_utf8(bytes).ok().map(|s| s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Cap;

    fn tiny_program() -> CompiledProgram {
        CompiledProgram {
            fn_indices: HashMap::new(),
            structs: HashMap::new(),
            num_globals: 0,
            fns: vec![CompiledFn {
                code: vec![Op::Return],
                num_locals: 0,
                arity: 0,
            }],
        }
    }

    #[test]
    fn cache_hmac_binds_key_caps_and_source() {
        let source = crypto::sha256_hex("print(1)");
        let compiled = tiny_program();
        let caps = vec![CapDecl {
            cap: Cap::EnvRead("HOME".into()),
        }];
        let key = [7u8; 32];
        let bytes = encode_with_key(&source, &caps, &compiled, &key).unwrap();
        let (decoded_caps, _) = decode_with_key(&bytes, &source, &key).unwrap();
        assert_eq!(decoded_caps, caps);

        // A different per-user key (e.g. a cache forged by another user) is rejected.
        assert!(decode_with_key(&bytes, &source, &[8u8; 32]).is_none());
        // A different source digest is rejected even with the right key.
        let other = crypto::sha256_hex("print(2)");
        assert!(decode_with_key(&bytes, &other, &key).is_none());
        // Any payload bit flip invalidates the HMAC.
        let mut tampered = bytes.clone();
        tampered[bytes.len() / 2] ^= 0x01;
        assert!(decode_with_key(&tampered, &source, &key).is_none());
        // Any trailer bit flip invalidates the HMAC.
        let mut trailer = bytes.clone();
        let last = trailer.len() - 1;
        trailer[last] ^= 0x01;
        assert!(decode_with_key(&trailer, &source, &key).is_none());

        // Even a validly HMAC'd entry for the same source can carry a different
        // capability list; the runtime compares decoded caps to caps re-derived
        // from source and refuses to use bytecode when they differ.
        let forged_caps = vec![CapDecl {
            cap: Cap::FsRead(".".into()),
        }];
        let forged = encode_with_key(&source, &forged_caps, &compiled, &key).unwrap();
        let (decoded_forged, _) = decode_with_key(&forged, &source, &key).unwrap();
        assert_ne!(decoded_forged, caps);
    }
}
