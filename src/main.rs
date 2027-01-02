use ward::{
    ast, cache, checker, codegen_c, crypto, effects, fmt, lexer, lint, lsp, modules, parser,
    registry, sandbox, shell, testing, typecheck, vm, win_sandbox,
};

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use ast::{Cap, CapDecl, Program, WardError};

const DEFAULT_EXEC_TIMEOUT_MS: u64 = 30_000;

fn parse_and_check_src(src: &str) -> Result<Program, WardError> {
    let tokens = lexer::tokenize(src)?;
    let program = parser::parse(tokens)?;
    checker::check(&program)?;
    vm::check_compile(&program)?;
    Ok(program)
}

fn load_and_check(path: &str) -> Result<Program, WardError> {
    let src = modules::load_with_imports(Path::new(path))?;
    parse_and_check_src(&src)
}

fn format_usage() -> String {
    format!(
        "ward {}\n\
usage:\n\
  ward                          (start interactive REPL)\n\
  ward repl                     (start interactive REPL)\n\
  ward version | help\n\
  ward caps <script.ward>\n\
  ward check <script.ward>\n\
  ward typecheck <script.ward>\n\
  ward fmt [--check] <script.ward>\n\
  ward lint [--deny-warnings] <script.ward>\n\
  ward test [--filter <substr>] [--max-steps <n>] [--jobs <n>] [--prop-cases <n>] [--seed <n>] [<path>...]\n\
  ward verify <script.ward> <sha256>\n\
  ward pkg init [<name>] | add <name>[@<req>] [--registry <dir>] | install [--registry <dir>] [dir] |\n\
           verify [dir] | list [dir]\n\
  ward build [--emit-c] [-o <output>] <script.ward>\n\
  ward sandbox\n\
  ward lsp\n\
  ward shell-profile\n\
  ward eval [flags] <code|-> [-- <args>...]\n\
  ward run [--dry-run] [--allow-all] [--appcontainer] [--unix-sandbox] [--time] [--exec-timeout-ms <ms>]\n\
           [--verify-sha256 <hex>]\n\
           [--max-fs-read-mb <n>] [--max-exec-output-mb <n>] [--max-steps <n>] [--max-wall-ms <n>]\n\
           [--allow-fs-read <path>] [--allow-fs-write <path>]\n\
           [--allow-env <key>] [--allow-env-pass <key>]\n\
           [--allow-net <host>] [--allow-net-serve <port>] [--allow-exec <bin>]\n\
           [--allow-proc-read] [--allow-proc-kill]\n\
           <script.ward> [-- <args>...]\n",
        env!("CARGO_PKG_VERSION")
    )
}

fn print_usage() {
    eprint!("{}", format_usage());
}

#[derive(Default)]
struct Grants {
    allow_all: bool,
    fs_read: Vec<PathBuf>,
    fs_write: Vec<PathBuf>,
    env_read: HashSet<String>,
    env_pass: HashSet<String>,
    net_get: HashSet<String>,
    net_serve: HashSet<u16>,
    proc_read: bool,
    proc_kill: bool,
    exec: HashSet<String>,
    ps_cmdlet: HashSet<String>,
    ps_module: HashSet<String>,
}

impl Grants {
    fn is_granted(&self, cap: &Cap) -> Result<bool, String> {
        if self.allow_all {
            return Ok(true);
        }
        Ok(match cap {
            Cap::FsRead(p) => {
                let want =
                    effects::normalize_for_policy(Path::new(p)).map_err(|e| e.to_string())?;
                self.fs_read.iter().any(|g| want.starts_with(g))
            }
            Cap::FsWrite(p) => {
                let want =
                    effects::normalize_for_policy(Path::new(p)).map_err(|e| e.to_string())?;
                self.fs_write.iter().any(|g| want.starts_with(g))
            }
            Cap::EnvRead(k) => self.env_read.contains(k),
            Cap::EnvPass(k) => self.env_pass.contains(k),
            Cap::NetGet(h) => self.net_get.contains(&h.to_ascii_lowercase()),
            Cap::NetServe(p) => {
                let port = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid net.serve port '{}'", p))?;
                self.net_serve.contains(&port)
            }
            Cap::ProcRead => self.proc_read,
            Cap::ProcKill => self.proc_kill,
            Cap::Exec(b) => self.exec.contains(b),
            Cap::PsCmdlet(c) => self.ps_cmdlet.contains(&c.to_ascii_lowercase()),
            Cap::PsModule(m) => self.ps_module.contains(&m.to_ascii_lowercase()),
        })
    }
}

fn check_grants(decls: &[CapDecl], grants: &Grants) -> Result<(), String> {
    let mut missing = Vec::new();
    for d in decls {
        if !grants.is_granted(&d.cap)? {
            missing.push(d.cap.to_string());
        }
    }
    if !missing.is_empty() {
        eprintln!("script requests ungranted capabilities:");
        for m in &missing {
            eprintln!("  {}", m);
        }
        return Err("re-run with matching --allow-* flags, --allow-all, or --dry-run".into());
    }
    Ok(())
}

fn take_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("flag '{}' requires a value", flag))
}

fn run_compiled(
    caps: &[CapDecl],
    compiled: &vm::CompiledProgram,
    flags: &RunFlags,
    t0: Instant,
) -> Result<i32, String> {
    if !flags.dry_run {
        check_grants(caps, &flags.grants)?;
    }
    let mut eff = effects::Effects::from_decls_with_limits(
        caps,
        flags.dry_run,
        flags.exec_timeout_ms,
        flags.max_fs_read_bytes,
        flags.max_exec_output_bytes,
    )
    .map_err(|e| e.to_string())?;
    eff.set_appcontainer(flags.appcontainer);
    eff.set_unix_sandbox(flags.unix_sandbox);
    eff.validate_requested_isolation()
        .map_err(|e| e.to_string())?;
    let result = vm::eval_compiled_with_limits(
        compiled,
        &eff,
        &flags.script_args,
        flags.max_steps,
        flags.max_wall_ms,
    );
    if flags.show_time {
        eprintln!("[ward-time] {:.3} ms", t0.elapsed().as_secs_f64() * 1000.0);
    }
    match result {
        Ok(()) => Ok(0),
        Err(e) => {
            if let Some(code) = e.exit_code {
                Ok(code)
            } else {
                Err(e.to_string())
            }
        }
    }
}

fn is_effectful_call(callee: &str) -> bool {
    matches!(
        callee,
        "fs.read"
            | "fs.read_chunk"
            | "fs.list"
            | "fs.exists"
            | "fs.stat"
            | "fs.glob"
            | "fs.write"
            | "fs.append"
            | "fs.write_bytes"
            | "fs.mkdir"
            | "fs.delete"
            | "fs.copy"
            | "fs.move"
            | "env.get"
            | "http.get"
            | "http.post"
            | "http.put"
            | "http.delete"
            | "http.request"
            | "http.serve"
            | "proc.list"
            | "proc.kill"
            | "exec"
            | "exec_timeout"
            | "par.exec"
            | "ps.call"
    )
}

fn collect_conditional_effects_expr(
    expr: &ast::Expr,
    in_cond_or_loop: bool,
    out: &mut std::collections::BTreeSet<String>,
) {
    use ast::Expr;
    match expr {
        Expr::Call { callee, args, .. } => {
            if in_cond_or_loop && is_effectful_call(callee) {
                out.insert(callee.clone());
            }
            for a in args {
                collect_conditional_effects_expr(a, in_cond_or_loop, out);
            }
        }
        Expr::MethodCall { target, args, .. } => {
            collect_conditional_effects_expr(target, in_cond_or_loop, out);
            for a in args {
                collect_conditional_effects_expr(a, in_cond_or_loop, out);
            }
        }
        Expr::Binary { left, right, .. } => {
            collect_conditional_effects_expr(left, in_cond_or_loop, out);
            collect_conditional_effects_expr(right, in_cond_or_loop, out);
        }
        Expr::Unary { expr: inner, .. } | Expr::Field { target: inner, .. } => {
            collect_conditional_effects_expr(inner, in_cond_or_loop, out);
        }
        Expr::Index { target, index, .. } => {
            collect_conditional_effects_expr(target, in_cond_or_loop, out);
            collect_conditional_effects_expr(index, in_cond_or_loop, out);
        }
        Expr::List(items, _) => {
            for e in items {
                collect_conditional_effects_expr(e, in_cond_or_loop, out);
            }
        }
        Expr::StructInit { fields, .. } => {
            for (_, e) in fields {
                collect_conditional_effects_expr(e, in_cond_or_loop, out);
            }
        }
        Expr::Lambda { body, .. } => {
            for s in body {
                collect_conditional_effects_stmt(s, true, out);
            }
        }
        Expr::Int(_, _)
        | Expr::Float(_, _)
        | Expr::Bool(_, _)
        | Expr::Str(_, _)
        | Expr::Null(_)
        | Expr::Var(_, _) => {}
    }
}

fn collect_conditional_effects_stmt(
    stmt: &ast::Stmt,
    in_cond_or_loop: bool,
    out: &mut std::collections::BTreeSet<String>,
) {
    use ast::Stmt;
    match stmt {
        Stmt::Let { expr, .. }
        | Stmt::Assign { expr, .. }
        | Stmt::Expr(expr)
        | Stmt::Return {
            expr: Some(expr), ..
        } => {
            collect_conditional_effects_expr(expr, in_cond_or_loop, out);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
        } => {
            collect_conditional_effects_expr(cond, in_cond_or_loop, out);
            for s in then_body {
                collect_conditional_effects_stmt(s, true, out);
            }
            if let Some(eb) = else_body {
                for s in eb {
                    collect_conditional_effects_stmt(s, true, out);
                }
            }
        }
        Stmt::For { iter, body, .. } => {
            collect_conditional_effects_expr(iter, in_cond_or_loop, out);
            for s in body {
                collect_conditional_effects_stmt(s, true, out);
            }
        }
        Stmt::While { cond, body } => {
            collect_conditional_effects_expr(cond, in_cond_or_loop, out);
            for s in body {
                collect_conditional_effects_stmt(s, true, out);
            }
        }
        Stmt::Try {
            try_body,
            catch_body,
            ..
        } => {
            for s in try_body {
                collect_conditional_effects_stmt(s, true, out);
            }
            for s in catch_body {
                collect_conditional_effects_stmt(s, true, out);
            }
        }
        Stmt::Fn { body, .. } => {
            for s in body {
                collect_conditional_effects_stmt(s, true, out);
            }
        }
        Stmt::Return { expr: None, .. }
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::Struct { .. } => {}
    }
}

fn collect_conditional_effects(program: &Program) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    for s in &program.stmts {
        collect_conditional_effects_stmt(s, false, &mut found);
    }
    found.into_iter().collect()
}

fn run_program(program: &Program, flags: &RunFlags, t0: Instant) -> Result<i32, String> {
    if flags.dry_run {
        let cond_fx = collect_conditional_effects(program);
        if !cond_fx.is_empty() {
            println!(
                "[dry-run] static note: conditional/loop effectful calls may not be executed: {}",
                cond_fx.join(", ")
            );
        }
    }
    let compiled = vm::compile_to_bytecode(program).map_err(|e| e.to_string())?;
    run_compiled(&program.caps, &compiled, flags, t0)
}

fn repl_err(color: bool, msg: &dyn std::fmt::Display) {
    if color {
        eprintln!("\x1b[1;31merror:\x1b[0m {}", msg);
    } else {
        eprintln!("error: {}", msg);
    }
}

fn use_color() -> bool {
    if env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if env::var_os("FORCE_COLOR").is_some() {
        return true;
    }
    io::stdout().is_terminal()
}

fn short_cwd() -> String {
    env::current_dir()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            env::current_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "?".to_string())
        })
}

fn print_repl_banner(color: bool) {
    let ver = env!("CARGO_PKG_VERSION");
    let cwd = env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "?".to_string());
    if color {
        println!("\x1b[38;5;75m╭────────────────────────────────────────────────────────╮\x1b[0m");
        println!(
            "\x1b[38;5;75m│\x1b[0m  \x1b[1;37mWARD\x1b[0m \x1b[38;5;39mv{ver}\x1b[0m  \x1b[2mWrite. Automate. Restrict. Deploy.\x1b[0m     \x1b[38;5;75m│\x1b[0m"
        );
        println!(
            "\x1b[38;5;75m│\x1b[0m  \x1b[2mscripts:\x1b[0m \x1b[32mdeny-by-default\x1b[0m \x1b[2m| shell: interactive | help exit\x1b[0m \x1b[38;5;75m│\x1b[0m"
        );
        println!("\x1b[38;5;75m╰────────────────────────────────────────────────────────╯\x1b[0m");
        println!("  \x1b[2mcwd:\x1b[0m {cwd}\n");
    } else {
        println!("WARD v{ver} - Write. Automate. Restrict. Deploy.");
        println!("scripts: deny-by-default | shell: interactive | cmds: help pwd cd clear exit");
        println!("cwd: {cwd}\n");
    }
}

fn common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix: Vec<char> = first.chars().collect();
    for item in &items[1..] {
        let chars: Vec<char> = item.chars().collect();
        let mut len = 0;
        while len < prefix.len() && len < chars.len() && prefix[len] == chars[len] {
            len += 1;
        }
        prefix.truncate(len);
    }
    prefix.into_iter().collect()
}

/// Approximate terminal cell width for a Unicode scalar value.
/// Returns 0 for zero-width/combining marks, 2 for East Asian Wide/Fullwidth
/// and common emoji blocks, and 1 for everything else.
fn char_display_width(c: char) -> usize {
    let cp = c as u32;
    if c.is_control()
        || matches!(
            cp,
            0x0300..=0x036F // Combining Diacritical Marks
                | 0x1AB0..=0x1AFF // Combining Diacritical Marks Extended
                | 0x1DC0..=0x1DFF // Combining Diacritical Marks Supplement
                | 0x200B..=0x200F // Zero-width spaces/joiners & bidi marks
                | 0x20D0..=0x20FF // Combining Diacritical Marks for Symbols
                | 0xFE00..=0xFE0F // Variation Selectors
                | 0xFE20..=0xFE2F // Combining Half Marks
                | 0x1F3FB..=0x1F3FF // Emoji Fitzpatrick skin-tone modifiers
                | 0xE0100..=0xE01EF // Variation Selectors Supplement
        )
    {
        return 0;
    }
    if matches!(
        cp,
        0x1100..=0x115F // Hangul Jamo
            | 0x2329..=0x232A
            | 0x2E80..=0x303E // CJK Radicals..Symbols
            | 0x3040..=0xA4CF // Hiragana..Yi
            | 0xAC00..=0xD7A3 // Hangul Syllables
            | 0xF900..=0xFAFF // CJK Compatibility Ideographs
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF01..=0xFF60 // Fullwidth Forms
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1F64F // Misc Symbols & Pictographs, Emoticons
            | 0x1F680..=0x1F6FF // Transport & Map
            | 0x1F900..=0x1F9FF // Supplemental Symbols & Pictographs
            | 0x1FA00..=0x1FAFF // Symbols & Pictographs Extended-A
            | 0x20000..=0x2FFFD // CJK Ext B..F
            | 0x30000..=0x3FFFD // CJK Ext G+
    ) {
        return 2;
    }
    1
}

fn slice_display_width(chars: &[char]) -> usize {
    let mut width = 0;
    let mut after_zwj = false;
    for &c in chars {
        if c == '\u{200D}' {
            after_zwj = true;
            continue;
        }
        let w = char_display_width(c);
        if after_zwj {
            if w > 0 {
                after_zwj = false;
            }
            continue;
        }
        width += w;
    }
    width
}

fn redraw_line(prompt: &str, buf: &[char], cursor: usize) {
    let text: String = buf.iter().collect();
    let mut out = io::stdout();
    let _ = write!(out, "\r\x1b[2K{prompt}{text}");
    let back = slice_display_width(&buf[cursor.min(buf.len())..]);
    if back > 0 {
        let _ = write!(out, "\x1b[{back}D");
    }
    let _ = out.flush();
}

enum LineRead {
    Line(String),
    Eof,
    Interrupted,
}

/// Reads a single line (up to and including `\n`) strictly 1 byte at a time so no
/// read-ahead bytes are buffered and stolen from child processes sharing stdin.
fn read_line_unbuffered<R: Read>(reader: &mut R, out: &mut String) -> io::Result<usize> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                bytes.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if bytes.is_empty() {
                    return Err(e);
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    let len = bytes.len();
    if len == 0 {
        return Ok(0);
    }
    out.push_str(&String::from_utf8_lossy(&bytes));
    Ok(len)
}

#[cfg(unix)]
struct RawStdin;

#[cfg(unix)]
impl Read for RawStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        extern "C" {
            fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let n = unsafe { read(0, buf.as_mut_ptr() as *mut std::ffi::c_void, buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn decode_unix_csi(final_byte: u8, params: &[u8]) -> Option<win_sandbox::ConsoleKey> {
    use win_sandbox::ConsoleKey;
    if params.is_empty() {
        return match final_byte {
            b'A' => Some(ConsoleKey::Up),
            b'B' => Some(ConsoleKey::Down),
            b'C' => Some(ConsoleKey::Right),
            b'D' => Some(ConsoleKey::Left),
            b'H' => Some(ConsoleKey::Home),
            b'F' => Some(ConsoleKey::End),
            _ => None,
        };
    }
    match (params, final_byte) {
        (b"1", b'~') | (b"7", b'~') => Some(ConsoleKey::Home),
        (b"4", b'~') | (b"8", b'~') => Some(ConsoleKey::End),
        (b"3", b'~') => Some(ConsoleKey::Delete),
        _ => None,
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn decode_unix_ss3(b: u8) -> Option<win_sandbox::ConsoleKey> {
    use win_sandbox::ConsoleKey;
    match b {
        b'A' => Some(ConsoleKey::Up),
        b'B' => Some(ConsoleKey::Down),
        b'C' => Some(ConsoleKey::Right),
        b'D' => Some(ConsoleKey::Left),
        b'H' => Some(ConsoleKey::Home),
        b'F' => Some(ConsoleKey::End),
        _ => None,
    }
}

/// Decodes one terminal keystroke from raw Unix bytes.
/// `next_immediate` should poll briefly and return `None` when no byte is already queued
/// (used to tell bare `ESC` apart from escape sequences like `ESC [ A`).
/// `next_blocking` waits for the remaining bytes of a multi-byte UTF-8 character.
#[cfg_attr(not(unix), allow(dead_code))]
fn read_unix_key_from<F, G>(
    first: u8,
    mut next_immediate: F,
    mut next_blocking: G,
) -> Option<win_sandbox::ConsoleKey>
where
    F: FnMut() -> Option<u8>,
    G: FnMut() -> Option<u8>,
{
    use win_sandbox::ConsoleKey;
    match first {
        b'\r' | b'\n' => Some(ConsoleKey::Enter),
        b'\t' => Some(ConsoleKey::Tab),
        0x7F | 0x08 => Some(ConsoleKey::Backspace),
        b @ 0x01..=0x1A => Some(ConsoleKey::Ctrl((b'a' + b - 1) as char)),
        0x1B => {
            let Some(second) = next_immediate() else {
                return Some(ConsoleKey::Escape);
            };
            match second {
                b'[' => {
                    let mut params = Vec::new();
                    for _ in 0..16 {
                        let b = next_immediate()?;
                        if (0x40..=0x7E).contains(&b) {
                            return decode_unix_csi(b, &params);
                        }
                        if (0x30..=0x3F).contains(&b) || (0x20..=0x2F).contains(&b) {
                            params.push(b);
                        } else {
                            return None;
                        }
                    }
                    None
                }
                b'O' => decode_unix_ss3(next_immediate()?),
                _ => None,
            }
        }
        b @ 0x20..=0x7E => Some(ConsoleKey::Char(b as char)),
        b => {
            let extra = match b {
                0xC2..=0xDF => 1,
                0xE0..=0xEF => 2,
                0xF0..=0xF4 => 3,
                _ => return None,
            };
            let mut buf = [0u8; 4];
            buf[0] = b;
            for slot in buf.iter_mut().take(1 + extra).skip(1) {
                *slot = next_blocking()?;
            }
            let s = std::str::from_utf8(&buf[..1 + extra]).ok()?;
            s.chars().next().map(ConsoleKey::Char)
        }
    }
}

#[cfg(unix)]
mod unix_term {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use super::{read_unix_key_from, RawStdin};
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use std::io::Read;
    use ward::win_sandbox::ConsoleKey;

    #[cfg(target_os = "linux")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios {
        c_iflag: u32,
        c_oflag: u32,
        c_cflag: u32,
        c_lflag: u32,
        c_line: u8,
        c_cc: [u8; 32],
        c_ispeed: u32,
        c_ospeed: u32,
    }

    #[cfg(target_os = "linux")]
    mod consts {
        pub const BRKINT: u32 = 0x0002;
        pub const INPCK: u32 = 0x0010;
        pub const ISTRIP: u32 = 0x0020;
        pub const ICRNL: u32 = 0x0100;
        pub const IXON: u32 = 0x0400;
        pub const ISIG: u32 = 0x0001;
        pub const ICANON: u32 = 0x0002;
        pub const ECHO: u32 = 0x0008;
        pub const IEXTEN: u32 = 0x8000;
        pub const VTIME: usize = 5;
        pub const VMIN: usize = 6;
        pub const TCSADRAIN: i32 = 1;
        pub type Nfds = usize;
    }

    #[cfg(target_os = "macos")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios {
        c_iflag: u64,
        c_oflag: u64,
        c_cflag: u64,
        c_lflag: u64,
        c_cc: [u8; 20],
        c_ispeed: u64,
        c_ospeed: u64,
    }

    #[cfg(target_os = "macos")]
    mod consts {
        pub const BRKINT: u64 = 0x0000_0002;
        pub const INPCK: u64 = 0x0000_0010;
        pub const ISTRIP: u64 = 0x0000_0020;
        pub const ICRNL: u64 = 0x0000_0100;
        pub const IXON: u64 = 0x0000_0200;
        pub const ECHO: u64 = 0x0000_0008;
        pub const ISIG: u64 = 0x0000_0080;
        pub const ICANON: u64 = 0x0000_0100;
        pub const IEXTEN: u64 = 0x0000_0400;
        pub const VMIN: usize = 16;
        pub const VTIME: usize = 17;
        pub const TCSADRAIN: i32 = 1;
        pub type Nfds = u32;
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    const POLLIN: i16 = 0x0001;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    extern "C" {
        fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
        fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
        fn poll(fds: *mut PollFd, nfds: consts::Nfds, timeout: i32) -> i32;
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub struct RawGuard {
        orig: Termios,
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub struct RawGuard;

    impl RawGuard {
        pub fn enter() -> Option<Self> {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let mut orig = std::mem::MaybeUninit::<Termios>::zeroed();
                if unsafe { tcgetattr(0, orig.as_mut_ptr()) } != 0 {
                    return None;
                }
                let orig = unsafe { orig.assume_init() };
                let mut raw = orig;
                raw.c_iflag &= !(consts::BRKINT
                    | consts::ICRNL
                    | consts::INPCK
                    | consts::ISTRIP
                    | consts::IXON);
                raw.c_lflag &= !(consts::ECHO | consts::ICANON | consts::IEXTEN | consts::ISIG);
                raw.c_cc[consts::VMIN] = 1;
                raw.c_cc[consts::VTIME] = 0;
                if unsafe { tcsetattr(0, consts::TCSADRAIN, &raw) } != 0 {
                    return None;
                }
                Some(Self { orig })
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                None
            }
        }

        pub fn read_key(&self) -> Option<ConsoleKey> {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let read_blocking = || -> Option<u8> {
                    let mut stdin = RawStdin;
                    let mut b = [0u8; 1];
                    loop {
                        match stdin.read(&mut b) {
                            Ok(1) => return Some(b[0]),
                            Ok(_) => return None,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => return None,
                        }
                    }
                };
                let read_immediate = || -> Option<u8> {
                    let mut stdin = RawStdin;
                    let mut pfd = PollFd {
                        fd: 0,
                        events: POLLIN,
                        revents: 0,
                    };
                    let rc = loop {
                        let r = unsafe { poll(&mut pfd, 1, 50) };
                        if r < 0
                            && std::io::Error::last_os_error().kind()
                                == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        break r;
                    };
                    if rc <= 0 || (pfd.revents & POLLIN) == 0 {
                        return None;
                    }
                    let mut b = [0u8; 1];
                    match stdin.read(&mut b) {
                        Ok(1) => Some(b[0]),
                        _ => None,
                    }
                };
                loop {
                    let first = read_blocking()?;
                    if let Some(key) = read_unix_key_from(first, read_immediate, read_blocking) {
                        return Some(key);
                    }
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                None
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl Drop for RawGuard {
        fn drop(&mut self) {
            unsafe {
                tcsetattr(0, consts::TCSADRAIN, &self.orig);
            }
        }
    }
}

enum RawTerm {
    #[cfg(windows)]
    Windows(win_sandbox::ConsoleRawGuard),
    #[cfg(unix)]
    Unix(unix_term::RawGuard),
}

impl RawTerm {
    fn enter() -> Option<Self> {
        #[cfg(windows)]
        {
            win_sandbox::ConsoleRawGuard::enter().map(Self::Windows)
        }
        #[cfg(unix)]
        {
            unix_term::RawGuard::enter().map(Self::Unix)
        }
        #[cfg(not(any(windows, unix)))]
        {
            None
        }
    }

    fn read_key(&self) -> Option<win_sandbox::ConsoleKey> {
        match self {
            #[cfg(windows)]
            Self::Windows(g) => g.read_key(),
            #[cfg(unix)]
            Self::Unix(g) => g.read_key(),
        }
    }
}

fn read_line_raw(prompt: &str, sh: &shell::ShellState) -> Option<LineRead> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return None;
    }
    let raw = RawTerm::enter()?;
    let mut out = io::stdout();
    let _ = write!(out, "{prompt}");
    let _ = out.flush();

    let mut buf: Vec<char> = Vec::new();
    let mut cursor: usize = 0;
    let mut hist_idx: Option<usize> = None;
    let mut draft = String::new();
    let mut search_mode = false;
    let mut search_query = String::new();
    let mut search_offset: usize = 0;

    let update_search = |buf: &mut Vec<char>,
                         cursor: &mut usize,
                         search_query: &str,
                         search_offset: &mut usize,
                         draft: &str| {
        if search_query.is_empty() {
            *search_offset = 0;
            *buf = draft.chars().collect();
            *cursor = buf.len();
            let sp = "(reverse-i-search)'': ";
            redraw_line(sp, buf, *cursor);
            return;
        }
        let matches = sh.search_history(search_query);
        if matches.is_empty() {
            *search_offset = 0;
            let sp = format!("(failed reverse-i-search)'{search_query}': ");
            redraw_line(&sp, buf, *cursor);
            return;
        }
        let idx = (*search_offset).min(matches.len() - 1);
        *search_offset = idx;
        *buf = matches[idx].chars().collect();
        *cursor = buf.len();
        let sp = format!("(reverse-i-search)'{search_query}': ");
        redraw_line(&sp, buf, *cursor);
    };

    loop {
        let Some(key) = raw.read_key() else {
            return Some(LineRead::Eof);
        };
        if search_mode {
            match key {
                win_sandbox::ConsoleKey::Enter => {
                    let _ = write!(out, "\r\n");
                    let _ = out.flush();
                    return Some(LineRead::Line(buf.iter().collect()));
                }
                win_sandbox::ConsoleKey::Escape | win_sandbox::ConsoleKey::Ctrl('c') => {
                    search_mode = false;
                    search_query.clear();
                    search_offset = 0;
                    buf = draft.chars().collect();
                    cursor = buf.len();
                    redraw_line(prompt, &buf, cursor);
                }
                win_sandbox::ConsoleKey::Ctrl('r') => {
                    search_offset = search_offset.saturating_add(1);
                    update_search(
                        &mut buf,
                        &mut cursor,
                        &search_query,
                        &mut search_offset,
                        &draft,
                    );
                }
                win_sandbox::ConsoleKey::Backspace => {
                    search_query.pop();
                    search_offset = 0;
                    update_search(
                        &mut buf,
                        &mut cursor,
                        &search_query,
                        &mut search_offset,
                        &draft,
                    );
                }
                win_sandbox::ConsoleKey::Char(c) => {
                    search_query.push(c);
                    search_offset = 0;
                    update_search(
                        &mut buf,
                        &mut cursor,
                        &search_query,
                        &mut search_offset,
                        &draft,
                    );
                }
                _ => {}
            }
            continue;
        }

        match key {
            win_sandbox::ConsoleKey::Enter => {
                let _ = write!(out, "\r\n");
                let _ = out.flush();
                return Some(LineRead::Line(buf.iter().collect()));
            }
            win_sandbox::ConsoleKey::Ctrl('c') => {
                let _ = write!(out, "^C\r\n");
                let _ = out.flush();
                return Some(LineRead::Interrupted);
            }
            win_sandbox::ConsoleKey::Ctrl('d') => {
                if buf.is_empty() {
                    let _ = write!(out, "\r\n");
                    let _ = out.flush();
                    return Some(LineRead::Eof);
                }
            }
            win_sandbox::ConsoleKey::Ctrl('l') => {
                let _ = write!(out, "\x1b[2J\x1b[H");
                redraw_line(prompt, &buf, cursor);
            }
            win_sandbox::ConsoleKey::Ctrl('r') => {
                draft = buf.iter().collect();
                search_mode = true;
                search_query.clear();
                search_offset = 0;
                let sp = "(reverse-i-search)'': ";
                redraw_line(sp, &buf, cursor);
            }
            win_sandbox::ConsoleKey::Char(c) => {
                hist_idx = None;
                buf.insert(cursor, c);
                cursor += 1;
                redraw_line(prompt, &buf, cursor);
            }
            win_sandbox::ConsoleKey::Backspace => {
                if cursor > 0 {
                    hist_idx = None;
                    cursor -= 1;
                    buf.remove(cursor);
                    redraw_line(prompt, &buf, cursor);
                }
            }
            win_sandbox::ConsoleKey::Delete => {
                if cursor < buf.len() {
                    hist_idx = None;
                    buf.remove(cursor);
                    redraw_line(prompt, &buf, cursor);
                }
            }
            win_sandbox::ConsoleKey::Left => {
                if cursor > 0 {
                    cursor -= 1;
                    redraw_line(prompt, &buf, cursor);
                }
            }
            win_sandbox::ConsoleKey::Right => {
                if cursor < buf.len() {
                    cursor += 1;
                    redraw_line(prompt, &buf, cursor);
                }
            }
            win_sandbox::ConsoleKey::Home | win_sandbox::ConsoleKey::Ctrl('a') => {
                cursor = 0;
                redraw_line(prompt, &buf, cursor);
            }
            win_sandbox::ConsoleKey::End | win_sandbox::ConsoleKey::Ctrl('e') => {
                cursor = buf.len();
                redraw_line(prompt, &buf, cursor);
            }
            win_sandbox::ConsoleKey::Up => {
                if sh.history.is_empty() {
                    continue;
                }
                let next = match hist_idx {
                    None => {
                        draft = buf.iter().collect();
                        sh.history.len() - 1
                    }
                    Some(i) => i.saturating_sub(1),
                };
                hist_idx = Some(next);
                buf = sh.history[next].chars().collect();
                cursor = buf.len();
                redraw_line(prompt, &buf, cursor);
            }
            win_sandbox::ConsoleKey::Down => {
                let Some(i) = hist_idx else {
                    continue;
                };
                if i + 1 < sh.history.len() {
                    let next = i + 1;
                    hist_idx = Some(next);
                    buf = sh.history[next].chars().collect();
                } else {
                    hist_idx = None;
                    buf = draft.chars().collect();
                }
                cursor = buf.len();
                redraw_line(prompt, &buf, cursor);
            }
            win_sandbox::ConsoleKey::Tab => {
                let before: String = buf[..cursor].iter().collect();
                let matches = sh.complete(&before);
                if matches.is_empty() {
                    continue;
                }
                let token_start = before.rfind(' ').map(|i| i + 1).unwrap_or(0);
                let token_len = before[token_start..].chars().count();
                let replacement = if matches.len() == 1 {
                    matches[0].clone()
                } else {
                    let cp = common_prefix(&matches);
                    if cp.len() > before[token_start..].len() {
                        cp
                    } else {
                        let _ = write!(out, "\r\n");
                        let _ = writeln!(out, "{}", matches.join("  "));
                        redraw_line(prompt, &buf, cursor);
                        continue;
                    }
                };
                let start_chars = before[..token_start].chars().count();
                let rep_chars: Vec<char> = replacement.chars().collect();
                buf.splice(start_chars..(start_chars + token_len), rep_chars.clone());
                cursor = start_chars + rep_chars.len();
                redraw_line(prompt, &buf, cursor);
            }
            win_sandbox::ConsoleKey::Escape | win_sandbox::ConsoleKey::Ctrl(_) => {}
        }
    }
}

fn run_repl() -> Result<i32, String> {
    win_sandbox::install_ctrl_c_handler();
    let color = use_color();
    print_repl_banner(color);
    let mut sh = shell::ShellState::new(color);
    sh.load_profile();
    #[cfg(not(unix))]
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut line = String::new();
    let mut pending = String::new();
    let repl_flags = RunFlags {
        dry_run: false,
        show_time: false,
        exec_timeout_ms: DEFAULT_EXEC_TIMEOUT_MS,
        max_fs_read_bytes: effects::DEFAULT_MAX_FILE_READ_BYTES,
        max_exec_output_bytes: effects::DEFAULT_MAX_EXEC_OUTPUT_BYTES,
        max_steps: vm::DEFAULT_MAX_STEPS,
        max_wall_ms: vm::DEFAULT_MAX_WALL_MS,
        appcontainer: false,
        unix_sandbox: false,
        verify_sha256: None,
        grants: Grants::default(),
        target: None,
        script_args: Vec::new(),
    };

    loop {
        let dir = short_cwd();
        let prompt = if pending.is_empty() {
            if color {
                format!("\x1b[1;38;5;75mward\x1b[0m \x1b[2m[{dir}]\x1b[0m\x1b[38;5;39m❯\x1b[0m ")
            } else {
                format!("ward [{dir}]> ")
            }
        } else if color {
            "\x1b[2m...>\x1b[0m ".to_string()
        } else {
            "...> ".to_string()
        };
        line.clear();
        if let Some(read) = read_line_raw(&prompt, &sh) {
            match read {
                LineRead::Eof => {
                    if let Some((delim, _)) = shell::pending_heredoc_delims(&pending).first() {
                        eprintln!("error: unterminated heredoc (missing '{delim}')");
                    }
                    break;
                }
                LineRead::Interrupted => {
                    pending.clear();
                    continue;
                }
                LineRead::Line(s) => {
                    line = s;
                }
            }
        } else {
            print!("{prompt}");
            let _ = stdout.flush();
            #[cfg(unix)]
            let read_res = {
                let mut raw_stdin = RawStdin;
                read_line_unbuffered(&mut raw_stdin, &mut line)
            };
            #[cfg(not(unix))]
            let read_res = {
                let mut handle = stdin.lock();
                read_line_unbuffered(&mut handle, &mut line)
            };
            match read_res {
                Ok(0) => {
                    if let Some((delim, _)) = shell::pending_heredoc_delims(&pending).first() {
                        eprintln!("error: unterminated heredoc (missing '{delim}')");
                    }
                    break;
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == io::ErrorKind::Interrupted || e.raw_os_error() == Some(995) =>
                {
                    pending.clear();
                    println!();
                    continue;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        let raw_trimmed = line
            .trim_start_matches('\u{feff}')
            .trim_end_matches(['\r', '\n']);
        let in_heredoc = !pending.is_empty() && !shell::pending_heredoc_delims(&pending).is_empty();
        if !in_heredoc && (raw_trimmed == "\\" || raw_trimmed.ends_with(" \\")) {
            let cont = raw_trimmed.strip_suffix('\\').unwrap_or(raw_trimmed);
            pending.push_str(cont);
            pending.push(' ');
            continue;
        }
        pending.push_str(raw_trimmed);
        if !shell::pending_heredoc_delims(&pending).is_empty() {
            pending.push('\n');
            continue;
        }
        let full = std::mem::take(&mut pending);
        let trimmed = full.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            continue;
        }
        sh.record_history(trimmed);
        if trimmed == "exit" || trimmed == "quit" {
            break;
        }
        if trimmed == "clear" || trimmed == "cls" {
            if color {
                print!("\x1b[2J\x1b[H");
                let _ = stdout.flush();
            }
            continue;
        }
        if trimmed == "version" {
            println!("ward {}", env!("CARGO_PKG_VERSION"));
            continue;
        }
        let shell_res =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sh.exec_line(trimmed)));
        match shell_res {
            Ok(Ok(true)) => continue,
            Ok(Ok(false)) => {}
            Ok(Err(e)) => {
                sh.last_exit_code = 1;
                sh.last_ok = false;
                repl_err(color, &e);
                continue;
            }
            Err(_) => {
                sh.last_exit_code = 1;
                sh.last_ok = false;
                repl_err(color, &"internal error: shell command panicked");
                continue;
            }
        }
        let ward_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let t0 = Instant::now();
            match parse_and_check_src(trimmed) {
                Ok(prog) => run_program(&prog, &repl_flags, t0).map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            }
        }));
        match ward_res {
            Ok(Ok(code)) => {
                sh.last_exit_code = code;
                sh.last_ok = code == 0;
            }
            Ok(Err(e)) => {
                sh.last_exit_code = 1;
                sh.last_ok = false;
                repl_err(color, &e);
            }
            Err(_) => {
                sh.last_exit_code = 1;
                sh.last_ok = false;
                repl_err(color, &"internal error: REPL evaluation panicked");
            }
        }
    }
    sh.cleanup_jobs();
    Ok(0)
}

struct RunFlags {
    dry_run: bool,
    show_time: bool,
    exec_timeout_ms: u64,
    max_fs_read_bytes: u64,
    max_exec_output_bytes: u64,
    max_steps: u64,
    max_wall_ms: u64,
    appcontainer: bool,
    unix_sandbox: bool,
    verify_sha256: Option<String>,
    grants: Grants,
    target: Option<String>,
    script_args: Vec<String>,
}

fn verify_file_sha256(path: &str, expected: &str) -> Result<(String, Vec<u8>), String> {
    let exp = expected.trim().to_ascii_lowercase();
    if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid SHA-256 digest '{}': expected 64 hex characters",
            expected
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("cannot read '{}': {}", path, e))?;
    let actual = crypto::sha256_bytes(&bytes);
    // Constant-time comparison on fixed 64-byte ASCII hex strings.
    let diff = actual
        .bytes()
        .zip(exp.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        return Err(format!(
            "SHA-256 mismatch for '{}': expected {}, got {}",
            path, exp, actual
        ));
    }
    Ok((actual, bytes))
}

fn parse_run_flags(args: &[String]) -> Result<RunFlags, String> {
    let mut dry_run = false;
    let mut show_time = false;
    let mut exec_timeout_ms = DEFAULT_EXEC_TIMEOUT_MS;
    let mut max_fs_read_bytes = effects::DEFAULT_MAX_FILE_READ_BYTES;
    let mut max_exec_output_bytes = effects::DEFAULT_MAX_EXEC_OUTPUT_BYTES;
    let mut max_steps = vm::DEFAULT_MAX_STEPS;
    let mut max_wall_ms = vm::DEFAULT_MAX_WALL_MS;
    let mut appcontainer = false;
    let mut unix_sandbox = false;
    let mut verify_sha256: Option<String> = None;
    let mut grants = Grants::default();
    let mut target: Option<String> = None;
    let mut script_args: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                script_args = args[i + 1..].to_vec();
                break;
            }
            "--dry-run" => dry_run = true,
            "--allow-all" => grants.allow_all = true,
            "--appcontainer" => appcontainer = true,
            "--unix-sandbox" => unix_sandbox = true,
            "--verify-sha256" => {
                verify_sha256 = Some(take_value(args, &mut i, "--verify-sha256")?);
            }
            "--time" => show_time = true,
            "--exec-timeout-ms" => {
                let v = take_value(args, &mut i, "--exec-timeout-ms")?;
                exec_timeout_ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --exec-timeout-ms '{}'", v))?;
            }
            "--max-fs-read-mb" => {
                let v = take_value(args, &mut i, "--max-fs-read-mb")?;
                let mb = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-fs-read-mb '{}'", v))?;
                if mb == 0 {
                    return Err("--max-fs-read-mb must be >= 1".into());
                }
                max_fs_read_bytes = mb.saturating_mul(1024 * 1024);
            }
            "--max-steps" => {
                let v = take_value(args, &mut i, "--max-steps")?;
                let n = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-steps '{}'", v))?;
                if n == 0 || n > vm::HARD_MAX_STEPS {
                    return Err(format!(
                        "--max-steps must be between 1 and {}",
                        vm::HARD_MAX_STEPS
                    ));
                }
                max_steps = n;
            }
            "--max-wall-ms" => {
                let v = take_value(args, &mut i, "--max-wall-ms")?;
                let n = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-wall-ms '{}'", v))?;
                if n == 0 || n > vm::HARD_MAX_WALL_MS {
                    return Err(format!(
                        "--max-wall-ms must be between 1 and {}",
                        vm::HARD_MAX_WALL_MS
                    ));
                }
                max_wall_ms = n;
            }
            "--max-exec-output-mb" => {
                let v = take_value(args, &mut i, "--max-exec-output-mb")?;
                let mb = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --max-exec-output-mb '{}'", v))?;
                if mb == 0 {
                    return Err("--max-exec-output-mb must be >= 1".into());
                }
                max_exec_output_bytes = mb.saturating_mul(1024 * 1024);
            }
            "--allow-fs-read" => {
                let p = take_value(args, &mut i, "--allow-fs-read")?;
                grants
                    .fs_read
                    .push(effects::normalize_for_policy(Path::new(&p)).map_err(|e| e.to_string())?);
            }
            "--allow-fs-write" => {
                let p = take_value(args, &mut i, "--allow-fs-write")?;
                grants
                    .fs_write
                    .push(effects::normalize_for_policy(Path::new(&p)).map_err(|e| e.to_string())?);
            }
            "--allow-env" => {
                grants
                    .env_read
                    .insert(take_value(args, &mut i, "--allow-env")?);
            }
            "--allow-env-pass" => {
                grants
                    .env_pass
                    .insert(take_value(args, &mut i, "--allow-env-pass")?);
            }
            "--allow-net" => {
                grants
                    .net_get
                    .insert(take_value(args, &mut i, "--allow-net")?.to_ascii_lowercase());
            }
            "--allow-net-serve" => {
                let raw = take_value(args, &mut i, "--allow-net-serve")?;
                let port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --allow-net-serve port '{}'", raw))?;
                grants.net_serve.insert(port);
            }
            "--allow-proc-read" => grants.proc_read = true,
            "--allow-proc-kill" => grants.proc_kill = true,
            "--allow-exec" => {
                grants
                    .exec
                    .insert(take_value(args, &mut i, "--allow-exec")?);
            }
            "--allow-ps-cmdlet" => {
                grants
                    .ps_cmdlet
                    .insert(take_value(args, &mut i, "--allow-ps-cmdlet")?.to_ascii_lowercase());
            }
            "--allow-ps-module" => {
                grants
                    .ps_module
                    .insert(take_value(args, &mut i, "--allow-ps-module")?.to_ascii_lowercase());
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("unknown flag '{}'", other));
            }
            other => {
                if target.is_some() {
                    return Err("command accepts only 1 script/code argument".into());
                }
                target = Some(other.to_string());
            }
        }
        i += 1;
    }

    Ok(RunFlags {
        dry_run,
        show_time,
        exec_timeout_ms,
        max_fs_read_bytes,
        max_exec_output_bytes,
        max_steps,
        max_wall_ms,
        appcontainer,
        unix_sandbox,
        verify_sha256,
        grants,
        target,
        script_args,
    })
}

fn run_cli() -> Result<i32, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return run_repl();
    }

    match args[0].as_str() {
        "repl" => run_repl(),
        "version" | "--version" | "-V" => {
            println!("ward {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "help" | "--help" | "-h" => {
            print!("{}", format_usage());
            Ok(0)
        }
        "caps" => {
            if args.len() != 2 {
                print_usage();
                return Err("caps expects 1 file argument".into());
            }
            let program = load_and_check(&args[1]).map_err(|e| e.to_string())?;
            if program.caps.is_empty() {
                println!("(none)");
            } else {
                for decl in &program.caps {
                    println!("{}", decl.cap);
                }
            }
            Ok(0)
        }
        "check" => {
            if args.len() != 2 {
                print_usage();
                return Err("check expects 1 file argument".into());
            }
            load_and_check(&args[1]).map_err(|e| e.to_string())?;
            println!("ok");
            Ok(0)
        }
        "fmt" => {
            let mut check_only = false;
            let mut path: Option<&str> = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--check" => check_only = true,
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{}' for fmt", other));
                    }
                    other => {
                        if path.is_some() {
                            return Err("fmt expects 1 file argument".into());
                        }
                        path = Some(other);
                    }
                }
            }
            let file = path.ok_or_else(|| {
                print_usage();
                "fmt expects 1 file argument".to_string()
            })?;
            let src =
                fs::read_to_string(file).map_err(|e| format!("cannot read '{}': {}", file, e))?;
            let formatted = fmt::format_source(&src).map_err(|e| e.to_string())?;
            if check_only {
                if formatted != src {
                    return Err(format!("{} is not formatted", file));
                }
                Ok(0)
            } else {
                fs::write(file, &formatted)
                    .map_err(|e| format!("cannot write '{}': {}", file, e))?;
                Ok(0)
            }
        }
        "typecheck" => {
            if args.len() != 2 {
                print_usage();
                return Err("typecheck expects 1 file argument".into());
            }
            let src = modules::load_with_imports(Path::new(&args[1])).map_err(|e| e.to_string())?;
            let tokens = lexer::tokenize(&src).map_err(|e| e.to_string())?;
            let program = parser::parse(tokens).map_err(|e| e.to_string())?;
            let mut diags = Vec::new();
            if let Err(e) = checker::check(&program) {
                diags.push(e);
            }
            diags.extend(typecheck::check_program(&program));
            if diags.is_empty() {
                println!("ok (gradual typecheck: no provable type errors; dynamic values remain unchecked at runtime)");
                Ok(0)
            } else {
                for d in &diags {
                    eprintln!("{}", d);
                }
                Ok(1)
            }
        }
        "lint" => {
            let mut deny_warnings = false;
            let mut path: Option<&str> = None;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--deny-warnings" => deny_warnings = true,
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{}' for lint", other));
                    }
                    other => {
                        if path.is_some() {
                            return Err("lint expects 1 file argument".into());
                        }
                        path = Some(other);
                    }
                }
            }
            let file = path.ok_or_else(|| {
                print_usage();
                "lint expects 1 file argument".to_string()
            })?;
            let program = load_and_check(file).map_err(|e| e.to_string())?;
            let findings = lint::lint_program(&program);
            let mut has_warn = false;
            for f in &findings {
                eprintln!("{}", f);
                if f.severity == lint::Severity::Warn {
                    has_warn = true;
                }
            }
            if deny_warnings && has_warn {
                Err("lint failed with warnings".into())
            } else {
                Ok(0)
            }
        }
        "test" => {
            let mut opts = testing::TestOptions::default();
            let mut paths: Vec<PathBuf> = Vec::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--filter" => {
                        let v = take_value(&args, &mut i, "--filter")?;
                        opts.filter = Some(v);
                    }
                    "--max-steps" => {
                        let v = take_value(&args, &mut i, "--max-steps")?;
                        let n = v
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --max-steps '{}'", v))?;
                        if n == 0 || n > vm::HARD_MAX_STEPS {
                            return Err(format!(
                                "--max-steps must be between 1 and {}",
                                vm::HARD_MAX_STEPS
                            ));
                        }
                        opts.max_steps = n;
                    }
                    "--jobs" => {
                        let v = take_value(&args, &mut i, "--jobs")?;
                        let n = v
                            .parse::<usize>()
                            .map_err(|_| format!("invalid --jobs '{}'", v))?;
                        if n == 0 || n > 256 {
                            return Err("--jobs must be between 1 and 256".into());
                        }
                        opts.jobs = n;
                    }
                    "--prop-cases" => {
                        let v = take_value(&args, &mut i, "--prop-cases")?;
                        opts.prop_cases = v
                            .parse::<usize>()
                            .map_err(|_| format!("invalid --prop-cases '{}'", v))?
                            .max(1);
                    }
                    "--seed" => {
                        let v = take_value(&args, &mut i, "--seed")?;
                        opts.seed = v
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --seed '{}'", v))?;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{}' for test", other));
                    }
                    other => paths.push(PathBuf::from(other)),
                }
                i += 1;
            }
            if paths.is_empty() {
                paths = testing::default_test_paths();
            }
            let summary = testing::run_paths(&paths, &opts).map_err(|e| e.to_string())?;
            println!("running {} test(s)", summary.passed + summary.failed);
            for r in &summary.results {
                match &r.status {
                    testing::TestStatus::Passed => {
                        println!(
                            "test {}::{} ... ok ({:.2}ms)",
                            r.file.display(),
                            r.name,
                            r.elapsed_ms
                        );
                    }
                    testing::TestStatus::Failed(msg) => {
                        println!(
                            "test {}::{} ... FAILED ({:.2}ms)\n    {}",
                            r.file.display(),
                            r.name,
                            r.elapsed_ms,
                            msg.replace('\n', "\n    ")
                        );
                    }
                }
            }
            if summary.failed > 0 {
                println!(
                    "test result: FAILED. {} passed; {} failed; {} skipped",
                    summary.passed, summary.failed, summary.skipped
                );
                Ok(1)
            } else {
                println!(
                    "test result: ok. {} passed; {} failed; {} skipped",
                    summary.passed, summary.failed, summary.skipped
                );
                Ok(0)
            }
        }
        "pkg" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
            match sub {
                "init" => {
                    let mut dir = PathBuf::from(".");
                    let mut name: Option<String> = None;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--dir" => {
                                let v = take_value(&args, &mut i, "--dir")?;
                                dir = PathBuf::from(v);
                            }
                            other if other.starts_with('-') => {
                                return Err(format!("unknown flag '{}' for pkg init", other));
                            }
                            other => {
                                if name.is_some() {
                                    return Err("pkg init accepts at most one package name".into());
                                }
                                name = Some(other.to_string());
                            }
                        }
                        i += 1;
                    }
                    let msg =
                        registry::cmd_init(&dir, name.as_deref()).map_err(|e| e.to_string())?;
                    println!("{}", msg);
                    Ok(0)
                }
                "add" => {
                    let mut project_dir = PathBuf::from(".");
                    let mut reg: Option<PathBuf> = None;
                    let mut spec: Option<String> = None;
                    let mut install = true;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--registry" => {
                                let v = take_value(&args, &mut i, "--registry")?;
                                reg = Some(PathBuf::from(v));
                            }
                            "--no-install" => install = false,
                            "--dir" => {
                                let v = take_value(&args, &mut i, "--dir")?;
                                project_dir = PathBuf::from(v);
                            }
                            other if other.starts_with('-') => {
                                return Err(format!("unknown flag '{}' for pkg add", other));
                            }
                            other => {
                                if spec.is_some() {
                                    return Err("pkg add expects one package spec".into());
                                }
                                spec = Some(other.to_string());
                            }
                        }
                        i += 1;
                    }
                    let spec = spec.ok_or("pkg add expects <name>[@<version>]")?;
                    let msg = registry::cmd_add(&project_dir, &spec, reg.as_deref(), install)
                        .map_err(|e| e.to_string())?;
                    println!("{}", msg);
                    Ok(0)
                }
                "install" => {
                    let mut project_dir = PathBuf::from(".");
                    let mut reg: Option<PathBuf> = None;
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--registry" => {
                                let v = take_value(&args, &mut i, "--registry")?;
                                reg = Some(PathBuf::from(v));
                            }
                            other if other.starts_with('-') => {
                                return Err(format!("unknown flag '{}' for pkg install", other));
                            }
                            other => project_dir = PathBuf::from(other),
                        }
                        i += 1;
                    }
                    let msg = registry::cmd_install(&project_dir, reg.as_deref())
                        .map_err(|e| e.to_string())?;
                    println!("{}", msg);
                    Ok(0)
                }
                "verify" => {
                    let project_dir = args
                        .get(2)
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("."));
                    let msg = registry::cmd_verify(&project_dir).map_err(|e| e.to_string())?;
                    println!("{}", msg);
                    Ok(0)
                }
                "list" => {
                    let project_dir = args
                        .get(2)
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("."));
                    let msg = registry::cmd_list(&project_dir).map_err(|e| e.to_string())?;
                    println!("{}", msg);
                    Ok(0)
                }
                other => Err(format!(
                    "unknown pkg subcommand '{}' (expected init|add|install|verify|list)",
                    other
                )),
            }
        }
        "verify" => {
            if args.len() != 3 {
                print_usage();
                return Err("verify expects <script.ward> <sha256>".into());
            }
            let (actual, _) = verify_file_sha256(&args[1], &args[2])?;
            println!("ok ({actual})");
            Ok(0)
        }
        "build" => {
            let mut emit_c_only = false;
            let mut out_path: Option<PathBuf> = None;
            let mut script_path: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--emit-c" => emit_c_only = true,
                    "-o" | "--output" => {
                        let flag = args[i].clone();
                        out_path = Some(PathBuf::from(take_value(&args, &mut i, &flag)?));
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{}' for build", other));
                    }
                    other => {
                        if script_path.is_some() {
                            return Err("build expects 1 script file argument".into());
                        }
                        script_path = Some(other.to_string());
                    }
                }
                i += 1;
            }
            let file = script_path.ok_or_else(|| {
                print_usage();
                "build expects <script.ward>".to_string()
            })?;
            let program = load_and_check(&file).map_err(|e| e.to_string())?;
            let c_src = codegen_c::emit_c(&program).map_err(|e| e.to_string())?;
            if emit_c_only {
                print!("{}", c_src);
                return Ok(0);
            }
            let target = out_path.unwrap_or_else(|| {
                let p = Path::new(&file);
                let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("ward_out");
                let mut out = PathBuf::from(stem);
                if cfg!(windows) {
                    out.set_extension("exe");
                }
                out
            });
            codegen_c::compile_c_to_binary(&c_src, &target)?;
            println!("built {}", target.display());
            Ok(0)
        }
        "sandbox" => {
            if args.len() != 1 {
                print_usage();
                return Err("sandbox takes no arguments".into());
            }
            print!("{}", sandbox::format_report(&sandbox::detect()));
            Ok(0)
        }
        "lsp" => {
            lsp::run_stdio()?;
            Ok(0)
        }
        "shell-profile" => {
            let exe = env::current_exe()
                .map(|p| p.display().to_string().replace('\\', "\\\\"))
                .unwrap_or_else(|_| "ward.exe".to_string());
            println!("// Windows Terminal profiles.list entry:");
            println!("{{ \"name\": \"Ward\", \"commandline\": \"\\\"{exe}\\\" repl\", \"startingDirectory\": \"%USERPROFILE%\" }}");
            println!("\n// VS Code settings.json entry:");
            println!("{{ \"terminal.integrated.profiles.windows\": {{ \"Ward\": {{ \"path\": \"{exe}\", \"args\": [\"repl\"] }} }} }}");
            Ok(0)
        }
        "eval" => {
            let flags = parse_run_flags(&args)?;
            if flags.verify_sha256.is_some() {
                return Err(
                    "--verify-sha256 is only supported with 'ward run <script.ward>'".into(),
                );
            }
            let code_arg = flags.target.as_deref().ok_or_else(|| {
                print_usage();
                "missing code string for eval (use '-' to read from stdin)".to_string()
            })?;
            let code = if code_arg == "-" {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read stdin: {}", e))?;
                buf
            } else {
                code_arg.to_string()
            };
            let t0 = Instant::now();
            let program = parse_and_check_src(&code).map_err(|e| e.to_string())?;
            run_program(&program, &flags, t0)
        }
        "run" => {
            let flags = parse_run_flags(&args)?;
            let path = flags.target.as_deref().ok_or_else(|| {
                print_usage();
                "missing script file".to_string()
            })?;
            let t0 = Instant::now();
            let (file_hash, bytes) = if let Some(ref expected) = flags.verify_sha256 {
                verify_file_sha256(path, expected)?
            } else {
                let raw = fs::read(path).map_err(|e| format!("cannot read '{}': {}", path, e))?;
                (crypto::sha256_bytes(&raw), raw)
            };
            let entry_src = String::from_utf8(bytes)
                .map_err(|e| format!("cannot decode '{}' as UTF-8: {}", path, e))?;
            let entry_clean = entry_src.trim_start_matches('\u{feff}');
            let has_import = entry_clean
                .lines()
                .any(|line| line.trim_start().starts_with("import"));
            let (source_for_cache, source_hash, program) = if has_import {
                let expanded = modules::load_with_imports_from_source(Path::new(path), &entry_src)
                    .map_err(|e| e.to_string())?;
                let hash = crypto::sha256_hex(&expanded);
                let tokens = lexer::tokenize(&expanded).map_err(|e| e.to_string())?;
                let program = parser::parse(tokens).map_err(|e| e.to_string())?;
                (expanded, hash, program)
            } else {
                let tokens = lexer::tokenize(entry_clean).map_err(|e| e.to_string())?;
                let program = parser::parse(tokens).map_err(|e| e.to_string())?;
                (entry_clean.to_string(), file_hash, program)
            };
            // Cache entries are HMAC-authenticated, but never trust cached
            // capabilities: compare them against capabilities re-derived from
            // the current source before using cached bytecode.
            if let Some((cached_caps, compiled)) = cache::load(&source_hash) {
                if cached_caps == program.caps && !source_for_cache.is_empty() {
                    return run_compiled(&program.caps, &compiled, &flags, t0);
                }
            }
            checker::check(&program).map_err(|e| e.to_string())?;
            let compiled = vm::compile_to_bytecode(&program).map_err(|e| e.to_string())?;
            cache::store(&source_hash, &program.caps, &compiled);
            run_compiled(&program.caps, &compiled, &flags, t0)
        }
        other => {
            print_usage();
            Err(format!("unknown command '{}'", other))
        }
    }
}

fn main() {
    win_sandbox::enable_console_utf8_and_ansi();
    // Match Linux/macOS 8 MiB main thread stack so Windows MSVC debug builds
    // (1 MiB default) don't stack-overflow before depth limits fire.
    let builder = std::thread::Builder::new()
        .name("ward-main".to_string())
        .stack_size(8 * 1024 * 1024);
    let result = match builder.spawn(run_cli) {
        Ok(handle) => match handle.join() {
            Ok(res) => res,
            Err(_) => Err("internal error: main thread panicked".to_string()),
        },
        Err(_) => run_cli(),
    };
    match result {
        Ok(code) => {
            if code != 0 {
                process::exit(code);
            }
        }
        Err(msg) => {
            eprintln!("error: {}", msg);
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_width_handles_ascii_cjk_emoji_and_combining() {
        assert_eq!(char_display_width('a'), 1);
        assert_eq!(char_display_width('中'), 2);
        assert_eq!(char_display_width('Ａ'), 2);
        assert_eq!(char_display_width('😀'), 2);
        assert_eq!(char_display_width('\u{0301}'), 0); // combining acute accent
        assert_eq!(char_display_width('\u{FE0F}'), 0); // variation selector-16
        assert_eq!(char_display_width('\u{200D}'), 0); // ZWJ

        let s: Vec<char> = "hi中文😀e\u{0301}".chars().collect();
        // h(1) i(1) 中(2) 文(2) 😀(2) e(1) ́(0) = 9
        assert_eq!(slice_display_width(&s), 9);
        assert_eq!(slice_display_width(&s[2..]), 7);

        let family: Vec<char> = "👨\u{200D}👩\u{200D}👧".chars().collect();
        assert_eq!(slice_display_width(&family), 2);
        let coder: Vec<char> = "hi👩\u{1F3FD}\u{200D}💻!".chars().collect();
        // h(1) i(1) 👩🏽‍💻(2) !(1) = 5
        assert_eq!(slice_display_width(&coder), 5);
    }

    #[test]
    fn read_line_unbuffered_does_not_read_ahead() {
        use std::io::Cursor;
        let mut cursor = Cursor::new(b"first line\nchild input\nsecond\n");
        let mut line = String::new();
        let n = read_line_unbuffered(&mut cursor, &mut line).unwrap();
        assert_eq!(n, "first line\n".len());
        assert_eq!(line, "first line\n");
        // Bytes meant for a child process inheriting stdin must remain unread.
        let mut rest = Vec::new();
        cursor.read_to_end(&mut rest).unwrap();
        assert_eq!(&rest, b"child input\nsecond\n");
    }

    #[test]
    fn read_line_unbuffered_handles_eof_and_no_trailing_newline() {
        use std::io::Cursor;
        let mut cursor = Cursor::new(b"tail");
        let mut line = String::new();
        assert_eq!(read_line_unbuffered(&mut cursor, &mut line).unwrap(), 4);
        assert_eq!(line, "tail");
        line.clear();
        assert_eq!(read_line_unbuffered(&mut cursor, &mut line).unwrap(), 0);
        assert!(line.is_empty());
    }

    #[test]
    fn unix_key_decoder_handles_escape_sequences_ctrl_and_utf8() {
        use win_sandbox::ConsoleKey;
        let decode = |bytes: &[u8]| -> Option<ConsoleKey> {
            use std::cell::Cell;
            let first = *bytes.first()?;
            let idx = Cell::new(1usize);
            let next = || {
                let i = idx.get();
                let b = bytes.get(i).copied()?;
                idx.set(i + 1);
                Some(b)
            };
            read_unix_key_from(first, next, next)
        };

        assert_eq!(decode(b"x"), Some(ConsoleKey::Char('x')));
        assert_eq!(decode(b"\r"), Some(ConsoleKey::Enter));
        assert_eq!(decode(b"\n"), Some(ConsoleKey::Enter));
        assert_eq!(decode(b"\t"), Some(ConsoleKey::Tab));
        assert_eq!(decode(&[0x7F]), Some(ConsoleKey::Backspace));
        assert_eq!(decode(&[0x08]), Some(ConsoleKey::Backspace));
        assert_eq!(decode(&[0x01]), Some(ConsoleKey::Ctrl('a')));
        assert_eq!(decode(&[0x03]), Some(ConsoleKey::Ctrl('c')));
        assert_eq!(decode(&[0x04]), Some(ConsoleKey::Ctrl('d')));
        assert_eq!(decode(&[0x05]), Some(ConsoleKey::Ctrl('e')));
        assert_eq!(decode(&[0x12]), Some(ConsoleKey::Ctrl('r')));

        // Bare Escape vs CSI and SS3 sequences
        assert_eq!(decode(b"\x1b"), Some(ConsoleKey::Escape));
        assert_eq!(decode(b"\x1b[A"), Some(ConsoleKey::Up));
        assert_eq!(decode(b"\x1b[B"), Some(ConsoleKey::Down));
        assert_eq!(decode(b"\x1b[C"), Some(ConsoleKey::Right));
        assert_eq!(decode(b"\x1b[D"), Some(ConsoleKey::Left));
        assert_eq!(decode(b"\x1b[H"), Some(ConsoleKey::Home));
        assert_eq!(decode(b"\x1b[F"), Some(ConsoleKey::End));
        assert_eq!(decode(b"\x1b[1~"), Some(ConsoleKey::Home));
        assert_eq!(decode(b"\x1b[4~"), Some(ConsoleKey::End));
        assert_eq!(decode(b"\x1b[7~"), Some(ConsoleKey::Home));
        assert_eq!(decode(b"\x1b[8~"), Some(ConsoleKey::End));
        assert_eq!(decode(b"\x1b[3~"), Some(ConsoleKey::Delete));
        assert_eq!(decode(b"\x1bOA"), Some(ConsoleKey::Up));
        assert_eq!(decode(b"\x1bOB"), Some(ConsoleKey::Down));
        assert_eq!(decode(b"\x1bOC"), Some(ConsoleKey::Right));
        assert_eq!(decode(b"\x1bOD"), Some(ConsoleKey::Left));
        assert_eq!(decode(b"\x1bOH"), Some(ConsoleKey::Home));
        assert_eq!(decode(b"\x1bOF"), Some(ConsoleKey::End));
        // Unknown parameterized CSI consumed cleanly without leaking chars
        assert_eq!(decode(b"\x1b[1;5C"), None);

        // Multi-byte UTF-8: 2-byte, 3-byte, 4-byte
        assert_eq!(decode("é".as_bytes()), Some(ConsoleKey::Char('é')));
        assert_eq!(decode("中".as_bytes()), Some(ConsoleKey::Char('中')));
        assert_eq!(decode("😀".as_bytes()), Some(ConsoleKey::Char('😀')));
    }
}
