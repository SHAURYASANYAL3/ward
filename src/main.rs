use ward::{ast, checker, effects, fmt, lexer, lint, parser, sandbox, vm};

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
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
    let src = fs::read_to_string(path)
        .map_err(|e| WardError::runtime("io", format!("cannot read '{}': {}", path, e)))?;
    parse_and_check_src(&src)
}

fn print_usage() {
    eprintln!("ward {}", env!("CARGO_PKG_VERSION"));
    eprintln!("usage:");
    eprintln!("  ward                          (start interactive REPL)");
    eprintln!("  ward repl                     (start interactive REPL)");
    eprintln!("  ward version | help");
    eprintln!("  ward caps <script.ward>");
    eprintln!("  ward check <script.ward>");
    eprintln!("  ward fmt [--check] <script.ward>");
    eprintln!("  ward lint [--deny-warnings] <script.ward>");
    eprintln!("  ward sandbox");
    eprintln!("  ward eval [flags] <code|-> [-- <args>...]");
    eprintln!("  ward run [--dry-run] [--allow-all] [--time] [--exec-timeout-ms <ms>]");
    eprintln!("           [--allow-fs-read <path>] [--allow-fs-write <path>]");
    eprintln!("           [--allow-env <key>] [--allow-env-pass <key>]");
    eprintln!("           [--allow-net <host>] [--allow-net-serve <port>] [--allow-exec <bin>]");
    eprintln!("           [--allow-proc-read] [--allow-proc-kill]");
    eprintln!("           <script.ward> [-- <args>...]");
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

fn run_program(
    program: &Program,
    dry_run: bool,
    grants: &Grants,
    exec_timeout_ms: u64,
    script_args: &[String],
    show_time: bool,
    t0: Instant,
) -> Result<i32, String> {
    if !dry_run {
        check_grants(&program.caps, grants)?;
    }
    let eff = effects::Effects::from_decls(&program.caps, dry_run, exec_timeout_ms)
        .map_err(|e| e.to_string())?;
    let result = vm::eval_program(program, &eff, script_args);
    if show_time {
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

fn repl_err(color: bool, msg: &dyn std::fmt::Display) {
    if color {
        eprintln!("\x1b[1;31merror:\x1b[0m {}", msg);
    } else {
        eprintln!("error: {}", msg);
    }
}

fn use_color() -> bool {
    env::var_os("NO_COLOR").is_none()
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

fn repl_shell_cmd(trimmed: &str, color: bool) -> bool {
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let cmd = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("").trim();

    match cmd {
        "ls" | "dir" => {
            let target = if rest.is_empty() { "." } else { rest };
            match fs::read_dir(target) {
                Ok(entries) => {
                    let mut rows: Vec<(bool, String, u64)> = Vec::new();
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let meta = fs::symlink_metadata(entry.path()).ok();
                        let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
                        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                        rows.push((is_dir, name, size));
                    }
                    rows.sort_by(|a, b| {
                        (!a.0, a.1.to_lowercase()).cmp(&(!b.0, b.1.to_lowercase()))
                    });
                    for (is_dir, name, size) in rows {
                        if is_dir {
                            if color {
                                println!("  \x1b[1;38;5;75m{name}/\x1b[0m");
                            } else {
                                println!("  {name}/");
                            }
                        } else {
                            let sz = if size < 1024 {
                                format!("{size} B")
                            } else if size < 1024 * 1024 {
                                format!("{:.1} KB", size as f64 / 1024.0)
                            } else {
                                format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
                            };
                            if color {
                                println!("  {name:<32} \x1b[2m{sz}\x1b[0m");
                            } else {
                                println!("  {name:<32} {sz}");
                            }
                        }
                    }
                }
                Err(e) => repl_err(color, &e),
            }
            true
        }
        "mkdir" => {
            if rest.is_empty() {
                repl_err(color, &"usage: mkdir <dir>");
            } else if let Err(e) = fs::create_dir_all(rest) {
                repl_err(color, &e);
            }
            true
        }
        "cat" | "type" => {
            if rest.is_empty() {
                repl_err(color, &"usage: cat <file>");
            } else {
                match fs::read_to_string(rest) {
                    Ok(text) => print!("{text}"),
                    Err(e) => repl_err(color, &e),
                }
            }
            true
        }
        "touch" => {
            if rest.is_empty() {
                repl_err(color, &"usage: touch <file>");
            } else if let Err(e) = fs::OpenOptions::new().create(true).append(true).open(rest) {
                repl_err(color, &e);
            }
            true
        }
        "rm" => {
            let (recursive, target) = if let Some(r) = rest.strip_prefix("-r ") {
                (true, r.trim())
            } else if let Some(r) = rest.strip_prefix("-rf ") {
                (true, r.trim())
            } else {
                (false, rest)
            };
            if target.is_empty() {
                repl_err(color, &"usage: rm [-r] <path>");
            } else {
                let p = Path::new(target);
                let res = match fs::symlink_metadata(p) {
                    Ok(m) if m.is_dir() && recursive => fs::remove_dir_all(p),
                    Ok(m) if m.is_dir() => {
                        Err(io::Error::other("target is a directory (use: rm -r <dir>)"))
                    }
                    Ok(_) => fs::remove_file(p),
                    Err(e) => Err(e),
                };
                if let Err(e) = res {
                    repl_err(color, &e);
                }
            }
            true
        }
        "cp" => {
            let args: Vec<&str> = rest.split_whitespace().collect();
            if args.len() != 2 {
                repl_err(color, &"usage: cp <src> <dst>");
            } else if let Err(e) = fs::copy(args[0], args[1]) {
                repl_err(color, &e);
            }
            true
        }
        "mv" => {
            let args: Vec<&str> = rest.split_whitespace().collect();
            if args.len() != 2 {
                repl_err(color, &"usage: mv <src> <dst>");
            } else if let Err(e) = fs::rename(args[0], args[1]) {
                repl_err(color, &e);
            }
            true
        }
        "echo" => {
            println!("{rest}");
            true
        }
        "cd" => {
            let dest = if rest.is_empty() {
                env::var("USERPROFILE")
                    .or_else(|_| env::var("HOME"))
                    .unwrap_or_else(|_| ".".to_string())
            } else {
                rest.to_string()
            };
            if let Err(e) = env::set_current_dir(&dest) {
                repl_err(color, &e);
            }
            true
        }
        _ => false,
    }
}

fn run_repl() -> Result<i32, String> {
    let color = use_color();
    print_repl_banner(color);
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut line = String::new();
    let grants = Grants::default();

    loop {
        let dir = short_cwd();
        if color {
            print!("\x1b[1;38;5;75mward\x1b[0m \x1b[2m[{dir}]\x1b[0m\x1b[38;5;39m❯\x1b[0m ");
        } else {
            print!("ward [{dir}]> ");
        }
        let _ = stdout.flush();
        line.clear();
        if stdin
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?
            == 0
        {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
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
        if trimmed == "help" {
            println!("  Shell:  ls [dir]  cd [dir]  pwd  mkdir <dir>  cat <file>");
            println!("          touch <f> rm [-r] <p> cp <a> <b>  mv <a> <b>  echo <txt>");
            println!("  REPL:   clear/cls  version  help  exit/quit");
            println!("  Ward:   enter any pure Ward statement (e.g. print(1 + 2))");
            continue;
        }
        if trimmed == "pwd" {
            match env::current_dir() {
                Ok(d) => println!("{}", d.display()),
                Err(e) => repl_err(color, &e),
            }
            continue;
        }
        if repl_shell_cmd(trimmed, color) {
            continue;
        }
        let t0 = Instant::now();
        match parse_and_check_src(trimmed) {
            Ok(prog) => {
                if let Err(e) = run_program(
                    &prog,
                    false,
                    &grants,
                    DEFAULT_EXEC_TIMEOUT_MS,
                    &[],
                    false,
                    t0,
                ) {
                    repl_err(color, &e);
                }
            }
            Err(e) => repl_err(color, &e),
        }
    }
    Ok(0)
}

type RunFlags = (bool, bool, u64, Grants, Option<String>, Vec<String>);

fn parse_run_flags(args: &[String]) -> Result<RunFlags, String> {
    let mut dry_run = false;
    let mut show_time = false;
    let mut exec_timeout_ms = DEFAULT_EXEC_TIMEOUT_MS;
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
            "--time" => show_time = true,
            "--exec-timeout-ms" => {
                let v = take_value(args, &mut i, "--exec-timeout-ms")?;
                exec_timeout_ms = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --exec-timeout-ms '{}'", v))?;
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

    Ok((
        dry_run,
        show_time,
        exec_timeout_ms,
        grants,
        target,
        script_args,
    ))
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
            print_usage();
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
        "sandbox" => {
            if args.len() != 1 {
                print_usage();
                return Err("sandbox takes no arguments".into());
            }
            print!("{}", sandbox::format_report(&sandbox::detect()));
            Ok(0)
        }
        "eval" => {
            let (dry_run, show_time, exec_timeout_ms, grants, target, script_args) =
                parse_run_flags(&args)?;
            let code_arg = target.ok_or_else(|| {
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
                code_arg
            };
            let t0 = Instant::now();
            let program = parse_and_check_src(&code).map_err(|e| e.to_string())?;
            run_program(
                &program,
                dry_run,
                &grants,
                exec_timeout_ms,
                &script_args,
                show_time,
                t0,
            )
        }
        "run" => {
            let (dry_run, show_time, exec_timeout_ms, grants, target, script_args) =
                parse_run_flags(&args)?;
            let path = target.ok_or_else(|| {
                print_usage();
                "missing script file".to_string()
            })?;
            let t0 = Instant::now();
            let program = load_and_check(&path).map_err(|e| e.to_string())?;
            run_program(
                &program,
                dry_run,
                &grants,
                exec_timeout_ms,
                &script_args,
                show_time,
                t0,
            )
        }
        other => {
            print_usage();
            Err(format!("unknown command '{}'", other))
        }
    }
}

fn main() {
    match run_cli() {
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
