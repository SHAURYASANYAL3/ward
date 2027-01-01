use ward::{
    ast, checker, effects, fmt, lexer, lint, modules, parser, sandbox, shell, vm, win_sandbox,
};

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
  ward fmt [--check] <script.ward>\n\
  ward lint [--deny-warnings] <script.ward>\n\
  ward sandbox\n\
  ward shell-profile\n\
  ward eval [flags] <code|-> [-- <args>...]\n\
  ward run [--dry-run] [--allow-all] [--appcontainer] [--time] [--exec-timeout-ms <ms>]\n\
           [--max-fs-read-mb <n>] [--max-exec-output-mb <n>]\n\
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

fn run_program(program: &Program, flags: &RunFlags, t0: Instant) -> Result<i32, String> {
    if !flags.dry_run {
        check_grants(&program.caps, &flags.grants)?;
    }
    let mut eff = effects::Effects::from_decls_with_limits(
        &program.caps,
        flags.dry_run,
        flags.exec_timeout_ms,
        flags.max_fs_read_bytes,
        flags.max_exec_output_bytes,
    )
    .map_err(|e| e.to_string())?;
    eff.set_appcontainer(flags.appcontainer);
    let result = vm::eval_program(program, &eff, &flags.script_args);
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

fn repl_err(color: bool, msg: &dyn std::fmt::Display) {
    if color {
        eprintln!("\x1b[1;31merror:\x1b[0m {}", msg);
    } else {
        eprintln!("error: {}", msg);
    }
}

fn use_color() -> bool {
    use std::io::IsTerminal;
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

fn run_repl() -> Result<i32, String> {
    win_sandbox::install_ctrl_c_handler();
    let color = use_color();
    print_repl_banner(color);
    let mut sh = shell::ShellState::new(color);
    sh.load_profile();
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
        appcontainer: false,
        grants: Grants::default(),
        target: None,
        script_args: Vec::new(),
    };

    loop {
        let dir = short_cwd();
        if pending.is_empty() {
            if color {
                print!("\x1b[1;38;5;75mward\x1b[0m \x1b[2m[{dir}]\x1b[0m\x1b[38;5;39m❯\x1b[0m ");
            } else {
                print!("ward [{dir}]> ");
            }
        } else if color {
            print!("\x1b[2m...>\x1b[0m ");
        } else {
            print!("...> ");
        }
        let _ = stdout.flush();
        line.clear();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted || e.raw_os_error() == Some(995) => {
                pending.clear();
                println!();
                continue;
            }
            Err(e) => return Err(e.to_string()),
        }
        let raw_trimmed = line
            .trim_start_matches('\u{feff}')
            .trim_end_matches(['\r', '\n']);
        if raw_trimmed == "\\" || raw_trimmed.ends_with(" \\") {
            let cont = raw_trimmed.strip_suffix('\\').unwrap_or(raw_trimmed);
            pending.push_str(cont);
            pending.push(' ');
            continue;
        }
        pending.push_str(raw_trimmed);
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
        match sh.exec_line(trimmed) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => {
                sh.last_exit_code = 1;
                sh.last_ok = false;
                repl_err(color, &e);
                continue;
            }
        }
        let t0 = Instant::now();
        match parse_and_check_src(trimmed) {
            Ok(prog) => match run_program(&prog, &repl_flags, t0) {
                Ok(code) => {
                    sh.last_exit_code = code;
                    sh.last_ok = code == 0;
                }
                Err(e) => {
                    sh.last_exit_code = 1;
                    sh.last_ok = false;
                    repl_err(color, &e);
                }
            },
            Err(e) => {
                sh.last_exit_code = 1;
                sh.last_ok = false;
                repl_err(color, &e);
            }
        }
    }
    Ok(0)
}

struct RunFlags {
    dry_run: bool,
    show_time: bool,
    exec_timeout_ms: u64,
    max_fs_read_bytes: u64,
    max_exec_output_bytes: u64,
    appcontainer: bool,
    grants: Grants,
    target: Option<String>,
    script_args: Vec<String>,
}

fn parse_run_flags(args: &[String]) -> Result<RunFlags, String> {
    let mut dry_run = false;
    let mut show_time = false;
    let mut exec_timeout_ms = DEFAULT_EXEC_TIMEOUT_MS;
    let mut max_fs_read_bytes = effects::DEFAULT_MAX_FILE_READ_BYTES;
    let mut max_exec_output_bytes = effects::DEFAULT_MAX_EXEC_OUTPUT_BYTES;
    let mut appcontainer = false;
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
        appcontainer,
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
            let program = load_and_check(path).map_err(|e| e.to_string())?;
            run_program(&program, &flags, t0)
        }
        other => {
            print_usage();
            Err(format!("unknown command '{}'", other))
        }
    }
}

fn main() {
    win_sandbox::enable_console_utf8_and_ansi();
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
