use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

fn temp_dir(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("ward_audit_{}_{}_{}", name, std::process::id(), id));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

fn run_ward(args: &[&str], cwd: &Path, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(ward_bin());
    cmd.args(args).current_dir(cwd);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run_with_timeout(args: &[&str], cwd: &Path, envs: &[(&str, &str)], dur: Duration) -> Output {
    let mut cmd = Command::new(ward_bin());
    cmd.args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            if let Some(mut s) = child.stdout.take() {
                let _ = s.read_to_end(&mut stdout);
            }
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_end(&mut stderr);
            }
            return Output {
                status,
                stdout,
                stderr,
            };
        }
        if start.elapsed() > dur {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "ward {:?} did not finish within {:?} (resource budget regression?)",
                args, dur
            );
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    write(&p, body);
    p
}

fn run_repl_bytes(input: &[u8], cwd: &Path, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(ward_bin());
    cmd.arg("repl")
        .current_dir(cwd)
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn crypto_sha256_and_hmac_rfc_vectors() {
    use ward::crypto;
    assert_eq!(
        crypto::sha256_hex(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        crypto::sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // RFC 4231 test cases 1, 2, and 6 (key longer than block size).
    assert_eq!(
        crypto::hmac_sha256_hex(&[0x0b; 20], b"Hi There"),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        crypto::hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        crypto::hmac_sha256_hex(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        ),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn parser_depth_limit_is_clean_limit_error_not_abort() {
    let dir = temp_dir("parse_depth");
    let depth = 300;
    let src = format!("print({}1{})\n", "(".repeat(depth), ")".repeat(depth));
    let file = script(&dir, "deep.ward", &src);
    let out = run_with_timeout(
        &["run", file.to_str().unwrap()],
        &dir,
        &[],
        Duration::from_secs(10),
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("parse nesting depth limit") && err.contains("[limit]"),
        "unexpected stderr: {err}"
    );
    assert!(!out.stderr.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shared_budgets_and_callback_par_limits() {
    let dir = temp_dir("budgets");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    // Recursive `.map` closure must hit callback re-entry cap, not stack overflow.
    let rec_map = script(
        &dir,
        "rec_map.ward",
        "fn f(x) {\n  return [x].map(|y| f(y))\n}\nprint(f(1))\n",
    );
    let out = run_with_timeout(
        &["run", rec_map.to_str().unwrap()],
        &dir,
        &envs,
        Duration::from_secs(10),
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("callback nesting depth limit"),
        "unexpected stderr: {err}"
    );

    // Recursive `par.*` must fail fast.
    let rec_par = script(
        &dir,
        "rec_par.ward",
        "fn f(x) {\n  return par.map([x], \"f\")\n}\nprint(f(1))\n",
    );
    let out = run_with_timeout(
        &["run", rec_par.to_str().unwrap()],
        &dir,
        &envs,
        Duration::from_secs(10),
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("nested par.*") && err.contains("[limit]"),
        "unexpected stderr: {err}"
    );

    // Step budget is shared across `.map` callbacks (50 callbacks cannot reset it).
    let shared_map = script(
        &dir,
        "shared_map.ward",
        "let xs = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]\n\
         let out = xs.map(|x| {\n\
           let mut j = 0\n\
           while true { j = j + 1 }\n\
           return j\n\
         })\n\
         print(out.len())\n",
    );
    let out = run_with_timeout(
        &["run", "--max-steps", "200000", shared_map.to_str().unwrap()],
        &dir,
        &envs,
        Duration::from_secs(10),
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[limit]") && err.contains("execution step limit (200000)"),
        "unexpected stderr: {err}"
    );

    // Step budget is shared across par workers too.
    let shared_par = script(
        &dir,
        "shared_par.ward",
        "fn spin(x) {\n\
           let mut j = 0\n\
           while true { j = j + 1 }\n\
           return j\n\
         }\n\
         print(par.map([1, 2, 3, 4], \"spin\"))\n",
    );
    let out = run_with_timeout(
        &["run", "--max-steps", "200000", shared_par.to_str().unwrap()],
        &dir,
        &envs,
        Duration::from_secs(10),
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[limit]") && err.contains("execution step limit (200000)"),
        "unexpected stderr: {err}"
    );

    // Wall-clock deadline enforced even with a huge step budget.
    let spin = script(
        &dir,
        "spin.ward",
        "let mut i = 0\nwhile true { i = i + 1 }\nprint(i)\n",
    );
    let out = run_with_timeout(
        &[
            "run",
            "--max-steps",
            "5000000000",
            "--max-wall-ms",
            "120",
            spin.to_str().unwrap(),
        ],
        &dir,
        &envs,
        Duration::from_secs(10),
    );
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[limit]") && err.contains("wall-clock limit (120 ms)"),
        "unexpected stderr: {err}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn assert_filter_and_collection_regressions() {
    let dir = temp_dir("semantics");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    // Assertions are uncatchable.
    let assert_script = script(
        &dir,
        "assert_catch.ward",
        "try {\n  assert_eq(1, 2, \"must fail\")\n} catch e {\n  print(\"caught: \" + e)\n}\nprint(\"survived\")\n",
    );
    let out = run_ward(&["run", assert_script.to_str().unwrap()], &dir, &envs);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("caught") && !stdout.contains("survived"));
    assert!(stderr.contains("[assert]"), "stderr: {stderr}");

    // Assertions remain intact through par.* workers.
    let par_assert = script(
        &dir,
        "par_assert.ward",
        "fn boom(x) {\n  assert_eq(x, 0, \"par-assert\")\n  return x\n}\n\
         try {\n  par.map([1], \"boom\")\n} catch e {\n  print(\"caught: \" + e)\n}\nprint(\"survived\")\n",
    );
    let out = run_ward(&["run", par_assert.to_str().unwrap()], &dir, &envs);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("caught") && !stdout.contains("survived"));
    assert!(stderr.contains("[assert]"), "stderr: {stderr}");

    // `.filter` requires a strict bool predicate.
    let filter = script(&dir, "filter.ward", "print([1, 2, 3].filter(|x| x))\n");
    let out = run_ward(&["run", filter.to_str().unwrap()], &dir, &envs);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[type]") && stderr.contains("must return bool"),
        "stderr: {stderr}"
    );

    // unique / numeric-aware sort / replace / exit bounds.
    let coll = script(
        &dir,
        "coll.ward",
        "print([3, 1, 2, 1, 3].unique())\n\
         print([10, 2, 1.5, 3].sort())\n\
         print(\"banana\".replace(\"na\", \"NA\"))\n",
    );
    let out = run_ward(&["run", coll.to_str().unwrap()], &dir, &envs);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[3, 1, 2]"), "{stdout}");
    assert!(stdout.contains("[1.5, 2, 3, 10]"), "{stdout}");
    assert!(stdout.contains("baNANA"), "{stdout}");

    let bad_exit = script(&dir, "exit256.ward", "exit(256)\n");
    let out = run_ward(&["run", bad_exit.to_str().unwrap()], &dir, &envs);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("exit() code 256 must be between 0 and 255")
    );

    let exit7 = script(&dir, "exit7.ward", "exit(7)\n");
    let out = run_ward(&["run", exit7.to_str().unwrap()], &dir, &envs);
    assert_eq!(out.status.code(), Some(7));

    // join() and replace() shift into bounded string allocation.
    let big = script(
        &dir,
        "join_big.ward",
        "let mut s = \"0123456789abcdef\"\n\
         let mut i = 0\n\
         while i < 20 { s = s + s\n i = i + 1 }\n\
         print(s.len())\n\
         print([s, \"x\"].join(\"-\").len())\n",
    );
    let out = run_ward(&["run", big.to_str().unwrap()], &dir, &envs);
    assert!(!out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "16777216");
    assert!(String::from_utf8_lossy(&out.stderr).contains("string result exceeds limit"));

    let big_replace = script(
        &dir,
        "replace_big.ward",
        "let mut s = \"0123456789abcdef\"\n\
         let mut i = 0\n\
         while i < 20 { s = s + s\n i = i + 1 }\n\
         print(\"aa\".replace(\"a\", s))\n",
    );
    let out = run_ward(&["run", big_replace.to_str().unwrap()], &dir, &envs);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("string result exceeds limit"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_structs_closure_scopes_and_local_calls() {
    let dir = temp_dir("language");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    let dup = script(
        &dir,
        "dup.ward",
        "struct A { x: int }\nstruct A { y: int }\nprint(\"bad\")\n",
    );
    let out = run_ward(&["check", dup.to_str().unwrap()], &dir, &envs);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("duplicate struct definition 'A'"));

    // Closure capture must not leak `let x` bound in the then-branch into the else-branch.
    let closure = script(
        &dir,
        "closure_branch.ward",
        "fn run(flag) {\n\
           let x = 100\n\
           let f = |n| {\n\
             if flag {\n\
               let x = 1\n\
               return x\n\
             } else {\n\
               return x\n\
             }\n\
           }\n\
           print(f(0))\n\
         }\n\
         run(true)\n\
         run(false)\n",
    );
    let out = run_ward(&["run", closure.to_str().unwrap()], &dir, &envs);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .replace("\r\n", "\n"),
        "1\n100"
    );

    // Static checker accepts local closure calls and closure arguments.
    let local = script(
        &dir,
        "local.ward",
        "fn run(x) {\n  let f = |a| a + x\n  print(f(5))\n}\n\
         fn apply(g, v) {\n  return g(v)\n}\n\
         run(10)\n\
         print(apply(|q| q * 2, 21))\n",
    );
    let out = run_ward(&["check", local.to_str().unwrap()], &dir, &envs);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_ward(&["run", local.to_str().unwrap()], &dir, &envs);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .replace("\r\n", "\n"),
        "15\n42"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fail_closed_sandbox_flags() {
    let dir = temp_dir("sandbox_flags");
    let hi = script(&dir, "hi.ward", "print(\"RAN\")\n");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    let unix_available = if cfg!(target_os = "linux") {
        ward::unix_sandbox::bwrap_available()
    } else if cfg!(target_os = "macos") {
        ward::unix_sandbox::seatbelt_available()
    } else {
        false
    };
    if !unix_available {
        let out = run_ward(
            &["run", "--unix-sandbox", hi.to_str().unwrap()],
            &dir,
            &envs,
        );
        assert!(!out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout.contains("RAN"), "unexpected stdout: {stdout}");
        assert!(
            stderr.contains("[limit]") && stderr.contains("unix-sandbox"),
            "stderr: {stderr}"
        );
    }

    let appcontainer_available = cfg!(windows) && ward::win_sandbox::appcontainer_available();
    if !appcontainer_available {
        let out = run_ward(
            &["run", "--appcontainer", hi.to_str().unwrap()],
            &dir,
            &envs,
        );
        assert!(!out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout.contains("RAN"), "unexpected stdout: {stdout}");
        assert!(
            stderr.contains("[limit]") && stderr.contains("appcontainer"),
            "stderr: {stderr}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lockfile_path_escape_checksum_and_imported_caps() {
    let dir = temp_dir("lockfile");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    // Path traversal in ward.lock is rejected while parsing the lockfile.
    let escape_proj = dir.join("escape_proj");
    fs::create_dir_all(escape_proj.join("src")).unwrap();
    let valid_sha = "0".repeat(64);
    write(
        &escape_proj.join("ward.lock"),
        &format!(
            "version = 1\n\n[[package]]\nname = \"utils\"\nversion = \"1.0.0\"\nsource = \"registry\"\nregistry = \"\"\nsha256 = \"{}\"\npath = \"../outside\"\ndependencies = []\n",
            valid_sha
        ),
    );
    let main = escape_proj.join("main.ward");
    write(&main, "import \"utils\"\nprint(1)\n");
    let out = run_ward(&["run", main.to_str().unwrap()], &escape_proj, &envs);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsafe package path") || stderr.contains("escapes project root"),
        "stderr: {stderr}"
    );

    // Checksum mismatch in the vendored package blocks import.
    let pkg_proj = dir.join("pkg_proj");
    let vendored = pkg_proj.join(".ward").join("packages").join("utils-1.0.0");
    write(
        &vendored.join("src").join("lib.ward"),
        "fn val() { return 7 }\n",
    );
    let sha = ward::registry::dir_checksum(&vendored).unwrap();
    write(
        &pkg_proj.join("ward.lock"),
        &format!(
            "version = 1\n\n[[package]]\nname = \"utils\"\nversion = \"1.0.0\"\nsource = \"registry\"\nregistry = \"\"\nsha256 = \"{}\"\npath = \".ward/packages/utils-1.0.0\"\ndependencies = []\n",
            sha
        ),
    );
    let pkg_main = pkg_proj.join("main.ward");
    write(&pkg_main, "import \"utils\"\nprint(val())\n");
    // A matching checksum imports cleanly first.
    let out = run_ward(&["run", pkg_main.to_str().unwrap()], &pkg_proj, &envs);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "7");
    // Tamper with the vendored source: import must fail closed.
    write(
        &vendored.join("src").join("lib.ward"),
        "fn val() { return 999 }\n",
    );
    let out = run_ward(&["run", pkg_main.to_str().unwrap()], &pkg_proj, &envs);
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("999"), "tampered code ran: {stdout}");
    assert!(!stderr.contains("999"), "tampered code ran: {stderr}");
    assert!(stderr.contains("checksum mismatch"), "stderr: {stderr}");

    // Imported modules may not declare allow capabilities.
    let cap_proj = dir.join("cap_proj");
    write(
        &cap_proj.join("helper.ward"),
        "allow fs.read(\".\")\nfn val() { return 1 }\n",
    );
    let cap_main = cap_proj.join("main.ward");
    write(&cap_main, "import \"./helper.ward\"\nprint(val())\n");
    let out = run_ward(&["run", cap_main.to_str().unwrap()], &cap_proj, &envs);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("may not declare capabilities"),
        "stderr: {stderr}"
    );

    // A symlinked vendored package directory that escapes the project root is rejected.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = dir.join("outside");
        write(
            &outside.join("src").join("lib.ward"),
            "fn val() { return 5 }\n",
        );
        let sha2 = ward::registry::dir_checksum(&outside).unwrap();
        let sym_proj = dir.join("sym_proj");
        fs::create_dir_all(sym_proj.join(".ward").join("packages")).unwrap();
        symlink(
            &outside,
            sym_proj.join(".ward").join("packages").join("utils-1.0.0"),
        )
        .unwrap();
        write(
            &sym_proj.join("ward.lock"),
            &format!(
                "version = 1\n\n[[package]]\nname = \"utils\"\nversion = \"1.0.0\"\nsource = \"registry\"\nregistry = \"\"\nsha256 = \"{}\"\npath = \".ward/packages/utils-1.0.0\"\ndependencies = []\n",
                sha2
            ),
        );
        let sym_main = sym_proj.join("main.ward");
        write(&sym_main, "import \"utils\"\nprint(val())\n");
        let out = run_ward(&["run", sym_main.to_str().unwrap()], &sym_proj, &envs);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("escapes project root"), "stderr: {stderr}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_routing_escaping_export_and_profile_opt_in() {
    let dir = temp_dir("repl_harden");

    // Bare Ward comparison must not be misrouted to shell redirection.
    let out = run_repl_bytes(b"1 > 0\nprint(\"alive_after_gt\")\nexit\n", &dir, &[]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("alive_after_gt"), "stdout: {stdout}");
    assert!(
        !dir.join("0").exists(),
        "Ward expression `1 > 0` was misrouted to shell redirection (created file '0')"
    );

    // Backslash escaping suppresses the redirection operator; real redirection still works.
    let out = run_repl_bytes(
        b"echo a\\>b\necho out_marker > captured.txt\nexit\n",
        &dir,
        &[],
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("a>b"), "stdout: {stdout}");
    let captured = fs::read_to_string(dir.join("captured.txt")).unwrap();
    assert!(captured.contains("out_marker"), "captured: {captured}");

    // `export` with NUL byte in value is rejected and REPL continues.
    let out = run_repl_bytes(
        b"export BAD=val\x00ue\nprint(\"alive_after_bad_export\")\nexit\n",
        &dir,
        &[],
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("alive_after_bad_export"),
        "stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        stderr.contains("invalid environment variable") && stderr.contains("NUL"),
        "stderr: {stderr}"
    );

    // Profile files are only executed when WARD_PROFILE opts in.
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();
    write(
        &home.join(".ward_profile"),
        "alias profcmd=echo PROFILE_RAN\n",
    );
    let home_s = home.to_string_lossy().into_owned();
    let envs = [("HOME", home_s.as_str()), ("USERPROFILE", home_s.as_str())];
    let make_cmd = || {
        let mut cmd = Command::new(ward_bin());
        cmd.arg("repl")
            .current_dir(&dir)
            .env("NO_COLOR", "1")
            .env("HOME", &home_s)
            .env("USERPROFILE", &home_s)
            .env_remove("WARD_PROFILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    };
    let run_cmd = |mut cmd: Command| -> Output {
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"profcmd\nexit\n")
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let off = run_cmd(make_cmd());
    assert!(
        !String::from_utf8_lossy(&off.stdout).contains("PROFILE_RAN"),
        "profile ran without WARD_PROFILE opt-in: {}",
        String::from_utf8_lossy(&off.stdout)
    );
    let mut on_cmd = make_cmd();
    on_cmd.env("WARD_PROFILE", "1");
    let on = run_cmd(on_cmd);
    assert!(
        String::from_utf8_lossy(&on.stdout).contains("PROFILE_RAN"),
        "profile did not run with WARD_PROFILE=1: {}",
        String::from_utf8_lossy(&on.stdout)
    );
    let explicit_profile = dir.join("custom_profile");
    write(
        &explicit_profile,
        "alias customprof=echo CUSTOM_PROFILE_RAN\n",
    );
    let mut explicit_cmd = make_cmd();
    explicit_cmd
        .env("WARD_PROFILE", &explicit_profile)
        .stdin(Stdio::piped());
    let mut child = explicit_cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"customprof\nexit\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("CUSTOM_PROFILE_RAN"),
        "explicit WARD_PROFILE path did not run: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = envs;

    // History file must be private (0600) on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let out = run_repl_bytes(b"echo hist_perm_marker\nexit\n", &dir, &envs);
        assert!(out.status.success());
        let meta = fs::metadata(home.join(".ward_history")).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "history file mode was {:o}", mode);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_http_serve_dry_run_exec_and_json_depth() {
    let dir = temp_dir("live");

    // live http.serve client round-trip
    let site = dir.join("site");
    fs::create_dir_all(&site).unwrap();
    fs::write(site.join("hello.txt"), "hello-live\n").unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let serve_script = script(
        &dir,
        "serve.ward",
        &format!(
            "allow fs.read(\"./site\")\nallow net.serve(\"{port}\")\nhttp.serve(\"./site\", {port})\n"
        ),
    );
    let mut child = Command::new(ward_bin())
        .args([
            "run",
            "--allow-fs-read",
            "./site",
            "--allow-net-serve",
            &port.to_string(),
            serve_script.to_str().unwrap(),
        ])
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut response = String::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            stream
                .write_all(
                    b"GET /hello.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).unwrap();
            response = String::from_utf8_lossy(&buf).into_owned();
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        response.contains("HTTP/1.1 200 OK") && response.contains("hello-live"),
        "unexpected live response: {response:?}"
    );

    // Dry-run exec must intercept the side effect (no marker file created).
    let dry = script(
        &dir,
        "dry.ward",
        "allow exec(\"python\")\nlet r = exec(\"python\", [\"-c\", \"open('pwned_dry.txt','w').write('x')\"])\nprint(r.ok, r.code)\n",
    );
    let out = run_ward(
        &["run", "--dry-run", dry.to_str().unwrap()],
        &dir,
        &[("WARD_CACHE_DIR", dir.join("cache").to_str().unwrap())],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[dry-run] exec"), "stdout: {stdout}");
    assert!(
        !dir.join("pwned_dry.txt").exists(),
        "dry-run exec actually ran the child process"
    );

    // Valid quoted JSON at depth 40 parses; depth 70 fails cleanly.
    let json_src = |depth: usize| -> String {
        let nested = format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
        let escaped = nested.replace('\\', "\\\\").replace('"', "\\\"");
        format!("let v = json.parse(\"{}\")\nprint(\"parsed\")\n", escaped)
    };
    let j40 = script(&dir, "jd40.ward", &json_src(40));
    let out = run_ward(
        &["run", j40.to_str().unwrap()],
        &dir,
        &[("WARD_CACHE_DIR", dir.join("cache").to_str().unwrap())],
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "parsed");
    let j70 = script(&dir, "jd70.ward", &json_src(70));
    let out = run_ward(
        &["run", j70.to_str().unwrap()],
        &dir,
        &[("WARD_CACHE_DIR", dir.join("cache").to_str().unwrap())],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("JSON nesting depth exceeded"));

    // AOT C backend compiles and runs when a C compiler is available.
    let build_src = script(&dir, "aot.ward", "print(1 + 2)\n");
    let out_exe = dir.join(if cfg!(windows) { "aot.exe" } else { "aot" });
    let out = run_ward(
        &[
            "build",
            "-o",
            out_exe.to_str().unwrap(),
            build_src.to_str().unwrap(),
        ],
        &dir,
        &[],
    );
    if out.status.success() {
        let run = Command::new(&out_exe).output().unwrap();
        assert!(run.status.success(), "{run:?}");
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "3");
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("no C compiler found"),
            "unexpected AOT build failure: {stderr}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v073_value_node_cap_stops_exponential_push_blowup() {
    let dir = temp_dir("v073_nodes");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    let bomb = script(
        &dir,
        "bomb.ward",
        "let mut x = []\nlet mut i = 0\nwhile i < 500 {\n  x = x.push([x])\n  i = i + 1\n}\n",
    );
    let out = run_with_timeout(
        &["run", bomb.to_str().unwrap()],
        &dir,
        &envs,
        Duration::from_secs(5),
    );
    assert!(!out.status.success(), "exponential push bomb must fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[limit]") && err.contains("value node count limit"),
        "unexpected stderr: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v073_exec_respects_wall_clock_budget() {
    let dir = temp_dir("v073_wall_exec");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    let has_py = Command::new("python")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_py {
        return;
    }

    let s = script(
        &dir,
        "sleep_exec.ward",
        "allow exec(\"python\")\nexec_timeout(\"python\", [\"-c\", \"import time; time.sleep(15)\"], 9000)\n",
    );
    let t0 = std::time::Instant::now();
    let out = run_with_timeout(
        &[
            "run",
            "--allow-exec",
            "python",
            "--max-wall-ms",
            "600",
            s.to_str().unwrap(),
        ],
        &dir,
        &envs,
        Duration::from_secs(5),
    );
    let elapsed = t0.elapsed();
    assert!(
        !out.status.success(),
        "exec should be stopped by wall budget"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "exec overshot wall budget: elapsed={elapsed:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v073_mutability_not_leaked_on_redeclaration() {
    let dir = temp_dir("v073_mut");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    let s = script(
        &dir,
        "mut.ward",
        "let mut x = 1\nlet x = 2\nx = 3\nprint(x)\n",
    );
    let out = run_ward(&["run", s.to_str().unwrap()], &dir, &envs);
    assert!(
        !out.status.success(),
        "expected immutable error after `let x = 2`"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("immutable"),
        "expected immutable message, got: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v073_repl_backslash_escaping_and_undefined_comparison_routing() {
    let dir = temp_dir("v073_repl");
    let mut child = Command::new(ward_bin())
        .arg("repl")
        .env("NO_COLOR", "1")
        .current_dir(&dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let input = "echo hi \\; echo SECOND\nx > 1\nexit\n";
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("hi ; echo SECOND"),
        "escaped semicolon should be literal: stdout={stdout} stderr={stderr}"
    );
    assert!(
        !dir.join("1").exists(),
        "undefined `x > 1` must route to Ward, not redirect to file '1'"
    );
    assert!(
        stderr.contains("undefined variable 'x'"),
        "expected Ward undefined variable error for `x > 1`, got stderr={stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v073_mut4_runtime_exec_allowlist_and_mut7_arity() {
    let dir = temp_dir("v073_mut4_mut7");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    // MUT4: dynamic binary name not in allow exec("git") must be denied at runtime.
    let dyn_exec = script(
        &dir,
        "dyn_exec.ward",
        "allow exec(\"git\")\nlet b = \"cmd\"\nexec(b, [\"/c\", \"echo\", \"PWNED\"])\n",
    );
    let out = run_ward(
        &["run", "--allow-all", dyn_exec.to_str().unwrap()],
        &dir,
        &envs,
    );
    assert!(!out.status.success(), "dynamic unallowed exec must fail");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("PWNED"));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("[cap]") && err.contains("exec denied"),
        "expected runtime [cap] exec denied, got: {err}"
    );

    // MUT7: ward check must reject wrong-arity calls.
    let bad_arity = script(
        &dir,
        "arity.ward",
        "allow fs.read(\".\")\nprint(fs.read(\"a\", \"b\"))\n",
    );
    let out2 = run_ward(&["check", bad_arity.to_str().unwrap()], &dir, &envs);
    assert!(!out2.status.success(), "wrong arity must fail ward check");
    assert!(
        String::from_utf8_lossy(&out2.stderr).contains("expects 1 argument"),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn v073_mut11_symlink_dir_escape_denied() {
    let dir = temp_dir("v073_mut11");
    let cache = dir.join("cache");
    let cache_s = cache.to_string_lossy().into_owned();
    let envs = [("WARD_CACHE_DIR", cache_s.as_str())];

    let safe = dir.join("safe");
    let outside = dir.join("outside");
    fs::create_dir_all(&safe).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "OUTSIDE_SECRET").unwrap();
    std::os::unix::fs::symlink(&outside, safe.join("linked_dir")).unwrap();

    let s = script(
        &dir,
        "escape.ward",
        &format!(
            "allow fs.read(\"{}\")\nprint(fs.read(\"{}/linked_dir/secret.txt\"))\n",
            safe.display(),
            safe.display()
        ),
    );
    let out = run_ward(&["run", "--allow-all", s.to_str().unwrap()], &dir, &envs);
    assert!(!out.status.success(), "symlinked dir escape must fail");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("OUTSIDE_SECRET"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[cap]"));
    let _ = fs::remove_dir_all(&dir);
}
