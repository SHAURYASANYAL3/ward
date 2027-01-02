use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

fn temp_dir(name: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("ward_plat_{}_{}_{}", name, std::process::id(), id));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_repl(lines: &str, cwd: &PathBuf) -> Output {
    let mut child = Command::new(ward_bin())
        .arg("repl")
        .env("NO_COLOR", "1")
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(lines.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn run_ward(args: &[&str], cwd: &PathBuf) -> Output {
    Command::new(ward_bin())
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap()
}

#[test]
fn repl_pipes_redirection_and_chaining() {
    let dir = temp_dir("pipes_redir");
    fs::write(dir.join("a.txt"), "alpha\nbeta\ngamma\ndelta\n").unwrap();
    let script = "\
cat a.txt | head -n 2
echo hi > nul
echo one > out.txt
echo two >> out.txt
cat < out.txt | wc -l
echo first && echo second
echo ok ; echo $?
echo $LASTEXITCODE
exit
";
    let res = run_repl(script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("alpha") && stdout.contains("beta"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("gamma"),
        "head -n 2 leaked gamma: {stdout}"
    );
    assert!(
        !stdout.contains("hi > nul"),
        "redirection printed literally: {stdout}"
    );
    assert!(
        stdout.contains("first") && stdout.contains("second"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("true"), "$? should be true: {stdout}");
    let out_txt = fs::read_to_string(dir.join("out.txt")).unwrap();
    assert!(
        out_txt.contains("one") && out_txt.contains("two"),
        "out.txt: {out_txt}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_quoting_env_brackets_and_globbing() {
    let dir = temp_dir("quote_glob");
    let special = dir.join("dir with spaces [videoId]");
    fs::create_dir_all(&special).unwrap();
    fs::write(special.join("clip.txt"), "inside-brackets").unwrap();
    fs::write(dir.join("one.log"), "1").unwrap();
    fs::write(dir.join("two.log"), "2").unwrap();

    let script = format!(
        "\
export WARD_TEST_VAR=hello_world
echo \"$WARD_TEST_VAR\"
echo '$WARD_TEST_VAR'
echo \"$env:WARD_TEST_VAR\"
echo *.log
cat \"{}/clip.txt\"
exit
",
        special.display()
    );
    let res = run_repl(&script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("hello_world"),
        "env expansion failed: {stdout}"
    );
    assert!(
        stdout.contains("$WARD_TEST_VAR"),
        "single quote should stay literal: {stdout}"
    );
    assert!(
        stdout.contains("one.log") && stdout.contains("two.log"),
        "glob failed: {stdout}"
    );
    assert!(
        stdout.contains("inside-brackets"),
        "bracket path failed: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_structured_object_pipeline() {
    let dir = temp_dir("obj_pipe");
    let input = r#"[{\"name\":\"b\",\"score\":10},{\"name\":\"a\",\"score\":30},{\"name\":\"c\",\"score\":20}]"#;
    let script = format!(
        "\
echo \"{input}\" | Where-Object score >= 20 | Sort-Object score -desc | Select-Object name,score | Format-Table
alias greet=echo hello
greet world
man pipes
exit
"
    );
    let res = run_repl(&script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("name") && stdout.contains("score"),
        "table header missing: {stdout}"
    );
    assert!(
        stdout.contains("30") && stdout.contains("20"),
        "filtered rows missing: {stdout}"
    );
    assert!(stdout.contains("hello world"), "alias failed: {stdout}");
    assert!(stdout.contains("Pipes (|)"), "man pipes failed: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn configurable_fs_read_limit_flag() {
    let dir = temp_dir("cfg_limit");
    let big = dir.join("big.txt");
    fs::write(&big, vec![b'x'; 16 * 1024 * 1024 + 64]).unwrap();
    let script = dir.join("r.ward");
    fs::write(
        &script,
        "allow fs.read(\".\")\nlet s = fs.read(\"./big.txt\")\nprint(s.len())\n",
    )
    .unwrap();

    // Raised cap allows reading > 16 MB.
    let ok_res = run_ward(
        &[
            "run",
            "--allow-fs-read",
            ".",
            "--max-fs-read-mb",
            "20",
            script.to_str().unwrap(),
        ],
        &dir,
    );
    assert!(
        ok_res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_res.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ok_res.stdout).trim(),
        (16 * 1024 * 1024 + 64).to_string()
    );

    // Invalid zero cap is rejected.
    let bad = run_ward(
        &["run", "--max-fs-read-mb", "0", script.to_str().unwrap()],
        &dir,
    );
    assert!(!bad.status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn module_imports_and_cycle_rejection() {
    let dir = temp_dir("imports");
    fs::write(
        dir.join("helper.ward"),
        "fn greet(name) {\n  return \"hi \" + name\n}\n",
    )
    .unwrap();
    fs::write(
        dir.join("main.ward"),
        "import \"./helper.ward\"\nprint(greet(\"ward\"))\n",
    )
    .unwrap();
    let res = run_ward(&["run", dir.join("main.ward").to_str().unwrap()], &dir);
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "hi ward");

    // Cyclic imports fail cleanly.
    fs::write(dir.join("c1.ward"), "import \"./c2.ward\"\n").unwrap();
    fs::write(dir.join("c2.ward"), "import \"./c1.ward\"\n").unwrap();
    let cyc = run_ward(&["check", dir.join("c1.ward").to_str().unwrap()], &dir);
    assert!(!cyc.status.success());
    assert!(String::from_utf8_lossy(&cyc.stderr).contains("cyclic"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_verbs_require_capability_and_keep_ssrf_guard() {
    let dir = temp_dir("http_verbs");
    let no_cap = run_ward(
        &["eval", "print(http.post(\"http://example.com\", \"{}\"))"],
        &dir,
    );
    assert!(!no_cap.status.success());
    assert!(String::from_utf8_lossy(&no_cap.stderr).contains("[cap]"));

    let ssrf = run_ward(
        &[
            "eval",
            "--allow-net",
            "localhost",
            "allow net.get(\"localhost\")\nprint(http.post(\"http://localhost:80/\", \"{}\"))\n",
        ],
        &dir,
    );
    assert!(!ssrf.status.success());
    assert!(String::from_utf8_lossy(&ssrf.stderr).contains("blocked"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shell_profile_and_sandbox_report() {
    let dir = temp_dir("profile_sb");
    let prof = run_ward(&["shell-profile"], &dir);
    assert!(prof.status.success());
    let pt = String::from_utf8_lossy(&prof.stdout);
    assert!(pt.contains("Windows Terminal") && pt.contains("VS Code"));

    let sb = run_ward(&["sandbox"], &dir);
    assert!(sb.status.success());
    let st = String::from_utf8_lossy(&sb.stdout);
    assert!(st.contains("os-level child isolation: NOT enforced"));
    #[cfg(windows)]
    assert!(
        st.contains("Job Objects"),
        "expected Job Objects status: {st}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_ward_expressions_with_operators_and_bom() {
    let dir = temp_dir("ward_ops_bom");
    let script = "\u{feff}print(5 > 3)\nprint(true && false)\nprint(1 < 2)\nexit\n";
    let res = run_repl(script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("true") && stdout.contains("false"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("program not found") && !stderr.contains("program not found"),
        "Ward expression misrouted to shell: stdout={stdout} stderr={stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_redirection_stderr_and_short_circuit_and_no_ansi_in_pipe() {
    let dir = temp_dir("redir_sc");
    let err_file = dir.join("err.txt");
    let ls_file = dir.join("ls.txt");
    #[cfg(windows)]
    let script = format!(
        "\
cmd /c \"echo out_msg & echo err_msg 1>&2\" 2> \"{}\"
cmd /c \"echo out2 & echo err2 1>&2\" 2>&1 | grep err2
cmd /c exit 1 && echo BAD_AND
cmd /c exit 1 || echo GOOD_OR
ls > \"{}\"
exit
",
        err_file.display(),
        ls_file.display()
    );
    #[cfg(not(windows))]
    let script = format!(
        "\
sh -c \"echo out_msg; echo err_msg >&2\" 2> \"{}\"
sh -c \"echo out2; echo err2 >&2\" 2>&1 | grep err2
false && echo BAD_AND
false || echo GOOD_OR
ls > \"{}\"
exit
",
        err_file.display(),
        ls_file.display()
    );
    let mut child = Command::new(ward_bin())
        .arg("repl")
        .env("FORCE_COLOR", "1")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let res = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&res.stdout);
    assert!(res.status.success());
    assert!(stdout.contains("out_msg"), "stdout: {stdout}");
    assert!(stdout.contains("err2"), "2>&1 merge failed: {stdout}");
    assert!(!stdout.contains("BAD_AND"), "&& did not short-circuit");
    assert!(stdout.contains("GOOD_OR"), "|| did not run fallback");
    let err_txt = fs::read_to_string(&err_file).unwrap();
    assert!(err_txt.contains("err_msg"), "err.txt: {err_txt}");
    let ls_bytes = fs::read(&ls_file).unwrap();
    assert!(
        !ls_bytes.contains(&0x1b),
        "redirected ls output leaked ANSI escape codes"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn module_import_before_allow_and_late_allow_rejected() {
    let dir = temp_dir("imp_allow");
    fs::write(dir.join("h.ward"), "fn hi() {\n  return \"ok\"\n}\n").unwrap();
    fs::write(
        dir.join("m.ward"),
        "import \"./h.ward\"\nallow fs.read(\".\")\nprint(hi())\n",
    )
    .unwrap();
    let ok = run_ward(
        &[
            "run",
            "--allow-fs-read",
            ".",
            dir.join("m.ward").to_str().unwrap(),
        ],
        &dir,
    );
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "ok");

    fs::write(
        dir.join("late.ward"),
        "import \"./h.ward\"\nprint(hi())\nallow fs.read(\".\")\n",
    )
    .unwrap();
    let bad = run_ward(&["check", dir.join("late.ward").to_str().unwrap()], &dir);
    assert!(!bad.status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn echo_json_quotes_preserved_into_convertfrom_json() {
    let dir = temp_dir("echo_json");
    let script = concat!(
        "echo [{\"n\":\"b\",\"v\":2},{\"n\":\"a\",\"v\":1}] | ConvertFrom-Json | Sort-Object v | Format-Table\n",
        "echo '[{\"n\":\"z\",\"v\":9},{\"n\":\"x\",\"v\":3}]' | ConvertFrom-Json | Sort-Object v | Format-Table\n",
        "exit\n"
    );
    let res = run_repl(script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        !stderr.contains("[json]") && !stdout.contains("[json]"),
        "JSON parse failed: stdout={stdout} stderr={stderr}"
    );
    let pos_a = stdout.find('a').expect("missing 'a' row in output");
    let pos_b = stdout.find('b').expect("missing 'b' row in output");
    assert!(pos_a < pos_b, "expected 'a' sorted before 'b':\n{stdout}");
    let pos_x = stdout.find('x').expect("missing 'x' row in output");
    let pos_z = stdout.find('z').expect("missing 'z' row in output");
    assert!(pos_x < pos_z, "expected 'x' sorted before 'z':\n{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn help_and_version_write_to_stdout_070() {
    let dir = temp_dir("help_stdout");
    let h = run_ward(&["--help"], &dir);
    assert!(h.status.success());
    assert!(
        String::from_utf8_lossy(&h.stdout).contains(concat!("ward ", env!("CARGO_PKG_VERSION"))),
        "stdout: {}",
        String::from_utf8_lossy(&h.stdout)
    );
    assert!(
        String::from_utf8_lossy(&h.stderr).is_empty(),
        "expected empty stderr on --help, got: {}",
        String::from_utf8_lossy(&h.stderr)
    );

    let v = run_ward(&["version"], &dir);
    assert!(v.status.success());
    assert_eq!(
        String::from_utf8_lossy(&v.stdout).trim(),
        concat!("ward ", env!("CARGO_PKG_VERSION"))
    );
    assert!(String::from_utf8_lossy(&v.stderr).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn appcontainer_isolates_exec_child_from_ungranted_files() {
    let dir = temp_dir("appcontainer");
    let allowed = dir.join("allowed");
    fs::create_dir_all(&allowed).unwrap();
    let pub_file = allowed.join("pub.txt");
    fs::write(&pub_file, "allowed_ok").unwrap();
    let secret = dir.join("secret.txt");
    fs::write(&secret, "CANARY_SECRET_AC").unwrap();

    // Verify sandbox reports AppContainer + Job Objects.
    let sb = run_ward(&["sandbox"], &dir);
    assert!(sb.status.success());
    let st = String::from_utf8_lossy(&sb.stdout);
    assert!(
        st.contains("AppContainer + Job Objects"),
        "expected AppContainer + Job Objects in sandbox report: {st}"
    );

    // 1. Child in AppContainer CANNOT read ungranted secret.txt (exec itself runs inside AppContainer).
    let deny_code = format!(
        "allow fs.read(\"{}\")\nallow exec(\"cmd\")\nlet r = exec(\"cmd\", [\"/c\", \"type\", \"{}\"])\nprint(\"code=\" + json.stringify(r.code) + \" out=\" + r.stdout)\n",
        allowed.to_string_lossy().replace('\\', "/"),
        secret.to_string_lossy().replace('\\', "\\\\")
    );
    let deny = run_ward(&["eval", "--appcontainer", "--allow-all", &deny_code], &dir);
    assert!(
        deny.status.success(),
        "AppContainer failed to spawn cmd: stderr={}",
        String::from_utf8_lossy(&deny.stderr)
    );
    let deny_out = String::from_utf8_lossy(&deny.stdout);
    assert!(
        !deny_out.contains("CANARY_SECRET_AC"),
        "AppContainer leaked secret.txt! stdout={deny_out}"
    );
    assert!(
        !deny_out.contains("code=0 "),
        "expected non-zero exit code for denied read inside AppContainer: {deny_out}"
    );

    // 2. Child in AppContainer CAN read explicitly granted allowed/pub.txt.
    let ok_code = format!(
        "allow fs.read(\"{}\")\nallow exec(\"cmd\")\nlet r = exec(\"cmd\", [\"/c\", \"type\", \"{}\"])\nprint(r.stdout)\n",
        allowed.to_string_lossy().replace('\\', "/"),
        pub_file.to_string_lossy().replace('\\', "\\\\")
    );
    let ok = run_ward(&["eval", "--appcontainer", "--allow-all", &ok_code], &dir);
    assert!(
        ok.status.success(),
        "AppContainer failed granted read: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_out = String::from_utf8_lossy(&ok.stdout);
    assert!(
        ok_out.contains("allowed_ok"),
        "AppContainer could not read granted file: stdout={ok_out} stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bom_stripped_in_eval_stdin_files_imports_and_fmt() {
    let dir = temp_dir("bom_strip");

    // 1. Piping BOM-prefixed source into `ward eval -`
    let mut child = Command::new(ward_bin())
        .args(["eval", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all("\u{feff}print(\"bom-ok\")\n".as_bytes())
        .unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(
        res.status.success(),
        "eval - with BOM failed: stderr={}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "bom-ok");

    // 2. BOM-tagged helper and main .ward files with `allow` and `import`
    let helper = dir.join("helper.ward");
    let main_f = dir.join("main.ward");
    fs::write(
        &helper,
        "\u{feff}fn tag() {\n  return \"imported-bom\"\n}\n",
    )
    .unwrap();
    fs::write(
        &main_f,
        "\u{feff}import \"./helper.ward\"\nallow fs.read(\".\")\nprint(tag())\n",
    )
    .unwrap();
    let chk = run_ward(&["check", main_f.to_str().unwrap()], &dir);
    assert!(
        chk.status.success(),
        "check BOM file failed: stderr={}",
        String::from_utf8_lossy(&chk.stderr)
    );
    let run = run_ward(
        &["run", "--allow-fs-read", ".", main_f.to_str().unwrap()],
        &dir,
    );
    assert!(
        run.status.success(),
        "run BOM file failed: stderr={}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "imported-bom");

    // `fmt` operates on a single file (does not expand `import`), so test BOM-tagged helper.ward.
    let fmt_res = run_ward(&["fmt", helper.to_str().unwrap()], &dir);
    assert!(
        fmt_res.status.success(),
        "fmt BOM file failed: stderr={}",
        String::from_utf8_lossy(&fmt_res.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn utf8_defaults_for_child_env_and_unicode_paths() {
    let dir = temp_dir("utf8_e2e");
    let has_py = Command::new("python")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if has_py {
        let code = "allow exec(\"python\")\nlet r = exec(\"python\", [\"-c\", \"import os; print(os.environ.get('PYTHONIOENCODING'), os.environ.get('PYTHONUTF8'), 'привет 日本語 ？')\"])\nprint(r.stdout.trim())\n";
        let res = run_ward(&["eval", "--allow-exec", "python", code], &dir);
        assert!(
            res.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
        let out = String::from_utf8_lossy(&res.stdout);
        assert!(
            out.contains("utf-8 1 привет 日本語 ？"),
            "unexpected utf8 child output: {out}"
        );
    }

    // Unicode filename with Cyrillic, CJK, brackets, and fullwidth question mark.
    let uni_name = "clip [videoId] привет 日本語 ？.txt";
    let uni_path = dir.join(uni_name);
    fs::write(&uni_path, "unicode-ok").unwrap();
    let repl_out = run_repl(&format!("cat \"{uni_name}\"\nexit\n"), &dir);
    assert!(
        repl_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&repl_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&repl_out.stdout).contains("unicode-ok"),
        "stdout={}",
        String::from_utf8_lossy(&repl_out.stdout)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_exact_argv_quoting_and_literal_brackets() {
    let dir = temp_dir("exact_argv");
    let has_py = Command::new("python")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_py {
        return;
    }

    let script = concat!(
        "python -c \"import sys, json; print(json.dumps(sys.argv[1:]))\" --print \"%(id)s | %(title)s\" -vf \"select='eq(n,0)+gt(scene,0.3)'\" \"clip [abc123] ？.mp4\"\n",
        "exit\n"
    );
    let res = run_repl(script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains(r#""%(id)s | %(title)s""#),
        "yt-dlp format mangled: {stdout}"
    );
    assert!(
        stdout.contains(r#""select='eq(n,0)+gt(scene,0.3)'""#),
        "ffmpeg filter mangled: {stdout}"
    );
    assert!(
        stdout.contains(r#""clip [abc123] \uff1f.mp4""#)
            || stdout.contains(r#""clip [abc123] ？.mp4""#),
        "bracket/unicode filename mangled: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_streaming_redirection_large_output() {
    let dir = temp_dir("stream_redir");
    let has_py = Command::new("python")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_py {
        return;
    }
    let log_file = dir.join("stream.log");
    let script = format!(
        "python -c \"import sys; chunk='A'*1024; [sys.stdout.write(chunk) for _ in range(1536)]; sys.stdout.flush(); sys.stderr.write('ERR_END\\n')\" > \"{}\" 2>&1\nexit\n",
        log_file.display()
    );
    let res = run_repl(&script, &dir);
    assert!(
        res.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&res.stderr)
    );
    let meta = fs::metadata(&log_file).unwrap();
    assert!(
        meta.len() >= 1536 * 1024,
        "expected >= 1.5 MB streamed output, got {} bytes",
        meta.len()
    );
    let tail = fs::read_to_string(&log_file).unwrap();
    assert!(tail.ends_with("ERR_END\r\n") || tail.ends_with("ERR_END\n"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_background_jobs_and_persistent_history() {
    let dir = temp_dir("jobs_hist");
    let home = dir.join("fake_home");
    fs::create_dir_all(&home).unwrap();
    let has_py = Command::new("python")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_py {
        return;
    }

    let script = "\
python -c \"import time; time.sleep(0.5)\" &
jobs
wait
echo hist_marker_unique
exit
";
    let mut child = Command::new(ward_bin())
        .arg("repl")
        .env("NO_COLOR", "1")
        .env("USERPROFILE", &home)
        .env("HOME", &home)
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let res = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(stdout.contains("[job 1] started"), "stdout: {stdout}");
    assert!(stdout.contains("running"), "jobs output: {stdout}");

    let hist = fs::read_to_string(home.join(".ward_history")).unwrap();
    assert!(
        hist.contains("echo hist_marker_unique"),
        "persistent history missing entry: {hist}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_external_alias_quoted_exe_bom_source_and_kill_fg() {
    let dir = temp_dir("alias_quoted_bom");
    let has_py = Command::new("python")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !has_py {
        return;
    }

    // Resolve python full path (on Windows this typically contains spaces like "Program Files").
    let py_path_out = Command::new("python")
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .unwrap();
    let py_exe = String::from_utf8_lossy(&py_path_out.stdout)
        .trim()
        .to_string();

    // Write a BOM-prefixed file for `source`.
    let src_file = dir.join("bom_rc.sh");
    fs::write(&src_file, "\u{feff}alias mywardpy=python\n").unwrap();

    let script = format!(
        "source \"{}\"\nmywardpy -c \"print('alias_ext_ok')\"\n\"{}\" -c \"print('quoted_exe_ok')\"\npython -c \"import time; time.sleep(10)\" &\nkill 1\npython -c \"import time; time.sleep(0.2)\" &\nfg 2\nexit\n",
        src_file.display(),
        py_exe
    );
    let res = run_repl(&script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(stdout.contains("alias_ext_ok"), "stdout: {stdout}");
    assert!(stdout.contains("quoted_exe_ok"), "stdout: {stdout}");
    assert!(stdout.contains("[job 1] killed"), "stdout: {stdout}");
    assert!(stdout.contains("[job 2] started"), "stdout: {stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn appcontainer_concurrent_spawns_isolated() {
    let dir = temp_dir("appcontainer_conc");
    let allowed = dir.join("shared");
    fs::create_dir_all(&allowed).unwrap();
    let f = allowed.join("data.txt");
    fs::write(&f, "conc_ok").unwrap();

    let code = format!(
        "allow fs.read(\"{}\")\nallow exec(\"cmd\")\nlet r = exec(\"cmd\", [\"/c\", \"type\", \"{}\"])\nprint(r.stdout)\n",
        allowed.to_string_lossy().replace('\\', "/"),
        f.to_string_lossy().replace('\\', "\\\\")
    );
    let bin = ward_bin().to_string();
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let b = bin.clone();
            let c = code.clone();
            let d = dir.clone();
            std::thread::spawn(move || {
                Command::new(b)
                    .args(["eval", "--appcontainer", "--allow-all", &c])
                    .current_dir(&d)
                    .output()
                    .unwrap()
            })
        })
        .collect();

    for h in handles {
        let out = h.join().unwrap();
        assert!(
            out.status.success(),
            "concurrent AppContainer run failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("conc_ok"),
            "missing conc_ok: stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn repl_external_multistage_pipeline_streams_via_os_pipes() {
    let dir = temp_dir("ext_pipe_stream");
    let out_file = dir.join("streamed.txt");
    let script = format!(
        "\
cmd /c echo alpha_stream_line | cmd /c findstr alpha_stream | cmd /c findstr line
cmd /c echo beta_redir_line | cmd /c findstr beta_redir > \"{}\"
exit
",
        out_file.display()
    );
    let res = run_repl(&script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("alpha_stream_line"),
        "streaming external pipeline failed: stdout={stdout}"
    );
    let written = fs::read_to_string(&out_file).expect("streamed output file missing");
    assert!(
        written.contains("beta_redir_line"),
        "streaming external pipeline redir failed: written={written}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn repl_external_pipeline_streaming_stderr_merge_and_pipestatus() {
    let dir = temp_dir("ext_pipe_2to1");
    let script = "\
cmd /c \"echo out_tok & echo err_tok 1>&2\" 2>&1 | cmd /c findstr tok
cmd /c \"exit 3\" | cmd /c \"exit 0\"
echo ps=$PIPESTATUS p0=${PIPESTATUS[0]} p1=${PIPESTATUS[1]} at=${PIPESTATUS[@]} star=${PIPESTATUS[*]} last=$LASTEXITCODE ok=${?}
exit
";
    let res = run_repl(script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("out_tok") && stdout.contains("err_tok"),
        "2>&1 streaming merge failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(
        stdout.contains("ps=3 0 p0=3 p1=0 at=3 0 star=3 0 last=0 ok=true"),
        "PIPESTATUS mismatch: stdout={stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_command_substitution_and_heredocs() {
    let dir = temp_dir("subst_heredoc");
    let subst_out = dir.join("subst_redir.txt");
    let script = format!(
        "\
echo sub=$(echo hello_subst)
echo \"quoted=$(echo inner_val)\"
echo nested=$(echo $(echo deep_ok))
echo $(echo hd_redir_ok > \"{}\")
echo $(echo unclosed
cat <<EOF
hd_line_one
hd_line_two
EOF
cat <<-END
\tindented_tab
END
cat <<\\LITEOF
backslash_delim_ok
LITEOF
# comment with <<FAKEEOF
echo after_comment_ok
exit
",
        subst_out.display()
    );
    let res = run_repl(&script, &dir);
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("sub=hello_subst"),
        "unquoted $(...) failed: stdout={stdout}"
    );
    assert!(
        stdout.contains("quoted=inner_val"),
        "quoted $(...) failed: stdout={stdout}"
    );
    assert!(
        stdout.contains("nested=deep_ok"),
        "nested $(...) failed: stdout={stdout}"
    );
    let redir_content = fs::read_to_string(&subst_out).expect("$(... > file) did not create file");
    assert!(
        redir_content.contains("hd_redir_ok"),
        "$(... > file) wrong content: {redir_content}"
    );
    assert!(
        stderr.contains("unclosed command substitution"),
        "expected unclosed $( error: stderr={stderr}"
    );
    assert!(
        stdout.contains("hd_line_one") && stdout.contains("hd_line_two"),
        "heredoc failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(
        stdout.contains("indented_tab"),
        "heredoc <<- tab strip failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(
        stdout.contains("backslash_delim_ok"),
        "heredoc <<\\LITEOF failed: stdout={stdout}, stderr={stderr}"
    );
    assert!(
        stdout.contains("after_comment_ok"),
        "comment with <<FAKEEOF swallowed following lines: stdout={stdout}, stderr={stderr}"
    );

    // Unterminated heredoc at EOF must emit an explicit error on stderr.
    let unterm = run_repl("cat <<MISSING_END\norphan_line\n", &dir);
    let unterm_err = String::from_utf8_lossy(&unterm.stderr);
    assert!(
        unterm_err.contains("unterminated heredoc") && unterm_err.contains("MISSING_END"),
        "expected unterminated heredoc error on EOF: stderr={unterm_err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_request_custom_headers_and_validation() {
    use std::io::Read;
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = if req
            .to_ascii_lowercase()
            .contains("authorization: bearer tok123")
            && req.to_ascii_lowercase().contains("x-custom: ward-test")
        {
            "headers_ok"
        } else {
            "headers_missing"
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).unwrap();
    });

    let dir = temp_dir("http_headers");
    let script_path = dir.join("req.ward");
    fs::write(
        &script_path,
        format!(
            "allow net.get(\"127.0.0.1\")\n\
let r = http.request(\"GET\", \"http://127.0.0.1:{port}/check\", \"\", \"\", json.parse(\"{{\\\"Authorization\\\": \\\"Bearer tok123\\\", \\\"X-Custom\\\": \\\"ward-test\\\"}}\"))\n\
print(r.stdout)\n"
        ),
    )
    .unwrap();
    let out = run_ward(
        &[
            "run",
            "--allow-net",
            "127.0.0.1",
            script_path.to_str().unwrap(),
        ],
        &dir,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    handle.join().unwrap();
    assert!(
        stdout.contains("headers_ok"),
        "custom headers not sent: stdout={stdout}, stderr={stderr}"
    );

    // Non-map 5th argument must fail cleanly with a type error.
    let bad_path = dir.join("bad_headers.ward");
    fs::write(
        &bad_path,
        format!(
            "allow net.get(\"127.0.0.1\")\n\
let r = http.request(\"GET\", \"http://127.0.0.1:{port}/check\", \"\", \"\", \"not-a-map\")\n"
        ),
    )
    .unwrap();
    let bad = run_ward(
        &[
            "run",
            "--allow-net",
            "127.0.0.1",
            bad_path.to_str().unwrap(),
        ],
        &dir,
    );
    assert!(!bad.status.success(), "expected non-map headers to fail");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("headers must be a map"),
        "unexpected error: {}",
        String::from_utf8_lossy(&bad.stderr)
    );

    // Non-string header value must fail cleanly.
    let bad_val_path = dir.join("bad_header_val.ward");
    fs::write(
        &bad_val_path,
        format!(
            "allow net.get(\"127.0.0.1\")\n\
let r = http.request(\"GET\", \"http://127.0.0.1:{port}/check\", \"\", \"\", json.parse(\"{{\\\"X-Num\\\": 42}}\"))\n"
        ),
    )
    .unwrap();
    let bad_val = run_ward(
        &[
            "run",
            "--allow-net",
            "127.0.0.1",
            bad_val_path.to_str().unwrap(),
        ],
        &dir,
    );
    assert!(
        !bad_val.status.success(),
        "expected non-string header value to fail"
    );
    assert!(
        String::from_utf8_lossy(&bad_val.stderr).contains("value must be string"),
        "unexpected error: {}",
        String::from_utf8_lossy(&bad_val.stderr)
    );

    // CRLF header injection must be rejected by effects::validate_http_header.
    let crlf_path = dir.join("crlf.ward");
    fs::write(
        &crlf_path,
        format!(
            "allow net.get(\"127.0.0.1\")\n\
let r = http.request(\"GET\", \"http://127.0.0.1:{port}/check\", \"\", \"\", json.parse(\"{{\\\"X-Bad\\\": \\\"a\\\\r\\\\nInjected: 1\\\"}}\"))\n"
        ),
    )
    .unwrap();
    let crlf = run_ward(
        &[
            "run",
            "--allow-net",
            "127.0.0.1",
            crlf_path.to_str().unwrap(),
        ],
        &dir,
    );
    assert!(!crlf.status.success(), "expected CRLF header to fail");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_grammar_routing_and_lazy_cmd_subst() {
    let dir = temp_dir("repl_r1_r2");
    let eager_marker = dir.join("eager_marker.txt");
    let r6_marker = dir.join("r6_marker.txt");
    let fake_bin_dir = dir.join("bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();
    let planted_marker = dir.join("planted_ran.txt");

    // Plant executables matching Ward expression leading tokens (`x`, `p.age`, `arr[0]`).
    for name in ["x", "p.age", "arr[0]"] {
        #[cfg(windows)]
        {
            let p = fake_bin_dir.join(format!("{name}.cmd"));
            fs::write(
                &p,
                format!(
                    "@echo planted_{name} > \"{}\"\r\n",
                    planted_marker.display()
                ),
            )
            .unwrap();
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = fake_bin_dir.join(name);
            fs::write(
                &p,
                format!(
                    "#!/bin/sh\necho planted > \"{}\"\n",
                    planted_marker.display()
                ),
            )
            .unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
    }

    let path_sep = if cfg!(windows) { ";" } else { ":" };
    let new_path = format!(
        "{}{path_sep}{}",
        fake_bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let script = format!(
        "x + 1 > 2\n\
p.age > 30\n\
arr[0] > 1\n\
count + 1 > 1 && msg.contains(\"$(echo bad > '{}')\")\n\
false && echo \"$(echo eager > '{}')\"\n\
echo ok && echo \"$(echo \"a && b\")\"\n\
exit\n",
        r6_marker.to_string_lossy().replace('\\', "/"),
        eager_marker.to_string_lossy().replace('\\', "/"),
    );

    let mut cmd = Command::new(ward_bin());
    cmd.arg("repl")
        .current_dir(&dir)
        .env("PATH", &new_path)
        .env_remove("WARD_PROFILE")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn ward repl");
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(
        !planted_marker.exists(),
        "R1 regression: Ward expression executed planted binary on PATH"
    );
    assert!(
        !dir.join("2").exists(),
        "R1 regression: `x + 1 > 2` created redirect file `2`"
    );
    assert!(
        !r6_marker.exists(),
        "R1 regression: command substitution inside Ward string literal executed"
    );
    assert!(
        !eager_marker.exists(),
        "R2 regression: $(...) executed eagerly on short-circuited `false && ...`"
    );
    assert!(
        stdout.contains("a && b"),
        "nested double-quoted $(...) with `&&` failed to preserve segment; stdout={stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn aot_c_escape_non_ascii_filename_followed_by_hex_digit() {
    let dir = temp_dir("aot_utf8_escape");
    let out_dir = dir.join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let script = dir.join("utf8_write.ward");
    let exe = dir.join(if cfg!(windows) {
        "utf8_write.exe"
    } else {
        "utf8_write"
    });
    fs::write(
        &script,
        "allow fs.write(\"out\")\nfs.write(\"out/é1.txt\", \"ok_utf8\")\n",
    )
    .unwrap();

    let build = run_ward(
        &[
            "build",
            script.to_str().unwrap(),
            "-o",
            exe.to_str().unwrap(),
        ],
        &dir,
    );
    if !build.status.success() {
        let stderr = String::from_utf8_lossy(&build.stderr);
        if stderr.contains("compiler") || stderr.contains("not found") {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        panic!("ward build failed: {stderr}");
    }

    let run = Command::new(&exe).current_dir(&dir).output().unwrap();
    assert!(
        run.status.success(),
        "compiled AOT binary failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let expected = out_dir.join("é1.txt");
    let corrupted_old = out_dir.join("Ã‘.txt");
    assert!(
        !corrupted_old.exists(),
        "R3 regression: greedy \\xNN escape corrupted 'é1.txt' into 'Ã‘.txt'"
    );
    // On Unix/UTF-8 CRT, `é1.txt` exists directly. On Windows MSVCRT `fopen()`,
    // exact UTF-8 bytes `\303\2511.txt` appear as CP1252 `Ã©1.txt` rather than `Ã‘.txt`.
    let actual_path = if expected.exists() {
        expected
    } else if cfg!(windows) && out_dir.join("Ã©1.txt").exists() {
        out_dir.join("Ã©1.txt")
    } else {
        panic!(
            "expected non-ASCII path {:?} to exist; actual entries: {:?}",
            expected,
            fs::read_dir(&out_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect::<Vec<_>>()
        );
    };
    assert_eq!(fs::read_to_string(&actual_path).unwrap(), "ok_utf8");
    let _ = fs::remove_dir_all(&dir);
}
