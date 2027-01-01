use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use ward::{fmt, lexer, lint, parser};

static DX_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

fn temp_dir(name: &str) -> PathBuf {
    let id = DX_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ward_dx_test_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_ward(args: &[&str], cwd: &PathBuf) -> Output {
    Command::new(ward_bin())
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap()
}

#[test]
fn fmt_normalizes_indentation_and_is_idempotent() {
    let messy = "allow fs.read(\"./src\")\r\n\r\n\r\nfn add(a, b) {\r\nlet x = a + b   \r\nreturn x\r\n}\r\nprint(add(1, 2))";
    let once = fmt::format_source(messy).unwrap();
    let twice = fmt::format_source(&once).unwrap();
    assert_eq!(once, twice);
    assert_eq!(
        once,
        "allow fs.read(\"./src\")\n\nfn add(a, b) {\n  let x = a + b\n  return x\n}\nprint(add(1, 2))\n"
    );
}

#[test]
fn fmt_preserves_triple_quoted_strings_and_rejects_bad_syntax() {
    let src = "let html = \"\"\"\n<div>\n  hello\n</div>\n\"\"\"\nprint(html)\n";
    let formatted = fmt::format_source(src).unwrap();
    assert_eq!(formatted, src);
    assert!(fmt::format_source("let x = (").is_err());
}

#[test]
fn cli_fmt_check_and_rewrite() {
    let dir = temp_dir("fmt_cli");
    let script = dir.join("a.ward");
    fs::write(&script, "if true {\nprint(1)\n}\n").unwrap();

    let check_fail = run_ward(&["fmt", "--check", script.to_str().unwrap()], &dir);
    assert!(!check_fail.status.success());

    let rewrite = run_ward(&["fmt", script.to_str().unwrap()], &dir);
    assert!(rewrite.status.success());

    let check_ok = run_ward(&["fmt", "--check", script.to_str().unwrap()], &dir);
    assert!(check_ok.status.success());
    assert_eq!(
        fs::read_to_string(&script).unwrap(),
        "if true {\n  print(1)\n}\n"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lint_detects_dup_caps_unused_mut_empty_catch_and_dead_code() {
    let src = r#"allow fs.read("./a")
allow fs.read("./a")
let mut x = 1
try {
  print(x)
} catch e {
}
fn unused() {
  return 1
  print(2)
}
"#;
    let prog = parser::parse(lexer::tokenize(src).unwrap()).unwrap();
    let codes: Vec<&str> = lint::lint_program(&prog)
        .into_iter()
        .map(|f| f.code)
        .collect();
    assert!(codes.contains(&"W001"), "missing W001 in {codes:?}");
    assert!(codes.contains(&"W003"), "missing W003 in {codes:?}");
    assert!(codes.contains(&"W004"), "missing W004 in {codes:?}");
    assert!(codes.contains(&"W005"), "missing W005 in {codes:?}");
    assert!(codes.contains(&"W006"), "missing W006 in {codes:?}");

    let dir = temp_dir("lint_cli");
    let script = dir.join("warn.ward");
    fs::write(&script, src).unwrap();
    let res = run_ward(&["lint", "--deny-warnings", script.to_str().unwrap()], &dir);
    assert!(!res.status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn json_supports_floats_and_vm_arithmetic() {
    use ward::{json, vm::Value};

    let parsed = json::parse(r#"{"pi":3.14,"neg":-0.5,"sci":1.5e2,"whole":42}"#).unwrap();
    let rt = json::stringify(&parsed);
    assert!(rt.contains("\"pi\":3.14"), "round-trip: {rt}");
    assert!(rt.contains("\"neg\":-0.5"), "round-trip: {rt}");
    assert!(rt.contains("\"sci\":150"), "round-trip: {rt}");
    assert!(rt.contains("\"whole\":42"), "round-trip: {rt}");

    // Malformed / non-finite numbers and leading zeros (RFC 8259) must error.
    assert!(json::parse("1.").is_err());
    assert!(json::parse("1e").is_err());
    assert!(json::parse("1e9999").is_err());
    assert!(json::parse("01").is_err());
    assert!(json::parse("-01").is_err());
    assert!(json::parse("00.5").is_err());
    assert_eq!(json::stringify(&json::parse("0").unwrap()), "0");
    assert_eq!(json::stringify(&json::parse("0.5").unwrap()), "0.5");
    assert_eq!(json::stringify(&json::parse("0e0").unwrap()), "0");
    assert_eq!(json::stringify(&Value::Float(f64::NAN)), "null");

    // End-to-end VM eval with parsed JSON floats and exact large int/float comparison.
    let dir = temp_dir("json_float_vm");
    let res = run_ward(
        &[
            "eval",
            r#"
let d = json.parse("{\"a\":1.5,\"b\":2}")
print(d["a"] + d["b"])
print(d["a"] < d["b"])
print(d["a"] == json.parse("1.5"))
print(json.stringify(d))
print(9007199254740993 == json.parse("9007199254740992.0"))
print(9007199254740993 > json.parse("9007199254740992.0"))
"#,
        ],
        &dir,
    );
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "3.5");
    assert_eq!(lines[1], "true");
    assert_eq!(lines[2], "true");
    assert!(lines[3].contains("1.5"), "stringify: {}", lines[3]);
    assert_eq!(lines[4], "false");
    assert_eq!(lines[5], "true");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn stale_appcontainer_journal_cleanup_removes_dead_pid_entry() {
    let jdir = std::env::temp_dir().join("ward-appcontainer-journals");
    fs::create_dir_all(&jdir).unwrap();
    // Use an obviously unused PID (u32::MAX - 1) and a dummy profile name.
    let dead_pid = u32::MAX - 1;
    let jfile = jdir.join(format!("{dead_pid}-999999.journal"));
    let profile = format!("Ward.Sandbox.TestCleanup.{dead_pid}");
    fs::write(&jfile, format!("{dead_pid}\n{profile}\n")).unwrap();
    assert!(jfile.exists());
    let cleaned = ward::win_sandbox::cleanup_stale_appcontainer_profiles();
    assert!(cleaned >= 1, "expected >= 1 cleaned journal, got {cleaned}");
    assert!(!jfile.exists(), "stale journal should be removed");
}

#[test]
fn float_literals_and_scientific_notation() {
    let dir = temp_dir("float_literals");
    let script = dir.join("floats.ward");
    fs::write(
        &script,
        r#"let a = 3.5
let b = 1.5e1
let c = 2.5e-1
let d = -0.5
print(a + c)
print(b == 15)
print(a > d)
print(d + 1.0)
print(json.stringify(a))
"#,
    )
    .unwrap();
    let res = Command::new(ward_bin())
        .args(["run", script.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, vec!["3.75", "true", "true", "0.5", "3.5"]);

    // Overflowing float literal must fail lexing.
    let bad = Command::new(ward_bin())
        .args(["eval", "let x = 1e999"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_err.contains("overflow"), "stderr: {bad_err}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_regex_builtins() {
    let dir = temp_dir("regex_builtins");
    let script = dir.join("re.ward");
    fs::write(
        &script,
        r##"print(regex.match("^v[0-9]+\\.[0-9]+$", "v12.3"))
print(regex.match("^v[0-9]+$", "v12.3"))
print(regex.find("\\d+", "port=8080, backup=9090"))
print(regex.find("\\d+", "none"))
print(regex.find_all("(cat|dog)s?", "cat, dogs, bird").join(","))
print(regex.replace("\\d+", "a1b22c3", "#"))
"##,
    )
    .unwrap();
    let res = Command::new(ward_bin())
        .args(["run", script.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(res.status.success(), "stderr: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        vec!["true", "false", "8080", "null", "cat,dogs", "a#b#c#"]
    );

    // Invalid regex error should be catchable as [regex].
    let bad = Command::new(ward_bin())
        .args([
            "eval",
            "try { regex.match(\"[z-a]\", \"x\") } catch e { print(e) }",
        ])
        .output()
        .unwrap();
    assert!(bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stdout).contains("invalid range"),
        "stdout: {}",
        String::from_utf8_lossy(&bad.stdout)
    );

    let _ = fs::remove_dir_all(&dir);
}
