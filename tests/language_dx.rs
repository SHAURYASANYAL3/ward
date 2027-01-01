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
