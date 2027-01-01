use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use ward::{eval_with_policy, unix_sandbox, Policy};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ward_embed_test_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

#[test]
fn embed_api_denies_by_default_and_allows_scoped_policy() {
    let dir = temp_dir("embed");
    let data = dir.join("note.txt");
    fs::write(&data, "hello embed").unwrap();

    let src = format!(
        "allow fs.read(\"{}\")\nlet x = fs.read(\"{}\")\n",
        dir.to_string_lossy().replace('\\', "/"),
        data.to_string_lossy().replace('\\', "/")
    );

    // Deny-all policy rejects script declaring fs.read.
    let err = eval_with_policy(&src, &Policy::deny_all(), &[]).unwrap_err();
    assert_eq!(err.kind, "cap");

    // Scoped policy allows exact directory and returns exit_code 0.
    let policy = Policy::deny_all().allow_fs_read(&dir).unwrap();
    let report = eval_with_policy(&src, &policy, &[]).unwrap();
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.caps_declared.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn embed_api_mock_effects_runs_without_touching_disk() {
    let dir = temp_dir("embed_mock");
    let target = dir.join("should_not_exist.txt");
    let src = format!(
        "allow fs.write(\"{}\")\nfs.write(\"{}\", \"mocked\")\n",
        dir.to_string_lossy().replace('\\', "/"),
        target.to_string_lossy().replace('\\', "/")
    );
    let report = eval_with_policy(&src, &Policy::deny_all().mock_effects(true), &[]).unwrap();
    assert_eq!(report.exit_code, 0);
    assert!(!target.exists(), "mock_effects must not write to disk");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fn_effect_signatures_enforce_purity_and_transitive_calls() {
    // Valid: pure function uses [].
    let pure_ok = "fn add(a, b) uses [] {\n  return a + b\n}\nprint(add(2, 3))\n";
    let rep = eval_with_policy(pure_ok, &Policy::deny_all(), &[]).unwrap();
    assert_eq!(rep.exit_code, 0);

    // Invalid: pure function directly calling fs.read.
    let pure_bad = "allow fs.read(\".\")\nfn bad(p) uses [] {\n  return fs.read(p)\n}\n";
    let err = eval_with_policy(pure_bad, &Policy::deny_all().mock_effects(true), &[]).unwrap_err();
    assert_eq!(err.kind, "effect", "unexpected error: {err}");

    // Valid: function declaring uses [fs.read] may call fs.read.
    let eff_ok = "allow fs.read(\".\")\nfn reader(p) uses [fs.read] {\n  return fs.read(p)\n}\n";
    let rep2 = eval_with_policy(eff_ok, &Policy::deny_all().mock_effects(true), &[]).unwrap();
    assert_eq!(rep2.exit_code, 0);

    // Invalid: pure function transitively calling uses [fs.read] helper.
    let trans_bad = "allow fs.read(\".\")\nfn reader(p) uses [fs.read] {\n  return fs.read(p)\n}\nfn outer(p) uses [] {\n  return reader(p)\n}\n";
    let err2 =
        eval_with_policy(trans_bad, &Policy::deny_all().mock_effects(true), &[]).unwrap_err();
    assert_eq!(err2.kind, "effect", "unexpected error: {err2}");
}

#[test]
fn seatbelt_profile_scopes_fs_and_network() {
    let ro = [PathBuf::from("/tmp/ro")];
    let rw = [PathBuf::from("/tmp/rw")];

    let no_net = unix_sandbox::build_seatbelt_profile(&ro, &rw, false);
    assert!(no_net.contains("(deny default)"));
    assert!(no_net.contains("(allow file-read* (subpath \"/tmp/ro\"))"));
    assert!(no_net.contains("(allow file-read* file-write* (subpath \"/tmp/rw\"))"));
    assert!(!no_net.contains("network-outbound"));

    let with_net = unix_sandbox::build_seatbelt_profile(&ro, &rw, true);
    assert!(with_net.contains("(allow network-outbound)"));
}

fn lsp_frame(json_body: &str) -> Vec<u8> {
    format!("Content-Length: {}\r\n\r\n{}", json_body.len(), json_body).into_bytes()
}

#[test]
fn lsp_initialize_diagnostics_completion_hover_and_shutdown() {
    let mut child = Command::new(ward_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let msgs = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///t.ward","languageId":"ward","version":1,"text":"let x = fs.read(\"a\")\n"}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///t.ward"},"position":{"line":0,"character":10}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///t.ward"},"position":{"line":0,"character":1}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"shutdown","params":null}"#,
        r#"{"jsonrpc":"2.0","method":"exit","params":null}"#,
    ];
    for m in msgs {
        stdin.write_all(&lsp_frame(m)).unwrap();
    }
    drop(stdin);

    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "lsp exited with {status}");
    assert!(out.contains("\"ward-lsp\""), "missing serverInfo: {out}");
    assert!(
        out.contains("publishDiagnostics") && out.contains("[cap]"),
        "missing diagnostic: {out}"
    );
    assert!(out.contains("fs.read"), "missing hover/completion: {out}");
    assert!(out.contains("\"id\":4"), "missing shutdown response: {out}");
}
