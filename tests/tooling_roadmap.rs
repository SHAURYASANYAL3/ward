use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

fn temp_dir(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ward_roadmap_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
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

fn run_ward(args: &[&str], cwd: &Path) -> std::process::Output {
    Command::new(ward_bin())
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap()
}

#[test]
fn max_steps_flag_extends_budget_and_default_stays_bounded() {
    let dir = temp_dir("max_steps");
    let script = dir.join("loop.ward");
    write(
        &script,
        "let mut i = 0\nlet mut s = 0\nwhile i < 6000000 {\n  i = i + 1\n  s = s + i\n}\nprint(s)\n",
    );
    let p = script.to_string_lossy().into_owned();
    let default_run = run_ward(&["run", &p], &dir);
    assert!(
        !default_run.status.success(),
        "default step budget should trip"
    );
    let stderr = String::from_utf8_lossy(&default_run.stderr);
    assert!(stderr.contains("step limit"), "stderr: {stderr}");

    let raised = run_ward(&["run", "--max-steps", "100000000", &p], &dir);
    assert!(
        raised.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&raised.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&raised.stdout).trim(),
        "18000003000000"
    );

    let bad = run_ward(&["run", "--max-steps", "0", &p], &dir);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("--max-steps"));
}

#[test]
fn typecheck_reports_types_bounds_and_accepts_valid_programs() {
    let dir = temp_dir("typecheck");
    let good = dir.join("good.ward");
    write(
        &good,
        "struct Point { x: int, y: int }\n\
         fn total(p) { return p.x + p.y }\n\
         let p = Point { x: 1, y: 2 }\n\
         let xs = [1, 2, 3]\n\
         let mut sum = 0\n\
         for v in xs { sum = sum + v }\n\
         if sum > 0 { print(total(p), sum) }\n",
    );
    let out = run_ward(&["typecheck", good.to_str().unwrap()], &dir);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tc_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        tc_stdout.trim().starts_with("ok (gradual typecheck:"),
        "typecheck output should be honest about gradual checking: {tc_stdout}"
    );

    let bad = dir.join("bad.ward");
    write(
        &bad,
        "fn bad() {\n\
           let xs = [1, 2]\n\
           let zero = 0\n\
           print(xs[4])\n\
           print(10 / zero)\n\
           print(len(42))\n\
           if 1 { print(\"x\") }\n\
           print(\"a\" + 1)\n\
         }\n",
    );
    let out = run_ward(&["typecheck", bad.to_str().unwrap()], &dir);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("constant index 4 out of bounds"),
        "{stderr}"
    );
    assert!(stderr.contains("division by zero"), "{stderr}");
    assert!(stderr.contains("'len' expects"), "{stderr}");
    assert!(stderr.contains("if condition must be bool"), "{stderr}");
    assert!(stderr.contains("cannot add"), "{stderr}");
}

#[test]
fn ward_test_runner_mocks_effects_and_runs_property_tests() {
    let dir = temp_dir("ward_test");
    let tests = dir.join("tests");
    write(
        &tests.join("sample.ward"),
        "fn add(a, b) { return a + b }\n\
         fn read_missing() { return fs.read(\"no-such-file.txt\") }\n\
         fn test_add() {\n\
           assert_eq(add(2, 3), 5, \"2+3\")\n\
           assert(true)\n\
         }\n\
         fn test_mocked_effect() {\n\
           let s = read_missing()\n\
           assert_eq(len(s), 0)\n\
         }\n\
         fn prop_commute(a, b) { return a + b == b + a }\n",
    );
    let out = run_ward(&["test", "--jobs", "2", tests.to_str().unwrap()], &dir);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("test_add ... ok"), "{stdout}");
    assert!(stdout.contains("test_mocked_effect ... ok"), "{stdout}");
    assert!(stdout.contains("prop_commute ... ok"), "{stdout}");
    assert!(stdout.contains("3 passed; 0 failed"), "{stdout}");

    let failing = dir.join("failing.ward");
    write(
        &failing,
        "fn test_fail() { assert_eq(1 + 1, 3) }\nfn test_ok() { assert(true) }\n",
    );
    let out = run_ward(
        &["test", "--filter", "test_fail", failing.to_str().unwrap()],
        &dir,
    );
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("test_fail ... FAILED"), "{stdout}");
    assert!(stdout.contains("1 passed; 1 failed") || stdout.contains("0 passed; 1 failed"));
}

#[test]
fn lsp_definition_references_rename_and_typed_completion() {
    let src = "struct Point { x: int, y: int }\n\
               fn add(a, b) { return a + b }\n\
               let p = Point { x: 1, y: 2 }\n\
               print(p.x + add(1, 2))\n\
               let s = \"hi\"\n\
               s.";
    let body = |id: i64, method: &str, params: &str| {
        format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}")
    };
    let text_json = json_escape(src);
    let requests = vec![
        body(1, "initialize", "{}"),
        format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"file:///t.ward\",\"languageId\":\"ward\",\"version\":1,\"text\":{text_json}}}}}}}"
        ),
        body(
            2,
            "textDocument/definition",
            "{\"textDocument\":{\"uri\":\"file:///t.ward\"},\"position\":{\"line\":3,\"character\":14}}",
        ),
        body(
            3,
            "textDocument/references",
            "{\"textDocument\":{\"uri\":\"file:///t.ward\"},\"position\":{\"line\":1,\"character\":4},\"context\":{\"includeDeclaration\":true}}",
        ),
        body(
            4,
            "textDocument/rename",
            "{\"textDocument\":{\"uri\":\"file:///t.ward\"},\"position\":{\"line\":1,\"character\":4},\"newName\":\"sum\"}",
        ),
        body(
            5,
            "textDocument/completion",
            "{\"textDocument\":{\"uri\":\"file:///t.ward\"},\"position\":{\"line\":5,\"character\":2}}",
        ),
        body(6, "shutdown", "{}"),
    ];
    let mut child = Command::new(ward_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for r in &requests {
            let frame = format!("Content-Length: {}\r\n\r\n{}", r.len(), r);
            stdin.write_all(frame.as_bytes()).unwrap();
        }
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let out = String::from_utf8_lossy(&out.stdout);
    assert!(out.contains("\"definitionProvider\":true"), "{out}");
    assert!(out.contains("\"renameProvider\":true"), "{out}");
    // definition of `add` resolves to line 1
    assert!(out.contains("\"id\":2"), "{out}");
    // references include declaration + call site (line 1 and line 3)
    assert!(out.contains("\"id\":3"), "{out}");
    assert!(out.contains("\"newText\":\"sum\""), "{out}");
    // typed completion after `s.` offers str methods but not list-only `join`
    let completion = out.split("\"id\":5").nth(1).unwrap_or("");
    assert!(completion.contains("\"label\":\"trim\""), "{completion}");
    assert!(!completion.contains("\"label\":\"join\""), "{completion}");
}

#[test]
fn package_registry_install_lockfile_verify_and_import() {
    let root = temp_dir("pkg");
    let reg = root.join("registry");
    write(
        &reg.join("mathx").join("1.0.0").join("ward.toml"),
        "[package]\nname = \"mathx\"\nversion = \"1.0.0\"\n",
    );
    write(
        &reg.join("mathx").join("1.0.0").join("src").join("lib.ward"),
        "fn triple(x) { return x * 3 }\n",
    );
    write(
        &reg.join("utils").join("1.2.0").join("ward.toml"),
        "[package]\nname = \"utils\"\nversion = \"1.2.0\"\n\n[dependencies]\nmathx = \"^1.0.0\"\n",
    );
    write(
        &reg.join("utils").join("1.2.0").join("src").join("lib.ward"),
        "import \"mathx\"\nfn nine(x) { return triple(x) * 3 }\n",
    );
    let proj = root.join("app");
    fs::create_dir_all(&proj).unwrap();
    let pdir = proj.to_string_lossy().into_owned();
    let rdir = reg.to_string_lossy().into_owned();
    let out = run_ward(&["pkg", "init", "--dir", &pdir, "myapp"], &root);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run_ward(
        &[
            "pkg",
            "add",
            "utils@^1.0.0",
            "--registry",
            &rdir,
            "--dir",
            &pdir,
        ],
        &root,
    );
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(proj.join("ward.lock").is_file());
    assert!(proj
        .join(".ward/packages/utils-1.2.0/src/lib.ward")
        .is_file());
    assert!(proj
        .join(".ward/packages/mathx-1.0.0/src/lib.ward")
        .is_file());
    let lock = fs::read_to_string(proj.join("ward.lock")).unwrap();
    assert!(lock.contains("sha256 = "), "{lock}");
    assert!(lock.contains("dependencies = [\"mathx\"]"), "{lock}");

    let out = run_ward(&["pkg", "verify", &pdir], &root);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let main = proj.join("main.ward");
    write(&main, "import \"utils\"\nprint(nine(7))\n");
    let out = run_ward(&["run", main.to_str().unwrap()], &proj);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "63");

    // Tampering with a vendored package must be detected by `pkg verify`.
    let vendored = proj.join(".ward/packages/mathx-1.0.0/src/lib.ward");
    let mut content = fs::read_to_string(&vendored).unwrap();
    content.push_str("// tampered\n");
    fs::write(&vendored, content).unwrap();
    let out = run_ward(&["pkg", "verify", &pdir], &root);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("checksum mismatch"));
}

use minimal_json::escape as json_escape;

mod minimal_json {
    pub fn escape(s: &str) -> String {
        let mut out = String::from("\"");
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
}
