use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static SEC_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

fn temp_dir(name: &str) -> PathBuf {
    let id = SEC_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ward_sec_test_{}_{}_{}",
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
fn sandbox_reports_honest_non_enforced_os_isolation() {
    let dir = temp_dir("sandbox");
    let out = run_ward(&["sandbox"], &dir);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("os-level child isolation: NOT enforced"));
    assert!(text.contains("language-level guards (active):"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_get_rejects_ssrf_localhost_and_ungranted_literal_ips() {
    let dir = temp_dir("ssrf");
    // Hostname resolving to loopback must be blocked by SSRF check even when granted.
    let localhost = "allow net.get(\"localhost\")\nprint(http.get(\"http://localhost:80/\"))\n";
    let out = run_ward(&["eval", "--allow-net", "localhost", localhost], &dir);
    assert!(
        !out.status.success(),
        "expected SSRF block for localhost, stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("blocked") && err.contains("[cap]"),
        "unexpected error for localhost: {err}"
    );

    // Mismatched capability grant for reserved/IPv4-mapped/NAT64 literals must fail with [cap].
    let cases = [
        "http://[::ffff:127.0.0.1]:80/",
        "http://198.51.100.10/",
        "http://203.0.113.5/",
        "http://[64:ff9b::127.0.0.1]/",
    ];
    for url in cases {
        let code = format!("allow net.get(\"example.com\")\nprint(http.get(\"{url}\"))\n");
        let res = run_ward(&["eval", "--allow-net", "example.com", &code], &dir);
        assert!(
            !res.status.success(),
            "expected [cap] block for {url}, stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
        let e = String::from_utf8_lossy(&res.stderr);
        assert!(e.contains("[cap]"), "unexpected error for {url}: {e}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_get_rejects_userinfo_and_crlf_injection() {
    let dir = temp_dir("http_bad");
    let userinfo =
        "allow net.get(\"example.com\")\nprint(http.get(\"http://user:pass@example.com/\"))\n";
    let r1 = run_ward(&["eval", "--allow-net", "example.com", userinfo], &dir);
    assert!(!r1.status.success());

    let crlf = "allow net.get(\"example.com\")\nprint(http.get(\"http://example.com/\\r\\nX-Injected: 1\"))\n";
    let r2 = run_ward(&["eval", "--allow-net", "example.com", crlf], &dir);
    assert!(!r2.status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fs_read_enforces_16mb_limit() {
    let dir = temp_dir("fs_limit");
    let big = dir.join("big.txt");
    // 16 MB + 1 byte sparse-free payload
    fs::write(&big, vec![b'a'; 16 * 1024 * 1024 + 1]).unwrap();
    let script = dir.join("read_big.ward");
    fs::write(
        &script,
        "allow fs.read(\".\")\nlet s = fs.read(\"./big.txt\")\nprint(s.len())\n",
    )
    .unwrap();
    let out = run_ward(
        &["run", "--allow-fs-read", ".", script.to_str().unwrap()],
        &dir,
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("[limit]"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn uncatchable_cap_error_cannot_be_swallowed_by_try_catch() {
    let dir = temp_dir("uncatchable");
    let script = dir.join("escape.ward");
    fs::write(
        &script,
        "allow fs.read(\"./allowed\")\ntry {\n  print(fs.read(\"./secret.txt\"))\n} catch e {\n  print(\"caught:\" + e)\n}\n",
    )
    .unwrap();
    fs::create_dir_all(dir.join("allowed")).unwrap();
    fs::write(dir.join("secret.txt"), "nope").unwrap();
    let out = run_ward(&["run", "--allow-all", script.to_str().unwrap()], &dir);
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("caught:"));
    let _ = fs::remove_dir_all(&dir);
}
