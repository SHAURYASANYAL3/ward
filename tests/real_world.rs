use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static RW_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

fn temp_dir(name: &str) -> PathBuf {
    let id = RW_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ward_rw_test_{}_{}_{}",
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
fn rw_backup_workflow_and_least_privilege() {
    let dir = temp_dir("backup");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src").join("a.rs"), "fn a() {}\n").unwrap();
    fs::write(dir.join("src").join("b.rs"), "fn b() {}\n").unwrap();

    // Verify backup succeeds using least-privilege (read ./src, write ./backup only).
    let script = dir.join("backup.ward");
    fs::write(
        &script,
        r#"allow fs.read("./src")
allow fs.write("./backup")
fs.mkdir("./backup")
let files = fs.glob("./src", "*.rs")
let mut count = 0
for f in files {
  let name = path.basename(f)
  let dst = path.join("./backup", name)
  fs.copy(f, dst)
  fs.append("./backup/manifest.txt", name + " " + crypto.sha256(fs.read(f)) + "\n")
  count = count + 1
}
print("backed_up=" + json.stringify(count))
"#,
    )
    .unwrap();

    let ok = run_ward(
        &[
            "run",
            "--allow-fs-read",
            "./src",
            "--allow-fs-write",
            "./backup",
            script.to_str().unwrap(),
        ],
        &dir,
    );
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "backed_up=2");
    assert!(dir.join("backup").join("a.rs").exists());
    assert!(dir.join("backup").join("b.rs").exists());
    let manifest = fs::read_to_string(dir.join("backup").join("manifest.txt")).unwrap();
    assert_eq!(manifest.lines().count(), 2);

    // Regression: reading ./backup without allow fs.read("./backup") must be denied.
    let bad = dir.join("backup_bad.ward");
    fs::write(
        &bad,
        "allow fs.read(\"./src\")\nallow fs.write(\"./backup\")\nprint(fs.read(\"./backup/a.rs\"))\n",
    )
    .unwrap();
    let denied = run_ward(&["run", "--allow-all", bad.to_str().unwrap()], &dir);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("fs.read denied"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rw_log_analysis_and_invalid_json_recovery() {
    let dir = temp_dir("log_json");
    fs::create_dir_all(dir.join("input")).unwrap();
    fs::create_dir_all(dir.join("out")).unwrap();
    fs::write(
        dir.join("input").join("service.log"),
        "INFO start\nWARN latency\nERROR fail1\nINFO ok\nERROR fail2\n",
    )
    .unwrap();

    let script = dir.join("analyze.ward");
    fs::write(
        &script,
        r#"allow fs.read("./input")
allow fs.write("./out")
let lines = fs.read("./input/service.log").lines()
let mut errors = 0
let mut warns = 0
for l in lines {
  if l.contains("ERROR") { errors = errors + 1 }
  if l.contains("WARN") { warns = warns + 1 }
}
let obj = json.parse("{\"errors\":" + json.stringify(errors) + ",\"warns\":" + json.stringify(warns) + ",\"total\":" + json.stringify(lines.len()) + "}")
fs.write("./out/report.json", json.stringify(obj))
try {
  json.parse("{broken")
} catch e {
  print("json_recovered=true")
}
"#,
    )
    .unwrap();

    let res = run_ward(&["run", "--allow-all", script.to_str().unwrap()], &dir);
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&res.stdout).trim(),
        "json_recovered=true"
    );
    let report = fs::read_to_string(dir.join("out").join("report.json")).unwrap();
    assert_eq!(report, "{\"errors\":2,\"total\":5,\"warns\":1}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rw_nested_errors_and_parallel_hash_repeated() {
    let dir = temp_dir("nested_par");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src").join("one.rs"), "1").unwrap();
    fs::write(dir.join("src").join("two.rs"), "2").unwrap();

    let script = dir.join("par_hash.ward");
    fs::write(
        &script,
        r#"allow fs.read("./src")
fn h(p) { return path.basename(p) + ":" + crypto.sha256(fs.read(p)).slice(0, 8) }
let files = fs.glob("./src", "*.rs")
let out = par.map(files, "h")
let mut nested = "none"
try {
  try {
    let x = 1 / 0
  } catch inner {
    nested = "inner:" + inner
  }
} catch outer {
  nested = "outer"
}
print(out.len(), nested)
"#,
    )
    .unwrap();

    // Repeated execution to verify deterministic output and clean shutdown.
    for _ in 0..3 {
        let res = run_ward(
            &["run", "--allow-fs-read", "./src", script.to_str().unwrap()],
            &dir,
        );
        assert!(
            res.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&res.stdout).trim(),
            "2 inner:division by zero"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}
