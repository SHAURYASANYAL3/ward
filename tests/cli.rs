use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn ward_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ward")
}

fn temp_dir(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("ward_test_{}_{}_{}", name, std::process::id(), id));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_ward(args: &[&str], cwd: Option<&PathBuf>) -> Output {
    let mut cmd = Command::new(ward_bin());
    cmd.args(args);
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    cmd.output().unwrap()
}

fn write_script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, body).unwrap();
    p
}

#[test]
fn check_valid_and_caps() {
    let dir = temp_dir("check_caps");
    let script = write_script(
        &dir,
        "ok.ward",
        "allow fs.read(\"./src\")\nallow exec(\"git\")\nprint(\"hi\")\n",
    );
    let res = run_ward(&["check", script.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "ok");

    let caps = run_ward(&["caps", script.to_str().unwrap()], Some(&dir));
    assert!(caps.status.success());
    let out = String::from_utf8_lossy(&caps.stdout);
    assert!(out.contains("fs.read(\"./src\")"));
    assert!(out.contains("exec(\"git\")"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_rejects_undeclared_cap_and_late_allow() {
    let dir = temp_dir("check_fail");
    let undeclared = write_script(&dir, "u.ward", "let x = fs.read(\"./a.txt\")\n");
    let res = run_ward(&["check", undeclared.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("[cap]"));

    let late = write_script(&dir, "l.ward", "print(1)\nallow fs.read(\"./src\")\n");
    let res2 = run_ward(&["check", late.to_str().unwrap()], Some(&dir));
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("top of the file"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_fails_closed_without_grant() {
    let dir = temp_dir("fail_closed");
    let script = write_script(
        &dir,
        "s.ward",
        "allow fs.write(\"./out\")\nfs.write(\"./out/a.txt\", \"secret\")\n",
    );
    let res = run_ward(&["run", script.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(!dir.join("out").join("a.txt").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_does_not_write_to_disk() {
    let dir = temp_dir("dry_run");
    fs::create_dir_all(dir.join("out")).unwrap();
    let script = write_script(
        &dir,
        "d.ward",
        "allow fs.write(\"./out\")\nfs.write(\"./out/a.txt\", \"hello\")\n",
    );
    let res = run_ward(&["run", "--dry-run", script.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("[dry-run] fs.write(\"./out/a.txt\", 5 bytes)"));
    assert!(!dir.join("out").join("a.txt").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn blocks_path_traversal_and_prefix_collision() {
    let dir = temp_dir("traversal");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("src2")).unwrap();
    fs::write(dir.join("secret.txt"), "topsecret").unwrap();
    fs::write(dir.join("src2").join("secret.txt"), "siblingsecret").unwrap();

    let trav = write_script(
        &dir,
        "t.ward",
        "allow fs.read(\"./src\")\nprint(fs.read(\"./src/../secret.txt\"))\n",
    );
    let res = run_ward(&["run", "--allow-all", trav.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("fs.read denied"));

    let sib = write_script(
        &dir,
        "sib.ward",
        "allow fs.read(\"./src\")\nprint(fs.read(\"./src2/secret.txt\"))\n",
    );
    let res2 = run_ward(&["run", "--allow-all", sib.to_str().unwrap()], Some(&dir));
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("fs.read denied"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn blocks_undeclared_env_and_exec_string_args() {
    let dir = temp_dir("env_exec");
    let env_s = write_script(
        &dir,
        "e.ward",
        "allow env.read(\"SAFE\")\nprint(env.get(\"SECRET\"))\n",
    );
    let res = run_ward(&["run", "--allow-all", env_s.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("env.read denied"));

    let exec_s = write_script(
        &dir,
        "x.ward",
        "allow exec(\"git\")\nexec(\"git\", \"status\")\n",
    );
    let res2 = run_ward(
        &["run", "--allow-all", exec_s.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("list of strings"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn roundtrip_write_read_and_limits() {
    let dir = temp_dir("roundtrip");
    fs::create_dir_all(dir.join("work")).unwrap();
    let rt = write_script(
        &dir,
        "rt.ward",
        "allow fs.write(\"./work\")\nallow fs.read(\"./work\")\nfs.write(\"./work/msg.txt\", \"ok!\")\nprint(fs.read(\"./work/msg.txt\"))\n",
    );
    let res = run_ward(&["run", "--allow-all", rt.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "ok!");

    let div0 = write_script(&dir, "d0.ward", "print(10 / 0)\n");
    let res2 = run_ward(&["run", div0.to_str().unwrap()], Some(&dir));
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("division by zero"));

    let rec = write_script(
        &dir,
        "rec.ward",
        "fn boom(n) { return boom(n + 1) }\nboom(0)\n",
    );
    let res3 = run_ward(&["run", rec.to_str().unwrap()], Some(&dir));
    assert!(!res3.status.success());
    assert!(String::from_utf8_lossy(&res3.stderr).contains("recursion depth limit"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn args_and_exit_code() {
    let dir = temp_dir("args_exit");
    let s = write_script(&dir, "a.ward", "print(args.join(\":\"))\nexit(42)\n");
    let res = run_ward(
        &["run", s.to_str().unwrap(), "--", "foo", "bar"],
        Some(&dir),
    );
    assert_eq!(res.status.code(), Some(42));
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "foo:bar");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fs_mkdir_copy_move_delete_and_dry_run() {
    let dir = temp_dir("fs_ops");
    let s = write_script(
        &dir,
        "ops.ward",
        "allow fs.write(\"./box\")\nallow fs.read(\"./box\")\nfs.mkdir(\"./box/sub\")\nfs.write(\"./box/a.txt\", \"hi\")\nfs.copy(\"./box/a.txt\", \"./box/sub/b.txt\")\nfs.move(\"./box/sub/b.txt\", \"./box/c.txt\")\nprint(fs.read(\"./box/c.txt\"))\nfs.delete(\"./box/a.txt\")\nprint(fs.exists(\"./box/a.txt\"))\n",
    );

    let dry = run_ward(&["run", "--dry-run", s.to_str().unwrap()], Some(&dir));
    assert!(
        dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("[dry-run] fs.mkdir"));
    assert!(dry_out.contains("[dry-run] fs.copy"));
    assert!(dry_out.contains("[dry-run] fs.move"));
    assert!(dry_out.contains("[dry-run] fs.delete"));
    assert!(!dir.join("box").exists());

    let real = run_ward(&["run", "--allow-all", s.to_str().unwrap()], Some(&dir));
    assert!(
        real.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&real.stderr)
    );
    let out = String::from_utf8_lossy(&real.stdout);
    assert!(out.contains("hi"));
    assert!(out.contains("false"));
    assert!(!dir.join("box").join("a.txt").exists());
    assert!(dir.join("box").join("c.txt").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mut_while_and_immutable_reject() {
    let dir = temp_dir("mut_while");
    let ok = write_script(
        &dir,
        "w.ward",
        "let mut i = 0\nlet mut sum = 0\nwhile i < 5 {\n  i = i + 1\n  sum = sum + i\n}\nprint(sum)\n",
    );
    let res = run_ward(&["run", ok.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "15");

    let bad = write_script(&dir, "bad.ward", "let x = 1\nx = 2\n");
    let res2 = run_ward(&["run", bad.to_str().unwrap()], Some(&dir));
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("immutable"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn granular_grants_allow_and_deny() {
    let dir = temp_dir("granular");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("src2")).unwrap();
    fs::write(dir.join("src").join("ok.txt"), "hello").unwrap();

    let s = write_script(
        &dir,
        "g.ward",
        "allow fs.read(\"./src\")\nprint(fs.read(\"./src/ok.txt\"))\n",
    );

    let denied = run_ward(
        &["run", "--allow-fs-read", "./src2", s.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("ungranted"));

    let allowed = run_ward(
        &["run", "--allow-fs-read", "./src", s.to_str().unwrap()],
        Some(&dir),
    );
    assert!(
        allowed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&allowed.stdout).trim(), "hello");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn json_parse_and_stringify() {
    let dir = temp_dir("json");
    let s = write_script(
        &dir,
        "j.ward",
        "let d = json.parse(\"{\\\"name\\\":\\\"ward\\\",\\\"n\\\":7,\\\"ok\\\":true,\\\"items\\\":[1,2]}\")\nprint(d.name, d.n, d.ok, d.items.len())\nprint(json.stringify(d))\n",
    );
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("ward 7 true 2"));
    assert!(out.contains("{\"items\":[1,2],\"n\":7,\"name\":\"ward\",\"ok\":true}"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_get_local_and_host_deny() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let dir = temp_dir("http");
    let s = write_script(
        &dir,
        "h.ward",
        &format!(
            "allow net.get(\"127.0.0.1\")\nlet r = http.get(\"http://127.0.0.1:{}/hi\")\nprint(r.ok, r.code, r.stdout)\n",
            port
        ),
    );
    let res = run_ward(
        &["run", "--allow-net", "127.0.0.1", s.to_str().unwrap()],
        Some(&dir),
    );
    let _ = server.join();
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&res.stdout).trim(),
        "true 200 hello"
    );

    let denied = write_script(
        &dir,
        "h_deny.ward",
        &format!(
            "allow net.get(\"example.com\")\nhttp.get(\"http://127.0.0.1:{}/hi\")\n",
            port
        ),
    );
    let res2 = run_ward(
        &["run", "--allow-all", denied.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("net.get denied"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fs_list_strips_windows_extended_prefix() {
    let dir = temp_dir("strip_prefix");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src").join("a.rs"), "fn main(){}").unwrap();
    let s = write_script(
        &dir,
        "l.ward",
        "allow fs.read(\"./src\")\nfor f in fs.list(\"./src\") { print(f) }\n",
    );
    let res = run_ward(&["run", "--allow-all", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(
        !out.contains(r"\\?\"),
        "unexpected extended prefix in: {}",
        out
    );
    assert!(out.contains("a.rs"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exec_timeout_and_env_pass() {
    let dir = temp_dir("exec_safety");
    // Ensure a slow child process is killed cleanly by --exec-timeout-ms
    let slow_script = if cfg!(windows) {
        "allow exec(\"powershell\")\nexec(\"powershell\", [\"-NoProfile\", \"-Command\", \"Start-Sleep -Seconds 5\"])\n"
    } else {
        "allow exec(\"sleep\")\nexec(\"sleep\", [\"5\"])\n"
    };
    let s = write_script(&dir, "slow.ward", slow_script);
    let res = run_ward(
        &[
            "run",
            "--allow-all",
            "--exec-timeout-ms",
            "150",
            s.to_str().unwrap(),
        ],
        Some(&dir),
    );
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("timed out"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn break_and_continue_in_loops() {
    let dir = temp_dir("break_cont");
    let s = write_script(
        &dir,
        "bc.ward",
        "let mut s = 0\nfor i in range(10) {\n  if i == 2 { continue }\n  if i == 6 { break }\n  s = s + i\n}\nprint(s)\n",
    );
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    // 0 + 1 + 3 + 4 + 5 = 13
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "13");

    let bad = write_script(&dir, "bad_b.ward", "break\n");
    let res2 = run_ward(&["check", bad.to_str().unwrap()], Some(&dir));
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("inside a loop"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn try_catch_handles_errors_but_never_cap() {
    let dir = temp_dir("try_catch");
    let s = write_script(
        &dir,
        "tc.ward",
        "try {\n  let x = 1 / 0\n  print(x)\n} catch e {\n  print(\"caught:\" + e)\n}\n",
    );
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert!(String::from_utf8_lossy(&res.stdout).contains("caught:division by zero"));

    let cap_bypass = write_script(
        &dir,
        "cb.ward",
        "allow fs.read(\"./safe\")\ntry {\n  fs.read(\"./secret.txt\")\n} catch e {\n  print(\"swallowed\")\n}\n",
    );
    let res2 = run_ward(
        &["run", "--allow-all", cap_bypass.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!res2.status.success());
    assert!(!String::from_utf8_lossy(&res2.stdout).contains("swallowed"));
    assert!(String::from_utf8_lossy(&res2.stderr).contains("fs.read denied"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn index_range_and_rich_methods() {
    let dir = temp_dir("methods");
    let s = write_script(
        &dir,
        "m.ward",
        "let xs = [3, 1, 2, 1].unique().sort().reverse().push(9)\nprint(xs[0], xs.slice(1, 3).join(\",\"))\nprint(\"Hello World\".lower().replace(\"world\", \"ward\").upper())\nprint(\"a\\nb\\nc\".lines().len(), \"abc\"[1])\nlet d = json.parse(\"{\\\"k\\\":1,\\\"m\\\":2}\")\nprint(d[\"k\"], d.has(\"m\"), d.keys().join(\",\"))\n",
    );
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("3 2,1"));
    assert!(out.contains("HELLO WARD"));
    assert!(out.contains("3 b"));
    assert!(out.contains("1 true k,m"));

    let oob = write_script(&dir, "oob.ward", "let a = [1]\nprint(a[5])\n");
    let res2 = run_ward(&["run", oob.to_str().unwrap()], Some(&dir));
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("[bounds]"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fs_append_stat_glob_and_paths() {
    let dir = temp_dir("glob_stat");
    fs::create_dir_all(dir.join("p").join("sub")).unwrap();
    fs::write(dir.join("p").join("a.rs"), "1234").unwrap();
    fs::write(dir.join("p").join("sub").join("b.rs"), "56").unwrap();
    fs::write(dir.join("p").join("c.txt"), "no").unwrap();

    let s = write_script(
        &dir,
        "gs.ward",
        "allow fs.read(\"./p\")\nallow fs.write(\"./p\")\nfs.append(\"./p/a.rs\", \"5\")\nlet st = fs.stat(\"./p/a.rs\")\nprint(st.is_file, st.size)\nlet found = fs.glob(\"./p\", \"*.rs\")\nprint(found.len())\nprint(path.basename(\"dir/file.txt\"), path.ext(\"dir/file.txt\"))\n",
    );
    let res = run_ward(&["run", "--allow-all", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("true 5"));
    assert!(out.contains("2"));
    assert!(out.contains("file.txt txt"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sha256_time_which_eval_and_version() {
    let res = run_ward(
        &[
            "eval",
            "print(crypto.sha256(\"abc\"), time.now() > 0, which(\"nonexistent_ward_bin_xyz\") == null)",
        ],
        None,
    );
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(
        out.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad true true")
    );

    let ver = run_ward(&["version"], None);
    assert!(ver.status.success());
    assert!(
        String::from_utf8_lossy(&ver.stdout).contains(concat!("ward ", env!("CARGO_PKG_VERSION")))
    );
}

#[test]
fn par_map_deterministic_and_filter() {
    let dir = temp_dir("par_map");
    let s = write_script(
        &dir,
        "pm.ward",
        "fn sq(x) { return x * x }\nfn is_even(x) { return (x / 2) * 2 == x }\nlet out = par.map([1, 2, 3, 4, 5, 6], \"sq\")\nlet lim = par.map_limit([1, 2, 3, 4], \"sq\", 2)\nlet ev = par.filter([1, 2, 3, 4, 5, 6], \"is_even\")\nprint(out.join(\",\"))\nprint(lim.join(\",\"))\nprint(ev.join(\",\"))\n",
    );
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("1,4,9,16,25,36"));
    assert!(out.contains("1,4,9,16"));
    assert!(out.contains("2,4,6"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn par_timeout_cancels_promptly() {
    let dir = temp_dir("par_timeout");
    let s = write_script(
        &dir,
        "pt.ward",
        "fn slow(x) {\n  time.sleep(5000)\n  return x\n}\npar.map_timeout([1, 2, 3, 4], \"slow\", 120)\n",
    );
    let t0 = std::time::Instant::now();
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    let elapsed = t0.elapsed();
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("timed out"));
    assert!(
        elapsed.as_millis() < 2000,
        "cancellation too slow: {:?}",
        elapsed
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn par_error_propagation_and_uncatchable_cap() {
    let dir = temp_dir("par_err");
    let s = write_script(
        &dir,
        "pe.ward",
        "fn boom(x) {\n  if x == 2 { return 1 / 0 }\n  return x\n}\npar.map([0, 1, 2, 3], \"boom\")\n",
    );
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    let err = String::from_utf8_lossy(&res.stderr);
    assert!(err.contains("task 2 failed"), "stderr: {}", err);

    let cap_s = write_script(
        &dir,
        "pc.ward",
        "allow fs.read(\"./safe\")\nfn steal(p) { return fs.read(p) }\ntry {\n  par.map([\"./secret.txt\"], \"steal\")\n} catch e {\n  print(\"SWALLOWED\")\n}\n",
    );
    let res2 = run_ward(&["run", "--allow-all", cap_s.to_str().unwrap()], Some(&dir));
    assert!(!res2.status.success());
    assert!(!String::from_utf8_lossy(&res2.stdout).contains("SWALLOWED"));
    assert!(String::from_utf8_lossy(&res2.stderr).contains("fs.read denied"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn par_exec_concurrent_and_exec_timeout() {
    let dir = temp_dir("par_exec");
    let s = write_script(
        &dir,
        "px.ward",
        "allow exec(\"git\")\nlet rs = par.exec([[\"git\", \"--version\"], [\"git\", \"--version\"], [\"git\", \"--version\"]])\nprint(rs.len(), rs[0].ok, rs[1].ok, rs[2].ok)\n",
    );
    let res = run_ward(
        &["run", "--allow-exec", "git", s.to_str().unwrap()],
        Some(&dir),
    );
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&res.stdout).trim(),
        "3 true true true"
    );

    let slow = if cfg!(windows) {
        "allow exec(\"powershell\")\nexec_timeout(\"powershell\", [\"-NoProfile\", \"-Command\", \"Start-Sleep -Seconds 5\"], 150)\n"
    } else {
        "allow exec(\"sleep\")\nexec_timeout(\"sleep\", [\"5\"], 150)\n"
    };
    let s2 = write_script(&dir, "et.ward", slow);
    let res2 = run_ward(&["run", "--allow-all", s2.to_str().unwrap()], Some(&dir));
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("timed out"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ssrf_blocks_hostname_resolving_to_loopback() {
    let dir = temp_dir("ssrf");
    // "localhost" is a hostname (not literal IP 127.0.0.1), so SSRF guard must block it.
    let s = write_script(
        &dir,
        "ssrf.ward",
        "allow net.get(\"localhost\")\ntry {\n  http.get(\"http://localhost:80/\")\n} catch e {\n  print(\"SWALLOWED\")\n}\n",
    );
    let res = run_ward(&["run", "--allow-all", s.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(!String::from_utf8_lossy(&res.stdout).contains("SWALLOWED"));
    let err = String::from_utf8_lossy(&res.stderr);
    assert!(
        err.contains("blocked restricted resolved IP"),
        "expected SSRF block error, got: {}",
        err
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn fs_glob_skips_symlink_escape() {
    use std::os::unix::fs::symlink;
    let dir = temp_dir("glob_sym");
    let safe = dir.join("safe");
    let outside = dir.join("outside");
    fs::create_dir_all(&safe).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(safe.join("ok.rs"), "ok").unwrap();
    fs::write(outside.join("secret.rs"), "secret").unwrap();
    symlink(&outside, safe.join("escape_link")).unwrap();

    let s = write_script(
        &dir,
        "gs.ward",
        "allow fs.read(\"./safe\")\nprint(fs.glob(\"./safe\", \"*.rs\").join(\",\"))\n",
    );
    let res = run_ward(&["run", "--allow-all", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("ok.rs"));
    assert!(!out.contains("secret.rs"), "symlink escape leaked: {}", out);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn eval_stdin_reads_code() {
    use std::io::Write;
    use std::process::Stdio;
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
        .write_all(b"print(\"from stdin\", 1 + 2)\n")
        .unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "from stdin 3");
}

#[test]
fn triple_quoted_multiline_strings() {
    let dir = temp_dir("multiline");
    let s = write_script(
        &dir,
        "ml.ward",
        "let html = \"\"\"<div class=\"card\">\n  <h1>Ward</h1>\n</div>\"\"\"\nprint(html.lines().len())\nprint(html.contains(\"class=\\\"card\\\"\"))\n",
    );
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains('3'));
    assert!(out.contains("true"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_serve_caps_and_dry_run() {
    let dir = temp_dir("http_serve");
    fs::create_dir_all(dir.join("site")).unwrap();
    let bad = write_script(&dir, "bad.ward", "http.serve(\"./site\", 8080)\n");
    let res = run_ward(&["check", bad.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("net.serve"));

    let ok = write_script(
        &dir,
        "ok.ward",
        "allow fs.read(\"./site\")\nallow net.serve(\"8080\")\nhttp.serve(\"./site\", 8080)\n",
    );
    let dry = run_ward(&["run", "--dry-run", ok.to_str().unwrap()], Some(&dir));
    assert!(
        dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(String::from_utf8_lossy(&dry.stdout).contains("[dry-run] http.serve"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn proc_list_kill_caps_and_dry_run() {
    let dir = temp_dir("proc_ops");
    let bad = write_script(&dir, "bad.ward", "print(proc.list().len())\n");
    let res = run_ward(&["check", bad.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("proc.read"));

    let list_s = write_script(
        &dir,
        "list.ward",
        "allow proc.read(\"*\")\nlet ps = proc.list()\nprint(ps.len() > 0, ps[0].pid >= 0, ps[0].name.len() > 0)\n",
    );
    let res2 = run_ward(
        &["run", "--allow-proc-read", list_s.to_str().unwrap()],
        Some(&dir),
    );
    assert!(
        res2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res2.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&res2.stdout).trim(),
        "true true true"
    );

    let kill_s = write_script(
        &dir,
        "kill.ward",
        "allow proc.kill(\"*\")\nprint(proc.kill(999999))\n",
    );
    let dry = run_ward(&["run", "--dry-run", kill_s.to_str().unwrap()], Some(&dir));
    assert!(dry.status.success());
    assert!(String::from_utf8_lossy(&dry.stdout).contains("[dry-run] proc.kill(999999)"));

    let bad_pid = write_script(&dir, "bp.ward", "allow proc.kill(\"*\")\nproc.kill(0)\n");
    let res3 = run_ward(
        &["run", "--allow-proc-kill", bad_pid.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!res3.status.success());
    assert!(String::from_utf8_lossy(&res3.stderr).contains("[bounds]"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_get_rejects_crlf_and_ipv6_mapped_ssrf() {
    let dir = temp_dir("http_hardening");
    let crlf = write_script(
        &dir,
        "crlf.ward",
        "allow net.get(\"example.com\")\nhttp.get(\"http://example.com/a\\r\\nInjected: 1\")\n",
    );
    let res = run_ward(&["run", "--allow-all", crlf.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(String::from_utf8_lossy(&res.stderr).contains("control characters"));

    let v6_ssrf = write_script(
        &dir,
        "v6.ward",
        "allow net.get(\"localhost\")\nhttp.get(\"http://localhost:80/\")\n",
    );
    let res2 = run_ward(
        &["run", "--allow-all", v6_ssrf.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!res2.status.success());
    assert!(String::from_utf8_lossy(&res2.stderr).contains("blocked restricted resolved IP"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn try_catch_with_break_continue_return_keeps_stack_clean() {
    let dir = temp_dir("try_flow");
    let s = write_script(
        &dir,
        "tf.ward",
        "let mut sum = 0\nfor i in range(6) {\n  try {\n    if i == 1 { continue }\n    if i == 4 { break }\n    sum = sum + i\n  } catch e {\n    print(\"BAD\")\n  }\n}\nfn early() {\n  try {\n    return 7\n  } catch e {\n    return 0\n  }\n}\nprint(sum, early())\n",
    );
    let res = run_ward(&["run", s.to_str().unwrap()], Some(&dir));
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    // 0 + 2 + 3 = 5, early() = 7
    assert_eq!(String::from_utf8_lossy(&res.stdout).trim(), "5 7");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_let_args_range_overflow_and_string_bomb() {
    let dir = temp_dir("limits_hard");
    let args_s = write_script(&dir, "a.ward", "let args = [\"hack\"]\n");
    let r1 = run_ward(&["run", args_s.to_str().unwrap()], Some(&dir));
    assert!(!r1.status.success());
    assert!(String::from_utf8_lossy(&r1.stderr).contains("cannot redeclare"));

    let rng = write_script(
        &dir,
        "r.ward",
        "print(range(-9000000000000000000, 9000000000000000000).len())\n",
    );
    let r2 = run_ward(&["run", rng.to_str().unwrap()], Some(&dir));
    assert!(!r2.status.success());
    assert!(String::from_utf8_lossy(&r2.stderr).contains("[limit]"));

    let bomb = write_script(
        &dir,
        "b.ward",
        "let mut s = \"aaaaaaaaaaaaaaaa\"\nfor i in range(30) {\n  s = s + s\n}\n",
    );
    let r3 = run_ward(&["run", bomb.to_str().unwrap()], Some(&dir));
    assert!(!r3.status.success());
    assert!(String::from_utf8_lossy(&r3.stderr).contains("string length exceeded limit"));
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn dangling_symlink_cannot_escape_write_cap() {
    use std::os::unix::fs::symlink;
    let dir = temp_dir("dangling_sym");
    let safe = dir.join("safe");
    fs::create_dir_all(&safe).unwrap();
    let outside_target = dir.join("pwned_nonexistent.txt");
    symlink(&outside_target, safe.join("link.txt")).unwrap();

    let s = write_script(
        &dir,
        "ds.ward",
        "allow fs.write(\"./safe\")\nfs.write(\"./safe/link.txt\", \"escape\")\n",
    );
    let res = run_ward(&["run", "--allow-all", s.to_str().unwrap()], Some(&dir));
    assert!(!res.status.success());
    assert!(
        !outside_target.exists(),
        "dangling symlink escaped sandbox!"
    );
    assert!(String::from_utf8_lossy(&res.stderr).contains("fs.write denied"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repl_shell_commands_work() {
    use std::io::Write;
    use std::process::Stdio;
    let dir = temp_dir("repl_shell");
    let mut child = Command::new(ward_bin())
        .current_dir(&dir)
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"mkdir demo\nls\necho hi\nprint(2 + 3)\nexit\n")
        .unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(
        res.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let out = String::from_utf8_lossy(&res.stdout);
    assert!(out.contains("demo/"), "stdout: {}", out);
    assert!(out.contains("hi"), "stdout: {}", out);
    assert!(out.contains('5'), "stdout: {}", out);
    assert!(dir.join("demo").is_dir());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_fixes_regression() {
    let dir = temp_dir("review_fixes");

    // 1. proc.read("git") must be rejected (only "*" is valid).
    let pr = write_script(&dir, "pr.ward", "allow proc.read(\"git\")\nprint(1)\n");
    let r1 = run_ward(&["check", pr.to_str().unwrap()], Some(&dir));
    assert!(!r1.status.success());
    assert!(String::from_utf8_lossy(&r1.stderr).contains("only supports \"*\""));

    // 2. Redeclaring immutable top-level variable must fail.
    let redec = write_script(&dir, "rd.ward", "let x = 1\nlet x = 2\n");
    let r2 = run_ward(&["run", redec.to_str().unwrap()], Some(&dir));
    assert!(!r2.status.success());
    assert!(String::from_utf8_lossy(&r2.stderr).contains("cannot redeclare immutable"));

    // 3. par.map rejects functions whose arity != 1.
    let pa = write_script(
        &dir,
        "pa.ward",
        "fn add(a, b) { return a + b }\npar.map([1, 2], \"add\")\n",
    );
    let r3 = run_ward(&["run", pa.to_str().unwrap()], Some(&dir));
    assert!(!r3.status.success());
    assert!(String::from_utf8_lossy(&r3.stderr).contains("exactly 1 argument"));

    // 4. http.get rejects userinfo (user:pass@host).
    let ui = write_script(
        &dir,
        "ui.ward",
        "allow net.get(\"example.com\")\nhttp.get(\"http://user:pass@example.com/\")\n",
    );
    let r4 = run_ward(&["run", "--allow-all", ui.to_str().unwrap()], Some(&dir));
    assert!(!r4.status.success());
    assert!(String::from_utf8_lossy(&r4.stderr).contains("userinfo"));

    // 5. fs.copy does not create destination parent dirs when src does not exist.
    let cp = write_script(
        &dir,
        "cp.ward",
        "allow fs.read(\"./src\")\nallow fs.write(\"./dst\")\nfs.copy(\"./src/missing.txt\", \"./dst/sub/out.txt\")\n",
    );
    let r5 = run_ward(&["run", "--allow-all", cp.to_str().unwrap()], Some(&dir));
    assert!(!r5.status.success());
    assert!(!dir.join("dst").join("sub").exists());

    // 6. env.pass actually forwards the allowed var and does not leak others.
    let cmd_str = if cfg!(windows) {
        "allow exec(\"cmd\")\nallow env.pass(\"WARD_PASS_TEST\")\nlet r = exec(\"cmd\", [\"/C\", \"echo %WARD_PASS_TEST%:%WARD_SECRET_TEST%\"])\nprint(r.stdout.trim())\n"
    } else {
        "allow exec(\"sh\")\nallow env.pass(\"WARD_PASS_TEST\")\nlet r = exec(\"sh\", [\"-c\", \"echo $WARD_PASS_TEST:$WARD_SECRET_TEST\"])\nprint(r.stdout.trim())\n"
    };
    let ep = write_script(&dir, "ep.ward", cmd_str);
    let out = Command::new(ward_bin())
        .args(["run", "--allow-all", ep.to_str().unwrap()])
        .current_dir(&dir)
        .env("WARD_PASS_TEST", "ALLOWED")
        .env("WARD_SECRET_TEST", "LEAKED_VALUE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ALLOWED"), "stdout: {}", stdout);
    assert!(
        !stdout.contains("LEAKED_VALUE"),
        "secret leaked: {}",
        stdout
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_catches_compile_errors_and_timeout_bounds() {
    let dir = temp_dir("check_compile");

    let undef = write_script(&dir, "u.ward", "print(does_not_exist)\n");
    let r1 = run_ward(&["check", undef.to_str().unwrap()], Some(&dir));
    assert!(!r1.status.success());
    assert!(String::from_utf8_lossy(&r1.stderr).contains("undefined variable"));

    let imm = write_script(&dir, "i.ward", "let x = 1\nx = 2\n");
    let r2 = run_ward(&["check", imm.to_str().unwrap()], Some(&dir));
    assert!(!r2.status.success());
    assert!(String::from_utf8_lossy(&r2.stderr).contains("immutable"));

    let huge_to = write_script(
        &dir,
        "ht.ward",
        "fn id(x) { return x }\npar.map_timeout([1], \"id\", 999999999)\n",
    );
    let r3 = run_ward(&["run", huge_to.to_str().unwrap()], Some(&dir));
    assert!(!r3.status.success());
    assert!(String::from_utf8_lossy(&r3.stderr).contains("[limit]"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_sha256_cli_and_run_flag() {
    let dir = temp_dir("verify_sha256");
    let src = "print(\"verified\")\n";
    let s = write_script(&dir, "v.ward", src);
    let good_hash = ward::crypto::sha256_hex(src);
    let bad_hash = "0".repeat(64);

    let ok = run_ward(&["verify", s.to_str().unwrap(), &good_hash], Some(&dir));
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains(&good_hash));

    let mismatch = run_ward(&["verify", s.to_str().unwrap(), &bad_hash], Some(&dir));
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("SHA-256 mismatch"));

    let malformed = run_ward(&["verify", s.to_str().unwrap(), "not-a-hash"], Some(&dir));
    assert!(!malformed.status.success());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("invalid SHA-256"));

    let run_ok = run_ward(
        &["run", "--verify-sha256", &good_hash, s.to_str().unwrap()],
        Some(&dir),
    );
    assert!(
        run_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run_ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run_ok.stdout).trim(), "verified");

    let run_bad = run_ward(
        &["run", "--verify-sha256", &bad_hash, s.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!run_bad.status.success());
    assert!(String::from_utf8_lossy(&run_bad.stdout).is_empty());

    // `ward eval --verify-sha256` must be rejected rather than silently ignored.
    let eval_bad = run_ward(
        &["eval", "--verify-sha256", &bad_hash, "print(1)"],
        Some(&dir),
    );
    assert!(!eval_bad.status.success());
    assert!(String::from_utf8_lossy(&eval_bad.stdout).is_empty());
    assert!(String::from_utf8_lossy(&eval_bad.stderr).contains("--verify-sha256"));

    // Verify entry file with a local import (exercises single-read load_with_imports_from_source).
    write_script(&dir, "helper.ward", "fn greet() { return \"hi-import\" }\n");
    let main_src = "import \"./helper.ward\"\nprint(greet())\n";
    let main_path = write_script(&dir, "main_imp.ward", main_src);
    let main_hash = ward::crypto::sha256_hex(main_src);
    let imp_ok = run_ward(
        &[
            "run",
            "--verify-sha256",
            &main_hash,
            main_path.to_str().unwrap(),
        ],
        Some(&dir),
    );
    assert!(
        imp_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&imp_ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&imp_ok.stdout).trim(), "hi-import");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fs_read_chunk_and_write_bytes_roundtrip() {
    let dir = temp_dir("fs_chunk");
    let s = write_script(
        &dir,
        "bin.ward",
        "allow fs.write(\"./out.bin\")\nallow fs.read(\"./out.bin\")\nfs.write_bytes(\"./out.bin\", [0, 127, 255, 128, 42])\nprint(fs.read_chunk(\"./out.bin\", 1, 3))\nprint(fs.read_chunk(\"./out.bin\", 999, 4))\nprint(fs.read_chunk(\"./out.bin\", 0, 0))\nfs.write_bytes(\"./out.bin\", [])\nprint(fs.read_chunk(\"./out.bin\", 0, 4))\n",
    );

    let dry = run_ward(&["run", "--dry-run", s.to_str().unwrap()], Some(&dir));
    assert!(
        dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("[dry-run] fs.write_bytes"));
    assert!(dry_out.contains("[dry-run] fs.read_chunk"));
    assert!(!dir.join("out.bin").exists());

    let real = run_ward(&["run", "--allow-all", s.to_str().unwrap()], Some(&dir));
    assert!(
        real.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&real.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&real.stdout).trim(),
        "[127, 255, 128]\n[]\n[]\n[]"
    );

    let bad_byte = write_script(
        &dir,
        "bad_byte.ward",
        "allow fs.write(\"./x.bin\")\nfs.write_bytes(\"./x.bin\", [256])\n",
    );
    let rb = run_ward(
        &["run", "--allow-all", bad_byte.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!rb.status.success());
    assert!(String::from_utf8_lossy(&rb.stderr).contains("out of range"));

    let neg_byte = write_script(
        &dir,
        "neg_byte.ward",
        "allow fs.write(\"./x.bin\")\nfs.write_bytes(\"./x.bin\", [-1])\n",
    );
    let nb = run_ward(
        &["run", "--allow-all", neg_byte.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!nb.status.success());
    assert!(String::from_utf8_lossy(&nb.stderr).contains("out of range"));

    let neg_off = write_script(
        &dir,
        "neg_off.ward",
        "allow fs.read(\"./out.bin\")\nfs.read_chunk(\"./out.bin\", -1, 4)\n",
    );
    let no = run_ward(
        &["run", "--allow-all", neg_off.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!no.status.success());
    assert!(String::from_utf8_lossy(&no.stderr).contains("offset must be >= 0"));

    let neg_len = write_script(
        &dir,
        "neg_len.ward",
        "allow fs.read(\"./out.bin\")\nfs.read_chunk(\"./out.bin\", 0, -2)\n",
    );
    let nl = run_ward(
        &["run", "--allow-all", neg_len.to_str().unwrap()],
        Some(&dir),
    );
    assert!(!nl.status.success());
    assert!(String::from_utf8_lossy(&nl.stderr).contains("length must be >= 0"));

    let too_big = write_script(
        &dir,
        "too_big.ward",
        "allow fs.read(\"./out.bin\")\nfs.read_chunk(\"./out.bin\", 0, 2000000)\n",
    );
    let tb = run_ward(
        &[
            "run",
            "--allow-all",
            "--max-fs-read-mb",
            "1",
            too_big.to_str().unwrap(),
        ],
        Some(&dir),
    );
    assert!(!tb.status.success());
    assert!(String::from_utf8_lossy(&tb.stderr).contains("exceeding limit"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn programmable_shell_tab_completion() {
    let dir = temp_dir("shell_complete");
    let mut sh = ward::shell::ShellState::new(false);
    let git_matches = sh.complete("git st");
    assert!(git_matches.contains(&"status".to_string()));
    assert!(git_matches.contains(&"stash".to_string()));

    let cargo_matches = sh.complete("cargo cl");
    assert!(cargo_matches.contains(&"clippy".to_string()));

    // Missing args and empty command name must fail.
    assert!(sh.exec_line("complete --set mytool").unwrap());
    assert!(!sh.last_ok);
    assert!(sh.exec_line("complete --set \"\" foo").unwrap());
    assert!(!sh.last_ok);

    assert!(sh
        .exec_line("complete --set mytool deploy rollback")
        .unwrap());
    assert!(sh.last_ok);
    let custom = sh.complete("mytool de");
    assert_eq!(custom, vec!["deploy".to_string()]);

    // `complete mytool` (without trailing space) should list registered completions.
    let out_file = dir.join("comp.txt");
    assert!(sh
        .exec_line(&format!("complete mytool > \"{}\"", out_file.display()))
        .unwrap());
    assert!(sh.last_ok);
    let out_s = fs::read_to_string(&out_file).unwrap();
    assert!(out_s.contains("deploy"), "got: {out_s}");
    assert!(out_s.contains("rollback"), "got: {out_s}");

    let list_file = dir.join("list.txt");
    assert!(sh
        .exec_line(&format!("complete --list > \"{}\"", list_file.display()))
        .unwrap());
    assert!(sh.last_ok);
    let list_s = fs::read_to_string(&list_file).unwrap();
    assert!(list_s.contains("mytool: deploy rollback"), "got: {list_s}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_empty_list_and_glob_warn_in_cli() {
    let dir = temp_dir("dry_run_empty_list_warn");
    let script = write_script(
        &dir,
        "loop_dry.ward",
        "allow fs.read(\".\")\nallow fs.write(\".\")\nfor f in fs.list(\".\") { fs.delete(f) }\nfor g in fs.glob(\".\", \"*.tmp\") { fs.delete(g) }\n",
    );
    let dry = run_ward(&["run", "--dry-run", script.to_str().unwrap()], Some(&dir));
    assert!(
        dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let out = String::from_utf8_lossy(&dry.stdout);
    assert!(
        out.contains(
            "[dry-run] fs.list(\".\") -> [] (mocked empty; loop-body side effects not previewed)"
        ),
        "stdout: {out}"
    );
    assert!(
        out.contains("[dry-run] fs.glob(\".\", \"*.tmp\") -> [] (mocked empty; loop-body side effects not previewed)"),
        "stdout: {out}"
    );
    assert!(
        !out.contains("fs.delete"),
        "loop body should not run: {out}"
    );
    let _ = fs::remove_dir_all(&dir);
}
