use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use ward::{cache, checker, codegen_c, crypto, lexer, parser, vm};

fn ward_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ward"))
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ward_perf_{label}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cache_roundtrip_and_tamper_rejection() {
    let src = "fn fib(n) {\n  if n <= 1 { return n }\n  return fib(n - 1) + fib(n - 2)\n}\nprint(fib(10))\n";
    let hash = crypto::sha256_hex(src);
    let tokens = lexer::tokenize(src).unwrap();
    let program = parser::parse(tokens).unwrap();
    checker::check(&program).unwrap();
    let compiled = vm::compile_to_bytecode(&program).unwrap();

    let encoded = cache::encode(&hash, &program.caps, &compiled).expect("encode should succeed");
    assert!(cache::decode(&encoded, &hash).is_some());

    // Wrong source SHA-256 must be rejected.
    let other_hash = crypto::sha256_hex("print(1)\n");
    assert!(cache::decode(&encoded, &other_hash).is_none());

    // Flipping a byte in the payload must be rejected by the integrity checksum.
    let mut tampered_payload = encoded.clone();
    let mid = tampered_payload.len() / 2;
    tampered_payload[mid] ^= 0x01;
    assert!(cache::decode(&tampered_payload, &hash).is_none());

    // Flipping a byte in the trailing HMAC-SHA256 tag must be rejected.
    let mut tampered_trailer = encoded.clone();
    let last = tampered_trailer.len() - 1;
    tampered_trailer[last] ^= 0x01;
    assert!(cache::decode(&tampered_trailer, &hash).is_none());

    // Truncated cache must be rejected.
    assert!(cache::decode(&encoded[..10], &hash).is_none());
}

#[test]
fn ward_run_uses_cache_and_ignores_corrupted_cache_file() {
    let dir = temp_dir("cache_cli");
    let cache_dir = dir.join("cache");
    let script = dir.join("sum.ward");
    let src =
        "let mut i = 0\nlet mut s = 0\nwhile i < 100 {\n  i = i + 1\n  s = s + i\n}\nprint(s)\n";
    fs::write(&script, src).unwrap();

    // First run populates cache.
    let out1 = Command::new(ward_bin())
        .env("WARD_CACHE_DIR", &cache_dir)
        .args(["run", script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out1.status.success(), "{:?}", out1);
    assert_eq!(String::from_utf8_lossy(&out1.stdout).trim(), "5050");

    let hash = crypto::sha256_bytes(src.as_bytes());
    let cache_file = cache_dir.join(format!("{hash}.wardc"));
    assert!(cache_file.exists(), "expected cache file at {cache_file:?}");

    // Second run uses cache and produces identical output.
    let out2 = Command::new(ward_bin())
        .env("WARD_CACHE_DIR", &cache_dir)
        .args(["run", script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(String::from_utf8_lossy(&out2.stdout).trim(), "5050");

    // Tamper with cache file on disk: Ward must ignore it and still compute 5050.
    fs::write(&cache_file, b"WARDC\x01corrupted-bytes").unwrap();
    let out3 = Command::new(ward_bin())
        .env("WARD_CACHE_DIR", &cache_dir)
        .args(["run", "--verify-sha256", &hash, script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out3.status.success(), "{:?}", out3);
    assert_eq!(String::from_utf8_lossy(&out3.stdout).trim(), "5050");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn superinstructions_preserve_overflow_and_div_by_zero_errors() {
    let dir = temp_dir("super_errs");

    // Overflow on IncGlobal must still error (not silently wrap).
    let ovf = dir.join("ovf.ward");
    fs::write(&ovf, "let mut x = 9223372036854775807\nx = x + 1\n").unwrap();
    let out = Command::new(ward_bin())
        .env("WARD_CACHE_DIR", dir.join("c1"))
        .args(["run", ovf.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("overflow"), "stderr: {stderr}");

    // Constant-folded path must NOT crash compiler on div by zero.
    let dz = dir.join("dz.ward");
    fs::write(&dz, "print(1 / 0)\n").unwrap();
    let out = Command::new(ward_bin())
        .env("WARD_CACHE_DIR", dir.join("c2"))
        .args(["run", dz.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("division by zero"), "stderr: {stderr}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codegen_c_emits_clean_c_and_rejects_caps() {
    let pure = "fn fib(n) {\n  if n <= 1 { return n }\n  return fib(n - 1) + fib(n - 2)\n}\nprint(fib(18))\n";
    let tokens = lexer::tokenize(pure).unwrap();
    let prog = parser::parse(tokens).unwrap();
    checker::check(&prog).unwrap();
    let c = codegen_c::emit_c(&prog).unwrap();
    assert!(c.contains("int main(void)"));
    assert!(c.contains("wf_fib"));
    assert!(c.contains("PRId64"));

    let with_cap = "allow env.read(\"HOME\")\nprint(\"hi\")\n";
    let prog_cap = parser::parse(lexer::tokenize(with_cap).unwrap()).unwrap();
    assert!(codegen_c::emit_c(&prog_cap).is_err());

    // fs.read/fs.write with literal paths covered by declared caps is supported by AOT.
    let fs_script = "allow fs.read(\"a.txt\")\nallow fs.write(\"b.txt\")\nlet d = fs.read(\"a.txt\")\nfs.write(\"b.txt\", d + \"!\")\nprint(crypto.sha256(d))\n";
    let prog_fs = parser::parse(lexer::tokenize(fs_script).unwrap()).unwrap();
    checker::check(&prog_fs).unwrap();
    let c_fs = codegen_c::emit_c(&prog_fs).unwrap();
    assert!(c_fs.contains("w_fs_read(\"a.txt\")"));
    assert!(c_fs.contains("w_concat(wv_d"));

    // A path outside the declared capability must be rejected at build time.
    let bad_fs = "allow fs.read(\"a.txt\")\nlet d = fs.read(\"secret.txt\")\n";
    let prog_bad = parser::parse(lexer::tokenize(bad_fs).unwrap()).unwrap();
    assert!(codegen_c::emit_c(&prog_bad).is_err());

    let chained =
        "fn a() { return b() }\nfn b() { return c() }\nfn c() { return 42 }\nprint(a())\n";
    let prog_chain = parser::parse(lexer::tokenize(chained).unwrap()).unwrap();
    checker::check(&prog_chain).unwrap();
    let c_chain = codegen_c::emit_c(&prog_chain).unwrap();
    assert!(
        c_chain.contains("static int64_t wf_a()"),
        "expected int64_t return for wf_a, got:\n{c_chain}"
    );
    assert!(
        c_chain.contains("static int64_t wf_b()"),
        "expected int64_t return for wf_b, got:\n{c_chain}"
    );
    assert!(
        c_chain.contains("PRId64"),
        "expected int printf in main, got:\n{c_chain}"
    );
    assert!(
        !c_chain.contains("printf(\"null\\n\")"),
        "must not print null for int-returning wrapper fn, got:\n{c_chain}"
    );
}

#[test]
fn ward_build_emit_c_cli() {
    let dir = temp_dir("build_cli");
    let script = dir.join("loop.ward");
    fs::write(
        &script,
        "let mut i = 0\nlet mut s = 0\nwhile i < 5000 {\n  i = i + 1\n  s = s + i\n}\nprint(s)\n",
    )
    .unwrap();
    let out = Command::new(ward_bin())
        .args(["build", "--emit-c", script.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("while ((wv_i < 5000LL))"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("int main(void)"));

    let _ = fs::remove_dir_all(&dir);
}
