//! `ward test` runner: discovers `test_*` unit tests and `prop_*` property
//! tests in `.ward` files, checks them in test mode (capabilities and `uses`
//! effects are mocked automatically), and executes each case in an isolated
//! copy of the program globals with an all-permissive, non-observable effect
//! mock (`Effects::mock_all(true)`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::ast::{Program, Stmt, WardError};
use crate::checker;
use crate::effects::Effects;
use crate::lexer;
use crate::modules;
use crate::parser;
use crate::vm::{self, CompiledProgram, Value};

#[derive(Clone, Debug)]
pub struct TestOptions {
    pub filter: Option<String>,
    pub max_steps: u64,
    pub jobs: usize,
    pub prop_cases: usize,
    pub seed: u64,
}

impl Default for TestOptions {
    fn default() -> Self {
        Self {
            filter: None,
            max_steps: vm::DEFAULT_MAX_STEPS,
            jobs: 1,
            prop_cases: 100,
            seed: 0x5eed_1234_abcd_9876,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestKind {
    Unit,
    Property,
}

#[derive(Clone, Debug)]
pub enum TestStatus {
    Passed,
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct TestCaseResult {
    pub file: PathBuf,
    pub name: String,
    pub kind: TestKind,
    pub status: TestStatus,
    pub elapsed_ms: f64,
}

impl TestCaseResult {
    pub fn passed(&self) -> bool {
        matches!(self.status, TestStatus::Passed)
    }
}

#[derive(Clone, Debug, Default)]
pub struct TestSummary {
    pub results: Vec<TestCaseResult>,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

fn collect_ward_files(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), WardError> {
    if root.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    let entries = fs::read_dir(root).map_err(|e| {
        WardError::runtime(
            "io",
            format!("cannot read test path '{}': {}", root.display(), e),
        )
    })?;
    let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    children.sort();
    for path in children {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.is_dir() {
            if name.starts_with('.') || name == "target" || name == "node_modules" {
                continue;
            }
            collect_ward_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("ward") {
            out.push(path);
        }
    }
    Ok(())
}

/// Resolves the default search path for `ward test` when none is given.
pub fn default_test_paths() -> Vec<PathBuf> {
    for cand in ["tests", "test", "spec"] {
        let p = PathBuf::from(cand);
        if p.is_dir() && dir_has_ward(&p) {
            return vec![p];
        }
    }
    let cwd = PathBuf::from(".");
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(&cwd) {
        let mut names: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("ward"))
            .collect();
        names.sort();
        found.extend(names);
    }
    if found.is_empty() {
        found.push(cwd);
    }
    found
}

fn dir_has_ward(dir: &Path) -> bool {
    let mut files = Vec::new();
    let _ = collect_ward_files(dir, &mut files);
    !files.is_empty()
}

pub fn discover_test_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, WardError> {
    let mut files = Vec::new();
    for p in paths {
        if !p.exists() {
            return Err(WardError::runtime(
                "io",
                format!("test path '{}' does not exist", p.display()),
            ));
        }
        collect_ward_files(p, &mut files)?;
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn discover_cases(program: &Program) -> Vec<(String, TestKind, usize)> {
    let mut cases = Vec::new();
    for stmt in &program.stmts {
        if let Stmt::Fn {
            name, params, body, ..
        } = stmt
        {
            if let Some(rest) = name.strip_prefix("test_") {
                let _ = rest;
                cases.push((name.clone(), TestKind::Unit, params.len()));
            } else if name.starts_with("prop_") {
                let _ = body;
                cases.push((name.clone(), TestKind::Property, params.len()));
            }
        }
    }
    cases
}

/// Simple deterministic SplitMix64 PRNG for property inputs.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_i64(&mut self, bound: i64) -> i64 {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() % (bound as u64)) as i64
    }
}

fn run_case(
    compiled: &CompiledProgram,
    name: &str,
    kind: TestKind,
    arity: usize,
    opts: &TestOptions,
    seed_offset: u64,
) -> Result<(), String> {
    match kind {
        TestKind::Unit => {
            if arity != 0 {
                return Err(format!(
                    "unit test '{}' must take no parameters (found {})",
                    name, arity
                ));
            }
            call_once(compiled, name, Vec::new(), opts.max_steps)
        }
        TestKind::Property => {
            if arity == 0 {
                return call_once(compiled, name, Vec::new(), opts.max_steps);
            }
            let mut rng = Rng(opts.seed ^ seed_offset);
            for case in 0..opts.prop_cases {
                let mut args = Vec::with_capacity(arity);
                for _ in 0..arity {
                    // Mix small edge-y values with wider (overflow-safe) integers.
                    let v = match rng.next_i64(6) {
                        0 => 0,
                        1 => 1,
                        2 => -1,
                        _ => rng.next_i64(2001) - 1000,
                    };
                    args.push(Value::Int(v));
                }
                match vm::call_function_with_steps(
                    compiled,
                    &Effects::mock_all(true),
                    name,
                    args.clone(),
                    opts.max_steps,
                ) {
                    Ok(Value::Bool(false)) => {
                        return Err(format!(
                            "property '{}' returned false for args {:?} on case {}",
                            name, args, case
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        return Err(format!(
                            "property '{}' failed for args {:?} on case {}: {}",
                            name, args, case, e
                        ));
                    }
                }
            }
            Ok(())
        }
    }
}

fn call_once(
    compiled: &CompiledProgram,
    name: &str,
    args: Vec<Value>,
    max_steps: u64,
) -> Result<(), String> {
    match vm::call_function_with_steps(compiled, &Effects::mock_all(true), name, args, max_steps) {
        Ok(_) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Runs all tests found under `paths`, honouring `opts.filter`.
pub fn run_paths(paths: &[PathBuf], opts: &TestOptions) -> Result<TestSummary, WardError> {
    let files = discover_test_files(paths)?;
    let mut summary = TestSummary::default();

    for file in files {
        let loaded = modules::load_with_imports(&file).and_then(|src| {
            let tokens = lexer::tokenize(&src)?;
            let program = parser::parse(tokens)?;
            Ok(program)
        });
        let program = match loaded {
            Ok(p) => p,
            Err(e) => {
                summary.failed += 1;
                summary.results.push(TestCaseResult {
                    file: file.clone(),
                    name: "<parse>".to_string(),
                    kind: TestKind::Unit,
                    status: TestStatus::Failed(e.to_string()),
                    elapsed_ms: 0.0,
                });
                continue;
            }
        };
        if let Err(e) = checker::check_with_mode(&program, true) {
            summary.failed += 1;
            summary.results.push(TestCaseResult {
                file: file.clone(),
                name: "<check>".to_string(),
                kind: TestKind::Unit,
                status: TestStatus::Failed(e.to_string()),
                elapsed_ms: 0.0,
            });
            continue;
        }
        let compiled = match vm::compile_to_bytecode(&program) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                summary.failed += 1;
                summary.results.push(TestCaseResult {
                    file: file.clone(),
                    name: "<compile>".to_string(),
                    kind: TestKind::Unit,
                    status: TestStatus::Failed(e.to_string()),
                    elapsed_ms: 0.0,
                });
                continue;
            }
        };

        let mut cases = discover_cases(&program);
        // Qualified duplicate names across files are allowed; keep display simple.
        let filter = opts.filter.clone();
        cases.retain(|(name, _, _)| match &filter {
            None => true,
            Some(f) => name.contains(f.as_str()),
        });
        if cases.is_empty() {
            if filter.is_none() {
                // A file without tests is not an error.
            }
            continue;
        }

        let total = cases.len();
        let results: Arc<Mutex<Vec<Option<TestCaseResult>>>> =
            Arc::new(Mutex::new((0..total).map(|_| None).collect()));
        let next = Arc::new(AtomicUsize::new(0));
        let jobs = opts.jobs.max(1).min(total);
        let opts_ref = opts.clone();
        let file_ref = file.clone();
        std::thread::scope(|scope| {
            for _ in 0..jobs {
                let compiled = Arc::clone(&compiled);
                let cases = &cases;
                let results = Arc::clone(&results);
                let next = Arc::clone(&next);
                let opts = opts_ref.clone();
                let file = file_ref.clone();
                scope.spawn(move || loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= total {
                        break;
                    }
                    let (name, kind, arity) = &cases[idx];
                    let started = Instant::now();
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_case(&compiled, name, *kind, *arity, &opts, idx as u64 + 1)
                    }));
                    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
                    let status = match outcome {
                        Ok(Ok(())) => TestStatus::Passed,
                        Ok(Err(msg)) => TestStatus::Failed(msg),
                        Err(_) => TestStatus::Failed("internal panic while running test".into()),
                    };
                    results.lock().unwrap()[idx] = Some(TestCaseResult {
                        file: file.clone(),
                        name: name.clone(),
                        kind: *kind,
                        status,
                        elapsed_ms,
                    });
                });
            }
        });
        let collected = Arc::try_unwrap(results)
            .map(|m| m.into_inner().unwrap())
            .unwrap_or_default();
        for (idx, slot) in collected.into_iter().enumerate() {
            let res = slot.unwrap_or(TestCaseResult {
                file: file.clone(),
                name: cases[idx].0.clone(),
                kind: cases[idx].1,
                status: TestStatus::Failed("test did not run".into()),
                elapsed_ms: 0.0,
            });
            if res.passed() {
                summary.passed += 1;
            } else {
                summary.failed += 1;
            }
            summary.results.push(res);
        }
    }
    Ok(summary)
}
