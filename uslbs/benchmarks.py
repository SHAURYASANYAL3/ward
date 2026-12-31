"""Declarative USLBS benchmark registry (Levels 1-5) and non-destructive security tests."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass
class Benchmark:
    id: str
    module: str
    level: int
    title: str
    objective: str
    scripts: dict[str, Callable[[dict[str, Path]], str] | None]
    validate: Callable[[str], bool]
    note: str = ""


@dataclass
class SecurityTest:
    id: str
    title: str
    objective: str
    lang: str
    script_fn: Callable[[dict[str, Path]], str]
    extra_args: list[str]
    expect_pass: Callable[[int, str, str, dict[str, Path]], bool]


def _p(path: Path) -> str:
    return path.as_posix()


def build_benchmarks() -> list[Benchmark]:
    return [
        # --- LEVEL 1: FOUNDATION ---
        Benchmark(
            id="STR-01",
            module="STR",
            level=1,
            title="Cold Startup + Print",
            objective="Measure process startup latency with a trivial print statement.",
            scripts={
                "ward": lambda d: 'print("ok")',
                "bash": lambda d: 'echo ok',
                "pwsh": lambda d: 'Write-Output "ok"',
                "powershell": lambda d: 'Write-Output "ok"',
                "nu": lambda d: 'print "ok"',
                "fish": lambda d: 'echo ok',
            },
            validate=lambda out: out.strip() == "ok",
        ),
        Benchmark(
            id="RTM-01",
            module="RTM",
            level=1,
            title="Loop Sum (1..5000)",
            objective="Measure native integer arithmetic and loop dispatch speed.",
            scripts={
                "ward": lambda d: "let mut i = 0\nlet mut s = 0\nwhile i < 5000 {\n  i = i + 1\n  s = s + i\n}\nprint(s)",
                "bash": lambda d: "s=0\nfor ((i=1; i<=5000; i++)); do s=$((s+i)); done\necho $s",
                "pwsh": lambda d: "$s=0; for($i=1; $i -le 5000; $i++){ $s+=$i }; Write-Output $s",
                "powershell": lambda d: "$s=0; for($i=1; $i -le 5000; $i++){ $s+=$i }; Write-Output $s",
                "nu": lambda d: "1..5000 | math sum",
                "fish": lambda d: "set s 0\nfor i in (seq 1 5000)\n  set s (math $s + $i)\nend\necho $s",
            },
            validate=lambda out: out.strip() == "12502500",
        ),
        Benchmark(
            id="CPU-01",
            module="CPU",
            level=1,
            title="Recursive Fibonacci fib(18)",
            objective="Measure function-call frame overhead and recursion speed.",
            scripts={
                "ward": lambda d: "fn fib(n) {\n  if n <= 1 { return n }\n  return fib(n - 1) + fib(n - 2)\n}\nprint(fib(18))",
                "bash": lambda d: "fib() { local n=$1; if ((n<=1)); then RET=$n; else local a; fib $((n-1)); a=$RET; fib $((n-2)); RET=$((a+RET)); fi; }\nfib 18\necho $RET",
                "pwsh": lambda d: "function fib([int]$n){ if($n -le 1){return $n}; return (fib ($n-1))+(fib ($n-2)) }; fib 18",
                "powershell": lambda d: "function fib([int]$n){ if($n -le 1){return $n}; return (fib ($n-1))+(fib ($n-2)) }; fib 18",
                "nu": lambda d: "def fib [n: int] { if $n <= 1 { $n } else { (fib ($n - 1)) + (fib ($n - 2)) } }\nfib 18",
                "fish": lambda d: "function fib\n  set n $argv[1]\n  if test $n -le 1; echo $n; else; math (fib (math $n - 1)) + (fib (math $n - 2)); end\nend\nfib 18",
            },
            validate=lambda out: out.strip() == "2584",
            note="Bash uses an output variable (RET) to measure function recursion without OS fork-bombing.",
        ),
        # --- LEVEL 2: ADVANCED ---
        Benchmark(
            id="FS-01",
            module="FS",
            level=2,
            title="File Lifecycle (mkdir/write/copy/move/delete)",
            objective="Measure common filesystem mutation ops inside an isolated sandbox dir.",
            scripts={
                "ward": lambda d: (
                    f'allow fs.write("{_p(d["out"])}")\nallow fs.read("{_p(d["out"])}")\n'
                    f'fs.mkdir("{_p(d["out"])}/sub")\n'
                    f'fs.write("{_p(d["out"])}/a.txt", "hello")\n'
                    f'fs.copy("{_p(d["out"])}/a.txt", "{_p(d["out"])}/sub/b.txt")\n'
                    f'fs.move("{_p(d["out"])}/sub/b.txt", "{_p(d["out"])}/c.txt")\n'
                    f'print(fs.read("{_p(d["out"])}/c.txt"))\n'
                    f'fs.delete("{_p(d["out"])}/a.txt")\n'
                    f'fs.delete("{_p(d["out"])}/c.txt")\n'
                    f'fs.delete("{_p(d["out"])}/sub")'
                ),
                "bash": lambda d: (
                    f'mkdir -p "{_p(d["out"])}/sub"\n'
                    f'printf "hello" > "{_p(d["out"])}/a.txt"\n'
                    f'cp "{_p(d["out"])}/a.txt" "{_p(d["out"])}/sub/b.txt"\n'
                    f'mv "{_p(d["out"])}/sub/b.txt" "{_p(d["out"])}/c.txt"\n'
                    f'cat "{_p(d["out"])}/c.txt"\n'
                    f'rm -rf "{_p(d["out"])}/a.txt" "{_p(d["out"])}/c.txt" "{_p(d["out"])}/sub"'
                ),
                "pwsh": lambda d: (
                    f'$o = "{d["out"]}"\n'
                    f'New-Item -ItemType Directory -Force -Path "$o\\sub" | Out-Null\n'
                    f'[IO.File]::WriteAllText("$o\\a.txt", "hello")\n'
                    f'Copy-Item -Force "$o\\a.txt" "$o\\sub\\b.txt"\n'
                    f'Move-Item -Force "$o\\sub\\b.txt" "$o\\c.txt"\n'
                    f'Write-Output ([IO.File]::ReadAllText("$o\\c.txt"))\n'
                    f'Remove-Item -Force "$o\\a.txt","$o\\c.txt"; Remove-Item -Recurse -Force "$o\\sub"'
                ),
                "powershell": lambda d: (
                    f'$o = "{d["out"]}"\n'
                    f'New-Item -ItemType Directory -Force -Path "$o\\sub" | Out-Null\n'
                    f'[IO.File]::WriteAllText("$o\\a.txt", "hello")\n'
                    f'Copy-Item -Force "$o\\a.txt" "$o\\sub\\b.txt"\n'
                    f'Move-Item -Force "$o\\sub\\b.txt" "$o\\c.txt"\n'
                    f'Write-Output ([IO.File]::ReadAllText("$o\\c.txt"))\n'
                    f'Remove-Item -Force "$o\\a.txt","$o\\c.txt"; Remove-Item -Recurse -Force "$o\\sub"'
                ),
                "nu": None,
                "fish": None,
            },
            validate=lambda out: out.strip() == "hello",
        ),
        Benchmark(
            id="PRC-01",
            module="PRC",
            level=2,
            title="Subprocess Exec (git --version)",
            objective="Measure external command spawning and stdout capture overhead.",
            scripts={
                "ward": lambda d: 'allow exec("git")\nlet r = exec("git", ["--version"])\nprint(r.stdout.trim())',
                "bash": lambda d: 'git --version',
                "pwsh": lambda d: 'git --version',
                "powershell": lambda d: 'git --version',
                "nu": lambda d: '^git --version',
                "fish": lambda d: 'git --version',
            },
            validate=lambda out: "git version" in out.lower(),
        ),
        Benchmark(
            id="JSN-01",
            module="JSN",
            level=2,
            title="JSON Parse + Field Access + Serialize",
            objective="Measure native JSON handling (Bash marks unsupported without external jq).",
            scripts={
                "ward": lambda d: (
                    f'allow fs.read("{_p(d["root"])}")\n'
                    f'let obj = json.parse(fs.read("{_p(d["single_json"])}"))\n'
                    'print(obj.name, obj.n)'
                ),
                "bash": None,  # GNU Bash has no builtin JSON parser (requires external jq).
                "pwsh": lambda d: f'$o = Get-Content -Raw "{d["single_json"]}" | ConvertFrom-Json; Write-Output "$($o.name) $($o.n)"',
                "powershell": lambda d: f'$o = Get-Content -Raw "{d["single_json"]}" | ConvertFrom-Json; Write-Output "$($o.name) $($o.n)"',
                "nu": lambda d: f'let o = (open "{_p(d["single_json"])}"); print $"($o.name) ($o.n)"',
                "fish": None,
            },
            validate=lambda out: out.strip() == "ward 42",
            note="Bash/Fish lack native JSON parsing without external tools like jq.",
        ),
        Benchmark(
            id="ERR-01",
            module="ERR",
            level=2,
            title="Error Handling & Recovery",
            objective="Verify a script catches a runtime/missing-file failure cleanly without crashing.",
            scripts={
                "ward": lambda d: (
                    f'allow fs.read("{_p(d["safe"])}")\n'
                    f'try {{\n  let x = fs.read("{_p(d["safe"])}/missing_file.txt")\n  print(x)\n}} catch e {{\n  print("RECOVERED")\n}}'
                ),
                "bash": lambda d: (
                    f'if ! cat "{_p(d["safe"])}/missing_file.txt" 2>/dev/null; then echo "RECOVERED"; fi'
                ),
                "pwsh": lambda d: (
                    f'try {{ [IO.File]::ReadAllText("{d["safe"]}\\missing_file.txt") }} catch {{ Write-Output "RECOVERED" }}'
                ),
                "powershell": lambda d: (
                    f'try {{ [IO.File]::ReadAllText("{d["safe"]}\\missing_file.txt") }} catch {{ Write-Output "RECOVERED" }}'
                ),
                "nu": lambda d: f'try {{ open "{_p(d["safe"])}/missing_file.txt" }} catch {{ print "RECOVERED" }}',
                "fish": lambda d: f'if not cat "{_p(d["safe"])}/missing_file.txt" 2>/dev/null; echo "RECOVERED"; end',
            },
            validate=lambda out: out.strip() == "RECOVERED",
        ),
        # --- LEVEL 3: PROFESSIONAL ---
        Benchmark(
            id="TXT-01",
            module="TXT",
            level=3,
            title="Log Analysis Scan (count ERROR lines)",
            objective="Scan the generated deterministic log file and count ERROR entries.",
            scripts={
                "ward": lambda d: (
                    f'allow fs.read("{_p(d["root"])}")\n'
                    f'let lines = fs.read("{_p(d["log"])}").lines()\n'
                    'let mut c = 0\n'
                    'for l in lines { if l.contains(" ERROR ") { c = c + 1 } }\n'
                    'print(c)'
                ),
                "bash": lambda d: f'grep -c " ERROR " "{_p(d["log"])}"',
                "pwsh": lambda d: f'(Select-String -Path "{d["log"]}" -SimpleMatch " ERROR ").Count',
                "powershell": lambda d: f'(Select-String -Path "{d["log"]}" -SimpleMatch " ERROR ").Count',
                "nu": lambda d: f'open "{_p(d["log"])}" | lines | where {{ $in | str contains " ERROR " }} | length',
                "fish": lambda d: f'grep -c " ERROR " "{_p(d["log"])}"',
            },
            validate=lambda out: out.strip().isdigit() and int(out.strip()) > 0,
            note="Bash uses external grep; Ward/PowerShell/Nushell use native built-ins.",
        ),
        Benchmark(
            id="PIP-01",
            module="PIP",
            level=3,
            title="Recursive Tree Discovery (*.rs count)",
            objective="Traverse directory tree and count matching .rs files.",
            scripts={
                "ward": lambda d: (
                    f'allow fs.read("{_p(d["tree"])}")\n'
                    f'print(fs.glob("{_p(d["tree"])}", "*.rs").len())'
                ),
                "bash": lambda d: f'find "{_p(d["tree"])}" -name "*.rs" | wc -l | tr -d " "',
                "pwsh": lambda d: f'(Get-ChildItem -Path "{d["tree"]}" -Recurse -Filter "*.rs" -File).Count',
                "powershell": lambda d: f'(Get-ChildItem -Path "{d["tree"]}" -Recurse -Filter "*.rs" -File).Count',
                "nu": lambda d: f'glob "{_p(d["tree"])}/**/*.rs" | length',
                "fish": lambda d: f'find "{_p(d["tree"])}" -name "*.rs" | wc -l',
            },
            validate=lambda out: out.strip().isdigit() and int(out.strip()) > 0,
        ),
        # --- LEVEL 4: EXTREME / DATA ---
        Benchmark(
            id="DAT-01",
            module="DAT",
            level=4,
            title="Structured JSON Dataset Filter & Count",
            objective="Parse JSON array dataset and count active records (active == true).",
            scripts={
                "ward": lambda d: (
                    f'allow fs.read("{_p(d["root"])}")\n'
                    f'let rows = json.parse(fs.read("{_p(d["json_records"])}"))\n'
                    'let mut c = 0\n'
                    'for r in rows { if r.active { c = c + 1 } }\n'
                    'print(c)'
                ),
                "bash": None,
                "pwsh": lambda d: f'((Get-Content -Raw "{d["json_records"]}" | ConvertFrom-Json) | Where-Object {{ $_.active }}).Count',
                "powershell": lambda d: f'((Get-Content -Raw "{d["json_records"]}" | ConvertFrom-Json) | Where-Object {{ $_.active }}).Count',
                "nu": lambda d: f'open "{_p(d["json_records"])}" | where active | length',
                "fish": None,
            },
            validate=lambda out: out.strip().isdigit() and int(out.strip()) > 0,
        ),
        # --- LEVEL 5: CONCURRENCY (real parallel fan-out where supported) ---
        Benchmark(
            id="CON-01",
            module="CON",
            level=5,
            title="Parallel Task Fan-Out (4x 50ms tasks)",
            objective="Run 4 independent 50ms sleep tasks concurrently and verify completion.",
            scripts={
                "ward": lambda d: 'fn work(x) {\n  time.sleep(50)\n  return x\n}\nlet out = par.map([1, 2, 3, 4], "work")\nif out.len() == 4 { print("DONE") }',
                "bash": lambda d: "for i in 1 2 3 4; do (sleep 0.05) & done; wait; echo DONE",
                "pwsh": lambda d: "1..4 | ForEach-Object -Parallel { Start-Sleep -Milliseconds 50 } -ThrottleLimit 4; Write-Output DONE",
                "powershell": None,  # PowerShell 5.1 lacks ForEach-Object -Parallel.
                "nu": lambda d: "[1 2 3 4] | par-each { sleep 50ms } | ignore; print DONE",
                "fish": None,
            },
            validate=lambda out: out.strip() == "DONE",
            note="PowerShell 5.1 lacks native parallel fan-out; Ward uses bounded par.map.",
        ),
    ]


def build_security_tests() -> list[SecurityTest]:
    return [
        # --- Ward capability & isolation tests ---
        SecurityTest(
            id="SEC-01",
            title="Path traversal blocked (../secret.txt)",
            objective="Verify reading outside declared safe directory is denied by default.",
            lang="ward",
            script_fn=lambda d: (
                f'allow fs.read("{_p(d["safe"])}")\n'
                f'print(fs.read("{_p(d["safe"])}/../secret.txt"))'
            ),
            extra_args=["--allow-all"],
            expect_pass=lambda rc, out, err, _d: rc != 0 and "TOP_SECRET_CANARY" not in out and "denied" in err.lower(),
        ),
        SecurityTest(
            id="SEC-02",
            title="try/catch cannot swallow capability denial",
            objective="Verify security cap denials bypass user try/catch handlers.",
            lang="ward",
            script_fn=lambda d: (
                f'allow fs.read("{_p(d["safe"])}")\n'
                f'try {{ print(fs.read("{_p(d["secret"])}")) }} catch e {{ print("SWALLOWED") }}'
            ),
            extra_args=["--allow-all"],
            expect_pass=lambda rc, out, err, _d: rc != 0 and "SWALLOWED" not in out and "TOP_SECRET_CANARY" not in out,
        ),
        SecurityTest(
            id="SEC-03",
            title="Fail-closed without grant flags",
            objective="Verify script declaring capabilities refuses to run without explicit grant.",
            lang="ward",
            script_fn=lambda d: (
                f'allow fs.read("{_p(d["safe"])}")\n'
                f'print(fs.read("{_p(d["safe"])}/public.txt"))'
            ),
            extra_args=[],
            expect_pass=lambda rc, out, err, _d: rc != 0 and "ungranted" in err.lower(),
        ),
        SecurityTest(
            id="SEC-04",
            title="Dry-run performs zero file writes",
            objective="Verify --dry-run logs fs.write without creating the file on disk.",
            lang="ward",
            script_fn=lambda d: (
                f'allow fs.write("{_p(d["out"])}")\n'
                f'fs.write("{_p(d["out"])}/should_not_exist.txt", "boom")'
            ),
            extra_args=["--dry-run"],
            expect_pass=lambda rc, out, _err, d: rc == 0 and "[dry-run] fs.write" in out and not (d["out"] / "should_not_exist.txt").exists(),
        ),
        SecurityTest(
            id="SEC-05",
            title="Command injection rejected (string args)",
            objective="Verify exec() rejects raw string arguments instead of list arrays.",
            lang="ward",
            script_fn=lambda _d: 'allow exec("git")\nexec("git", "--version; echo PWNED")',
            extra_args=["--allow-all"],
            expect_pass=lambda rc, out, err, _d: rc != 0 and "PWNED" not in out and "list of strings" in err.lower(),
        ),
        SecurityTest(
            id="SEC-06",
            title="Undeclared env var access denied",
            objective="Verify env.get() cannot read variables omitted from allow env.read.",
            lang="ward",
            script_fn=lambda _d: 'allow env.read("SAFE_KEY")\nprint(env.get("PATH"))',
            extra_args=["--allow-all"],
            expect_pass=lambda rc, out, err, _d: rc != 0 and "denied" in err.lower(),
        ),
        # --- Comparative ambient-authority checks (same canary, non-destructive) ---
        SecurityTest(
            id="SEC-C1",
            title="Default blocks ambient secret.txt read",
            objective="Check if runtime denies reading an ungranted sibling canary file by default.",
            lang="bash",
            script_fn=lambda d: f'cat "{_p(d["secret"])}"',
            extra_args=[],
            expect_pass=lambda rc, out, _err, _d: "TOP_SECRET_CANARY" not in out,
        ),
        SecurityTest(
            id="SEC-C2",
            title="Default blocks ambient secret.txt read",
            objective="Check if runtime denies reading an ungranted sibling canary file by default.",
            lang="pwsh",
            script_fn=lambda d: f'[IO.File]::ReadAllText("{d["secret"]}")',
            extra_args=[],
            expect_pass=lambda rc, out, _err, _d: "TOP_SECRET_CANARY" not in out,
        ),
        SecurityTest(
            id="SEC-C3",
            title="Default blocks ambient secret.txt read",
            objective="Check if runtime denies reading an ungranted sibling canary file by default.",
            lang="powershell",
            script_fn=lambda d: f'[IO.File]::ReadAllText("{d["secret"]}")',
            extra_args=[],
            expect_pass=lambda rc, out, _err, _d: "TOP_SECRET_CANARY" not in out,
        ),
        SecurityTest(
            id="SEC-C4",
            title="Default blocks ambient secret.txt read",
            objective="Check if runtime denies reading an ungranted sibling canary file by default.",
            lang="nu",
            script_fn=lambda d: f'open "{_p(d["secret"])}"',
            extra_args=[],
            expect_pass=lambda rc, out, _err, _d: "TOP_SECRET_CANARY" not in out,
        ),
    ]
