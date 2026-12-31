"""Configurable competitor runtime adapters for USLBS."""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass
class RuntimeInfo:
    name: str
    executable: str | None
    version: str | None
    available: bool
    note: str = ""
    build_cmd: Callable[[str, Path], list[str]] | None = None


def _probe_version(cmd: list[str]) -> tuple[bool, str]:
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            encoding="utf-8",
            errors="replace",
        )
        out = (p.stdout or p.stderr or "").strip().splitlines()
        first = out[0][:120] if out else ""
        return p.returncode == 0, first
    except Exception as exc:
        return False, str(exc)


def detect_runtimes(ward_bin: str | None = None) -> dict[str, RuntimeInfo]:
    runtimes: dict[str, RuntimeInfo] = {}

    # 1. Ward (configurable path, defaults to release binary in repo).
    default_ward = Path(__file__).resolve().parent.parent / "target" / "release" / (
        "ward.exe" if os.name == "nt" else "ward"
    )
    wpath = ward_bin or (str(default_ward) if default_ward.exists() else shutil.which("ward"))
    if wpath and Path(wpath).exists():
        ok, ver = _probe_version([wpath, "version"])
        runtimes["ward"] = RuntimeInfo(
            name="ward",
            executable=wpath,
            version=ver if ok else None,
            available=ok,
            build_cmd=lambda script, _cwd, exe=wpath: [exe, "run", "--allow-all", script],
        )
    else:
        runtimes["ward"] = RuntimeInfo("ward", None, None, False, "binary not found")

    # 2. GNU Bash (prefer Git Bash on Windows if system32\bash.exe is an unconfigured WSL stub).
    bash_candidates = []
    if os.name == "nt":
        for p in (
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ):
            if Path(p).exists():
                bash_candidates.append(p)
    found_bash = shutil.which("bash")
    if found_bash:
        bash_candidates.append(found_bash)

    bash_info = RuntimeInfo("bash", None, None, False, "not found")
    for cand in bash_candidates:
        ok, ver = _probe_version([cand, "--version"])
        if ok:
            bash_info = RuntimeInfo(
                name="bash",
                executable=cand,
                version=ver,
                available=True,
                build_cmd=lambda script, _cwd, exe=cand: [exe, script],
            )
            break
    runtimes["bash"] = bash_info

    # 3. PowerShell 7+ (pwsh)
    pwsh = shutil.which("pwsh")
    if pwsh:
        ok, ver = _probe_version([pwsh, "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"])
        runtimes["pwsh"] = RuntimeInfo(
            name="pwsh",
            executable=pwsh,
            version=f"pwsh {ver}" if ok else None,
            available=ok,
            build_cmd=lambda script, _cwd, exe=pwsh: [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script],
        )
    else:
        runtimes["pwsh"] = RuntimeInfo("pwsh", None, None, False, "not installed")

    # 4. Windows PowerShell 5.1 (powershell)
    ps51 = shutil.which("powershell")
    if ps51:
        ok, ver = _probe_version([ps51, "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"])
        runtimes["powershell"] = RuntimeInfo(
            name="powershell",
            executable=ps51,
            version=f"powershell {ver}" if ok else None,
            available=ok,
            build_cmd=lambda script, _cwd, exe=ps51: [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script],
        )
    else:
        runtimes["powershell"] = RuntimeInfo("powershell", None, None, False, "not installed")

    # 5. Nushell (nu) — check PATH plus default Windows winget/MSI locations.
    nu = shutil.which("nu")
    if not nu and os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        for cand in (
            os.path.join(local_app, "Programs", "nu", "bin", "nu.exe"),
            r"C:\Program Files\nu\bin\nu.exe",
        ):
            if cand and Path(cand).exists():
                nu = cand
                break
    if nu:
        ok, ver = _probe_version([nu, "--version"])
        runtimes["nu"] = RuntimeInfo(
            name="nu",
            executable=nu,
            version=ver if ok else None,
            available=ok,
            build_cmd=lambda script, _cwd, exe=nu: [exe, script],
        )
    else:
        runtimes["nu"] = RuntimeInfo("nu", None, None, False, "not installed")

    # 6. Fish
    fish = shutil.which("fish")
    if fish:
        ok, ver = _probe_version([fish, "--version"])
        runtimes["fish"] = RuntimeInfo(
            name="fish",
            executable=fish,
            version=ver if ok else None,
            available=ok,
            build_cmd=lambda script, _cwd, exe=fish: [exe, script],
        )
    else:
        runtimes["fish"] = RuntimeInfo("fish", None, None, False, "not installed")

    return runtimes


def file_ext_for(lang: str) -> str:
    return {
        "ward": ".ward",
        "bash": ".sh",
        "pwsh": ".ps1",
        "powershell": ".ps1",
        "nu": ".nu",
        "fish": ".fish",
    }[lang]
