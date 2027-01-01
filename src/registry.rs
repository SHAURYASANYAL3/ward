//! Zero-dependency versioned package registry + lockfile support.
//!
//! A Ward package is described by `ward.toml` and pinned by `ward.lock`.
//! Packages are resolved from a local versioned registry directory (default:
//! `$WARD_REGISTRY` or `~/.ward/registry`), vendored under
//! `.ward/packages/<name>-<version>/`, and protected by a deterministic
//! SHA-256 content checksum recorded in the lockfile. `import "pkg"` resolves
//! bare package names through the nearest ancestor `ward.lock`.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::ast::WardError;
use crate::crypto;

pub const MANIFEST_FILE: &str = "ward.toml";
pub const LOCK_FILE: &str = "ward.lock";
pub const PACKAGES_DIR: &str = ".ward/packages";

#[derive(Clone, Debug, Default)]
pub struct Manifest {
    pub name: String,
    pub version: String,
    pub entry: Option<String>,
    pub dependencies: BTreeMap<String, DepSpec>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DepSpec {
    pub version: String,
    pub registry: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: String,
    pub registry: String,
    pub sha256: String,
    pub path: String,
    pub dependencies: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Lockfile {
    pub version: u32,
    pub packages: BTreeMap<String, LockedPackage>,
}

fn perr(msg: impl Into<String>) -> WardError {
    WardError::runtime("pkg", msg)
}

fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut quote = '"';
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == quote {
                in_str = false;
            }
        } else if c == '"' || c == '\'' {
            in_str = true;
            quote = c;
        } else if c == '#' {
            return &line[..i];
        }
    }
    line
}

fn parse_quoted(s: &str) -> Option<(String, &str)> {
    let s = s.trim();
    let quote = s.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for (i, c) in s[1..].char_indices() {
        if escaped {
            out.push(match c {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                other => other,
            });
            escaped = false;
        } else if c == '\\' && quote == '"' {
            escaped = true;
        } else if c == quote {
            let rest = &s[1 + i + c.len_utf8()..];
            return Some((out, rest));
        } else {
            out.push(c);
        }
    }
    None
}

fn quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_inline_table(s: &str) -> Result<BTreeMap<String, String>, WardError> {
    let s = s.trim();
    let inner = s
        .strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .ok_or_else(|| perr(format!("invalid inline table: {}", s)))?;
    let mut out = BTreeMap::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| perr(format!("invalid inline table entry: {}", part)))?;
        let (val, rest) = parse_quoted(v)
            .ok_or_else(|| perr(format!("expected quoted value for key '{}'", k.trim())))?;
        if !rest.trim().is_empty() {
            return Err(perr(format!(
                "trailing text after value for '{}'",
                k.trim()
            )));
        }
        out.insert(k.trim().to_string(), val);
    }
    Ok(out)
}

pub fn parse_manifest(src: &str) -> Result<Manifest, WardError> {
    let mut manifest = Manifest::default();
    let mut section = String::new();
    for (lineno, raw) in src.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.starts_with("[[") {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            perr(format!(
                "{}:{}: expected key = value",
                MANIFEST_FILE,
                lineno + 1
            ))
        })?;
        let key = key.trim().trim_matches('"').to_string();
        let value = value.trim();
        match section.as_str() {
            "package" => {
                let (val, rest) = parse_quoted(value).ok_or_else(|| {
                    perr(format!(
                        "{}:{}: package.{} must be a quoted string",
                        MANIFEST_FILE,
                        lineno + 1,
                        key
                    ))
                })?;
                if !rest.trim().is_empty() {
                    return Err(perr(format!(
                        "{}:{}: trailing text after package.{}",
                        MANIFEST_FILE,
                        lineno + 1,
                        key
                    )));
                }
                match key.as_str() {
                    "name" => manifest.name = val,
                    "version" => manifest.version = val,
                    "entry" => manifest.entry = Some(val),
                    _ => {}
                }
            }
            "dependencies" => {
                if value.starts_with('{') {
                    let fields = parse_inline_table(value)?;
                    let version = fields
                        .get("version")
                        .cloned()
                        .ok_or_else(|| perr(format!("dependency '{}' is missing version", key)))?;
                    manifest.dependencies.insert(
                        key,
                        DepSpec {
                            version,
                            registry: fields.get("registry").cloned(),
                        },
                    );
                } else {
                    let (val, rest) = parse_quoted(value).ok_or_else(|| {
                        perr(format!(
                            "{}:{}: dependency '{}' must be a version string or inline table",
                            MANIFEST_FILE,
                            lineno + 1,
                            key
                        ))
                    })?;
                    if !rest.trim().is_empty() {
                        return Err(perr(format!(
                            "{}:{}: trailing text after dependency '{}'",
                            MANIFEST_FILE,
                            lineno + 1,
                            key
                        )));
                    }
                    manifest.dependencies.insert(
                        key,
                        DepSpec {
                            version: val,
                            registry: None,
                        },
                    );
                }
            }
            _ => {}
        }
    }
    Ok(manifest)
}

pub fn render_manifest(manifest: &Manifest) -> String {
    let mut out = String::new();
    out.push_str("[package]\n");
    out.push_str(&format!("name = {}\n", quote_str(&manifest.name)));
    out.push_str(&format!("version = {}\n", quote_str(&manifest.version)));
    if let Some(entry) = &manifest.entry {
        out.push_str(&format!("entry = {}\n", quote_str(entry)));
    }
    if !manifest.dependencies.is_empty() {
        out.push_str("\n[dependencies]\n");
        for (name, dep) in &manifest.dependencies {
            match &dep.registry {
                Some(reg) => out.push_str(&format!(
                    "{} = {{ version = {}, registry = {} }}\n",
                    name,
                    quote_str(&dep.version),
                    quote_str(reg)
                )),
                None => out.push_str(&format!("{} = {}\n", name, quote_str(&dep.version))),
            }
        }
    }
    out
}

pub fn render_lockfile(lock: &Lockfile) -> String {
    let mut out = String::new();
    out.push_str("# Generated by `ward pkg install`. Do not edit by hand.\n");
    out.push_str("version = 1\n");
    for pkg in lock.packages.values() {
        out.push_str("\n[[package]]\n");
        out.push_str(&format!("name = {}\n", quote_str(&pkg.name)));
        out.push_str(&format!("version = {}\n", quote_str(&pkg.version)));
        out.push_str(&format!("source = {}\n", quote_str(&pkg.source)));
        out.push_str(&format!("registry = {}\n", quote_str(&pkg.registry)));
        out.push_str(&format!("sha256 = {}\n", quote_str(&pkg.sha256)));
        out.push_str(&format!("path = {}\n", quote_str(&pkg.path)));
        if !pkg.dependencies.is_empty() {
            let deps: Vec<String> = pkg.dependencies.iter().map(|d| quote_str(d)).collect();
            out.push_str(&format!("dependencies = [{}]\n", deps.join(", ")));
        }
    }
    out
}

fn parse_string_array(s: &str) -> Result<Vec<String>, WardError> {
    let inner = s
        .trim()
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| perr(format!("invalid array: {}", s)))?;
    let mut out = Vec::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        let (val, after) =
            parse_quoted(rest).ok_or_else(|| perr(format!("invalid array element in: {}", s)))?;
        out.push(val);
        rest = after.trim();
        if let Some(r) = rest.strip_prefix(',') {
            rest = r.trim();
        } else if !rest.is_empty() {
            return Err(perr(format!("expected ',' in array: {}", s)));
        }
    }
    Ok(out)
}

pub fn parse_lockfile(src: &str) -> Result<Lockfile, WardError> {
    let mut lock = Lockfile {
        version: 1,
        packages: BTreeMap::new(),
    };
    let mut current: Option<LockedPackage> = None;
    let flush = |cur: &mut Option<LockedPackage>, lock: &mut Lockfile| {
        if let Some(pkg) = cur.take() {
            lock.packages.insert(pkg.name.clone(), pkg);
        }
    };
    for (lineno, raw) in src.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            flush(&mut current, &mut lock);
            current = Some(LockedPackage {
                name: String::new(),
                version: String::new(),
                source: "registry".into(),
                registry: String::new(),
                sha256: String::new(),
                path: String::new(),
                dependencies: Vec::new(),
            });
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            perr(format!(
                "{}:{}: expected key = value",
                LOCK_FILE,
                lineno + 1
            ))
        })?;
        let key = key.trim();
        let value = value.trim();
        if current.is_none() {
            if key == "version" {
                lock.version = value
                    .parse::<u32>()
                    .map_err(|_| perr(format!("{}:{}: invalid version", LOCK_FILE, lineno + 1)))?;
            }
            continue;
        }
        let pkg = current.as_mut().unwrap();
        if key == "dependencies" {
            pkg.dependencies = parse_string_array(value)?;
        } else {
            let (val, rest) = parse_quoted(value).ok_or_else(|| {
                perr(format!(
                    "{}:{}: expected quoted value for {}",
                    LOCK_FILE,
                    lineno + 1,
                    key
                ))
            })?;
            if !rest.trim().is_empty() {
                return Err(perr(format!(
                    "{}:{}: trailing text after {}",
                    LOCK_FILE,
                    lineno + 1,
                    key
                )));
            }
            match key {
                "name" => pkg.name = val,
                "version" => pkg.version = val,
                "source" => pkg.source = val,
                "registry" => pkg.registry = val,
                "sha256" => pkg.sha256 = val,
                "path" => pkg.path = val,
                _ => {}
            }
        }
    }
    flush(&mut current, &mut lock);
    for (name, pkg) in &lock.packages {
        if name.is_empty() || pkg.version.is_empty() || pkg.sha256.is_empty() || pkg.path.is_empty()
        {
            return Err(perr(format!(
                "incomplete package entry '{}' in {}",
                name, LOCK_FILE
            )));
        }
        if pkg.sha256.len() != 64 || !pkg.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(perr(format!(
                "invalid sha256 for package '{}' in {}",
                name, LOCK_FILE
            )));
        }
        if !is_safe_relative_path(&pkg.path) {
            return Err(perr(format!(
                "unsafe package path '{}' for '{}' in {} (must stay inside project root)",
                pkg.path, name, LOCK_FILE
            )));
        }
    }
    Ok(lock)
}

fn is_safe_relative_path(p: &str) -> bool {
    let path = Path::new(p);
    if path.is_absolute() || p.is_empty() {
        return false;
    }
    let mut saw_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            _ => return false,
        }
    }
    saw_normal
}

// ---------------------------------------------------------------- discovery

pub fn find_lock_root(start: &Path) -> Option<PathBuf> {
    let abs = if start.is_absolute() {
        start.to_path_buf()
    } else {
        env::current_dir().ok()?.join(start)
    };
    let mut dir = if abs.is_dir() {
        abs
    } else {
        abs.parent()?.to_path_buf()
    };
    loop {
        if dir.join(LOCK_FILE).is_file() {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

pub fn is_package_name(target: &str) -> bool {
    !target.is_empty()
        && !target.contains('/')
        && !target.contains('\\')
        && !target.contains('.')
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Looks up a package in the lockfile rooted at `root`, verifies that its
/// vendored directory stays inside the project root (no `..`, absolute paths
/// or symlink escapes), and verifies the recorded SHA-256 checksum before it
/// can be imported. Missing lockfile or package returns `Ok(None)`; tampering
/// or checksum mismatch returns an explicit error (fail closed).
pub fn resolve_locked(root: &Path, name: &str) -> Result<Option<PathBuf>, WardError> {
    let lock_path = root.join(LOCK_FILE);
    let src = match fs::read_to_string(&lock_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(perr(format!(
                "cannot read '{}': {}",
                lock_path.display(),
                e
            )))
        }
    };
    let lock = parse_lockfile(&src)?;
    let Some(pkg) = lock.packages.get(name) else {
        return Ok(None);
    };
    let root_canon = fs::canonicalize(root).map_err(|e| {
        perr(format!(
            "cannot canonicalize project root '{}': {}",
            root.display(),
            e
        ))
    })?;
    let candidate = root.join(&pkg.path);
    let dir = fs::canonicalize(&candidate).map_err(|e| {
        perr(format!(
            "locked package '{}' is missing or unreadable at '{}': {}",
            name,
            candidate.display(),
            e
        ))
    })?;
    if !dir.starts_with(&root_canon) {
        return Err(perr(format!(
            "locked package '{}' path '{}' escapes project root",
            name, pkg.path
        )));
    }
    if !dir.is_dir() {
        return Err(perr(format!(
            "locked package '{}' path '{}' is not a directory",
            name, pkg.path
        )));
    }
    let actual = dir_checksum(&dir)?;
    if actual != pkg.sha256 {
        return Err(perr(format!(
            "checksum mismatch for imported package '{}@{}': lockfile {}, vendored {}",
            pkg.name, pkg.version, pkg.sha256, actual
        )));
    }
    Ok(Some(dir))
}

/// Resolves the entry module of a vendored package, rejecting entries that
/// escape the vendored package directory.
pub fn package_entry(pkg_dir: &Path, name: &str) -> Result<PathBuf, WardError> {
    let pkg_canon = fs::canonicalize(pkg_dir).map_err(|e| {
        perr(format!(
            "cannot canonicalize package '{}' directory '{}': {}",
            name,
            pkg_dir.display(),
            e
        ))
    })?;
    let manifest_path = pkg_dir.join(MANIFEST_FILE);
    if let Ok(src) = fs::read_to_string(&manifest_path) {
        if let Ok(m) = parse_manifest(&src) {
            if let Some(entry) = m.entry {
                let entry_path = Path::new(&entry);
                if entry_path.is_absolute()
                    || entry_path.components().any(|c| {
                        matches!(
                            c,
                            Component::ParentDir | Component::RootDir | Component::Prefix(_)
                        )
                    })
                {
                    return Err(perr(format!(
                        "package '{}' entry '{}' escapes the package directory",
                        name, entry
                    )));
                }
                let p = pkg_dir.join(entry_path);
                if p.is_file() {
                    let canon = fs::canonicalize(&p).map_err(|e| {
                        perr(format!(
                            "cannot canonicalize entry '{}' of package '{}': {}",
                            p.display(),
                            name,
                            e
                        ))
                    })?;
                    if !canon.starts_with(&pkg_canon) {
                        return Err(perr(format!(
                            "package '{}' entry '{}' escapes the package directory",
                            name, entry
                        )));
                    }
                    return Ok(canon);
                }
            }
        }
    }
    let candidates = [
        pkg_dir.join("src").join("lib.ward"),
        pkg_dir.join("lib.ward"),
        pkg_dir.join("src").join(format!("{}.ward", name)),
        pkg_dir.join(format!("{}.ward", name)),
    ];
    for c in &candidates {
        if c.is_file() {
            let canon = fs::canonicalize(c).map_err(|e| {
                perr(format!(
                    "cannot canonicalize entry '{}' of package '{}': {}",
                    c.display(),
                    name,
                    e
                ))
            })?;
            if !canon.starts_with(&pkg_canon) {
                return Err(perr(format!(
                    "package '{}' entry escapes the package directory",
                    name
                )));
            }
            return Ok(canon);
        }
    }
    Err(perr(format!(
        "package '{}' has no entry module (expected src/lib.ward or lib.ward)",
        name
    )))
}

// ---------------------------------------------------------------- semver

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Semver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Semver {
    pub fn parse(s: &str) -> Result<Self, WardError> {
        let s = s.trim().trim_start_matches('v');
        let mut parts = s.split('.');
        let major = parts
            .next()
            .and_then(|x| x.parse::<u64>().ok())
            .ok_or_else(|| perr(format!("invalid semver '{}'", s)))?;
        let minor = parts
            .next()
            .and_then(|x| x.parse::<u64>().ok())
            .unwrap_or(0);
        let patch = parts
            .next()
            .and_then(|x| x.parse::<u64>().ok())
            .unwrap_or(0);
        if parts.next().is_some() {
            return Err(perr(format!("invalid semver '{}'", s)));
        }
        Ok(Semver {
            major,
            minor,
            patch,
        })
    }
}

impl std::fmt::Display for Semver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

pub fn req_matches(req: &str, version: Semver) -> bool {
    let req = req.trim();
    if req == "*" || req.is_empty() {
        return true;
    }
    if let Some(rest) = req.strip_prefix('^') {
        let Ok(base) = Semver::parse(rest) else {
            return false;
        };
        if version < base {
            return false;
        }
        return if base.major > 0 {
            version.major == base.major
        } else if base.minor > 0 {
            version.major == 0 && version.minor == base.minor
        } else {
            version.major == 0 && version.minor == 0 && version.patch == base.patch
        };
    }
    if let Some(rest) = req.strip_prefix('~') {
        let Ok(base) = Semver::parse(rest) else {
            return false;
        };
        return version >= base && version.major == base.major && version.minor == base.minor;
    }
    let exact = req.strip_prefix('=').unwrap_or(req);
    match Semver::parse(exact) {
        Ok(v) => v == version,
        Err(_) => false,
    }
}

// ---------------------------------------------------------------- registry

pub fn default_registry() -> Result<PathBuf, WardError> {
    if let Ok(v) = env::var("WARD_REGISTRY") {
        if !v.trim().is_empty() {
            return Ok(PathBuf::from(v));
        }
    }
    let home = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .map_err(|_| perr("cannot determine home directory for default registry"))?;
    Ok(PathBuf::from(home).join(".ward").join("registry"))
}

pub fn list_versions(registry: &Path, name: &str) -> Result<Vec<Semver>, WardError> {
    let dir = registry.join(name);
    if !dir.is_dir() {
        return Err(perr(format!(
            "package '{}' not found in registry '{}'",
            name,
            registry.display()
        )));
    }
    let mut versions = Vec::new();
    for entry in fs::read_dir(&dir)
        .map_err(|e| perr(format!("cannot read registry package '{}': {}", name, e)))?
    {
        let entry = entry.map_err(|e| perr(e.to_string()))?;
        if !entry.path().is_dir() {
            continue;
        }
        let vname = entry.file_name().to_string_lossy().into_owned();
        if let Ok(v) = Semver::parse(&vname) {
            if entry.path().join(MANIFEST_FILE).is_file() {
                versions.push(v);
            }
        }
    }
    versions.sort();
    Ok(versions)
}

pub fn select_version(registry: &Path, name: &str, req: &str) -> Result<Semver, WardError> {
    let versions = list_versions(registry, name)?;
    versions
        .iter()
        .rev()
        .copied()
        .find(|v| req_matches(req, *v))
        .ok_or_else(|| {
            perr(format!(
                "no version of '{}' in '{}' satisfies requirement '{}' (available: {})",
                name,
                registry.display(),
                req,
                if versions.is_empty() {
                    "none".to_string()
                } else {
                    versions
                        .iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ))
        })
}

fn collect_files(
    dir: &Path,
    base: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), WardError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| perr(format!("cannot read '{}': {}", dir.display(), e)))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for p in entries {
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if name.starts_with('.') {
            continue;
        }
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| perr(format!("cannot stat '{}': {}", p.display(), e)))?;
        if meta.file_type().is_symlink() {
            return Err(perr(format!(
                "symlinks are not allowed in packages: '{}'",
                p.display()
            )));
        }
        if meta.is_dir() {
            collect_files(&p, base, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p));
        }
    }
    Ok(())
}

/// Deterministic content checksum over all package files (sorted relative
/// paths + contents, skipping dotfiles).
pub fn dir_checksum(dir: &Path) -> Result<String, WardError> {
    let mut files = Vec::new();
    collect_files(dir, dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut buf = Vec::new();
    for (rel, path) in &files {
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        let data =
            fs::read(path).map_err(|e| perr(format!("cannot read '{}': {}", path.display(), e)))?;
        buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
        buf.extend_from_slice(&data);
    }
    Ok(crypto::sha256_bytes(&buf))
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), WardError> {
    fs::create_dir_all(dst)
        .map_err(|e| perr(format!("cannot create '{}': {}", dst.display(), e)))?;
    for entry in
        fs::read_dir(src).map_err(|e| perr(format!("cannot read '{}': {}", src.display(), e)))?
    {
        let entry = entry.map_err(|e| perr(e.to_string()))?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let meta = fs::symlink_metadata(&from)
            .map_err(|e| perr(format!("cannot stat '{}': {}", from.display(), e)))?;
        if meta.file_type().is_symlink() {
            return Err(perr(format!(
                "symlinks are not allowed in packages: '{}'",
                from.display()
            )));
        }
        if meta.is_dir() {
            copy_dir(&from, &to)?;
        } else {
            fs::copy(&from, &to)
                .map_err(|e| perr(format!("cannot copy '{}': {}", from.display(), e)))?;
        }
    }
    Ok(())
}

struct Resolved {
    version: Semver,
    registry: PathBuf,
    manifest: Manifest,
    checksum: String,
    deps: Vec<String>,
}

struct Resolver<'a> {
    default_registry: &'a Path,
    selected: BTreeMap<String, Resolved>,
    stack: Vec<String>,
}

impl<'a> Resolver<'a> {
    fn resolve_dep(&mut self, name: &str, spec: &DepSpec) -> Result<(), WardError> {
        let registry = match &spec.registry {
            Some(r) => {
                let p = PathBuf::from(r);
                if p.is_absolute() {
                    p
                } else {
                    self.default_registry.join(p)
                }
            }
            None => self.default_registry.to_path_buf(),
        };
        let version = select_version(&registry, name, &spec.version)?;
        if let Some(existing) = self.selected.get(name) {
            if existing.version != version {
                return Err(perr(format!(
                    "version conflict for '{}': {} already selected, {} requested",
                    name, existing.version, version
                )));
            }
            return Ok(());
        }
        if self.stack.iter().any(|s| s == name) {
            return Err(perr(format!(
                "dependency cycle detected: {} -> {}",
                self.stack.join(" -> "),
                name
            )));
        }
        let pkg_dir = registry.join(name).join(version.to_string());
        let manifest_src = fs::read_to_string(pkg_dir.join(MANIFEST_FILE)).map_err(|e| {
            perr(format!(
                "package '{}@{}' in '{}' has no readable {}: {}",
                name,
                version,
                registry.display(),
                MANIFEST_FILE,
                e
            ))
        })?;
        let manifest = parse_manifest(&manifest_src)?;
        if !manifest.name.is_empty() && manifest.name != name {
            return Err(perr(format!(
                "manifest name '{}' does not match registry directory '{}'",
                manifest.name, name
            )));
        }
        if !manifest.version.is_empty() && Semver::parse(&manifest.version).ok() != Some(version) {
            return Err(perr(format!(
                "manifest version '{}' of '{}' does not match directory version {}",
                manifest.version, name, version
            )));
        }
        let checksum = dir_checksum(&pkg_dir)?;
        let deps: Vec<String> = manifest.dependencies.keys().cloned().collect();
        let dep_specs = manifest.dependencies.clone();
        self.stack.push(name.to_string());
        for (dep_name, dep_spec) in &dep_specs {
            self.resolve_dep(dep_name, dep_spec)?;
        }
        self.stack.pop();
        self.selected.insert(
            name.to_string(),
            Resolved {
                version,
                registry,
                manifest,
                checksum,
                deps,
            },
        );
        Ok(())
    }
}

#[derive(Debug)]
pub struct InstallReport {
    pub packages: Vec<(String, String, String)>,
    pub lockfile: Lockfile,
}

pub fn resolve_and_vendor(
    project_dir: &Path,
    manifest: &Manifest,
    registry_override: Option<&Path>,
) -> Result<InstallReport, WardError> {
    let default_reg = match registry_override {
        Some(p) => p.to_path_buf(),
        None => default_registry()?,
    };
    if !default_reg.is_dir() {
        return Err(perr(format!(
            "registry directory '{}' does not exist (set WARD_REGISTRY or pass --registry)",
            default_reg.display()
        )));
    }
    let mut resolver = Resolver {
        default_registry: &default_reg,
        selected: BTreeMap::new(),
        stack: Vec::new(),
    };
    for (name, spec) in &manifest.dependencies {
        resolver.resolve_dep(name, spec)?;
    }
    let packages_dir = project_dir.join(PACKAGES_DIR);
    fs::create_dir_all(&packages_dir)
        .map_err(|e| perr(format!("cannot create '{}': {}", packages_dir.display(), e)))?;
    let mut lock = Lockfile {
        version: 1,
        packages: BTreeMap::new(),
    };
    let mut report_rows = Vec::new();
    for (name, res) in &resolver.selected {
        let rel_path = format!("{}/{}-{}", PACKAGES_DIR, name, res.version);
        let dst = project_dir.join(&rel_path);
        if dst.exists() {
            let _ = fs::remove_dir_all(&dst);
        }
        let src = res.registry.join(name).join(res.version.to_string());
        copy_dir(&src, &dst)?;
        let vendored_sum = dir_checksum(&dst)?;
        if vendored_sum != res.checksum {
            return Err(perr(format!(
                "checksum mismatch while vendoring '{}@{}'",
                name, res.version
            )));
        }
        lock.packages.insert(
            name.clone(),
            LockedPackage {
                name: name.clone(),
                version: res.version.to_string(),
                source: "registry".into(),
                registry: res.registry.to_string_lossy().into_owned(),
                sha256: res.checksum.clone(),
                path: rel_path,
                dependencies: res.deps.clone(),
            },
        );
        let entry = res
            .manifest
            .entry
            .clone()
            .unwrap_or_else(|| "src/lib.ward".to_string());
        report_rows.push((name.clone(), res.version.to_string(), entry));
    }
    let _ = manifest;
    Ok(InstallReport {
        packages: report_rows,
        lockfile: lock,
    })
}

// ---------------------------------------------------------------- commands

pub fn cmd_init(dir: &Path, name: Option<&str>) -> Result<String, WardError> {
    fs::create_dir_all(dir)
        .map_err(|e| perr(format!("cannot create '{}': {}", dir.display(), e)))?;
    let manifest_path = dir.join(MANIFEST_FILE);
    if manifest_path.exists() {
        return Err(perr(format!(
            "{} already exists in '{}'",
            MANIFEST_FILE,
            dir.display()
        )));
    }
    let default_name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_else(|| "package".to_string());
    let name = name.unwrap_or(&default_name);
    if !is_package_name(name) {
        return Err(perr(format!(
            "invalid package name '{}' (use letters, digits, '_' or '-')",
            name
        )));
    }
    let manifest = Manifest {
        name: name.to_string(),
        version: "0.1.0".into(),
        entry: None,
        dependencies: BTreeMap::new(),
    };
    fs::write(&manifest_path, render_manifest(&manifest))
        .map_err(|e| perr(format!("cannot write {}: {}", manifest_path.display(), e)))?;
    let src_dir = dir.join("src");
    fs::create_dir_all(&src_dir).map_err(|e| perr(format!("cannot create src: {}", e)))?;
    let lib_path = src_dir.join("lib.ward");
    if !lib_path.exists() {
        fs::write(
            &lib_path,
            format!(
                "// {} v0.1.0\npub fn hello() {{ return \"hello from {}\" }}\n",
                name, name
            ),
        )
        .map_err(|e| perr(format!("cannot write {}: {}", lib_path.display(), e)))?;
    }
    Ok(format!(
        "initialized package '{}' in {}",
        name,
        dir.display()
    ))
}

pub fn load_manifest(project_dir: &Path) -> Result<Manifest, WardError> {
    let path = project_dir.join(MANIFEST_FILE);
    let src = fs::read_to_string(&path).map_err(|e| {
        perr(format!(
            "cannot read '{}': {} (run `ward pkg init` first)",
            path.display(),
            e
        ))
    })?;
    parse_manifest(&src)
}

pub fn cmd_add(
    project_dir: &Path,
    spec: &str,
    registry_override: Option<&Path>,
    install: bool,
) -> Result<String, WardError> {
    let (name, version) = match spec.split_once('@') {
        Some((n, v)) => (n.to_string(), v.to_string()),
        None => (spec.to_string(), "*".to_string()),
    };
    if !is_package_name(&name) {
        return Err(perr(format!("invalid package name '{}'", name)));
    }
    let mut manifest = load_manifest(project_dir)?;
    let reg_path = match registry_override {
        Some(p) => Some(p.to_path_buf()),
        None => Some(default_registry()?),
    };
    // Validate the requested version exists before editing the manifest.
    if let Some(reg) = &reg_path {
        let _ = select_version(reg, &name, &version)?;
    }
    manifest.dependencies.insert(
        name.clone(),
        DepSpec {
            version: version.clone(),
            registry: None,
        },
    );
    let manifest_path = project_dir.join(MANIFEST_FILE);
    fs::write(&manifest_path, render_manifest(&manifest))
        .map_err(|e| perr(format!("cannot write {}: {}", manifest_path.display(), e)))?;
    let mut msg = format!("added {} = \"{}\"", name, version);
    if install {
        let report = cmd_install(project_dir, registry_override)?;
        msg.push('\n');
        msg.push_str(&report);
    }
    Ok(msg)
}

pub fn cmd_install(
    project_dir: &Path,
    registry_override: Option<&Path>,
) -> Result<String, WardError> {
    let manifest = load_manifest(project_dir)?;
    let report = resolve_and_vendor(project_dir, &manifest, registry_override)?;
    let lock_path = project_dir.join(LOCK_FILE);
    fs::write(&lock_path, render_lockfile(&report.lockfile))
        .map_err(|e| perr(format!("cannot write {}: {}", lock_path.display(), e)))?;
    let mut out = format!(
        "installed {} package(s) into {} ({} updated)\n",
        report.lockfile.packages.len(),
        project_dir.join(".ward").display(),
        LOCK_FILE
    );
    for (name, ver, entry) in &report.packages {
        out.push_str(&format!(
            "  {} v{} -> {} ({})\n",
            name, ver, entry, PACKAGES_DIR
        ));
    }
    Ok(out.trim_end().to_string())
}

pub fn cmd_verify(project_dir: &Path) -> Result<String, WardError> {
    let lock_path = project_dir.join(LOCK_FILE);
    let src = fs::read_to_string(&lock_path).map_err(|e| {
        perr(format!(
            "cannot read '{}': {} (run `ward pkg install`)",
            lock_path.display(),
            e
        ))
    })?;
    let lock = parse_lockfile(&src)?;
    let mut checked = 0usize;
    for pkg in lock.packages.values() {
        let dir = project_dir.join(&pkg.path);
        if !dir.is_dir() {
            return Err(perr(format!(
                "package '{}' is missing from '{}' (run `ward pkg install`)",
                pkg.name,
                dir.display()
            )));
        }
        let actual = dir_checksum(&dir)?;
        if actual != pkg.sha256 {
            return Err(perr(format!(
                "checksum mismatch for '{}@{}': lockfile {}, vendored {}",
                pkg.name, pkg.version, pkg.sha256, actual
            )));
        }
        checked += 1;
    }
    Ok(format!(
        "ok: {} package(s) verified against {}",
        checked, LOCK_FILE
    ))
}

pub fn cmd_list(project_dir: &Path) -> Result<String, WardError> {
    let manifest = load_manifest(project_dir)?;
    let lock = fs::read_to_string(project_dir.join(LOCK_FILE))
        .ok()
        .and_then(|s| parse_lockfile(&s).ok());
    let mut out = format!(
        "{} v{}{}\n",
        manifest.name,
        manifest.version,
        manifest
            .entry
            .as_ref()
            .map(|e| format!(" (entry {})", e))
            .unwrap_or_default()
    );
    if manifest.dependencies.is_empty() {
        out.push_str("  (no dependencies)");
        return Ok(out);
    }
    for (name, dep) in &manifest.dependencies {
        let pinned = lock
            .as_ref()
            .and_then(|l| l.packages.get(name))
            .map(|p| format!(" -> {} [{}]", p.version, p.sha256));
        out.push_str(&format!(
            "  {} = {}{}\n",
            name,
            dep.version,
            pinned.unwrap_or_else(|| " (not installed)".to_string())
        ));
    }
    Ok(out.trim_end().to_string())
}
