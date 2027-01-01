//! Minimal module loader for `import "path.ward"` lines.
//!
//! Resolves relative imports against the importing file's directory with cycle
//! detection and bounded depth (16). `allow ...` declarations are only valid in
//! the entry file (hoisted to the top there so the top-of-file invariant still
//! holds); imported modules cannot declare capabilities, preventing capability
//! confusion/authority expansion through dependency imports. Bare package
//! imports are resolved through the lockfile with path containment and SHA-256
//! verification before any vendored code is loaded.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::ast::WardError;

const MAX_IMPORT_DEPTH: usize = 16;

/// Loads `path` and expands top-level `import "..."` directives recursively.
pub fn load_with_imports(path: &Path) -> Result<String, WardError> {
    let raw_full = fs::read_to_string(path).map_err(|e| {
        WardError::runtime("io", format!("cannot read '{}': {}", path.display(), e))
    })?;
    load_with_imports_from_source(path, &raw_full)
}

/// Expands top-level `import "..."` directives recursively using the already-read
/// entry file source (avoiding a second disk read / TOCTOU after SHA-256 verification).
pub fn load_with_imports_from_source(path: &Path, entry_raw: &str) -> Result<String, WardError> {
    let raw = entry_raw.trim_start_matches('\u{feff}');
    if !raw.lines().any(|l| parse_import_line(l.trim()).is_some()) {
        return Ok(raw.to_string());
    }
    let project_root = crate::registry::find_lock_root(path);
    let mut visiting = HashSet::new();
    let mut loaded = HashSet::new();
    let mut allows = Vec::new();
    let mut body = Vec::new();
    load_file(
        path,
        0,
        Some(raw),
        project_root.as_deref(),
        &mut visiting,
        &mut loaded,
        &mut allows,
        &mut body,
    )?;

    let mut out = String::new();
    for line in allows {
        out.push_str(&line);
        out.push('\n');
    }
    for line in body {
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn load_file(
    path: &Path,
    depth: usize,
    entry_override: Option<&str>,
    project_root: Option<&Path>,
    visiting: &mut HashSet<PathBuf>,
    loaded: &mut HashSet<PathBuf>,
    allows: &mut Vec<String>,
    body: &mut Vec<String>,
) -> Result<(), WardError> {
    if depth > MAX_IMPORT_DEPTH {
        return Err(WardError::runtime(
            "import",
            format!("import depth exceeded limit ({})", MAX_IMPORT_DEPTH),
        ));
    }
    let canon = fs::canonicalize(path).map_err(|e| {
        WardError::runtime(
            "io",
            format!("cannot resolve module '{}': {}", path.display(), e),
        )
    })?;
    if loaded.contains(&canon) {
        return Ok(());
    }
    if !visiting.insert(canon.clone()) {
        return Err(WardError::runtime(
            "import",
            format!("cyclic import detected: '{}'", path.display()),
        ));
    }

    let owned_src;
    let src = if let Some(s) = entry_override {
        s
    } else {
        owned_src = fs::read_to_string(&canon).map_err(|e| {
            WardError::runtime("io", format!("cannot read '{}': {}", path.display(), e))
        })?;
        owned_src.trim_start_matches('\u{feff}')
    };
    let base_dir = canon.parent().unwrap_or_else(|| Path::new("."));

    let mut seen_code = false;
    for raw_line in src.lines() {
        let trimmed = raw_line.trim();
        if let Some(target) = parse_import_line(trimmed) {
            let mut next = PathBuf::from(target);
            if crate::registry::is_package_name(target) {
                let resolved = match project_root {
                    Some(root) => crate::registry::resolve_locked(root, target)?,
                    None => None,
                };
                if let Some(pkg_dir) = resolved {
                    next = crate::registry::package_entry(&pkg_dir, target)?;
                } else {
                    if !next.is_absolute() {
                        next = base_dir.join(next);
                    }
                    if next.extension().is_none() {
                        next.set_extension("ward");
                    }
                }
            } else {
                if !next.is_absolute() {
                    next = base_dir.join(next);
                }
                if next.extension().is_none() {
                    next.set_extension("ward");
                }
            }
            load_file(
                &next,
                depth + 1,
                None,
                project_root,
                visiting,
                loaded,
                allows,
                body,
            )?;
        } else if trimmed.starts_with("allow ") {
            if depth > 0 {
                return Err(WardError::runtime(
                    "import",
                    format!(
                        "imported module '{}' may not declare capabilities; declare allow only in the entry file",
                        path.display()
                    ),
                ));
            }
            if !seen_code {
                if !allows.iter().any(|a| a == trimmed) {
                    allows.push(trimmed.to_string());
                }
            } else {
                seen_code = true;
                body.push(raw_line.to_string());
            }
        } else {
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//") {
                seen_code = true;
            }
            body.push(raw_line.to_string());
        }
    }

    visiting.remove(&canon);
    loaded.insert(canon);
    Ok(())
}

fn parse_import_line(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("import")?.trim_start();
    if rest.is_empty() {
        return None;
    }
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(quote)?;
    let path = &inner[..end];
    let after = inner[end + 1..].trim();
    if !after.is_empty() && !after.starts_with('#') && !after.starts_with("//") {
        return None;
    }
    if path.is_empty() {
        return None;
    }
    Some(path)
}
