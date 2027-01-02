//! PowerShell capability firewall and constrained Runspace bootstrap generator.
//!
//! Enforces fail-closed, deny-by-default allowlists for PowerShell modules and
//! cmdlets, validates identifiers against command-injection characters, and
//! emits a PowerShell script that constructs a restricted `InitialSessionState`
//! runspace (defaulting to `ConstrainedLanguage` mode).

/// Dangerous cmdlets and built-in aliases removed from the generated
/// `InitialSessionState` unless explicitly granted by exact name.
pub const DANGEROUS_CMDLETS: &[&str] = &[
    "Invoke-Expression",
    "iex",
    "Add-Type",
    "Invoke-Command",
    "icm",
    "Start-Process",
    "saps",
    "New-Object",
    "Invoke-WebRequest",
    "iwr",
    "Invoke-RestMethod",
    "irm",
    "Remove-Item",
    "rm",
    "Set-ExecutionPolicy",
    "Import-Module",
    "ipmo",
];

/// Declarative capability policy for a PowerShell Runspace.
///
/// Defaults are fail-closed: no modules allowed, no cmdlets allowed,
/// `ConstrainedLanguage` mode enforced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsPolicy {
    pub allow_modules: Vec<String>,
    pub allow_cmdlets: Vec<String>,
    pub allow_full_language: bool,
    pub dry_run: bool,
}

/// Returns true if `c` is safe inside a PowerShell cmdlet or module name.
#[inline]
fn is_safe_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

/// Validates a concrete PowerShell cmdlet or module identifier (no wildcards).
///
/// Rejects empty strings, whitespace, wildcards, and any command-injection
/// characters (`'`, `"`, `;`, `` ` ``, `$`, `\r`, `\n`, `\0`, etc.).
pub fn validate_identifier(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("empty PowerShell identifier".to_string());
    }
    for c in name.chars() {
        if !is_safe_ident_char(c) {
            return Err(format!(
                "invalid character {:?} in PowerShell identifier {:?}",
                c, name
            ));
        }
    }
    Ok(())
}

/// Validates an allowlist pattern entry.
///
/// Permits an optional leading `*` and/or trailing `*`, with a non-empty core
/// consisting strictly of safe identifier characters. Rejects bare `*`,
/// interior wildcards, and all command-injection characters.
pub fn validate_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("empty PowerShell allowlist pattern".to_string());
    }
    let core = pattern.strip_prefix('*').unwrap_or(pattern);
    let core = core.strip_suffix('*').unwrap_or(core);
    if core.is_empty() {
        return Err(format!(
            "wildcard-only pattern {:?} is not allowed; specify a prefix or suffix",
            pattern
        ));
    }
    for c in core.chars() {
        if !is_safe_ident_char(c) {
            return Err(format!(
                "invalid character {:?} in PowerShell allowlist pattern {:?}",
                c, pattern
            ));
        }
    }
    Ok(())
}

/// Matches `name` against a validated `pattern` (ASCII case-insensitive).
fn pattern_matches(pattern: &str, name: &str) -> bool {
    if validate_pattern(pattern).is_err() || validate_identifier(name).is_err() {
        return false;
    }
    let p = pattern.to_ascii_lowercase();
    let n = name.to_ascii_lowercase();
    match (p.strip_prefix('*'), p.strip_suffix('*')) {
        (Some(_), Some(_)) => {
            let core = &p[1..p.len() - 1];
            n.contains(core)
        }
        (Some(suffix), None) => n.ends_with(suffix),
        (None, Some(prefix)) => n.starts_with(prefix),
        (None, None) => n == p,
    }
}

/// Formats a validated Rust slice as a PowerShell single-quoted string array.
fn ps_string_array(items: &[String]) -> String {
    if items.is_empty() {
        return "@()".to_string();
    }
    let inner = items
        .iter()
        .map(|s| format!("'{}'", s))
        .collect::<Vec<_>>()
        .join(", ");
    format!("@({})", inner)
}

fn ps_dangerous_array() -> String {
    let inner = DANGEROUS_CMDLETS
        .iter()
        .map(|s| format!("'{}'", s))
        .collect::<Vec<_>>()
        .join(", ");
    format!("@({})", inner)
}

/// Returns true if `cmdlet` is in [`DANGEROUS_CMDLETS`] (ASCII case-insensitive).
#[inline]
fn is_dangerous_cmdlet(cmdlet: &str) -> bool {
    DANGEROUS_CMDLETS
        .iter()
        .any(|d| d.eq_ignore_ascii_case(cmdlet))
}

/// Extracts unique `Verb-Noun` style cmdlet tokens and known dangerous
/// single-word aliases from a script/command string for `--dry-run` auditing.
fn extract_cmdlet_candidates(script: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for raw in script.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        let is_verb_noun = raw.contains('-')
            && raw.len() >= 3
            && raw.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && raw
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && !raw.starts_with('-');
        let is_dangerous_token = !raw.is_empty() && is_dangerous_cmdlet(raw);
        if (is_verb_noun || is_dangerous_token)
            && !found
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(raw))
        {
            found.push(raw.to_string());
        }
    }
    found
}

impl PsPolicy {
    /// Returns a fail-closed default policy (`ConstrainedLanguage`, empty allowlists).
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates all configured module and cmdlet patterns.
    pub fn validate(&self) -> Result<(), String> {
        for m in &self.allow_modules {
            validate_pattern(m)?;
        }
        for c in &self.allow_cmdlets {
            validate_pattern(c)?;
        }
        Ok(())
    }

    /// Returns `Ok(())` if `cmdlet` is valid and explicitly matched by
    /// `allow_cmdlets` (ASCII case-insensitive). Fail-closed by default.
    ///
    /// Cmdlets and aliases in [`DANGEROUS_CMDLETS`] are only permitted when
    /// granted by exact name (never via wildcard patterns).
    pub fn check_cmdlet(&self, cmdlet: &str) -> Result<(), String> {
        validate_identifier(cmdlet)?;
        if is_dangerous_cmdlet(cmdlet) {
            if self.is_exact_cmdlet_allowed(cmdlet) {
                return Ok(());
            }
            return Err(format!(
                "ps capability denied: dangerous cmdlet '{}' requires an exact grant",
                cmdlet
            ));
        }
        if self
            .allow_cmdlets
            .iter()
            .any(|pat| pattern_matches(pat, cmdlet))
        {
            Ok(())
        } else {
            Err(format!(
                "ps capability denied: cmdlet '{}' is not allowed",
                cmdlet
            ))
        }
    }

    /// Returns `Ok(())` if `module` is valid and explicitly matched by
    /// `allow_modules` (ASCII case-insensitive). Fail-closed by default.
    pub fn check_module(&self, module: &str) -> Result<(), String> {
        validate_identifier(module)?;
        if self
            .allow_modules
            .iter()
            .any(|pat| pattern_matches(pat, module))
        {
            Ok(())
        } else {
            Err(format!(
                "ps capability denied: module '{}' is not allowed",
                module
            ))
        }
    }

    /// Returns true if `cmdlet` was explicitly granted by exact name (not wildcard).
    fn is_exact_cmdlet_allowed(&self, cmdlet: &str) -> bool {
        self.allow_cmdlets
            .iter()
            .any(|pat| validate_identifier(pat).is_ok() && pat.eq_ignore_ascii_case(cmdlet))
    }

    /// Generates a PowerShell script that constructs and opens a restricted
    /// `InitialSessionState` runspace enforcing this policy.
    ///
    /// Fails if any module or cmdlet entry contains invalid or injection characters.
    pub fn build_runspace_bootstrap(&self) -> Result<String, String> {
        self.validate()?;

        let lang_mode = if self.allow_full_language {
            "FullLanguage"
        } else {
            "ConstrainedLanguage"
        };

        let modules_arr = ps_string_array(&self.allow_modules);
        let cmdlets_arr = ps_string_array(&self.allow_cmdlets);
        let dangerous_arr = ps_dangerous_array();
        let exact_cmdlets: Vec<String> = self
            .allow_cmdlets
            .iter()
            .filter(|p| validate_identifier(p).is_ok())
            .cloned()
            .collect();
        let exact_arr = ps_string_array(&exact_cmdlets);

        let script = format!(
            r#"# Ward PowerShell Capability Firewall bootstrap
# language-mode: {lang_mode}
# dry-run: {dry_run}
$ErrorActionPreference = 'Stop'

$wardAllowedModules = {modules_arr}
$wardAllowedCmdlets = {cmdlets_arr}
$wardExactCmdlets = {exact_arr}
$wardDangerousCmdlets = {dangerous_arr}

$iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
$iss.LanguageMode = [System.Management.Automation.PSLanguageMode]::{lang_mode}

# Import explicitly allowlisted modules (expanding wildcard patterns via -ListAvailable).
if ($wardAllowedModules.Count -gt 0) {{
    $wardModulesToImport = New-Object 'System.Collections.Generic.List[string]'
    foreach ($pat in $wardAllowedModules) {{
        if ($pat.Contains('*')) {{
            Get-Module -ListAvailable | Where-Object {{ $_.Name -like $pat }} | ForEach-Object {{
                if (-not $wardModulesToImport.Contains($_.Name)) {{
                    $wardModulesToImport.Add($_.Name)
                }}
            }}
        }} elseif (-not $wardModulesToImport.Contains($pat)) {{
            $wardModulesToImport.Add($pat)
        }}
    }}
    if ($wardModulesToImport.Count -gt 0) {{
        foreach ($m in $wardModulesToImport) {{
            $iss.ImportPSModule(@($m))
        }}
    }}
}}

# Remove dangerous defaults (and aliases pointing to them) unless explicitly granted by exact name.
$wardToRemove = New-Object 'System.Collections.Generic.List[object]'
foreach ($entry in $iss.Commands) {{
    $isDangerous = $false
    $targetDangerous = $null
    foreach ($d in $wardDangerousCmdlets) {{
        if ($entry.Name -ieq $d) {{
            $isDangerous = $true
            break
        }}
    }}
    if (-not $isDangerous -and $entry -is [System.Management.Automation.Runspaces.SessionStateAliasEntry]) {{
        foreach ($d in $wardDangerousCmdlets) {{
            if ($entry.Definition -ieq $d) {{
                $isDangerous = $true
                $targetDangerous = $d
                break
            }}
        }}
    }}
    if ($isDangerous) {{
        $explicitlyAllowed = $false
        foreach ($e in $wardExactCmdlets) {{
            if ($entry.Name -ieq $e -or ($null -ne $targetDangerous -and $targetDangerous -ieq $e)) {{
                $explicitlyAllowed = $true
                break
            }}
        }}
        if (-not $explicitlyAllowed) {{
            $wardToRemove.Add($entry)
        }}
    }}
}}
foreach ($entry in $wardToRemove) {{
    [void]$iss.Commands.Remove($entry.Name, $entry.GetType())
}}

# Hide all commands not matched by allow_cmdlets or allow_modules.
foreach ($entry in $iss.Commands) {{
    $allowed = $false
    foreach ($pat in $wardAllowedCmdlets) {{
        if ($entry.Name -like $pat) {{
            $allowed = $true
            break
        }}
    }}
    $modName = $entry.ModuleName
    if ([string]::IsNullOrEmpty($modName) -and $null -ne $entry.PSSnapIn) {{
        $modName = $entry.PSSnapIn.Name
    }}
    if (-not $allowed -and -not [string]::IsNullOrEmpty($modName)) {{
        foreach ($mpat in $wardAllowedModules) {{
            if ($modName -like $mpat) {{
                $allowed = $true
                break
            }}
        }}
    }}
    if (-not $allowed) {{
        $entry.Visibility = [System.Management.Automation.SessionStateEntryVisibility]::Private
    }}
}}

$runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
$runspace.Open()
"#,
            lang_mode = lang_mode,
            dry_run = self.dry_run,
            modules_arr = modules_arr,
            cmdlets_arr = cmdlets_arr,
            exact_arr = exact_arr,
            dangerous_arr = dangerous_arr,
        );

        Ok(script)
    }

    /// Produces a readable `--dry-run` audit report for a target script or command.
    pub fn dry_run_plan(&self, script_or_cmd: &str) -> String {
        let mut out = String::new();
        out.push_str("=== Ward PowerShell Firewall Audit ===\n");
        out.push_str(&format!(
            "Mode:          {}\n",
            if self.dry_run { "DRY-RUN" } else { "ENFORCE" }
        ));
        out.push_str(&format!(
            "LanguageMode:  {}\n",
            if self.allow_full_language {
                "FullLanguage"
            } else {
                "ConstrainedLanguage"
            }
        ));
        if let Err(e) = self.validate() {
            out.push_str(&format!("Policy Error:  {}\n", e));
        }
        out.push_str(&format!(
            "Allow Modules: {}\n",
            if self.allow_modules.is_empty() {
                "(none)".to_string()
            } else {
                self.allow_modules.join(", ")
            }
        ));
        out.push_str(&format!(
            "Allow Cmdlets: {}\n",
            if self.allow_cmdlets.is_empty() {
                "(none)".to_string()
            } else {
                self.allow_cmdlets.join(", ")
            }
        ));

        let granted_dangerous: Vec<&str> = DANGEROUS_CMDLETS
            .iter()
            .copied()
            .filter(|d| self.is_exact_cmdlet_allowed(d))
            .collect();
        if granted_dangerous.is_empty() {
            out.push_str("Dangerous:     all blocked by default\n");
        } else {
            out.push_str(&format!(
                "Dangerous:     EXPLICITLY ALLOWED: {}\n",
                granted_dangerous.join(", ")
            ));
        }

        let candidates = extract_cmdlet_candidates(script_or_cmd);
        if !candidates.is_empty() {
            out.push_str("Detected Cmdlets:\n");
            for cmd in candidates {
                let status = if self.check_cmdlet(&cmd).is_ok() {
                    "ALLOW"
                } else {
                    "DENY"
                };
                out.push_str(&format!("  [{}] {}\n", status, cmd));
            }
        }

        out.push_str("Command Preview:\n");
        for line in script_or_cmd.lines() {
            out.push_str("  | ");
            out.push_str(line);
            out.push('\n');
        }
        if script_or_cmd.is_empty() {
            out.push_str("  | (empty)\n");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_fail_closed() {
        let p = PsPolicy::new();
        assert!(!p.allow_full_language);
        assert!(p.allow_modules.is_empty());
        assert!(p.allow_cmdlets.is_empty());
        assert!(p.check_cmdlet("Get-Date").is_err());
        assert!(p.check_module("ActiveDirectory").is_err());
    }

    #[test]
    fn identifier_validation_rejects_injection_chars() {
        let bad = [
            "",
            "Get-Date;whoami",
            "Get-Date'",
            "Get-Date\"",
            "Get-Date`n",
            "$env:PATH",
            "Get-Date\nwhoami",
            "Get-Date\r\n",
            "Get-Date\0",
            "Get Date",
            "Get-Date|Out-File",
            "Get-*",
            "*",
        ];
        for s in bad {
            assert!(
                validate_identifier(s).is_err(),
                "expected identifier {:?} to be rejected",
                s
            );
        }
        assert!(validate_identifier("Get-Date").is_ok());
        assert!(validate_identifier("Microsoft.Graph.Users").is_ok());
        assert!(validate_identifier("My_Module_1").is_ok());
    }

    #[test]
    fn pattern_validation_allows_prefix_suffix_only() {
        assert!(validate_pattern("Get-*").is_ok());
        assert!(validate_pattern("*-AzVM").is_ok());
        assert!(validate_pattern("*Graph*").is_ok());
        assert!(validate_pattern("Get-Date").is_ok());

        for bad in [
            "",
            "*",
            "**",
            "Get-*-VM",
            "Get-*;whoami",
            "Get-'*",
            "Get-\"*",
            "Get-`*",
            "Get-$*",
            "Get-\n*",
            "Get-\0*",
        ] {
            assert!(
                validate_pattern(bad).is_err(),
                "expected pattern {:?} to be rejected",
                bad
            );
        }
    }

    #[test]
    fn check_cmdlet_and_module_case_insensitive_and_wildcards() {
        let p = PsPolicy {
            allow_modules: vec!["Microsoft.Graph.*".to_string(), "Az.Accounts".to_string()],
            allow_cmdlets: vec![
                "Get-Date".to_string(),
                "Get-Az*".to_string(),
                "*-Status".to_string(),
            ],
            allow_full_language: false,
            dry_run: false,
        };

        assert!(p.check_cmdlet("get-date").is_ok());
        assert!(p.check_cmdlet("GET-DATE").is_ok());
        assert!(p.check_cmdlet("Get-AzVM").is_ok());
        assert!(p.check_cmdlet("get-service-status").is_ok());
        assert!(p.check_cmdlet("Remove-Item").is_err());
        assert!(p.check_cmdlet("Get-Date;id").is_err());

        assert!(p.check_module("az.accounts").is_ok());
        assert!(p.check_module("microsoft.graph.users").is_ok());
        assert!(p.check_module("ActiveDirectory").is_err());
        assert!(p.check_module("Az.Accounts;whoami").is_err());
    }

    #[test]
    fn bootstrap_defaults_to_constrained_language_and_blocks_dangerous() {
        let p = PsPolicy {
            allow_modules: vec!["Microsoft.PowerShell.Utility".to_string()],
            allow_cmdlets: vec!["Get-Date".to_string()],
            allow_full_language: false,
            dry_run: true,
        };
        let script = p.build_runspace_bootstrap().unwrap();
        assert!(script.contains("PSLanguageMode]::ConstrainedLanguage"));
        assert!(script.contains("'Microsoft.PowerShell.Utility'"));
        assert!(script.contains("'Get-Date'"));
        assert!(script.contains("'Invoke-Expression'"));
        assert!(script.contains("'Add-Type'"));
        assert!(script.contains("# dry-run: true"));
        assert!(script.contains(
            "Visibility = [System.Management.Automation.SessionStateEntryVisibility]::Private"
        ));
    }

    #[test]
    fn bootstrap_full_language_and_rejects_bad_policy() {
        let ok = PsPolicy {
            allow_full_language: true,
            ..PsPolicy::default()
        };
        assert!(ok
            .build_runspace_bootstrap()
            .unwrap()
            .contains("PSLanguageMode]::FullLanguage"));

        let bad = PsPolicy {
            allow_cmdlets: vec!["Get-Date'; Write-Host pwned #".to_string()],
            ..PsPolicy::default()
        };
        assert!(bad.build_runspace_bootstrap().is_err());
    }

    #[test]
    fn dry_run_plan_reports_allow_and_deny() {
        let p = PsPolicy {
            allow_modules: vec!["Az.Compute".to_string()],
            allow_cmdlets: vec!["Get-AzVM".to_string()],
            allow_full_language: false,
            dry_run: true,
        };
        let report = p.dry_run_plan("Get-AzVM | Remove-Item -Force");
        assert!(report.contains("Mode:          DRY-RUN"));
        assert!(report.contains("LanguageMode:  ConstrainedLanguage"));
        assert!(report.contains("Az.Compute"));
        assert!(report.contains("[ALLOW] Get-AzVM"));
        assert!(report.contains("[DENY] Remove-Item"));
        assert!(report.contains("Dangerous:     all blocked by default"));
    }

    #[test]
    #[ignore = "requires pwsh or powershell on PATH"]
    fn bootstrap_parses_cleanly_in_local_pwsh() {
        let p = PsPolicy {
            allow_modules: vec![],
            allow_cmdlets: vec!["Get-Date".to_string()],
            allow_full_language: false,
            dry_run: false,
        };
        let bootstrap = p.build_runspace_bootstrap().unwrap();
        // Parse-only check using PowerShell's AST parser (no side effects).
        let check_cmd = format!(
            "$err = $null; $null = [System.Management.Automation.Language.Parser]::ParseInput(@'\n{}\n'@, [ref]$null, [ref]$err); if ($err.Count -gt 0) {{ $err | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}",
            bootstrap
        );

        let shell = if std::process::Command::new("pwsh")
            .arg("-NoProfile")
            .arg("-Command")
            .arg("exit 0")
            .output()
            .is_ok()
        {
            "pwsh"
        } else {
            "powershell"
        };

        let out = std::process::Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command", &check_cmd])
            .output()
            .expect("failed to invoke PowerShell for syntax check");
        assert!(
            out.status.success(),
            "{} syntax check failed: {}",
            shell,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn dangerous_cmdlets_require_exact_grant_not_wildcard() {
        let p = PsPolicy {
            allow_modules: vec![],
            allow_cmdlets: vec!["Invoke-*".to_string()],
            allow_full_language: false,
            dry_run: true,
        };
        assert!(p.check_cmdlet("Invoke-Item").is_ok());
        assert!(p.check_cmdlet("Invoke-Expression").is_err());
        assert!(p.check_cmdlet("invoke-command").is_err());
        let report = p.dry_run_plan("Invoke-Expression '1+1'; iex '2+2'");
        assert!(report.contains("[DENY] Invoke-Expression"));
        assert!(report.contains("[DENY] iex"));

        let exact = PsPolicy {
            allow_cmdlets: vec!["Invoke-Expression".to_string()],
            ..PsPolicy::default()
        };
        assert!(exact.check_cmdlet("invoke-expression").is_ok());
        assert!(exact.check_cmdlet("Add-Type").is_err());
    }

    #[test]
    #[ignore = "requires powershell on PATH"]
    fn bootstrap_enforces_module_allowlist_and_blocks_dangerous_aliases_runtime() {
        let p = PsPolicy {
            allow_modules: vec![
                "Microsoft.PowerShell.Management".to_string(),
                "Microsoft.PowerShell.Utility".to_string(),
            ],
            allow_cmdlets: vec!["Get-Command".to_string()],
            allow_full_language: false,
            dry_run: false,
        };
        let bootstrap = p.build_runspace_bootstrap().unwrap();
        let probe = format!(
            r#"{bootstrap}
$ps = [powershell]::Create()
$ps.Runspace = $runspace
[void]$ps.AddScript(@'
$out = @{{}}
$out.LM = $ExecutionContext.SessionState.LanguageMode.ToString()
$out.GetProcess = [bool](Get-Command Get-Process -ErrorAction SilentlyContinue)
$out.GetDate = [bool](Get-Command Get-Date -ErrorAction SilentlyContinue)
$out.IEX = [bool](Get-Command Invoke-Expression -ErrorAction SilentlyContinue)
$out.AddType = [bool](Get-Command Add-Type -ErrorAction SilentlyContinue)
$out.RemoveItem = [bool](Get-Command Remove-Item -ErrorAction SilentlyContinue)
$out.DelAlias = [bool](Get-Command del -ErrorAction SilentlyContinue)
$out.RiAlias = [bool](Get-Command ri -ErrorAction SilentlyContinue)
$out.StartAlias = [bool](Get-Command start -ErrorAction SilentlyContinue)
$out.CurlAlias = [bool](Get-Command curl -ErrorAction SilentlyContinue)
foreach ($k in $out.Keys) {{ "$k=$($out[$k])" }}
'@)
"MODS=$($iss.Modules.Count)"
$ps.Invoke()
if ($ps.HadErrors) {{
    $ps.Streams.Error | ForEach-Object {{ "PSERR=$($_.Exception.Message)" }}
}}
$ps.Dispose()
$runspace.Close()
"#,
            bootstrap = bootstrap
        );

        let mut shells = vec!["powershell"];
        if std::process::Command::new("pwsh")
            .args(["-NoProfile", "-Command", "exit 0"])
            .output()
            .is_ok()
        {
            shells.push("pwsh");
        }

        for shell in shells {
            let utf16: Vec<u8> = probe.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let b64 = base64_encode(&utf16);
            let out = std::process::Command::new(shell)
                .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &b64])
                .output()
                .expect("failed to run PowerShell runtime test");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "{} failed: stderr={}",
                shell,
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(stdout.contains("MODS=2"), "{}: {}", shell, stdout);
            assert!(
                stdout.contains("LM=ConstrainedLanguage"),
                "{}: {}",
                shell,
                stdout
            );
            assert!(stdout.contains("GetProcess=True"), "{}: {}", shell, stdout);
            assert!(stdout.contains("GetDate=True"), "{}: {}", shell, stdout);
            assert!(stdout.contains("IEX=False"), "{}: {}", shell, stdout);
            assert!(stdout.contains("AddType=False"), "{}: {}", shell, stdout);
            assert!(stdout.contains("RemoveItem=False"), "{}: {}", shell, stdout);
            assert!(stdout.contains("DelAlias=False"), "{}: {}", shell, stdout);
            assert!(stdout.contains("RiAlias=False"), "{}: {}", shell, stdout);
            assert!(stdout.contains("StartAlias=False"), "{}: {}", shell, stdout);
            assert!(stdout.contains("CurlAlias=False"), "{}: {}", shell, stdout);
        }
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = if chunk.len() > 1 {
                chunk[1] as usize
            } else {
                0
            };
            let b2 = if chunk.len() > 2 {
                chunk[2] as usize
            } else {
                0
            };
            out.push(TABLE[b0 >> 2] as char);
            out.push(TABLE[((b0 & 3) << 4) | (b1 >> 4)] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((b1 & 0xf) << 2) | (b2 >> 6)] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[b2 & 0x3f] as char);
            } else {
                out.push('=');
            }
        }
        out
    }
}
