//! Offline-tested Windows service installer & rollback scaffold for `NT SERVICE\bulkhead`.
//!
//! Emits auditable PowerShell scripts only; never touches the live Windows Service Control Manager.

use anyhow::{bail, Result};
use bulkhead_lease::WindowsServiceDescriptor;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsServiceScaffold {
    pub service_name: String,
    pub principal: String,
    pub bin_path: String,
    pub data_dir: String,
}

impl WindowsServiceScaffold {
    pub fn new(bin_path: impl Into<String>, data_dir: impl Into<String>) -> Result<Self> {
        let bin_path = bin_path.into();
        let data_dir = data_dir.into();
        validate_windows_path("bin_path", &bin_path)?;
        validate_data_dir_path(&data_dir)?;
        let desc = WindowsServiceDescriptor::default();
        Ok(Self {
            service_name: desc.service_name.to_string(),
            principal: desc.principal.to_string(),
            bin_path,
            data_dir,
        })
    }

    pub fn for_uninstall(data_dir: impl Into<String>) -> Result<Self> {
        let data_dir = data_dir.into();
        validate_data_dir_path(&data_dir)?;
        let desc = WindowsServiceDescriptor::default();
        Ok(Self {
            service_name: desc.service_name.to_string(),
            principal: desc.principal.to_string(),
            bin_path: String::new(),
            data_dir,
        })
    }

    /// Render an idempotent, `-WhatIf`-capable PowerShell installer for `NT SERVICE\bulkhead`.
    pub fn render_install_ps1(&self) -> String {
        format!(
            r#"# Bulkhead Windows Service Installer (Owner Tier-2 — run in elevated PowerShell)
# Offline-generated scaffold: supports -WhatIf dry-run preview without modifying Windows services.
[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = 'Stop'
$ServiceName = '{svc}'
$Principal   = '{principal}'
$BinPath     = '{bin_path}'
$DataDir     = '{data_dir}'
$KeysDir     = Join-Path $DataDir 'keys'
$DbPath      = Join-Path $DataDir 'bulkhead.db'
$ScPath      = Join-Path $env:SystemRoot 'System32\sc.exe'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$winPrincipal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $WhatIfPreference -and -not $winPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    throw "Elevated Administrator PowerShell is required to install $Principal."
}}

if ($PSCmdlet.ShouldProcess($DataDir, "Create locked-down data/keys directories")) {{
    $MarkerPath = Join-Path $DataDir '.bulkhead-data-dir'
    if (Test-Path -LiteralPath $DataDir) {{
        $existingDir = Get-Item -LiteralPath $DataDir -Force
        if (-not $existingDir.PSIsContainer -or (($existingDir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {{
            throw "Refusing install: '$DataDir' must be a real directory (not a file or reparse point)."
        }}
        $hasValidMarker = $false
        if (Test-Path -LiteralPath $MarkerPath -PathType Leaf) {{
            $mItem = Get-Item -LiteralPath $MarkerPath -Force
            if ((($mItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and [string]::Equals([IO.File]::ReadAllText($MarkerPath), 'bulkhead-managed-data-dir', [StringComparison]::Ordinal)) {{
                $hasValidMarker = $true
            }}
        }}
        if (-not $hasValidMarker -and (@(Get-ChildItem -LiteralPath $DataDir -Force).Count -gt 0)) {{
            throw "Refusing to adopt non-empty unmanaged directory '$DataDir'; choose an empty or existing Bulkhead data directory."
        }}
    }}
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    New-Item -ItemType Directory -Force -Path $KeysDir | Out-Null
    Set-Content -LiteralPath $MarkerPath -Value 'bulkhead-managed-data-dir' -Encoding Ascii -NoNewline
}}

$BinCommand = "`"$BinPath`" serve --db `"$DbPath`" --keys-dir `"$KeysDir`""
$EscapedBinCommand = $BinCommand.Replace('"', '\"')
if ($PSCmdlet.ShouldProcess($ServiceName, "Configure $Principal service ($BinCommand)")) {{
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {{
        if ($existing.Status -ne 'Stopped') {{ Stop-Service -Name $ServiceName -Force }}
        $ScVerb = 'config'
    }} else {{
        $ScVerb = 'create'
    }}
    $ScArgs = "$ScVerb $ServiceName binPath= `"$EscapedBinCommand`" start= auto obj= `"$Principal`" DisplayName= `"Bulkhead Agent Custody Broker`""
    $proc = Start-Process -FilePath $ScPath -ArgumentList $ScArgs -NoNewWindow -Wait -PassThru
    if ($proc.ExitCode -ne 0) {{ throw "sc.exe $ScVerb failed with exit $($proc.ExitCode)" }}
    sc.exe sidtype $ServiceName unrestricted | Out-Null
    if ($LASTEXITCODE -ne 0) {{ throw "sc.exe sidtype failed with exit $LASTEXITCODE" }}
}}

if ($PSCmdlet.ShouldProcess($DataDir, "Lock ACLs to $Principal, SYSTEM, and Administrators only")) {{
    icacls.exe $DataDir /inheritance:r /grant:r "${{Principal}}:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {{ throw "icacls.exe failed with exit $LASTEXITCODE" }}
}}

Write-Host "Configured $Principal (service '$ServiceName') with locked-down data directory $DataDir"
"#,
            svc = self.service_name,
            principal = self.principal,
            bin_path = self.bin_path,
            data_dir = self.data_dir,
        )
    }

    /// Render a matching rollback / uninstall script (preserves vault data unless `-PurgeData`).
    pub fn render_uninstall_ps1(&self) -> String {
        format!(
            r#"# Bulkhead Windows Service Uninstaller (Owner Tier-2 — run in elevated PowerShell)
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'
$ServiceName = '{svc}'
$DataDir     = '{data_dir}'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$winPrincipal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $WhatIfPreference -and -not $winPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    throw "Elevated Administrator PowerShell is required to uninstall $ServiceName."
}}

if ($PurgeData -and (Test-Path -LiteralPath $DataDir)) {{
    $targetItem = Get-Item -LiteralPath $DataDir -Force
    if (-not $targetItem.PSIsContainer) {{
        throw "Refusing -PurgeData: '$DataDir' is not a directory."
    }}
    if (($targetItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{
        throw "Refusing -PurgeData: '$DataDir' is a symlink or junction (reparse point)."
    }}
    $resolved = $targetItem.FullName.TrimEnd('\')
    $markerFile = Join-Path $resolved '.bulkhead-data-dir'
    if (-not (Test-Path -LiteralPath $markerFile -PathType Leaf)) {{
        throw "Refusing -PurgeData: '$resolved' lacks required Bulkhead ownership marker file '.bulkhead-data-dir'."
    }}
    $markerItem = Get-Item -LiteralPath $markerFile -Force
    if (($markerItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{
        throw "Refusing -PurgeData: marker '$markerFile' is a symlink or reparse point."
    }}
    $markerText = [IO.File]::ReadAllText($markerFile)
    if (-not [string]::Equals($markerText, 'bulkhead-managed-data-dir', [StringComparison]::Ordinal)) {{
        throw "Refusing -PurgeData: marker '$markerFile' does not contain exact Bulkhead ownership token."
    }}
}}

if ($PSCmdlet.ShouldProcess($ServiceName, "Stop and delete Windows service")) {{
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {{
        if ($existing.Status -ne 'Stopped') {{ Stop-Service -Name $ServiceName -Force }}
        sc.exe delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) {{ throw "sc.exe delete failed with exit $LASTEXITCODE" }}
    }}
}}

if ($PurgeData -and (Test-Path -LiteralPath $DataDir)) {{
    $resolved = (Get-Item -LiteralPath $DataDir -Force).FullName.TrimEnd('\')
    if ($PSCmdlet.ShouldProcess($resolved, "Delete verified Bulkhead vault data directory")) {{
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }}
}}
"#,
            svc = self.service_name,
            data_dir = self.data_dir,
        )
    }
}

/// Strict ASCII allowlist for Windows drive-anchored paths embedded into PowerShell scripts.
/// Rejects all non-ASCII (including Unicode smart quotes U+2018..U+201B which PowerShell lexes
/// as string delimiters), PowerShell metacharacters, wildcards, UNC paths, trailing backslashes,
/// drive roots (e.g. `C:\`), empty segments, and `.` / `..` traversal components.
fn validate_windows_path(label: &str, raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{label} must not be empty");
    }
    if trimmed != raw {
        bail!("{label} must not have leading or trailing whitespace");
    }
    let bytes = raw.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        bail!("{label} must be an absolute ASCII Windows drive path (e.g. C:\\ProgramData\\Bulkhead)");
    }
    if raw.ends_with('\\') {
        bail!("{label} must not be a drive root or end with a trailing backslash");
    }
    let rest = &raw[3..];
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-' | b'\\'))
    {
        bail!("{label} contains disallowed characters outside [A-Za-z0-9 ._\\-]");
    }
    for segment in rest.split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." {
            bail!("{label} contains empty or traversal path segment");
        }
    }
    Ok(())
}

/// Additional guard for `data_dir`: rejects top-level Windows system roots (e.g. `C:\ProgramData`,
/// `C:\Windows`, `C:\Users`, `C:\Program Files`) so `-PurgeData` can never target a shared root.
fn validate_data_dir_path(raw: &str) -> Result<()> {
    validate_windows_path("data_dir", raw)?;
    let segments: Vec<&str> = raw[3..].split('\\').collect();
    if segments.len() < 2 {
        bail!("data_dir must be a dedicated subdirectory (at least two segments under drive root, e.g. C:\\ProgramData\\Bulkhead)");
    }
    let lower = raw.to_ascii_lowercase();
    for forbidden in [
        "\\windows",
        "\\windows\\system32",
        "\\programdata",
        "\\users",
        "\\program files",
        "\\program files (x86)",
    ] {
        if lower[2..] == *forbidden {
            bail!("data_dir must not target protected Windows system directory");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_hardened_install_and_uninstall_scripts_offline() {
        let scaffold = WindowsServiceScaffold::new(
            r"C:\Program Files\Bulkhead\bulkhead.exe",
            r"C:\ProgramData\Bulkhead",
        )
        .expect("valid paths");
        let install = scaffold.render_install_ps1();
        assert!(install.contains("SupportsShouldProcess = $true"));
        assert!(install.contains("$Principal   = 'NT SERVICE\\bulkhead'"));
        assert!(install.contains("Start-Process -FilePath $ScPath -ArgumentList $ScArgs"));
        assert!(install.contains("$EscapedBinCommand = $BinCommand.Replace('\"', '\\\"')"));
        assert!(install.contains("sc.exe sidtype $ServiceName unrestricted"));
        assert!(install.contains("icacls.exe $DataDir /inheritance:r /grant:r"));
        assert!(install.contains("WindowsBuiltInRole]::Administrator"));

        let uninstall_scaffold =
            WindowsServiceScaffold::for_uninstall(r"C:\ProgramData\Bulkhead").expect("valid dir");
        let uninstall = uninstall_scaffold.render_uninstall_ps1();
        assert!(uninstall.contains("WindowsBuiltInRole]::Administrator"));
        assert!(uninstall.contains("sc.exe delete $ServiceName"));
        assert!(uninstall.contains("[switch]$PurgeData"));
        assert!(install.contains("*S-1-5-32-544:(OI)(CI)F"));
        assert!(install.contains("[StringComparison]::Ordinal"));
        assert!(uninstall.contains("ReparsePoint"));
        assert!(uninstall.contains(".bulkhead-data-dir"));
        assert!(uninstall.contains("bulkhead-managed-data-dir"));
        assert!(uninstall.contains("[StringComparison]::Ordinal"));
        assert!(!uninstall.contains(".Trim()"));
        assert!(!uninstall.contains("master.key"));
        assert!(!uninstall.contains("receipts.jsonl"));
        assert!(install.contains(".bulkhead-data-dir"));
        assert!(install.contains("Refusing to adopt non-empty unmanaged directory"));

        for unsafe_dir in [
            r"C:\ProgramData",
            r"C:\Windows",
            r"C:\Users",
            r"C:\Program Files",
            r"C:\Windows\System32",
        ] {
            assert!(
                WindowsServiceScaffold::for_uninstall(unsafe_dir).is_err(),
                "expected rejection for unsafe data_dir={unsafe_dir:?}"
            );
            assert!(
                WindowsServiceScaffold::new(r"C:\Program Files\Bulkhead\bulkhead.exe", unsafe_dir)
                    .is_err(),
                "expected rejection for unsafe data_dir={unsafe_dir:?}"
            );
        }
    }

    #[test]
    fn rejects_powershell_injection_and_traversal_fail_closed() {
        for bad in [
            "",
            "   ",
            r"C:\Bulkhead\bulkhead.exe'; Start-Process calc; #",
            "C:\\Bulkhead\\a\u{2018} + (Start-Process calc) + \u{2018}",
            "C:\\Bulkhead\\a\u{2019} + (Start-Process calc) + \u{2019}",
            "C:\\Bulkhead\\a\u{201A} + (Start-Process calc) + \u{201A}",
            "C:\\Bulkhead\\a\u{201B} + (Start-Process calc) + \u{201B}",
            "C:\\Bulkhead\\$(whoami)\\bulkhead.exe",
            "C:\\Bulkhead\\bin\nInvoke-Expression x",
            r"C:\Bulkhead\..\Windows\System32\cmd.exe",
            r"C:\Bulkhead\.\bulkhead.exe",
            r"C:\Bulkhead\\bulkhead.exe",
            r"C:\",
            r"C:\ProgramData\Bulkhead\",
            r"\\server\share\bulkhead.exe",
            r"relative\bulkhead.exe",
            r"C:\Bulkhead\*.exe",
            r"C:\Bulkhead\%TEMP%\bulkhead.exe",
            r"C:\Bulkhead\`test.exe",
            r"C:\Bulkhead\a|b.exe",
        ] {
            assert!(
                WindowsServiceScaffold::new(bad, r"C:\ProgramData\Bulkhead").is_err(),
                "expected rejection for bin_path={bad:?}"
            );
            assert!(
                WindowsServiceScaffold::new(r"C:\Bulkhead\bulkhead.exe", bad).is_err(),
                "expected rejection for data_dir={bad:?}"
            );
            assert!(
                WindowsServiceScaffold::for_uninstall(bad).is_err(),
                "expected rejection for for_uninstall data_dir={bad:?}"
            );
        }
    }
}
