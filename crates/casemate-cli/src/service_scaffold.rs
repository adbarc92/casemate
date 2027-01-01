//! Offline-tested Windows service installer & rollback scaffold for `NT SERVICE\casemate`.
//!
//! Emits auditable PowerShell scripts only; never touches the live Windows Service Control Manager.

use anyhow::{bail, Result};
use casemate_lease::WindowsServiceDescriptor;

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

    /// Render an idempotent, `-WhatIf`-capable PowerShell installer for `NT SERVICE\casemate`.
    pub fn render_install_ps1(&self) -> String {
        format!(
            r#"# Casemate Windows Service Installer (Owner Tier-2 — run in elevated PowerShell)
# Offline-generated scaffold: supports -WhatIf dry-run preview without modifying Windows services.
[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = 'Stop'
$ServiceName = '{svc}'
$Principal   = '{principal}'
$BinPath     = '{bin_path}'
$DataDir     = '{data_dir}'
$KeysDir     = Join-Path $DataDir 'keys'
$DbPath      = Join-Path $DataDir 'casemate.db'
$ScPath      = Join-Path $env:SystemRoot 'System32\sc.exe'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$winPrincipal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $WhatIfPreference -and -not $winPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    throw "Elevated Administrator PowerShell is required to install $Principal."
}}

if ($PSCmdlet.ShouldProcess($DataDir, "Create locked-down data/keys directories")) {{
    $MarkerPath = Join-Path $DataDir '.casemate-data-dir'
    if (Test-Path -LiteralPath $DataDir) {{
        $existingDir = Get-Item -LiteralPath $DataDir -Force
        if (-not $existingDir.PSIsContainer -or (($existingDir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {{
            throw "Refusing install: '$DataDir' must be a real directory (not a file or reparse point)."
        }}
        $hasValidMarker = $false
        if (Test-Path -LiteralPath $MarkerPath -PathType Leaf) {{
            $mItem = Get-Item -LiteralPath $MarkerPath -Force
            if ((($mItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) -and [string]::Equals([IO.File]::ReadAllText($MarkerPath), 'casemate-managed-data-dir', [StringComparison]::Ordinal)) {{
                $hasValidMarker = $true
            }}
        }}
        if (-not $hasValidMarker -and (@(Get-ChildItem -LiteralPath $DataDir -Force).Count -gt 0)) {{
            throw "Refusing to adopt non-empty unmanaged directory '$DataDir'; choose an empty or existing Casemate data directory."
        }}
    }}
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    New-Item -ItemType Directory -Force -Path $KeysDir | Out-Null
    Set-Content -LiteralPath $MarkerPath -Value 'casemate-managed-data-dir' -Encoding Ascii -NoNewline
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
    $ScArgs = "$ScVerb $ServiceName binPath= `"$EscapedBinCommand`" start= auto obj= `"$Principal`" DisplayName= `"Casemate Agent Custody Broker`""
    $proc = Start-Process -FilePath $ScPath -ArgumentList $ScArgs -NoNewWindow -Wait -PassThru
    if ($proc.ExitCode -ne 0) {{ throw "sc.exe $ScVerb failed with exit $($proc.ExitCode)" }}
    sc.exe sidtype $ServiceName unrestricted | Out-Null
    if ($LASTEXITCODE -ne 0) {{ throw "sc.exe sidtype failed with exit $LASTEXITCODE" }}
}}

if ($PSCmdlet.ShouldProcess($DataDir, "Lock ACLs to $Principal, SYSTEM, and Administrators only")) {{
    icacls.exe $DataDir /inheritance:r /grant:r "${{Principal}}:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {{ throw "icacls.exe failed with exit $LASTEXITCODE" }}
}}

if ($WhatIfPreference) {{
    Write-Host "WhatIf preview complete for $Principal (service '$ServiceName'); no changes were applied."
}} else {{
    Write-Host "Configured $Principal (service '$ServiceName') with locked-down data directory $DataDir"
}}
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
            r#"# Casemate Windows Service Uninstaller (Owner Tier-2 — run in elevated PowerShell)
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
    $markerFile = Join-Path $resolved '.casemate-data-dir'
    if (-not (Test-Path -LiteralPath $markerFile -PathType Leaf)) {{
        throw "Refusing -PurgeData: '$resolved' lacks required Casemate ownership marker file '.casemate-data-dir'."
    }}
    $markerItem = Get-Item -LiteralPath $markerFile -Force
    if (($markerItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{
        throw "Refusing -PurgeData: marker '$markerFile' is a symlink or reparse point."
    }}
    $markerText = [IO.File]::ReadAllText($markerFile)
    if (-not [string]::Equals($markerText, 'casemate-managed-data-dir', [StringComparison]::Ordinal)) {{
        throw "Refusing -PurgeData: marker '$markerFile' does not contain exact Casemate ownership token."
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
    if ($PSCmdlet.ShouldProcess($resolved, "Delete verified Casemate vault data directory")) {{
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
        bail!("{label} must be an absolute ASCII Windows drive path (e.g. C:\\ProgramData\\Casemate)");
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
        bail!("data_dir must be a dedicated subdirectory (at least two segments under drive root, e.g. C:\\ProgramData\\Casemate)");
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

/// Strict ASCII allowlist for POSIX absolute paths embedded into systemd / launchd scripts.
/// Rejects whitespace, shell metacharacters, quotes, XML delimiters, wildcards, trailing slashes,
/// empty segments, and `.` / `..` traversal components.
fn validate_posix_path(label: &str, raw: &str) -> Result<()> {
    if raw.is_empty() || !raw.starts_with('/') || raw == "/" || raw.ends_with('/') {
        bail!("{label} must be an absolute POSIX path without trailing slash");
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        bail!("{label} contains disallowed characters outside [A-Za-z0-9/._-]");
    }
    for segment in raw[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            bail!("{label} contains empty or traversal path segment");
        }
    }
    Ok(())
}

fn validate_posix_user(user: &str) -> Result<()> {
    if user.is_empty()
        || user.len() > 32
        || !user
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        || !user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        bail!("service user must be a lowercase POSIX system account name (e.g. casemate or _casemate)");
    }
    if matches!(user, "root" | "daemon" | "nobody") {
        bail!("service user must be a dedicated non-privileged account, not '{user}'");
    }
    Ok(())
}

fn validate_posix_data_dir(raw: &str) -> Result<()> {
    validate_posix_path("data_dir", raw)?;
    let segments: Vec<&str> = raw[1..].split('/').collect();
    if segments.len() < 2 {
        bail!("data_dir must be a dedicated subdirectory (at least two segments under '/')");
    }
    for forbidden in [
        "/etc",
        "/usr",
        "/usr/local",
        "/var",
        "/var/lib",
        "/var/db",
        "/var/log",
        "/home",
        "/root",
        "/tmp",
        "/opt",
        "/Users",
        "/Library",
        "/Library/Application",
        "/System",
        "/Applications",
    ] {
        if raw.eq_ignore_ascii_case(forbidden) {
            bail!("data_dir must not target protected system directory '{raw}'");
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdServiceScaffold {
    pub service_name: String,
    pub user: String,
    pub bin_path: String,
    pub data_dir: String,
}

impl SystemdServiceScaffold {
    pub fn new(
        bin_path: impl Into<String>,
        data_dir: impl Into<String>,
        user: impl Into<String>,
    ) -> Result<Self> {
        let bin_path = bin_path.into();
        let data_dir = data_dir.into();
        let user = user.into();
        validate_posix_path("bin_path", &bin_path)?;
        validate_posix_data_dir(&data_dir)?;
        validate_posix_user(&user)?;
        Ok(Self {
            service_name: "casemate".into(),
            user,
            bin_path,
            data_dir,
        })
    }

    pub fn for_uninstall(data_dir: impl Into<String>) -> Result<Self> {
        let data_dir = data_dir.into();
        validate_posix_data_dir(&data_dir)?;
        Ok(Self {
            service_name: "casemate".into(),
            user: "casemate".into(),
            bin_path: String::new(),
            data_dir,
        })
    }

    pub fn render_install_sh(&self) -> String {
        format!(
            r#"#!/usr/bin/env bash
# Casemate Linux systemd Service Installer (Owner Tier-2 — run as root)
set -euo pipefail

SERVICE_NAME='{svc}'
SERVICE_USER='{user}'
BIN_PATH='{bin_path}'
DATA_DIR='{data_dir}'
KEYS_DIR="${{DATA_DIR}}/keys"
DB_PATH="${{DATA_DIR}}/casemate.db"
MARKER_PATH="${{DATA_DIR}}/.casemate-data-dir"
UNIT_PATH="/etc/systemd/system/${{SERVICE_NAME}}.service"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Root privileges required to install ${{SERVICE_NAME}}.service" >&2
  exit 1
fi

if [[ -e "${{DATA_DIR}}" ]]; then
  if [[ -L "${{DATA_DIR}}" || ! -d "${{DATA_DIR}}" ]]; then
    echo "Refusing install: '${{DATA_DIR}}' must be a real directory (not a symlink or file)." >&2
    exit 1
  fi
  if [[ -n "$(ls -A "${{DATA_DIR}}")" ]]; then
    if [[ -L "${{MARKER_PATH}}" || ! -f "${{MARKER_PATH}}" ]] || ! cmp -s "${{MARKER_PATH}}" <(printf '%s' 'casemate-managed-data-dir'); then
      echo "Refusing to adopt non-empty unmanaged directory '${{DATA_DIR}}'." >&2
      exit 1
    fi
  fi
fi

if ! id -u "${{SERVICE_USER}}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${{SERVICE_USER}}"
fi
SERVICE_GROUP="$(id -gn "${{SERVICE_USER}}")"

install -d -m 0700 -o "${{SERVICE_USER}}" -g "${{SERVICE_GROUP}}" "${{DATA_DIR}}" "${{KEYS_DIR}}"
printf '%s' 'casemate-managed-data-dir' > "${{MARKER_PATH}}"
chown "${{SERVICE_USER}}:${{SERVICE_GROUP}}" "${{MARKER_PATH}}"
chmod 0600 "${{MARKER_PATH}}"

cat > "${{UNIT_PATH}}" <<EOF
[Unit]
Description=Casemate Agent Custody Broker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={user}
Group=${{SERVICE_GROUP}}
ExecStart={bin_path} serve --db {data_dir}/casemate.db --keys-dir {data_dir}/keys
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths={data_dir}
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
EOF

chmod 0644 "${{UNIT_PATH}}"
systemctl daemon-reload
systemctl enable --now "${{SERVICE_NAME}}.service"
echo "Configured systemd service '${{SERVICE_NAME}}' as user '${{SERVICE_USER}}' with locked-down ${{DATA_DIR}}"
"#,
            svc = self.service_name,
            user = self.user,
            bin_path = self.bin_path,
            data_dir = self.data_dir,
        )
    }

    pub fn render_uninstall_sh(&self) -> String {
        format!(
            r#"#!/usr/bin/env bash
# Casemate Linux systemd Service Uninstaller (Owner Tier-2 — run as root)
set -euo pipefail

SERVICE_NAME='{svc}'
DATA_DIR='{data_dir}'
MARKER_PATH="${{DATA_DIR}}/.casemate-data-dir"
UNIT_PATH="/etc/systemd/system/${{SERVICE_NAME}}.service"
PURGE_DATA=0

if [[ "${{1:-}}" == "--purge-data" ]]; then
  PURGE_DATA=1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Root privileges required to uninstall ${{SERVICE_NAME}}.service" >&2
  exit 1
fi

if [[ "${{PURGE_DATA}}" -eq 1 && -e "${{DATA_DIR}}" ]]; then
  if [[ -L "${{DATA_DIR}}" || ! -d "${{DATA_DIR}}" ]]; then
    echo "Refusing --purge-data: '${{DATA_DIR}}' is not a real directory." >&2
    exit 1
  fi
  if [[ -L "${{MARKER_PATH}}" || ! -f "${{MARKER_PATH}}" ]] || ! cmp -s "${{MARKER_PATH}}" <(printf '%s' 'casemate-managed-data-dir'); then
    echo "Refusing --purge-data: missing exact Casemate ownership marker '${{MARKER_PATH}}'." >&2
    exit 1
  fi
fi

if [[ -f "${{UNIT_PATH}}" ]] || systemctl is-active --quiet "${{SERVICE_NAME}}.service" 2>/dev/null; then
  systemctl disable --now "${{SERVICE_NAME}}.service"
fi
if systemctl is-active --quiet "${{SERVICE_NAME}}.service" 2>/dev/null; then
  echo "Refusing to continue uninstall: '${{SERVICE_NAME}}.service' is still active." >&2
  exit 1
fi
rm -f "${{UNIT_PATH}}"
systemctl daemon-reload

if [[ "${{PURGE_DATA}}" -eq 1 && -d "${{DATA_DIR}}" ]]; then
  rm -rf -- "${{DATA_DIR}}"
fi
echo "Removed systemd service '${{SERVICE_NAME}}'"
"#,
            svc = self.service_name,
            data_dir = self.data_dir,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchdServiceScaffold {
    pub label: String,
    pub user: String,
    pub bin_path: String,
    pub data_dir: String,
}

impl LaunchdServiceScaffold {
    pub fn new(
        bin_path: impl Into<String>,
        data_dir: impl Into<String>,
        user: impl Into<String>,
    ) -> Result<Self> {
        let bin_path = bin_path.into();
        let data_dir = data_dir.into();
        let user = user.into();
        validate_posix_path("bin_path", &bin_path)?;
        validate_posix_data_dir(&data_dir)?;
        validate_posix_user(&user)?;
        Ok(Self {
            label: "com.casemate.broker".into(),
            user,
            bin_path,
            data_dir,
        })
    }

    pub fn for_uninstall(data_dir: impl Into<String>) -> Result<Self> {
        let data_dir = data_dir.into();
        validate_posix_data_dir(&data_dir)?;
        Ok(Self {
            label: "com.casemate.broker".into(),
            user: "_casemate".into(),
            bin_path: String::new(),
            data_dir,
        })
    }

    pub fn render_install_sh(&self) -> String {
        format!(
            r#"#!/usr/bin/env bash
# Casemate macOS launchd LaunchDaemon Installer (Owner Tier-2 — run with sudo)
set -euo pipefail

LABEL='{label}'
SERVICE_USER='{user}'
BIN_PATH='{bin_path}'
DATA_DIR='{data_dir}'
KEYS_DIR="${{DATA_DIR}}/keys"
MARKER_PATH="${{DATA_DIR}}/.casemate-data-dir"
PLIST_PATH="/Library/LaunchDaemons/${{LABEL}}.plist"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Root privileges (sudo) required to install ${{LABEL}}" >&2
  exit 1
fi

if [[ -e "${{DATA_DIR}}" ]]; then
  if [[ -L "${{DATA_DIR}}" || ! -d "${{DATA_DIR}}" ]]; then
    echo "Refusing install: '${{DATA_DIR}}' must be a real directory (not a symlink or file)." >&2
    exit 1
  fi
  if [[ -n "$(ls -A "${{DATA_DIR}}")" ]]; then
    if [[ -L "${{MARKER_PATH}}" || ! -f "${{MARKER_PATH}}" ]] || ! cmp -s "${{MARKER_PATH}}" <(printf '%s' 'casemate-managed-data-dir'); then
      echo "Refusing to adopt non-empty unmanaged directory '${{DATA_DIR}}'." >&2
      exit 1
    fi
  fi
fi

if ! dscl . -read "/Users/${{SERVICE_USER}}" >/dev/null 2>&1; then
  sysadminctl -addUser "${{SERVICE_USER}}" -shell /usr/bin/false -home /var/empty || true
fi

install -d -m 0700 -o "${{SERVICE_USER}}" "${{DATA_DIR}}" "${{KEYS_DIR}}"
printf '%s' 'casemate-managed-data-dir' > "${{MARKER_PATH}}"
chown "${{SERVICE_USER}}" "${{MARKER_PATH}}"
chmod 0600 "${{MARKER_PATH}}"

cat > "${{PLIST_PATH}}" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>UserName</key>
  <string>{user}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin_path}</string>
    <string>serve</string>
    <string>--db</string>
    <string>{data_dir}/casemate.db</string>
    <string>--keys-dir</string>
    <string>{data_dir}/keys</string>
  </array>
  <key>Umask</key>
  <integer>63</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF

chown root:wheel "${{PLIST_PATH}}"
chmod 0644 "${{PLIST_PATH}}"
launchctl bootout system "${{PLIST_PATH}}" 2>/dev/null || true
launchctl bootstrap system "${{PLIST_PATH}}"
echo "Configured macOS LaunchDaemon '${{LABEL}}' as user '${{SERVICE_USER}}' with locked-down ${{DATA_DIR}}"
"#,
            label = self.label,
            user = self.user,
            bin_path = self.bin_path,
            data_dir = self.data_dir,
        )
    }

    pub fn render_uninstall_sh(&self) -> String {
        format!(
            r#"#!/usr/bin/env bash
# Casemate macOS launchd LaunchDaemon Uninstaller (Owner Tier-2 — run with sudo)
set -euo pipefail

LABEL='{label}'
DATA_DIR='{data_dir}'
MARKER_PATH="${{DATA_DIR}}/.casemate-data-dir"
PLIST_PATH="/Library/LaunchDaemons/${{LABEL}}.plist"
PURGE_DATA=0

if [[ "${{1:-}}" == "--purge-data" ]]; then
  PURGE_DATA=1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Root privileges (sudo) required to uninstall ${{LABEL}}" >&2
  exit 1
fi

if [[ "${{PURGE_DATA}}" -eq 1 && -e "${{DATA_DIR}}" ]]; then
  if [[ -L "${{DATA_DIR}}" || ! -d "${{DATA_DIR}}" ]]; then
    echo "Refusing --purge-data: '${{DATA_DIR}}' is not a real directory." >&2
    exit 1
  fi
  if [[ -L "${{MARKER_PATH}}" || ! -f "${{MARKER_PATH}}" ]] || ! cmp -s "${{MARKER_PATH}}" <(printf '%s' 'casemate-managed-data-dir'); then
    echo "Refusing --purge-data: missing exact Casemate ownership marker '${{MARKER_PATH}}'." >&2
    exit 1
  fi
fi

if launchctl print "system/${{LABEL}}" >/dev/null 2>&1; then
  launchctl bootout system "${{PLIST_PATH}}"
fi
if launchctl print "system/${{LABEL}}" >/dev/null 2>&1; then
  echo "Refusing to continue uninstall: launchd job '${{LABEL}}' is still loaded." >&2
  exit 1
fi
rm -f "${{PLIST_PATH}}"

if [[ "${{PURGE_DATA}}" -eq 1 && -d "${{DATA_DIR}}" ]]; then
  rm -rf -- "${{DATA_DIR}}"
fi
echo "Removed macOS LaunchDaemon '${{LABEL}}'"
"#,
            label = self.label,
            data_dir = self.data_dir,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_hardened_install_and_uninstall_scripts_offline() {
        let scaffold = WindowsServiceScaffold::new(
            r"C:\Program Files\Casemate\casemate.exe",
            r"C:\ProgramData\Casemate",
        )
        .expect("valid paths");
        let install = scaffold.render_install_ps1();
        assert!(install.contains("SupportsShouldProcess = $true"));
        assert!(install.contains("$Principal   = 'NT SERVICE\\casemate'"));
        assert!(install.contains("Start-Process -FilePath $ScPath -ArgumentList $ScArgs"));
        assert!(install.contains("$EscapedBinCommand = $BinCommand.Replace('\"', '\\\"')"));
        assert!(install.contains("sc.exe sidtype $ServiceName unrestricted"));
        assert!(install.contains("icacls.exe $DataDir /inheritance:r /grant:r"));
        assert!(install.contains("WindowsBuiltInRole]::Administrator"));

        let uninstall_scaffold =
            WindowsServiceScaffold::for_uninstall(r"C:\ProgramData\Casemate").expect("valid dir");
        let uninstall = uninstall_scaffold.render_uninstall_ps1();
        assert!(uninstall.contains("WindowsBuiltInRole]::Administrator"));
        assert!(uninstall.contains("sc.exe delete $ServiceName"));
        assert!(uninstall.contains("[switch]$PurgeData"));
        assert!(install.contains("*S-1-5-32-544:(OI)(CI)F"));
        assert!(install.contains("[StringComparison]::Ordinal"));
        assert!(uninstall.contains("ReparsePoint"));
        assert!(uninstall.contains(".casemate-data-dir"));
        assert!(uninstall.contains("casemate-managed-data-dir"));
        assert!(uninstall.contains("[StringComparison]::Ordinal"));
        assert!(!uninstall.contains(".Trim()"));
        assert!(!uninstall.contains("master.key"));
        assert!(!uninstall.contains("receipts.jsonl"));
        assert!(install.contains(".casemate-data-dir"));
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
                WindowsServiceScaffold::new(r"C:\Program Files\Casemate\casemate.exe", unsafe_dir)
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
            r"C:\Casemate\casemate.exe'; Start-Process calc; #",
            "C:\\Casemate\\a\u{2018} + (Start-Process calc) + \u{2018}",
            "C:\\Casemate\\a\u{2019} + (Start-Process calc) + \u{2019}",
            "C:\\Casemate\\a\u{201A} + (Start-Process calc) + \u{201A}",
            "C:\\Casemate\\a\u{201B} + (Start-Process calc) + \u{201B}",
            "C:\\Casemate\\$(whoami)\\casemate.exe",
            "C:\\Casemate\\bin\nInvoke-Expression x",
            r"C:\Casemate\..\Windows\System32\cmd.exe",
            r"C:\Casemate\.\casemate.exe",
            r"C:\Casemate\\casemate.exe",
            r"C:\",
            r"C:\ProgramData\Casemate\",
            r"\\server\share\casemate.exe",
            r"relative\casemate.exe",
            r"C:\Casemate\*.exe",
            r"C:\Casemate\%TEMP%\casemate.exe",
            r"C:\Casemate\`test.exe",
            r"C:\Casemate\a|b.exe",
        ] {
            assert!(
                WindowsServiceScaffold::new(bad, r"C:\ProgramData\Casemate").is_err(),
                "expected rejection for bin_path={bad:?}"
            );
            assert!(
                WindowsServiceScaffold::new(r"C:\Casemate\casemate.exe", bad).is_err(),
                "expected rejection for data_dir={bad:?}"
            );
            assert!(
                WindowsServiceScaffold::for_uninstall(bad).is_err(),
                "expected rejection for for_uninstall data_dir={bad:?}"
            );
        }
    }

    #[test]
    fn renders_hardened_systemd_and_launchd_scripts_offline() {
        let sd = SystemdServiceScaffold::new(
            "/usr/local/bin/casemate",
            "/var/lib/casemate",
            "casemate",
        )
        .expect("valid systemd paths");
        let sd_install = sd.render_install_sh();
        assert!(sd_install.contains("ProtectSystem=strict"));
        assert!(sd_install.contains("NoNewPrivileges=yes"));
        assert!(sd_install.contains("UMask=0077"));
        assert!(sd_install.contains("MemoryDenyWriteExecute=yes"));
        assert!(sd_install.contains(".casemate-data-dir"));
        assert!(sd_install.contains("casemate-managed-data-dir"));
        assert!(sd_install.contains("User=casemate"));
        let sd_un = SystemdServiceScaffold::for_uninstall("/var/lib/casemate")
            .expect("valid uninstall dir")
            .render_uninstall_sh();
        assert!(sd_un.contains("--purge-data"));
        assert!(sd_un.contains(".casemate-data-dir"));

        let ld = LaunchdServiceScaffold::new(
            "/usr/local/bin/casemate",
            "/var/db/casemate",
            "_casemate",
        )
        .expect("valid launchd paths");
        let ld_install = ld.render_install_sh();
        assert!(ld_install.contains("<string>com.casemate.broker</string>"));
        assert!(ld_install.contains("<string>_casemate</string>"));
        assert!(ld_install.contains("<integer>63</integer>"));
        assert!(ld_install.contains(".casemate-data-dir"));
        let ld_un = LaunchdServiceScaffold::for_uninstall("/var/db/casemate")
            .expect("valid launchd uninstall dir")
            .render_uninstall_sh();
        assert!(ld_un.contains("launchctl bootout system"));
        assert!(ld_un.contains(".casemate-data-dir"));
    }

    #[test]
    fn rejects_posix_injection_traversal_and_system_roots_fail_closed() {
        for bad_path in [
            "",
            "/",
            "relative/path",
            "/var/lib/casemate/",
            "/var/lib/../etc/passwd",
            "/var/lib/./casemate",
            "/var/lib//casemate",
            "/var/lib/casemate;rm -rf /",
            "/var/lib/casemate$(id)",
            "/var/lib/casemate`id`",
            "/var/lib/casemate'x",
            "/var/lib/casemate<xml>",
            "/var/lib/casemate\nExecStart=/bin/sh",
            "/var/lib/bulk head",
        ] {
            assert!(
                SystemdServiceScaffold::new(bad_path, "/var/lib/casemate", "casemate").is_err(),
                "expected systemd bin_path rejection for {bad_path:?}"
            );
            assert!(
                SystemdServiceScaffold::new("/usr/local/bin/casemate", bad_path, "casemate")
                    .is_err(),
                "expected systemd data_dir rejection for {bad_path:?}"
            );
            assert!(
                LaunchdServiceScaffold::new(bad_path, "/var/db/casemate", "_casemate").is_err(),
                "expected launchd bin_path rejection for {bad_path:?}"
            );
            assert!(
                LaunchdServiceScaffold::new("/usr/local/bin/casemate", bad_path, "_casemate")
                    .is_err(),
                "expected launchd data_dir rejection for {bad_path:?}"
            );
        }
        for protected_dir in ["/etc", "/usr", "/var/lib", "/var/db", "/tmp", "/home", "/Library"] {
            assert!(
                SystemdServiceScaffold::for_uninstall(protected_dir).is_err(),
                "expected systemd rejection for protected dir {protected_dir:?}"
            );
            assert!(
                LaunchdServiceScaffold::for_uninstall(protected_dir).is_err(),
                "expected launchd rejection for protected dir {protected_dir:?}"
            );
        }
        for bad_user in ["", "root", "nobody", "daemon", "BadUser", "a;id", "-dash"] {
            assert!(
                SystemdServiceScaffold::new("/usr/local/bin/casemate", "/var/lib/casemate", bad_user)
                    .is_err(),
                "expected user rejection for {bad_user:?}"
            );
        }
    }
}
