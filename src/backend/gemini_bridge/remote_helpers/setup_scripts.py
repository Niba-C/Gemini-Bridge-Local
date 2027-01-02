"""Generate hardened Windows PowerShell / Linux Bash pairing scripts and encode/decode pairing codes."""
from __future__ import annotations

import base64
import ipaddress
import json
from pathlib import Path
import re
from typing import Any

from ..local_agent_state import BridgeError

PAIRING_PREFIX = "GBL-PAIR-V1:"
_HELPER_DIR = Path(__file__).resolve().parent
_USERNAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$")
_HOST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _safe_ps_single(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _safe_sh_single(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _clean_username(name: str, label: str) -> str:
    if not isinstance(name, str) or not _USERNAME_RE.fullmatch(name):
        raise BridgeError("invalid_remote_username", field=label)
    return name.lower()


def _clean_exchange_dir(path: str) -> str:
    if (not isinstance(path, str) or not path or len(path) > 256
            or any(ord(c) < 32 or ord(c) == 127 or c in ('"', "'", "`", "$", ";") for c in path)):
        raise BridgeError("invalid_exchange_dir")
    return path


def _clean_pubkey(pubkey: str, label: str) -> str:
    line = pubkey.strip()
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]{60,120}(?: [A-Za-z0-9._@:-]{1,64})?", line):
        raise BridgeError("invalid_public_key", key=label)
    return line


_METADATA_NETS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("168.63.129.16/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)


def _clean_cidr_list(cidrs: list[str]) -> list[str]:
    expanded: list[str] = []
    for item in cidrs:
        if not isinstance(item, str):
            raise BridgeError("invalid_allowed_cidrs", reason="expected_string")
        for part in re.split(r"[,，]", item):
            raw = part.strip()
            if raw:
                expanded.append(raw)
    if not expanded:
        raise BridgeError("invalid_allowed_cidrs", reason="empty")
    out: list[str] = []
    seen: set[str] = set()
    for raw in expanded:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise BridgeError("invalid_allowed_cidrs", reason=f"invalid_network:{raw[:64]}") from None
        if net.version == 4 and net.prefixlen < 8:
            raise BridgeError("invalid_allowed_cidrs", reason=f"cidr_too_broad:{raw[:64]}")
        if net.version == 6 and net.prefixlen < 32:
            raise BridgeError("invalid_allowed_cidrs", reason=f"cidr_too_broad:{raw[:64]}")
        for meta in _METADATA_NETS:
            if meta.version == net.version and meta.subnet_of(net):
                raise BridgeError("invalid_allowed_cidrs", reason=f"metadata_cidr_forbidden:{raw[:64]}")
        norm = str(net)
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def encode_pairing_code(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return PAIRING_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_pairing_code(code: str) -> dict[str, Any]:
    text = code.strip()
    if not text.startswith(PAIRING_PREFIX):
        raise BridgeError("invalid_pairing_code", reason="missing_prefix")
    body = text[len(PAIRING_PREFIX) :]
    if not body or len(body) > 8192 or not re.fullmatch(r"[A-Za-z0-9_-]+", body):
        raise BridgeError("invalid_pairing_code", reason="invalid_base64")
    padded = body + "=" * ((4 - len(body) % 4) % 4)
    try:
        obj = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BridgeError("invalid_pairing_code", reason="invalid_json") from None
    if not isinstance(obj, dict) or obj.get("v") != 1:
        raise BridgeError("invalid_pairing_code", reason="invalid_version")
    fp = obj.get("host_key_sha256")
    if not isinstance(fp, str) or not re.fullmatch(r"^SHA256:[A-Za-z0-9+/]{43}=?$", fp):
        raise BridgeError("invalid_pairing_code", reason="invalid_fingerprint")
    addrs = obj.get("addresses")
    if not isinstance(addrs, list) or not addrs or not all(isinstance(a, str) and a.strip() for a in addrs):
        raise BridgeError("invalid_pairing_code", reason="invalid_addresses")
    port = obj.get("port", 22)
    if type(port) is not int or not (1 <= port <= 65535):
        raise BridgeError("invalid_pairing_code", reason="invalid_port")
    os_family = obj.get("os_family")
    if os_family not in ("windows", "linux", "macos"):
        raise BridgeError("invalid_pairing_code", reason="invalid_os_family")
    return obj


def _dispatcher_config_dict(
    *,
    os_family: str,
    exchange_dir: str,
    preset: str,
    blender_path: str = "",
) -> dict[str, Any]:
    sep = "\\" if os_family == "windows" else "/"
    base = exchange_dir.rstrip("\\/")
    roots = {
        "comfy_input": f"{base}{sep}comfy_input",
        "comfy_output": f"{base}{sep}comfy_output",
        "assets": f"{base}{sep}assets",
    }
    templates: dict[str, Any] = {}
    if preset == "comfyui_blender":
        exe = blender_path or (
            r"C:\Program Files\Blender Foundation\Blender\blender.exe" if os_family == "windows" else "blender"
        )
        script = (
            r"C:\ProgramData\GeminiBridge\blender_clean.py"
            if os_family == "windows"
            else "/opt/gemini-bridge-remote/blender_clean.py"
        )
        templates["blender_clean"] = {
            "kind": "blender_clean",
            "executable": exe,
            "script": script,
            "timeout_seconds": 180,
        }
    return {"version": 1, "roots": roots, "templates": templates}


def render_windows_setup_ps1(
    *,
    host_id: str,
    worker_pubkey: str,
    sftp_pubkey: str,
    allowed_cidrs: list[str],
    exchange_dir: str = r"D:\AI_Exchange",
    comfy_port: int = 8188,
    preset: str = "comfyui_blender",
    worker_user: str = "ai_worker",
    sftp_user: str = "ai_sftp",
    allow_admin_users: list[str] | None = None,
    keep_current_user: bool = True,
) -> str:
    if not _HOST_ID_RE.fullmatch(host_id):
        raise BridgeError("invalid_remote_host_id")
    w_user = _clean_username(worker_user, "worker_user")
    s_user = _clean_username(sftp_user, "sftp_user")
    ex_dir = _clean_exchange_dir(exchange_dir)
    w_key = _clean_pubkey(worker_pubkey, "worker")
    s_key = _clean_pubkey(sftp_pubkey, "sftp")
    cidrs = _clean_cidr_list(allowed_cidrs)
    extra_users = [_clean_username(u, "allow_admin_users") for u in (allow_admin_users or [])]
    from_list = ",".join(cidrs)
    dispatch_src = (_HELPER_DIR / "dispatch.py").read_text(encoding="utf-8")
    blender_src = (_HELPER_DIR / "blender_clean.py").read_text(encoding="utf-8")
    disp_cfg = json.dumps(
        _dispatcher_config_dict(os_family="windows", exchange_dir=ex_dir, preset=preset),
        indent=2,
    )
    permit_open = f"127.0.0.1:{int(comfy_port)}" if preset == "comfyui_blender" else ""
    worker_tcp_block = (
        f"    AllowTcpForwarding local\n    PermitOpen 127.0.0.1:{int(comfy_port)}"
        if preset == "comfyui_blender"
        else "    AllowTcpForwarding no"
    )
    fw_comfy_line = (
        "New-NetFirewallRule -DisplayName 'GeminiBridge-Block-ComfyUI-External' -Direction Inbound -Protocol TCP -LocalPort $ComfyPort -Profile Any -Action Block | Out-Null\n"
        if preset == "comfyui_blender"
        else ""
    )
    worker_opt_prefix = f'restrict,from="{from_list}"'
    if permit_open:
        worker_opt_prefix += f',port-forwarding,permitopen="{permit_open}"'
    sftp_opts = f'restrict,from="{from_list}"'
    sftp_auth = f"{sftp_opts} {s_key}"
    w_ak_name = f"gb_{w_user}_authorized_keys"
    s_ak_name = f"gb_{s_user}_authorized_keys"
    ps_cidrs = ",".join(_safe_ps_single(c) for c in cidrs)
    allow_users_val = " ".join(dict.fromkeys([w_user, s_user, *extra_users]))
    ps_extra_users = ",".join(_safe_ps_single(u) for u in extra_users)
    ps_keep_current = "$true" if keep_current_user else "$false"

    block = f"""#Requires -RunAsAdministrator
# Gemini Bridge Local 1.3.0 — Windows Hardened SSH Setup for {host_id}
# Note: Only users listed in AllowUsers can SSH in (worker, sftp, optional extra admins, and current user if enabled).
# Pass --allow-admin-user if you also need additional interactive SSH accounts.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$HostId = {_safe_ps_single(host_id)}
$WorkerUser = {_safe_ps_single(w_user)}
$SftpUser = {_safe_ps_single(s_user)}
$WorkerAkName = {_safe_ps_single(w_ak_name)}
$SftpAkName = {_safe_ps_single(s_ak_name)}
$ExtraAllowUsers = @({ps_extra_users})
$KeepCurrentUser = {ps_keep_current}
$ExchangeDir = {_safe_ps_single(ex_dir)}
$AllowedCidrs = @({ps_cidrs})
$ComfyPort = {int(comfy_port)}
$InstallDir = 'C:\\ProgramData\\GeminiBridge'
$SshDir = 'C:\\ProgramData\\ssh'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

Write-Host '[1/6] Checking OpenSSH Server and Python 3...'
$svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
if (-not $svc) {{
    Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
}}
$sshdVer = (Get-Item 'C:\\Windows\\System32\\OpenSSH\\sshd.exe').VersionInfo.ProductVersion
Write-Host "  Detected OpenSSH version: $sshdVer (recommend >= 9.8.2.0 to fix ChrootDirectory #2288)"
$PyCandidates = New-Object 'System.Collections.Generic.List[string]'
$PySeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($cmd in @(Get-Command -All python.exe -ErrorAction SilentlyContinue)) {{
    if ($cmd.Source -and $PySeen.Add($cmd.Source)) {{ $PyCandidates.Add($cmd.Source) }}
}}
foreach ($pattern in @(
    'C:\\Program Files\\Python*\\python.exe',
    'C:\\Python*\\python.exe',
    'C:\\ProgramData\\miniconda3\\python.exe',
    'C:\\ProgramData\\anaconda3\\python.exe',
    'C:\\Program Files\\Blender Foundation\\Blender*\\*\\python\\bin\\python.exe'
)) {{
    foreach ($item in @(Get-Item -Path $pattern -ErrorAction SilentlyContinue)) {{
        if ($item.FullName -and $PySeen.Add($item.FullName)) {{ $PyCandidates.Add($item.FullName) }}
    }}
}}
$NonStorePy = @($PyCandidates | Where-Object {{
    if ($_ -like '*\\WindowsApps\\*') {{ return $false }}
    $fi = Get-Item -LiteralPath $_ -ErrorAction SilentlyContinue
    if (-not $fi -or $fi.Length -le 0) {{ return $false }}
    $p1 = Split-Path -Parent $_
    $p2 = Split-Path -Parent $p1
    if ((Test-Path (Join-Path $p1 'pyvenv.cfg')) -or ($p2 -and (Test-Path (Join-Path $p2 'pyvenv.cfg')))) {{ return $false }}
    return $true
}})
$SystemPy = @($NonStorePy | Where-Object {{ $_ -notlike 'C:\\Users\\*' }})
if ($SystemPy.Count -gt 0) {{
    $PyExe = $SystemPy[0]
}} elseif ($NonStorePy.Count -gt 0) {{
    $PyExe = $NonStorePy[0]
    Write-Warning "Only per-user Python found ($PyExe); will grant minimal RX access to $WorkerUser on its runtime folder."
}} else {{
    throw 'System-wide python.exe not found on PATH. Install Python 3.10+ for all users first.'
}}
Write-Host "  Using Python executable: $PyExe"

Write-Host '[2/6] Creating dedicated non-admin local users...'
$UsersGroup = try {{
    (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-545').Translate([System.Security.Principal.NTAccount]).Value -replace '^[^\\\\]+\\\\', ''
}} catch {{ 'Users' }}
foreach ($u in @($WorkerUser, $SftpUser)) {{
    if (-not (Get-LocalUser -Name $u -ErrorAction SilentlyContinue)) {{
        $bytes = New-Object byte[] 32
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $pw = ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force
        New-LocalUser -Name $u -Password $pw -PasswordNeverExpires -UserMayNotChangePassword -Description 'Gemini Bridge restricted SSH account' | Out-Null
    }}
    Enable-LocalUser -Name $u -ErrorAction SilentlyContinue
    try {{ Add-LocalGroupMember -Group $UsersGroup -Member $u -ErrorAction Stop }} catch {{}}
}}
if ($PyExe -like 'C:\\Users\\*') {{
    $PyItem = Get-Item -LiteralPath $PyExe -ErrorAction SilentlyContinue
    $PyRealExe = if ($PyItem -and $PyItem.PSObject.Properties['Target'] -and $PyItem.Target) {{ @($PyItem.Target)[0] }} else {{ $PyExe }}
    if (-not [System.IO.Path]::IsPathRooted($PyRealExe)) {{
        $PyRealExe = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $PyExe) $PyRealExe))
    }}
    $PyGrantDir = Split-Path -Parent $PyRealExe
    if (($PyGrantDir -match '\\\\(bin|Scripts)$') -and (($PyGrantDir -split '\\\\').Count -gt 4)) {{
        $PyGrantDir = Split-Path -Parent $PyGrantDir
    }}
    if (($PyGrantDir -like 'C:\\Users\\*') -and (($PyGrantDir -split '\\\\').Count -ge 4) -and ($PyGrantDir -ine $env:USERPROFILE)) {{
        Write-Host "  Granting read-execute on per-user Python runtime ($PyGrantDir) to $WorkerUser..."
        icacls $PyGrantDir /grant "$($WorkerUser):(OI)(CI)RX" | Out-Null
    }} else {{
        Write-Warning "Skipping automatic ACL grant for $PyGrantDir; ensure $WorkerUser has RX access to Python."
    }}
}}

Write-Host '[3/6] Installing restricted zero-shell task dispatcher...'
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
[System.IO.File]::WriteAllText("$InstallDir\\dispatch.py", @'
{dispatch_src}
'@, $Utf8NoBom)
[System.IO.File]::WriteAllText("$InstallDir\\blender_clean.py", @'
{blender_src}
'@, $Utf8NoBom)
[System.IO.File]::WriteAllText("$InstallDir\\dispatcher_config.json", @'
{disp_cfg}
'@, $Utf8NoBom)
$BlenderExe = $null
$BlenderCmd = Get-Command blender.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if ($BlenderCmd -and $BlenderCmd.Source) {{ $BlenderExe = $BlenderCmd.Source }}
if (-not $BlenderExe) {{
    $BlenderMatch = @(Get-Item -Path 'C:\\Program Files\\Blender Foundation\\Blender*\\blender.exe' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
    if ($BlenderMatch.Count -gt 0) {{ $BlenderExe = $BlenderMatch[0].FullName }}
}}
if ($BlenderExe) {{
    Write-Host "  Detected Blender executable: $BlenderExe"
    $CfgObj = Get-Content -Raw -Path "$InstallDir\\dispatcher_config.json" | ConvertFrom-Json
    if ($CfgObj.templates -and $CfgObj.templates.PSObject.Properties['blender_clean']) {{
        $CfgObj.templates.blender_clean.executable = $BlenderExe
        [System.IO.File]::WriteAllText("$InstallDir\\dispatcher_config.json", ($CfgObj | ConvertTo-Json -Depth 6), $Utf8NoBom)
    }}
}}
$RunCmd = "@echo off`r`n`"$PyExe`" -IB `"$InstallDir\\dispatch.py`" --config `"$InstallDir\\dispatcher_config.json`"`r`n"
[System.IO.File]::WriteAllText("$InstallDir\\run_dispatch.cmd", $RunCmd, $Utf8NoBom)
# SID *S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators (locale-independent)
icacls $InstallDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant "$($WorkerUser):(OI)(CI)RX" | Out-Null
icacls "$InstallDir\\*" /reset | Out-Null
$SmokeOut = ('{{"version":1,"dispatcher_id":"__ping__"}}' | & "$InstallDir\\run_dispatch.cmd" 2>&1) | Out-String
Write-Host "  Dispatcher local smoke ping: $($SmokeOut.Trim())"

Write-Host '[4/6] Preparing exchange directories and least-privilege NTFS ACLs...'
New-Item -ItemType Directory -Force -Path $ExchangeDir | Out-Null
foreach ($sub in @('comfy_input', 'comfy_output', 'assets')) {{
    New-Item -ItemType Directory -Force -Path (Join-Path $ExchangeDir $sub) | Out-Null
}}
# Lock ChrootDirectory root to RX for SFTP/worker (never Modify on chroot root).
icacls $ExchangeDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant "$($SftpUser):RX" /grant "$($WorkerUser):RX" | Out-Null
icacls (Join-Path $ExchangeDir 'comfy_input')  /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant "$($SftpUser):(OI)(CI)M" /grant "$($WorkerUser):(OI)(CI)M" | Out-Null
icacls (Join-Path $ExchangeDir 'assets')       /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant "$($SftpUser):(OI)(CI)M" /grant "$($WorkerUser):(OI)(CI)M" | Out-Null
# comfy_output is read-only for ai_sftp (Modify only for worker/ComfyUI process owner).
icacls (Join-Path $ExchangeDir 'comfy_output') /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' /grant "$($SftpUser):(OI)(CI)RX" /grant "$($WorkerUser):(OI)(CI)M" | Out-Null

Write-Host '[5/6] Writing UTF-8 no-BOM AuthorizedKeysFile and hardened sshd_config...'
$WorkerAuth = {_safe_ps_single(worker_opt_prefix + ',command="C:\\ProgramData\\GeminiBridge\\run_dispatch.cmd" ' + w_key)}
foreach ($pair in @(
    @($WorkerUser, $WorkerAkName, $WorkerAuth),
    @($SftpUser,   $SftpAkName,   {_safe_ps_single(sftp_auth)})
)) {{
    $u = $pair[0]; $akName = $pair[1]; $line = $pair[2]
    $ak = Join-Path $SshDir $akName
    [System.IO.File]::WriteAllText($ak, $line + "`n", $Utf8NoBom)
    icacls $ak /setowner '*S-1-5-18' | Out-Null
    icacls $ak /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' /grant "$($u):R" | Out-Null
    $LegacyAk = "C:\\Users\\$u\\.ssh\\authorized_keys"
    if (Test-Path $LegacyAk) {{ Remove-Item -Force -Path $LegacyAk -ErrorAction SilentlyContinue }}
}}

$GStart = '# BEGIN GEMINI BRIDGE LOCAL 1.3.0 GLOBAL'
$GEnd   = '# END GEMINI BRIDGE LOCAL 1.3.0 GLOBAL'
$MStart = '# BEGIN GEMINI BRIDGE LOCAL 1.3.0 MATCH'
$MEnd   = '# END GEMINI BRIDGE LOCAL 1.3.0 MATCH'
$SshdCfg = "$SshDir\\sshd_config"
$BackupCfg = "$SshDir\\sshd_config.gb130.bak"
$PrevCfg = "$SshDir\\sshd_config.gb130.prev"
if (Test-Path $SshdCfg) {{
    if (-not (Test-Path $BackupCfg)) {{ Copy-Item -Force $SshdCfg $BackupCfg }}
    Copy-Item -Force $SshdCfg $PrevCfg
}}
$AllowUsersSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$AllowUsersEntries = New-Object 'System.Collections.Generic.List[string]'
foreach ($u in (@($WorkerUser, $SftpUser) + $ExtraAllowUsers)) {{
    if (-not [string]::IsNullOrWhiteSpace($u) -and $AllowUsersSeen.Add($u)) {{
        $AllowUsersEntries.Add($(if ($u -match '\\s') {{ '"' + $u + '"' }} else {{ $u }}))
    }}
}}
if ($KeepCurrentUser) {{
    $Candidates = @()
    if ($env:USERNAME) {{ $Candidates += $env:USERNAME }}
    $InteractiveUser = try {{ (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName }} catch {{ $null }}
    if ($InteractiveUser) {{ $Candidates += $InteractiveUser }}
    foreach ($rawCand in $Candidates) {{
        if ([string]::IsNullOrWhiteSpace($rawCand)) {{ continue }}
        $cand = $rawCand.Trim()
        if ($cand -like '*\\*') {{ $cand = ($cand -split '\\\\', 2)[1] }}
        if ([string]::IsNullOrWhiteSpace($cand) -or $cand -ieq 'SYSTEM' -or $cand.EndsWith('$') -or $cand -match '[\\r\\n"`$;]') {{ continue }}
        if ($AllowUsersSeen.Add($cand)) {{
            $AllowUsersEntries.Add($(if ($cand -match '\\s') {{ '"' + $cand + '"' }} else {{ $cand }}))
        }}
    }}
}}
$AllowUsersLine = ($AllowUsersEntries -join ' ')
$Existing = if (Test-Path $SshdCfg) {{ [System.IO.File]::ReadAllText($SshdCfg) }} else {{ '' }}
$Cleaned = [regex]::Replace($Existing, "(?s)$([regex]::Escape($GStart)).*?$([regex]::Escape($GEnd))\\r?\\n?", '')
$Cleaned = [regex]::Replace($Cleaned,  "(?s)$([regex]::Escape($MStart)).*?$([regex]::Escape($MEnd))\\r?\\n?", '')
# CRITICAL: Global directives MUST precede the first Match block in sshd_config!
$GlobalSnippet = @"
$GStart
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
MaxSessions 20
Subsystem sftp internal-sftp
AllowUsers $AllowUsersLine
$GEnd
"@
$MatchSnippet = @"
$MStart
Match User $SftpUser
    AuthorizedKeysFile __PROGRAMDATA__/ssh/$SftpAkName
    ForceCommand internal-sftp
    ChrootDirectory $ExchangeDir
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no

Match User $WorkerUser
    AuthorizedKeysFile __PROGRAMDATA__/ssh/$WorkerAkName
{worker_tcp_block}
    GatewayPorts no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
$MEnd
"@
$NewCfg = $GlobalSnippet + "`n`n" + $Cleaned.Trim() + "`n`n" + $MatchSnippet + "`n"
[System.IO.File]::WriteAllText($SshdCfg, $NewCfg, $Utf8NoBom)
& 'C:\\Windows\\System32\\OpenSSH\\sshd.exe' -t
if ($LASTEXITCODE -ne 0) {{
    if (Test-Path $PrevCfg) {{ Copy-Item -Force $PrevCfg $SshdCfg }}
    throw 'sshd_config validation failed; restored previous config.'
}}

Write-Host '[6/6] Hardening Windows Firewall and restarting sshd...'
# Restrict or disable built-in OpenSSH-Server-In-TCP so it does not union-allow Any IP.
Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Set-NetFirewallRule -Enabled False | Out-Null
Get-NetFirewallRule -DisplayName 'GeminiBridge-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule | Out-Null
New-NetFirewallRule -DisplayName 'GeminiBridge-Allow-SSH-LAN' -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress $AllowedCidrs -Profile Any -Action Allow | Out-Null
{fw_comfy_line}Set-Service -Name sshd -StartupType Automatic
Restart-Service sshd

$PubKeyPath = "$SshDir\\ssh_host_ed25519_key.pub"
$FpOut = & ssh-keygen -lf $PubKeyPath -E sha256
$Fp = ($FpOut -split '\\s+')[1]
$Ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {{ $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' }} | Select-Object -ExpandProperty IPAddress)
$Payload = [ordered]@{{
    v = 1
    host_id = $HostId
    os_family = 'windows'
    port = 22
    host_key_sha256 = $Fp
    addresses = $Ips
    exchange_dir = $ExchangeDir
    comfy_port = $ComfyPort
    preset = {_safe_ps_single(preset)}
    worker_user = $WorkerUser
    sftp_user = $SftpUser
}} | ConvertTo-Json -Compress
$B64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Payload)).TrimEnd('=').Replace('+','-').Replace('/','_')
Write-Host ''
Write-Host "Allowed SSH users: $AllowUsersLine"
Write-Host "Allowed SSH CIDRs: $($AllowedCidrs -join ', ')"
Write-Host "Worker AuthorizedKeysFile: $SshDir\\$WorkerAkName"
Write-Host "SFTP AuthorizedKeysFile: $SshDir\\$SftpAkName"
Write-Host "Original sshd_config backup: $BackupCfg"
Write-Host '=== COPY THIS PAIRING CODE BACK TO GEMINI BRIDGE MANAGER ==='
Write-Host "GBL-PAIR-V1:$B64"
Write-Host '============================================================='
"""
    return block


def render_linux_setup_sh(
    *,
    host_id: str,
    worker_pubkey: str,
    sftp_pubkey: str,
    allowed_cidrs: list[str],
    exchange_dir: str = "/srv/ai_exchange",
    comfy_port: int = 8188,
    preset: str = "generic_compute",
    worker_user: str = "ai_worker",
    sftp_user: str = "ai_sftp",
    allow_admin_users: list[str] | None = None,
    keep_current_user: bool = True,
) -> str:
    if not _HOST_ID_RE.fullmatch(host_id):
        raise BridgeError("invalid_remote_host_id")
    w_user = _clean_username(worker_user, "worker_user")
    s_user = _clean_username(sftp_user, "sftp_user")
    ex_dir = _clean_exchange_dir(exchange_dir)
    w_key = _clean_pubkey(worker_pubkey, "worker")
    s_key = _clean_pubkey(sftp_pubkey, "sftp")
    cidrs = _clean_cidr_list(allowed_cidrs)
    extra_users = [_clean_username(u, "allow_admin_users") for u in (allow_admin_users or [])]
    allow_users_val = " ".join(dict.fromkeys([w_user, s_user, *extra_users]))
    keep_current_flag = "1" if keep_current_user else "0"
    from_list = ",".join(cidrs)
    dispatch_src = (_HELPER_DIR / "dispatch.py").read_text(encoding="utf-8")
    blender_src = (_HELPER_DIR / "blender_clean.py").read_text(encoding="utf-8")
    disp_cfg = json.dumps(
        _dispatcher_config_dict(os_family="linux", exchange_dir=ex_dir, preset=preset),
        indent=2,
    )
    permit_open = f"127.0.0.1:{int(comfy_port)}" if preset == "comfyui_blender" else "none"
    worker_opts = f'restrict,from="{from_list}"'
    if permit_open != "none":
        worker_opts += f',port-forwarding,permitopen="{permit_open}"'
    worker_opts += ',command="/usr/bin/python3 -IB /opt/gemini-bridge-remote/dispatch.py --config /opt/gemini-bridge-remote/dispatcher_config.json"'
    sftp_opts = f'restrict,from="{from_list}"'
    worker_auth = f"{worker_opts} {w_key}"
    sftp_auth = f"{sftp_opts} {s_key}"
    return f"""#!/usr/bin/env bash
set -euo pipefail
# Gemini Bridge Local 1.3.0 — Linux Hardened SSH Setup for {host_id}
# Note: Only users listed in AllowUsers can SSH in (worker, sftp, optional extra admins, and SUDO_USER if enabled).
# Pass --allow-admin-user on macOS if you need additional interactive admin SSH logins!
if [[ "$(id -u)" -ne 0 ]]; then echo "Run as root (sudo)." >&2; exit 1; fi

HOST_ID={_safe_sh_single(host_id)}
WORKER_USER={_safe_sh_single(w_user)}
SFTP_USER={_safe_sh_single(s_user)}
EXCHANGE_DIR={_safe_sh_single(ex_dir)}
INSTALL_DIR="/opt/gemini-bridge-remote"
KEEP_CURRENT_USER={keep_current_flag}
ALLOW_USERS={_safe_sh_single(allow_users_val)}
if [[ "$KEEP_CURRENT_USER" == "1" && -n "${{SUDO_USER:-}}" && "${{SUDO_USER}}" != "root" && "${{SUDO_USER}}" =~ ^[a-zA-Z_][a-zA-Z0-9._-]{{0,63}}$ ]]; then
  case " $ALLOW_USERS " in
    *" ${{SUDO_USER}} "*) ;;
    *) ALLOW_USERS="$ALLOW_USERS ${{SUDO_USER}}" ;;
  esac
fi

for u in "$WORKER_USER" "$SFTP_USER"; do
  if ! id "$u" >/dev/null 2>&1; then
    useradd -m -s /usr/sbin/nologin "$u"
  fi
done

install -d -m 755 "$INSTALL_DIR"
cat > "$INSTALL_DIR/dispatch.py" <<'GB_DISPATCH_EOF'
{dispatch_src}
GB_DISPATCH_EOF
cat > "$INSTALL_DIR/blender_clean.py" <<'GB_BLENDER_EOF'
{blender_src}
GB_BLENDER_EOF
cat > "$INSTALL_DIR/dispatcher_config.json" <<'GB_CFG_EOF'
{disp_cfg}
GB_CFG_EOF
chown -R root:root "$INSTALL_DIR"
chmod 644 "$INSTALL_DIR/dispatch.py" "$INSTALL_DIR/blender_clean.py" "$INSTALL_DIR/dispatcher_config.json"

# OpenSSH ChrootDirectory MUST be owned by root:root and not writable by group/others.
install -d -o root -g root -m 755 "$EXCHANGE_DIR"
install -d -o "$SFTP_USER" -g "$WORKER_USER" -m 2770 "$EXCHANGE_DIR/comfy_input"
install -d -o "$SFTP_USER" -g "$WORKER_USER" -m 2770 "$EXCHANGE_DIR/assets"
install -d -o "$WORKER_USER" -g "$SFTP_USER" -m 2750 "$EXCHANGE_DIR/comfy_output"

for pair in "$WORKER_USER" "$SFTP_USER"; do
  home_dir="$(getent passwd "$pair" | cut -d: -f6)"
  install -d -o "$pair" -g "$pair" -m 700 "$home_dir/.ssh"
  if [[ "$pair" == "$WORKER_USER" ]]; then
    printf '%s\\n' {_safe_sh_single(worker_auth)} > "$home_dir/.ssh/authorized_keys"
  else
    printf '%s\\n' {_safe_sh_single(sftp_auth)} > "$home_dir/.ssh/authorized_keys"
  fi
  chown "$pair:$pair" "$home_dir/.ssh/authorized_keys"
  chmod 600 "$home_dir/.ssh/authorized_keys"
done

# Global directives load FIRST (00-*) so first-match-wins overrides 50-cloud-init.conf.
rm -f /etc/ssh/sshd_config.d/90-gemini-bridge.conf
cat > /etc/ssh/sshd_config.d/00-gemini-bridge-global.conf <<GB_SSHD_GLOBAL_EOF
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
MaxSessions 20
Subsystem sftp internal-sftp
AllowUsers $ALLOW_USERS
GB_SSHD_GLOBAL_EOF

# Match User blocks load LAST (99-*) so they never trap global directives.
cat > /etc/ssh/sshd_config.d/99-gemini-bridge-match.conf <<GB_SSHD_MATCH_EOF
Match User $SFTP_USER
    ForceCommand internal-sftp
    ChrootDirectory $EXCHANGE_DIR
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no

Match User $WORKER_USER
    AllowTcpForwarding {"local" if permit_open != "none" else "no"}
    PermitOpen {permit_open}
    GatewayPorts no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
GB_SSHD_MATCH_EOF

sshd -t
systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true

echo "Firewall reminder: restrict TCP 22 to {', '.join(cidrs)} and block external TCP {int(comfy_port)} (e.g. via ufw/nftables)."

FP="$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | awk '{{print $2}}')"
IPS="$(hostname -I | tr ' ' '\\n' | grep -vE '^(127\\.|169\\.254\\.|::|$)' | paste -sd, -)"
PAIRING="$(python3 - "$HOST_ID" "$FP" "$IPS" "$EXCHANGE_DIR" {int(comfy_port)} {_safe_sh_single(preset)} "$WORKER_USER" "$SFTP_USER" <<'GB_PY_EOF'
import base64, json, sys
host_id, fp, ips_raw, ex_dir, port, preset, w_user, s_user = sys.argv[1:]
addrs = [x for x in ips_raw.split(",") if x]
payload = {{
    "v": 1, "host_id": host_id, "os_family": "linux", "port": 22,
    "host_key_sha256": fp, "addresses": addrs, "exchange_dir": ex_dir,
    "comfy_port": int(port), "preset": preset, "worker_user": w_user, "sftp_user": s_user,
}}
raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
print("GBL-PAIR-V1:" + base64.urlsafe_b64encode(raw).decode().rstrip("="))
GB_PY_EOF
)"
echo ""
echo "Allowed SSH users: $ALLOW_USERS"
echo "=== COPY THIS PAIRING CODE BACK TO GEMINI BRIDGE MANAGER ==="
echo "$PAIRING"
echo "============================================================="
"""
