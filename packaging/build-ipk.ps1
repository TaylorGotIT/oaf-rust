# SPDX-License-Identifier: MIT
# Build an OpenWrt .ipk for oafctl (x86_64 / musl).
#
# The .ipk is a *gzipped tar* containing ./debian-binary, ./data.tar.gz and
# ./control.tar.gz — the ipkg layout opkg on ImmortalWrt/OpenWrt (e.g. 23.05
# x86_64) accepts.
#
# File modes are written explicitly (binaries 0755, scripts 0755, data 0644)
# because Windows tar records 0644 for everything.
#
# Usage (from repo root, after `cargo build --release --target x86_64-unknown-linux-musl`):
#   powershell -File packaging/build-ipk.ps1
param(
    [string]$Binary = "target\x86_64-unknown-linux-musl\release\oafctl",
    [string]$OutDir = "dist",
    [string]$Version = "0.1.0"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path $Binary)) { throw "binary not found: $Binary (build the musl target first)" }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("oaf-ipk-" + [guid]::NewGuid().ToString("N"))
$control = Join-Path $stage "control"
$data = Join-Path $stage "data"
New-Item -ItemType Directory -Path $control -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $data "usr\bin") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $data "etc\oaf") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $data "etc\init.d") -Force | Out-Null

$controlText = @"
Package: oafctl
Version: $Version
Architecture: x86_64
Maintainer: OAF-Rust contributors
Section: net
Priority: optional
Homepage: https://github.com/TaylorGotIT/oaf-rust
Description: DPI-based application filter (pure CLI)
 OAF-Rust is a pure command-line DPI application identification and
 traffic-filtering tool: encrypted signature database, application and
 MAC rules, flow records, and offline pcap analysis. No web UI, no UCI.
"@
[System.IO.File]::WriteAllText((Join-Path $control "control"), $controlText + "`n", [System.Text.Encoding]::ASCII)
[System.IO.File]::WriteAllText((Join-Path $control "conffiles"), "/etc/oaf/config.toml`n", [System.Text.Encoding]::ASCII)

$postinst = @"
#!/bin/sh
chmod 755 /usr/bin/oafctl 2>/dev/null || true
chmod 755 /etc/init.d/oafctl 2>/dev/null || true
mkdir -p /var/lib/oaf
exit 0
"@
[System.IO.File]::WriteAllText((Join-Path $control "postinst"), $postinst + "`n", [System.Text.Encoding]::ASCII)

$prerm = @"
#!/bin/sh
/etc/init.d/oafctl stop 2>/dev/null || true
exit 0
"@
[System.IO.File]::WriteAllText((Join-Path $control "prerm"), $prerm + "`n", [System.Text.Encoding]::ASCII)

$config = @"
# OAF-Rust configuration (TOML). See docs/CONFIG_FORMAT.md.
schema_version = 1
whitelist_domains = []
devices = []

[global]
interfaces = []
tcp_rst = true

[appfilter]
enable = true
blocked_apps = []
blocked_classes = []

[macfilter]
enable = true
blocked_macs = []

[record]
enable = true
record_time = 3
app_valid_time = 3
history_data_size = 10
data_path = "/var/lib/oaf"

[server]
url = ""
sync_interval_secs = 3600
auto_sync = true
"@
[System.IO.File]::WriteAllText((Join-Path $data "etc\oaf\config.toml"), $config + "`n", [System.Text.Encoding]::ASCII)

$init = @"
#!/bin/sh /etc/rc.common
START=90
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/oafctl -c /etc/oaf/config.toml run
    procd_set_param respawn
    procd_set_param stderr 1
    procd_close_instance
}
"@
[System.IO.File]::WriteAllText((Join-Path $data "etc\init.d\oafctl"), $init + "`n", [System.Text.Encoding]::ASCII)

Copy-Item $Binary (Join-Path $data "usr\bin\oafctl") -Force

function Compress-Gzip {
    param([byte[]]$Bytes, [string]$OutPath)
    $fs = [System.IO.File]::Create($OutPath)
    try {
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Compress)
        try { $gz.Write($Bytes, 0, $Bytes.Length) } finally { $gz.Close() }
    } finally { $fs.Close() }
}

# Rewrite mode bits of a plain tar, then recompute header checksums.
function Set-TarModes {
    param([byte[]]$Bytes, [hashtable]$Executables)
    $pos = 0
    while ($pos + 512 -le $Bytes.Length) {
        $nonZero = $false
        for ($i = 0; $i -lt 512; $i++) { if ($Bytes[$pos + $i] -ne 0) { $nonZero = $true; break } }
        if (-not $nonZero) { break }
        $name = [System.Text.Encoding]::ASCII.GetString($Bytes, $pos, 100).TrimEnd([char]0)
        $sizeField = [System.Text.Encoding]::ASCII.GetString($Bytes, $pos + 124, 12).TrimEnd([char]0, [char]0x20)
        $size = 0
        if ($sizeField -match '^[0-7]+$') { $size = [Convert]::ToInt64($sizeField, 8) }
        $mode = "0000644"
        if ($name.EndsWith("/") -or $Executables.ContainsKey($name)) { $mode = "0000755" }
        $modeBytes = [System.Text.Encoding]::ASCII.GetBytes($mode.PadRight(8, [char]0))
        [Array]::Copy($modeBytes, 0, $Bytes, $pos + 100, 8)
        for ($i = 148; $i -lt 156; $i++) { $Bytes[$pos + $i] = 0x20 }
        $sum = 0
        for ($i = 0; $i -lt 512; $i++) { $sum += $Bytes[$pos + $i] }
        $chk = ([Convert]::ToString($sum, 8)).PadLeft(6, '0') + [char]0 + " "
        $chkBytes = [System.Text.Encoding]::ASCII.GetBytes($chk)
        [Array]::Copy($chkBytes, 0, $Bytes, $pos + 148, 8)
        $pos += 512 + ([int]([math]::Ceiling($size / 512.0)) * 512)
    }
    return $Bytes
}

# data.tar (uncompressed) -> patch modes -> data.tar.gz
& tar -cf (Join-Path $stage "data.tar") -C $data .
if ($LASTEXITCODE -ne 0) { throw "tar data failed" }
$dataTar = [System.IO.File]::ReadAllBytes((Join-Path $stage "data.tar"))
$dataTar = Set-TarModes -Bytes $dataTar -Executables @{ "./usr/bin/oafctl" = $true; "./etc/init.d/oafctl" = $true }
Compress-Gzip -Bytes $dataTar -OutPath (Join-Path $stage "data.tar.gz")

# control.tar (uncompressed) -> patch modes -> control.tar.gz
& tar -cf (Join-Path $stage "control.tar") -C $control .
if ($LASTEXITCODE -ne 0) { throw "tar control failed" }
$ctrlTarB = [System.IO.File]::ReadAllBytes((Join-Path $stage "control.tar"))
$ctrlTarB = Set-TarModes -Bytes $ctrlTarB -Executables @{ "./postinst" = $true; "./prerm" = $true }
Compress-Gzip -Bytes $ctrlTarB -OutPath (Join-Path $stage "control.tar.gz")

# debian-binary
[System.IO.File]::WriteAllText((Join-Path $stage "debian-binary"), "2.0`n", [System.Text.Encoding]::ASCII)

# .ipk = gzipped tar of ./debian-binary ./data.tar.gz ./control.tar.gz
$ipk = Join-Path $OutDir ("oafctl_" + $Version + "_x86_64.ipk")
& tar -czf $ipk -C $stage ./debian-binary ./data.tar.gz ./control.tar.gz
if ($LASTEXITCODE -ne 0) { throw "tar ipk failed" }

Remove-Item -Recurse -Force $stage
Write-Output ("built: {0} ({1} bytes)" -f $ipk, (Get-Item $ipk).Length)
