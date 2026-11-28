# SPDX-License-Identifier: MIT
# Build an OpenWrt .ipk for oafctl (x86_64 / musl).
#
# The .ipk produced here is a *gzipped tar* containing ./debian-binary,
# ./data.tar.gz and ./control.tar.gz — the ipkg layout that opkg on
# ImmortalWrt/OpenWrt (e.g. 23.05 x86_64) accepts.
#
# Usage (from repo root, after `cargo build --release --target x86_64-unknown-linux-musl`):
#   powershell -File packaging/build-ipk.ps1
#
# Produces: dist/oafctl_<version>_x86_64.ipk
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
[System.IO.File]::WriteAllText((Join-Path $control "control"), $controlText, [System.Text.Encoding]::ASCII)
[System.IO.File]::WriteAllText((Join-Path $control "conffiles"), "/etc/oaf/config.toml`n", [System.Text.Encoding]::ASCII)

$postinst = @"
#!/bin/sh
chmod 755 /usr/bin/oafctl 2>/dev/null || true
chmod 755 /etc/init.d/oafctl 2>/dev/null || true
mkdir -p /var/lib/oaf
exit 0
"@
[System.IO.File]::WriteAllText((Join-Path $control "postinst"), $postinst, [System.Text.Encoding]::ASCII)

$prerm = @"
#!/bin/sh
/etc/init.d/oafctl stop 2>/dev/null || true
exit 0
"@
[System.IO.File]::WriteAllText((Join-Path $control "prerm"), $prerm, [System.Text.Encoding]::ASCII)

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
"@
[System.IO.File]::WriteAllText((Join-Path $data "etc\oaf\config.toml"), $config, [System.Text.Encoding]::ASCII)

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
[System.IO.File]::WriteAllText((Join-Path $data "etc\init.d\oafctl"), $init, [System.Text.Encoding]::ASCII)

Copy-Item $Binary (Join-Path $data "usr\bin\oafctl") -Force

# control.tar.gz and data.tar.gz
$ctrlTar = Join-Path $stage "control.tar.gz"
$dataTar = Join-Path $stage "data.tar.gz"
& tar -czf $ctrlTar -C $control .
if ($LASTEXITCODE -ne 0) { throw "tar control failed" }
& tar -czf $dataTar -C $data .
if ($LASTEXITCODE -ne 0) { throw "tar data failed" }

# debian-binary
[System.IO.File]::WriteAllText((Join-Path $stage "debian-binary"), "2.0`n", [System.Text.Encoding]::ASCII)

# .ipk = gzipped tar of ./debian-binary ./data.tar.gz ./control.tar.gz
$ipk = Join-Path $OutDir ("oafctl_" + $Version + "_x86_64.ipk")
& tar -czf $ipk -C $stage ./debian-binary ./data.tar.gz ./control.tar.gz
if ($LASTEXITCODE -ne 0) { throw "tar ipk failed" }

Remove-Item -Recurse -Force $stage
Write-Output ("built: {0} ({1} bytes)" -f $ipk, (Get-Item $ipk).Length)
