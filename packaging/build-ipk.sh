#!/bin/sh
# Build an OpenWrt .ipk for oafctl (gzipped-tar format) from a prebuilt musl binary.
#
# The .ipk is a *gzipped tar* containing ./debian-binary, ./data.tar.gz and
# ./control.tar.gz — the ipkg layout opkg on ImmortalWrt/OpenWrt (e.g. 23.05
# x86_64) accepts.
#
# Usage (from repo root, after building the musl target, optionally with TLS):
#   cargo build -p oafctl --release --target x86_64-unknown-linux-musl [--features tls]
#   sh packaging/build-ipk.sh [musl-binary] [version] [openwrt-arch]
#
# `openwrt-arch` is the value written to the package's `Architecture:` field and
# used in the output filename. opkg compares it against its configured arches, so
# pass the router's arch name (e.g. x86_64, aarch64_cortex-a53, aarch64_generic).
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/target/x86_64-unknown-linux-musl/release/oafctl}"
VERSION="${2:-0.2.2}"
ARCH="${3:-x86_64}"
OUT="$ROOT/dist"
mkdir -p "$OUT"

STAGE="$(mktemp -d)"
CONTROL="$STAGE/control"
DATA="$STAGE/data"
mkdir -p "$CONTROL" "$DATA/usr/bin" "$DATA/etc/oaf" "$DATA/etc/init.d"

cat > "$CONTROL/control" <<EOF
Package: oafctl
Version: $VERSION
Architecture: $ARCH
Maintainer: OAF-Rust contributors
Section: net
Priority: optional
Homepage: https://github.com/TaylorGotIT/oaf-rust
Description: DPI-based application filter (pure CLI)
 OAF-Rust is a pure command-line DPI application identification and
 traffic-filtering tool: encrypted signature database, application and
 MAC rules, flow records, offline pcap analysis, and signature-server
 sync. No web UI, no UCI.
EOF
printf '/etc/oaf/config.toml\n' > "$CONTROL/conffiles"

cat > "$CONTROL/postinst" <<'EOF'
#!/bin/sh
chmod 755 /usr/bin/oafctl 2>/dev/null || true
chmod 755 /etc/init.d/oafctl 2>/dev/null || true
mkdir -p /var/lib/oaf
exit 0
EOF
cat > "$CONTROL/prerm" <<'EOF'
#!/bin/sh
/etc/init.d/oafctl stop 2>/dev/null || true
exit 0
EOF
chmod 755 "$CONTROL/postinst" "$CONTROL/prerm"

cp "$BIN" "$DATA/usr/bin/oafctl"
chmod 755 "$DATA/usr/bin/oafctl"

cat > "$DATA/etc/oaf/config.toml" <<'EOF'
schema_version = 1
whitelist_domains = []
devices = []

[global]
interfaces = []
tcp_rst = true
sign_key = ""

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
auto_sync = true
sync_at = "02:00"
EOF

cat > "$DATA/etc/init.d/oafctl" <<'EOF'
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
EOF
chmod 755 "$DATA/etc/init.d/oafctl"

cd "$STAGE"
tar -czf control.tar.gz -C control .
tar -czf data.tar.gz -C data .
printf '2.0\n' > debian-binary
tar -czf "$OUT/oafctl_${VERSION}_${ARCH}.ipk" -C "$STAGE" ./debian-binary ./data.tar.gz ./control.tar.gz
echo "built: $OUT/oafctl_${VERSION}_${ARCH}.ipk ($(wc -c < "$OUT/oafctl_${VERSION}_${ARCH}.ipk") bytes)"
