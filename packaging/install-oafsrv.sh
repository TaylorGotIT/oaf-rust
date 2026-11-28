#!/bin/sh
# Install oafsrv (OAF-Rust signature maintenance server) on Debian/Ubuntu with systemd.
#
# Usage:
#   cargo build -p oafsrv --release --features tls
#   sudo sh packaging/install-oafsrv.sh [path-to-oafsrv-binary]
#
# Default binary: target/release/oafsrv
set -e

BIN="${1:-target/release/oafsrv}"
HERE="$(cd "$(dirname "$0")" && pwd)"

if [ ! -x "$BIN" ]; then
  echo "error: '$BIN' not found or not executable." >&2
  echo "build it first: cargo build -p oafsrv --release --features tls" >&2
  exit 1
fi

install -m 0755 "$BIN" /usr/local/bin/oafsrv
install -m 0644 "$HERE/oafsrv.service" /etc/systemd/system/oafsrv.service

if [ ! -f /etc/oaf-srv.env ]; then
  install -m 0600 "$HERE/oafsrv.env.example" /etc/oaf-srv.env
  echo "created /etc/oaf-srv.env (edit it to set OAFSRV_AI_KEY / OAFSRV_SIGN_KEY)"
fi

systemctl daemon-reload
systemctl enable --now oafsrv

echo
echo "oafsrv installed and started."
echo "  UI   : http://<this-host>:8700/"
echo "  env  : /etc/oaf-srv.env"
echo "  data : /var/lib/oaf-srv"
echo "  status: systemctl status oafsrv"
