#!/bin/sh
# Install oafsrv as a *user* systemd service (no sudo required).
#
# Usage:
#   cargo build -p oafsrv --release --features tls
#   sh packaging/install-oafsrv-user.sh [path-to-oafsrv-binary]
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

mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user"
install -m 0755 "$BIN" "$HOME/.local/bin/oafsrv"
install -m 0644 "$HERE/oafsrv.user.service" "$HOME/.config/systemd/user/oafsrv.service"
if [ ! -f "$HOME/.config/oaf-srv.env" ]; then
  install -m 0600 "$HERE/oafsrv.env.example" "$HOME/.config/oaf-srv.env"
  echo "created $HOME/.config/oaf-srv.env (edit to set AI / sign keys)"
fi

systemctl --user daemon-reload
systemctl --user enable --now oafsrv

echo
echo "oafsrv (user) installed and started."
echo "  UI   : http://127.0.0.1:8700/"
echo "  env  : $HOME/.config/oaf-srv.env"
echo "  data : $HOME/oaf-srv-data"
echo "  keep running after logout: sudo loginctl enable-linger $USER"
