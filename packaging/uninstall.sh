#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$HOME/.local/bin"
APP_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"
AUTOSTART_DIR="$HOME/.config/autostart"
SYSTEMD_DIR="$HOME/.config/systemd/user"

echo "==> 正在停止并卸载 LinDrop..."
systemctl --user disable --now lindrop.service >/dev/null 2>&1 || true
"$BIN_DIR/lindrop" stop >/dev/null 2>&1 || true

rm -f "$SYSTEMD_DIR/lindrop.service"
rm -f "$AUTOSTART_DIR/lindrop-daemon.desktop"
rm -f "$APP_DIR/lindrop.desktop"
rm -f "$ICON_DIR/lindrop.svg"
rm -f "$BIN_DIR/lindrop-app"
rm -f "$BIN_DIR/lindrop"

systemctl --user daemon-reload >/dev/null 2>&1 || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true

echo "[OK] 卸载完成。"
echo "注：用户配置 (~/.config/lindrop) 与历史记录 (~/.local/share/lindrop) 已保留，如需彻底清除请手动删除。"
