#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_SRC="$SCRIPT_DIR/lindrop"
APP_SRC="$SCRIPT_DIR/lindrop-app"
ICON_SRC="$SCRIPT_DIR/lindrop.svg"

BIN_DIR="$HOME/.local/bin"
APP_DIR="$HOME/.local/share/applications"
ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"
AUTOSTART_DIR="$HOME/.config/autostart"
SYSTEMD_DIR="$HOME/.config/systemd/user"

if [[ ! -f "$BIN_SRC" ]]; then
  echo "[错误] 未找到可执行文件: $BIN_SRC"
  exit 1
fi

echo "==> 正在安装 LinDrop 到用户目录（无需 root 权限）..."
mkdir -p "$BIN_DIR" "$APP_DIR" "$ICON_DIR" "$AUTOSTART_DIR"

# 停止旧实例（如有）
systemctl --user stop lindrop.service >/dev/null 2>&1 || true
"$BIN_DIR/lindrop" stop >/dev/null 2>&1 || true
sleep 0.3

install -m 0755 "$BIN_SRC" "$BIN_DIR/lindrop"
if [[ -f "$APP_SRC" ]]; then
  install -m 0755 "$APP_SRC" "$BIN_DIR/lindrop-app"
fi
if [[ -f "$ICON_SRC" ]]; then
  install -m 0644 "$ICON_SRC" "$ICON_DIR/lindrop.svg"
fi

UI_EXEC="$BIN_DIR/lindrop ui"
if [[ -x "$BIN_DIR/lindrop-app" ]]; then
  UI_EXEC="$BIN_DIR/lindrop-app"
fi

# 开始菜单入口（银河麒麟 UKUI / Ubuntu GNOME / KDE 通用）
cat > "$APP_DIR/lindrop.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=LinDrop 灵传
GenericName=LAN File Sharing
Comment=华为分享 / 小米互传局域网互传控制面板
Exec=$UI_EXEC
Icon=lindrop
Terminal=false
Categories=Network;Utility;FileTransfer;
StartupWMClass=lindrop
EOF

# 图形会话登录自启（确保 UKUI / GNOME 托盘与通知环境变量完整注入）
cat > "$AUTOSTART_DIR/lindrop-daemon.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=LinDrop 后台服务
Comment=启动 LinDrop 灵传守护进程与系统托盘
Exec=sh -c 'systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS 2>/dev/null; systemctl --user restart lindrop.service 2>/dev/null || exec "$BIN_DIR/lindrop" daemon'
Icon=lindrop
Terminal=false
X-GNOME-Autostart-enabled=true
X-UKUI-Autostart-enabled=true
EOF

# 配置并启动后台服务（优先 systemd --user，不可用时自动降级为后台常驻）
if command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
  mkdir -p "$SYSTEMD_DIR"
  cat > "$SYSTEMD_DIR/lindrop.service" <<EOF
[Unit]
Description=LinDrop Linux — Huawei Share LAN Daemon
After=network-online.target graphical-session.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN_DIR/lindrop daemon
Restart=on-failure
RestartSec=3
PassEnvironment=DISPLAY WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS

[Install]
WantedBy=graphical-session.target default.target
EOF
  systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XDG_CURRENT_DESKTOP XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS >/dev/null 2>&1 || true
  systemctl --user daemon-reload
  systemctl --user enable --now lindrop.service
  echo "[OK] 已通过 systemd --user 启用并启动 lindrop.service"
else
  nohup "$BIN_DIR/lindrop" daemon >/tmp/lindrop-daemon.log 2>&1 &
  sleep 0.5
  echo "[OK] 已直接启动 LinDrop 后台守护进程（并配置开机图形自启）"
fi

command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true

echo ""
echo "==> 运行环境自检："
DOCTOR_OUT="$("$BIN_DIR/lindrop" doctor 2>&1 || true)"
echo "$DOCTOR_OUT"

# 傻瓜式自动防火墙检测与一键放行（支持 银河麒麟 kylin-firewall / firewalld / UFW）
if echo "$DOCTOR_OUT" | grep -q "\[WARN\] 检测到 .*防火墙\|\[WARN\] 检测到 firewalld"; then
  echo ""
  echo "⚠️  检测到系统防火墙正在运行，可能会拦截手机发来的文件。"
  if [[ -t 0 ]]; then
    read -r -p "是否现在自动放行局域网互传端口（需要输入一次系统密码）？[Y/n] " ans
    ans="${ans:-Y}"
    if [[ "$ans" =~ ^[Yy]$ ]]; then
      LAN_RANGE="$(echo "$DOCTOR_OUT" | sed -n 's/.*网段 \([0-9.-]*\).*/\1/p' | head -n1 || true)"
      LAN_CIDR="$(echo "$DOCTOR_OUT" | sed -n 's/.*网段 \([0-9./]*\).*/\1/p' | head -n1 || true)"
      LAN_IFACE="$(echo "$DOCTOR_OUT" | sed -n 's/.*物理局域网网卡: \([^ (]*\).*/\1/p' | head -n1 || true)"
      if echo "$DOCTOR_OUT" | grep -q "银河麒麟防火墙"; then
        TARGET_RANGE="${LAN_RANGE:-192.168.0.0-192.168.255.255}"
        KF_BIN="/usr/sbin/kylin-firewall"
        [[ -x "$KF_BIN" ]] || KF_BIN="kylin-firewall"
        sudo "$KF_BIN" -D LinDrop-UDP >/dev/null 2>&1 || true
        sudo "$KF_BIN" -D LinDrop-TCP >/dev/null 2>&1 || true
        sudo "$KF_BIN" -D LinDrop-LAN >/dev/null 2>&1 || true
        sudo "$KF_BIN" -A LinDrop-UDP -d inbound -m all -p udp -L 5684,5353 -a allow
        sudo "$KF_BIN" -A LinDrop-LAN -d inbound -m all -p all -r "$TARGET_RANGE" -a allow
        echo "[OK] 银河麒麟防火墙规则已自动放行！"
      elif echo "$DOCTOR_OUT" | grep -q "firewalld"; then
        TARGET_CIDR="${LAN_CIDR:-192.168.0.0/16}"
        sudo firewall-cmd --add-port=5684/udp --add-port=5353/udp --permanent
        sudo firewall-cmd --add-rich-rule="rule family=\"ipv4\" source address=\"$TARGET_CIDR\" accept" --permanent
        sudo firewall-cmd --reload
        echo "[OK] firewalld 规则已自动放行！"
      elif echo "$DOCTOR_OUT" | grep -q "UFW"; then
        TARGET_CIDR="${LAN_CIDR:-192.168.0.0/16}"
        sudo ufw allow 5684/udp
        sudo ufw allow 5353/udp
        if [[ -n "$LAN_IFACE" ]]; then
          sudo ufw allow in on "$LAN_IFACE" from "$TARGET_CIDR"
        else
          sudo ufw allow from "$TARGET_CIDR"
        fi
        mkdir -p "$HOME/.local/share/lindrop"
        printf '{"entries":["v2:ufw:%s"]}\n' "$TARGET_CIDR" > "$HOME/.local/share/lindrop/firewall-ok.json"
        chmod 0600 "$HOME/.local/share/lindrop/firewall-ok.json"
        echo "[OK] UFW 规则已自动放行！"
      fi
      systemctl --user restart lindrop.service >/dev/null 2>&1 || true
    fi
  else
    echo "提示：也可打开 LinDrop 控制面板，点击顶部黄色横幅中的「一键自动放行」。"
  fi
fi

echo ""
echo "安装完成！你可以："
echo "  1. 在任务栏系统托盘找到蓝色纸飞机图标，右键打开控制面板；"
echo "  2. 或在开始菜单搜索「LinDrop」，或在终端运行：$BIN_DIR/lindrop ui"
