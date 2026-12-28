# 开发路线图（Roadmap）

采用 **分阶段可交付（Milestone-driven）** 策略，确保每一个里程碑结束时都产出可编译、可实测、可替换日常使用的稳定二进制。

---

## Milestone 0：工程立项与文档基线（已完成）
- [x] 建立独立项目目录 `LinDrop/`
- [x] 沉淀核心共识与文档（`VISION.md`、`ARCHITECTURE.md`、`PROTOCOLS.md`、`ROADMAP.md`、`README.md`）
- [x] 确认本地 Rust 工具链（`rustc 1.100.0` / `cargo 1.100.0`）
- [x] 初始化 Cargo 工程骨架与 GPL-3.0 合规文件（`LICENSE`、`NOTICE.md`）

---

## Milestone 1：Rust 核心底座 + 华为分享双向 + 桌面托盘与独立控制面板（已完成）

**目标**：产出单文件静态核心 `lindrop` 与通用原生窗口 `lindrop-app`，实现华为分享（HarmonyOS 5/6/7）完整局域网双向收发，并通过 Ubuntu 26.04 与银河麒麟 V10 SP1 真机验收。

- [x] **底座模块**
  - [x] `config.rs`：XDG 路径、`config.toml` 原子读写、`xdg-user-dir DOWNLOAD`、开机自启开关与传输历史管理（含清空历史）
  - [x] `net.rs`：Linux 物理局域网网卡枚举与过滤、主网卡自动选择与换网重绑
  - [x] `ipc.rs`：`flock` 单实例锁 + Unix Domain Socket（含对端 UID 校验）
  - [x] `desktop.rs`：`zbus` 原生 D-Bus 顶部通知（内联【接收/拒绝】按钮、单图缩略图）+ `FileManager1.ShowItems` 点击高亮定位 + 原生弹窗平滑降级
  - [x] `fs_safe.rs`：安全 basename 校验（拦截路径穿越、隐藏文件、Bidi 欺骗字符）、255 字节 UTF-8 截断与原子不覆盖落盘
  - [x] `firewall.rs`：自动检测 `kylin-firewall`（银河麒麟安全中心）/ `firewalld` / `ufw` 及 PolicyKit (`pkexec`) 一键放行
  - [x] `tray.rs` & `lindrop_app.rs`：纯 Rust `ksni` 系统托盘 + 双 ABI (`libwebkit2gtk-4.1` / `4.0`) `dlopen` 独立窗口与原生 GTK3 文件/目录选择器
  - [x] `cli.rs` & `doctor.rs`：`daemon / status / peers / send / trust / config / history [--clear] / ui / doctor / stop`
- [x] **华为分享协议栈 (`src/protocol/huawei/`)**
  - [x] 持久化 RSA-2048 身份密钥（`~/.local/share/lindrop/huawei/identity.pem`）
  - [x] UDP 5684 CoAP 发现（组播 `224.0.0.1` + 子网广播 + 单播应答 + 换网自动重绑）
  - [x] 接收链路：TCP 监听 → RSA/AES-GCM 握手 → 提取 `huawei-key:` 指纹 → 白名单/通知确认 → 取消安全的独立流读协程 → DFile 流式解密落盘 → 完成 ACK
  - [x] 发送链路：构建文件批次 → 连接手机 TCP 端口 → 握手与预览 → DFile 加密发送 → 完成校验
- [x] **单元测试、安全审计与真机验收**
  - [x] 12 项单元与端到端回环测试全部通过，完成独立安全与代码审计修复
  - [x] 真机验证：华为手机 ↔ Ubuntu 26.04（GNOME 50 / Wayland）及银河麒麟 V10 SP1（UKUI）双向流畅互传
  - [x] 打包零依赖静态 `x86_64-unknown-linux-musl` + `GLIBC_2.30` 通用便携安装包与一键安装脚本

---

## Milestone 2：小米互传（Lyra mDNS + UDP/KCP + Express，已完成）

**目标**：补齐小米 / Redmi（HyperOS / MIUI）同局域网原生双向互传。

- [x] `src/protocol/lyra/mdns.rs`：纯 Rust 实现 `_lyra-mdns._udp.local.` mDNS 扫描、多播应答与 TTL=0 下线广播（与 `avahi-daemon` 和平共存）
- [x] `src/protocol/lyra/{control,session,express,receive,send}.rs`：实现 Lyra KCP 控制通道、P-256 ECDH + HKDF-SHA256 握手、次级加密 Lane 与单文件/批量多文件（最多 256 个）AES-128-GCM TCP 流式收发
- [x] 补齐 mDNS 发现、P-256 ECDH、批量接收与批量发送全链路回环单元测试，并集成防火墙 `5353/udp` + 局域网放行与前端 MI 品牌展示

---

## Milestone 3：OPPO / vivo 互传联盟 + 原生系统托盘

**目标**：利用 Rust `bluer` 原生打通 Linux 蓝牙双角色，补齐 OPPO / vivo 双向互传并加入跨桌面托盘图标。

- [ ] `src/protocol/mta/`：基于 `bluer` 实现 BLE Central 扫描（UUID `3333`）与 BLE Peripheral GATT 广播（UUID `8881`）
- [ ] 实现 P-256 ECDH + AES-CBC 握手与局域网 TLS WebSocket 收发通道
- [x] 原生 `ksni` 系统托盘图标（状态指示、快捷切换接收方式、打开下载目录、一键退出服务）

---

## Milestone 4：可选 GNOME 快捷开关扩展 & 社区发行打包

**目标**：让普通 Linux 用户安装体验达到“开箱即用”级。

- [ ] `packaging/gnome-extension/`：编写 ~200 行极薄 GNOME Shell Quick Settings 扩展（兼容 GNOME 46–50），通过本地接口控制后台 `lindrop` 服务
- [ ] 提供 GitHub Actions 自动构建 Release（`x86_64` / `aarch64` 飞腾鲲鹏 / `loongarch64` 龙芯低依赖二进制，兼容 Ubuntu / Fedora / Arch / 银河麒麟 KylinOS / openKylin / 统信 UOS）
- [ ] 适配国产桌面文件管理器（UKUI Peony / Deepin DDE）右键发送菜单与通知能力自动探测降级
- [ ] 提供 `.deb` 包、AUR `PKGBUILD` 脚本以及完善的英文/中文文档
