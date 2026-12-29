<p align="center">
  <img src="packaging/lindrop.svg" width="96" height="96" alt="LinDrop 灵传 Logo" />
</p>

<h1 align="center">LinDrop（灵传）</h1>

<p align="center">
  <b>面向 Linux 桌面的 Rust 原生局域网文件互传工具 —— 让华为、小米手机无需安装任何 App，通过系统自带「华为分享 / 小米互传」直接与 Linux 电脑双向高速互传。</b>
</p>

> 已在 **Ubuntu 26.04（GNOME 50 / Wayland）** 与 **银河麒麟桌面操作系统 V10 SP1（UKUI）** 上实机双向验证通过。
> 开源仓库：[GitHub 主仓](https://github.com/XuLuzhang/lindrop) · [Gitee 国内镜像](https://gitee.com/xu-luzhang/lindrop)

## 界面预览

### 银河麒麟桌面操作系统 V10 SP1（UKUI 原生独立窗口 + 系统托盘实景）

![银河麒麟 V10 SP1 实景运行图](docs/images/kylinos-desktop.jpg)

### 核心功能界面

| 传输与发送（支持一键拉黑陌生设备） | 信任白名单与黑名单管理 |
| :---: | :---: |
| ![传输与发送](docs/images/ui-transfer.png) | ![信任与黑名单](docs/images/ui-trust-blacklist.png) |

| 偏好设置（热生效 + 开机自启） | 使用说明、更新检查与问题反馈 |
| :---: | :---: |
| ![设置](docs/images/ui-settings.png) | ![使用与关于](docs/images/ui-about.png) |

## 核心特性

- **手机端零安装、无需 Wi-Fi / 蓝牙**：支持 **华为分享**（HarmonyOS 5/6/7，CoAP UDP 5684 + RSA-2048/AES-GCM/DFile）与 **小米互传**（HyperOS / MIUI，纯 Rust mDNS 5353 + KCP + P-256 ECDH + HKDF-SHA256 + AES-GCM Express），台式机插有线网线即可双向直传单文件与批量文件。
- **极致轻量与零依赖**：核心守护进程 `lindrop` 纯 Rust 静态链接（`musl`），常驻内存仅约 **7~10 MB**，零 Python / OpenSSL / GTK 动态库依赖。
- **独立原生控制面板（不依赖浏览器）**：配套 `lindrop-app`（1.3 MB）采用双 ABI `dlopen` 动态加载，**同一份二进制同时兼容 `libwebkit2gtk-4.1`（Ubuntu 24.04+/麒麟 V11）与 `libwebkit2gtk-4.0`（银河麒麟 V10 SP1 / UOS / Ubuntu 20.04~22.04）**，内置原生 GTK3 文件/目录选择器。
- **全桌面原生集成**：
  - 原生 D-Bus 顶部通知内联 **【接收 / 拒绝】** 按钮、单图缩略图、点击通知直接在文件管理器中高亮选中文件；
  - 纯 Rust `StatusNotifierItem` 系统托盘图标（兼容 GNOME AppIndicator / 银河麒麟 UKUI / KDE / DDE）；
  - 受信任手机 RSA 公钥指纹白名单（自动免确认秒收）、**设备黑名单（屏蔽他人设备不再可见并自动拒收）**、传输历史记录与清空、开机自启开关、应用内检查更新。
- **傻瓜式防火墙自动检测与一键放行**：自动识别 **银河麒麟防火墙（`kylin-firewall`）**、`firewalld`、`UFW`，安装脚本与控制面板均支持 `pkexec` 图形密码框一键放行局域网规则。

## 兼容环境

| 发行版 / 桌面 | 核心服务 (`lindrop`) | 独立窗口 (`lindrop-app`) | 系统托盘 & 防火墙检测 |
| :--- | :---: | :---: | :---: |
| Ubuntu 20.04 ~ 26.04 (GNOME / Wayland / X11) | ✅ 静态单文件 | ✅ WebKitGTK 4.0/4.1 | ✅ AppIndicator + UFW |
| 银河麒麟 V10 / V10 SP1 / V11 / openKylin (UKUI) | ✅ 静态单文件 | ✅ WebKitGTK 4.0/4.1 | ✅ UKUI + `kylin-firewall` |
| 统信 UOS / Debian / Fedora / openEuler / KDE | ✅ 静态单文件 | ✅ WebKitGTK / 浏览器兜底 | ✅ StatusNotifierItem + `firewalld` |

## 快速安装

### 方式一：使用便携压缩包（推荐，无需 root）

从 Releases 下载 `lindrop-linux-x86_64.tar.gz` 后执行：

```bash
tar -xzf lindrop-linux-x86_64.tar.gz
cd lindrop-linux-x86_64
./install.sh
```

> 银河麒麟若开启了 `kysec` 应用执行控制，首次运行 `lindrop` / `lindrop-app` 时在安全中心弹窗中点击「允许 / 始终允许」即可。

### 方式二：从源码编译

无需安装 `libwebkit2gtk-dev` 或 `libgtk-3-dev`，仅需标准 Rust 工具链（Rust 1.85+）：

```bash
git clone https://github.com/XuLuzhang/lindrop.git
# 国内加速克隆（Gitee 镜像）：
# git clone https://gitee.com/xu-luzhang/lindrop.git
cd lindrop
cargo test --release
cargo build --release --bins
```

产物位于 `target/release/lindrop`（核心服务与 CLI）与 `target/release/lindrop-app`（独立原生窗口）。

## 常用命令

```bash
lindrop daemon             # 前台运行守护进程（一般由 systemd --user 托管）
lindrop ui                 # 打开图形控制面板（或直接运行 lindrop-app）
lindrop status             # 查看运行状态、网卡、端口与最近发送者
lindrop peers              # 列出附近发现的手机/设备
lindrop send <设备名> <文件...>  # 从命令行发送文件至手机
lindrop trust list|add-last|remove <目标>
lindrop block list|add <ID>|remove <目标>
lindrop history [--clear]  # 查看或清空本机传输历史
lindrop doctor             # 运行网络、D-Bus 通知与防火墙环境自检
lindrop stop               # 停止后台服务
```

## 路线图与文档

- [x] **Milestone 0 & 1**：Rust 核心底座、华为分享双向收发、D-Bus 通知、系统托盘、双 ABI 原生窗口、银河麒麟防火墙适配与安全审计
- [x] **Milestone 2**：小米互传（HyperOS / MIUI Lyra 纯 Rust mDNS + KCP + P-256 ECDH + AES-GCM Express 双向收发）
- [ ] **Milestone 3**：OPPO / vivo 互传联盟（BlueZ BLE 扫描与 GATT 广播）
- [ ] **Milestone 4**：ARM64（飞腾/鲲鹏）与 LoongArch64 自动 Release 构建

详细文档见：[CHANGELOG.md](CHANGELOG.md) · [VISION.md](docs/VISION.md) · [ARCHITECTURE.md](docs/ARCHITECTURE.md) · [PROTOCOLS.md](docs/PROTOCOLS.md) · [ROADMAP.md](docs/ROADMAP.md)

## 关于作者

- **作者**：**XuLuzhang**（GitHub: [@XuLuzhang](https://github.com/XuLuzhang) · 邮箱：`xhw1251@gmail.com`）
- **简介**：热爱 Linux 桌面与跨端互联体验的开源开发者，致力于为国产桌面系统（银河麒麟、统信 UOS 等）与 Ubuntu 等主流 Linux 发行版打造轻量化、零手机端安装的原生局域网文件互传工具。

## 诊断日志、问题反馈与致谢

- **精准定位 Bug**：后台守护进程自动将脱敏运行日志轮转保存在 `~/.local/share/lindrop/logs/lindrop.log`；在控制面板「使用与关于」中点击 **「带日志发邮件反馈」** 或 **「导出诊断日志」**，即可一键生成完整环境与日志报告并随邮件发送至 **xhw1251@gmail.com**，或提交 [GitHub Issue](https://github.com/XuLuzhang/lindrop/issues)。
- **许可证与致谢**：本项目中的华为分享与小米互传局域网协议实现参考并移植自 GPL-3.0 开源项目 [TakeruF/androp](https://github.com/TakeruF/androp)，严格遵循 **GPL-3.0-only** 开源协议（详见 [LICENSE](LICENSE) 与 [NOTICE.md](NOTICE.md)）。本项目为第三方互操作实现，与华为、小米、OPPO、vivo 或 Apple 官方无任何隶属关系。
