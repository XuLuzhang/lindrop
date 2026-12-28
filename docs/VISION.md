# 项目愿景与核心共识（Vision & Principles）

## 1. 最终目标

打造一款面向 Linux 桌面生态的 **轻量、零依赖、单文件二进制、原生互传守护服务（`LinDrop`）**：

> **让 Linux 电脑无需任何手机端第三方 App、无需登录账号、不走云端、不挑 Wi-Fi Direct 网卡驱动，即可被华为（HarmonyOS 5+）、小米（HyperOS）、OPPO / vivo（互传联盟）等手机自带的「系统分享 / 互传」面板直接发现，并实现高速、加密的局域网双向文件互传。**

---

## 2. 为什么做这个项目？（解决的真实痛点）

当前 Linux 桌面端在国产手机原生互传领域存在明显空白：
- **华为分享**：官方未推出 Linux 版华为电脑管家；社区开源实现 `TakeruF/androp` 仅提供 macOS 客户端；第三方 Rust 实现 `HiShare` 仅限 Windows 且采用非商用专有协议；
- **小米 / OPPO / vivo（互传联盟）**：原生 Linux 工具大多依赖挑网卡驱动的 Wi-Fi Direct，或缺少对华为分享的统一支持；
- **LocalSend / KDE Connect**：虽然跨平台好用，但要求手机端必须安装并打开额外 App，无法直接从系统相册/文件管理器点「华为分享 / 小米互传」一步直达。

`LinDrop` 的目标就是填补这一空白：**单二进制 Rust 核心服务 + 极低内存占用（~5–10 MB）+ 原生 Linux 桌面体验**。

---

## 3. 我们认同的核心设计原则

1. **「系统服务做内核 + 可选薄前端外壳」的分层架构**
   - 底层核心永远是一个独立、跨桌面的 **`systemd --user` 后台服务**（兼容 GNOME / KDE / UKUI（银河麒麟 KylinOS、openKylin）/ DDE（统信 UOS、Deepin）/ Hyprland / Sway / XFCE / 无界面 Linux）。
   - 同时面向国产硬件平台友好：纯 Rust 单二进制天然易于交叉编译到 `x86_64`、`aarch64`（飞腾/鲲鹏）及 `loongarch64`（龙芯），解决老旧/离线办公系统 Python 依赖难题。
   - **绝不把网络/加解密协议写进 GNOME Shell 插件主进程**，避免桌面版本碎片化或插件崩溃拖垮整个桌面。
   - 顶栏快捷开关（如 GNOME Quick Settings 扩展）、系统托盘图标（`ksni`）、文件管理器右键菜单（Nautilus / Dolphin）、CLI 工具全部作为**可插拔的薄外壳**，通过统一的本地控制接口与后台核心服务通信。
2. **极致的无打扰原生桌面交互**
   - **接收确认**：默认使用原生 FreeDesktop D-Bus 顶部通知栏内联按钮（`接收 / 拒绝`，不抢当前窗口焦点），绕开 `notify-send` 版本兼容性问题；也支持弹窗或全自动模式。
   - **接收完成**：单张图片自动带缩略图预览；**点击通知直接调用 `org.freedesktop.FileManager1.ShowItems` 打开文件管理器并高亮选中收到的文件**。
   - **系统习惯适配**：自动识别中英文系统下载目录（`xdg-user-dir DOWNLOAD`，如 `~/下载` 或 `~/Downloads`）；落盘文件采用原子不覆盖命名，并确保常规 `0644` 可读权限。
3. **安全、隐私与本地信任**
   - **纯局域网直连**：无云端服务器、无账号体系、无遥测上报。
   - **受信任设备白名单**：基于密码学身份指纹（如华为分享的 RSA 公钥 SHA-256），而非易伪造的设备名称或 IP。支持「自己的手机免确认自动秒收，陌生设备弹窗确认」以及「仅限受信任设备」模式。
4. **对 Linux 复杂网络环境的强鲁棒性**
   - 自动筛选物理局域网网卡（`eno*` / `enp*` / `eth*` / `wlan*` / `wlp*`），主动避开 Docker / Tailscale / Clash TUN 等虚拟网卡，同时允许手动指定网卡。
   - **换网 / 休眠唤醒自动恢复**：后台监测主网卡 IP 变化并自动重绑 UDP 5684 与 mDNS。
   - **内置 `lindrop doctor` 一键自检**：自动检查网卡、端口占用、蓝牙服务、D-Bus 通知能力与防火墙（`ufw` / `firewalld`）放行提示。

---

## 4. 开源合规与红线（重要！）

1. **许可证**：本项目对照 [TakeruF/androp](https://github.com/TakeruF/androp)（GPL-3.0-only）的协议分析与实现逻辑进行 Rust 重构，因此必须严格沿用 **GPL-3.0-only** 许可证，并在 `README.md`、`LICENSE`、`NOTICE.md` 及源码头部保留清晰的上游署名与 SPDX 声明。
2. **严禁混入不兼容协议代码**：**绝对不复制、不搬运**任何非 GPL 兼容的第三方实现（例如采用 `PolyForm-Noncommercial` 协议的 `HiShare` 源码），所有 Rust 代码仅基于 GPL-3.0 上游 `LinDrop` 与公开标准（CoAP、mDNS、D-Bus、BlueZ）独立编写。
3. **无隐私与厂商侵权资产**：仓库中不包含任何真实设备日志、私人密钥（`*.pem`）、厂商 APK、反编译厂商代码或受版权保护的厂商官方 Logo。
