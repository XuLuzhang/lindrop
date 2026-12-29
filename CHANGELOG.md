# 更新日志 (Changelog)

本项目遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/) 语义化版本规范，完整代码开源在 [GitHub](https://github.com/XuLuzhang/lindrop)（GPL-3.0-only）。

---

## [v0.2.0] - 2026-12-28

### 新增功能
- **小米互传原生双向适配（HyperOS / MIUI Lyra 协议）**：
  - 纯 Rust 零 C 依赖实现 `_lyra-mdns._udp.local.` 发现与应答、KCP 控制通道、P-256 ECDH + HKDF-SHA256 密钥协商、次级加密 Lane 与 AES-128-GCM TCP 单文件/批量文件（最多 256 个）双向收发，继续保持 100% 静态 `musl` 单文件。
  - 控制面板与 CLI 同步支持橙色 **MI** 徽标区分小米设备；防火墙检测与一键放行同步升级覆盖 `5353/udp` 与同网段 UDP/TCP。
- **失败自动采集日志打包与反馈请示**：
  - 后台守护进程自动轮转记录脱敏运行日志至 `~/.local/share/lindrop/logs/lindrop.log`（不含私钥与敏感令牌）。
  - 任意接收/发送异常发生时，自动采集当时错误原因、系统/网卡/防火墙环境与最近 250 行日志，打包至 `~/.local/share/lindrop/reports/lindrop-bug-*.tar.gz`，并在**桌面通知（带内联按钮）**与**控制面板首页横幅**主动请示用户是否一键邮件反馈给作者。
- **设备黑名单管理与应用内关于页**：
  - 附近设备卡片一键「拉黑」屏蔽，受信任白名单与黑名单统一管理。
  - 新增「使用与关于」页面：作者 **XuLuzhang** 介绍、快速上手指引、GitHub 版本更新检查、一键导出/复制诊断日志与带日志邮件反馈（`xhw1251@gmail.com`）。

### 兼容性与稳定性修复（全协议深度审计）
- **小米互传（Lyra）**：
  - 兼容新版 HyperOS（实测小米 14 Pro `flag=0` 带 `inline_port` 鉴权明文通道请求）与老版 MIUI/HyperOS（`flag=1` 加密通道请求）双模式。
  - 修复小米 Android SDK `int32` 符号扩展导致随机 32 位会话/通道 ID 出现 **50% 概率**协商失败的隐蔽 Bug。
  - Protobuf 解析改为标准宽容语义并支持多密码套件自动匹配 P-256；支持 1 MiB 多文件批量邀请、KCP `WASK/WINS` 探测与 1500B MTU。
  - 修复 Wi-Fi 单包丢失导致接收卡死（并发 KCP 重传 + `drain`）及大文件（>60s / 1GB+）收发心跳断联；新增 RFC 6762 QU-bit 单播响应、双介质（`128`/`256`）设备去重与零空窗端口重绑。
- **华为分享（HarmonyOS 5 / 6 / 7）**：
  - 修复大文件 / 20+ 批量发送时 DFile 未并发排空拥塞/流控帧导致的 TCP 双向零窗口死锁，并补齐 60 秒写入超时。
  - 修复手机端取消传输（`senderCancel` / DFile `RESET`）与字节通道头像帧（`field 15`）误报崩溃的问题。
  - CoAP 广播改为每秒交替发送 `mode=10` 与 `mode=1`，确保被动扫描的鸿蒙手机始终可见；支持 >33 字中文/emoji 设备名、鸿蒙 2-in-1（`2607`）与智慧屏（`156`）。
  - 移除接收端控制/字节通道 3600 秒绝对读超时，支持超 1 小时大文件传输；兼容 RSA 2048/3072/4096 公钥与 0 字节文件乱序 `DONE`。
- **桌面集成、文件系统与通用安全**：
  - 修复开启 **Clash / Mihomo / Sing-box 等代理 TUN 模式**时，策略路由（`from 0.0.0.0`）劫持 `224.0.0.251`（mDNS）与 `224.0.0.1`（CoAP）组播包导致小米互传找不到电脑的问题：改为独立绑定物理网卡源 IP 发送套接字（`lan.address:5353` / `lan.address:5684`），免 root 原生免疫代理 TUN 劫持，并同时接收单播 mDNS 回复。
  - 修复开机/登录自启时 `systemd --user` 先于桌面环境启动导致进程缺失 `DISPLAY`/`WAYLAND_DISPLAY`，引发接收请求 **0 毫秒直接秒拒**与系统托盘未注册的问题：改为运行时动态探测图形会话变量，并在桌面托盘就绪后后台自动重试注册。
  - 文件名安全策略升级：接收端对冒号 `:`、首尾空格、BiDi 控制符、超 255 字节中文名自动安全清洗并允许同批重名自动编号；发送端放行 Linux 合法的 `:` 与点文件。
  - 落盘写入支持 FAT32 / exFAT / NAS 等不支持 `hard_link` 的分区自动安全降级。

---

## [v0.1.0] - 2026-12-28

- 首个公开发布版本：纯 Rust 静态核心 `lindrop` + 双 ABI（`libwebkit2gtk-4.1 / 4.0`）独立原生窗口 `lindrop-app`。
- 支持华为分享（HarmonyOS 5 / 6 / 7）纯局域网双向收发，在 Ubuntu 26.04（GNOME 50 / Wayland）与银河麒麟 V10 SP1（UKUI）实机验收通过。
- 集成原生 D-Bus 顶部通知（内联接收/拒绝按钮、点击高亮定位文件）、`StatusNotifierItem` 系统托盘、银河麒麟 `kylin-firewall` / `firewalld` / `UFW` 自动检测与一键放行、开机自启与传输历史管理。
