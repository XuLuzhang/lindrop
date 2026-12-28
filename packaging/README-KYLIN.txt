LinDrop 灵传 — 银河麒麟（x86_64）零依赖便携版使用说明
==============================================================

本压缩包内的 `lindrop` 为纯 Rust 静态链接（musl）单文件可执行程序，
不依赖系统 glibc、OpenSSL 或 GTK 版本，适用于：
  - 银河麒麟 V10 / V10 SP1 / V11 / openKylin（x86_64 / 海光 / 兆芯 / Intel / AMD）
  - 统信 UOS / Ubuntu / Debian / openEuler（x86_64）

一、硬件与网络要求
------------------
1. 无需无线网卡，无需蓝牙，台式机插有线网线即可使用。
2. 电脑（有线/Wi-Fi）与华为手机（Wi-Fi）需在同一局域网网段，且路由未开启 AP 隔离。
3. 手机需为鸿蒙 HarmonyOS 5 / 6 / 7，系统原生「华为分享」直接收发，手机无需装 App。

二、一键安装（无需 root）
------------------------
在终端进入解压目录后执行：

    chmod +x install.sh uninstall.sh lindrop
    ./install.sh

安装完成后：
  - 后台守护进程自动启动并加入开机自启；
  - 银河麒麟右下角系统托盘会出现「蓝色纸飞机」图标；
  - 开始菜单会出现「LinDrop 灵传」入口。

三、如何使用
------------
1. 手机发文件到电脑：
   手机选中照片/文件 -> 分享 -> 华为分享 -> 点击本电脑名称 -> 电脑顶部弹出确认（或在控制面板开启受信任自动秒收）。
2. 电脑发文件到手机 / 修改保存目录 / 管理信任手机 / 清空历史：
   右键点击右下角蓝色纸飞机托盘图标 ->「打开 LinDrop 控制面板」。
   （如首次电脑发手机，请先在手机「华为分享」中设为「所有人可见」。）

四、如果手机搜不到电脑（防火墙放行）
------------------------------------
银河麒麟如开启了防火墙（UFW），请在终端执行：

    sudo ufw allow 5684/udp
    sudo ufw allow from 192.168.0.0/16 proto tcp

（具体网段可运行 `~/.local/bin/lindrop doctor` 查看精确命令）

五、常用命令行
--------------
  ~/.local/bin/lindrop status           查看服务状态
  ~/.local/bin/lindrop doctor           环境与防火墙自检
  ~/.local/bin/lindrop ui               打开图形控制面板
  ~/.local/bin/lindrop history --clear  清空传输历史
  ./uninstall.sh                       卸载服务

许可证：GPL-3.0-only（详见同目录 LICENSE 与 NOTICE.md）
