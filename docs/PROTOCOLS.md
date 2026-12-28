# 协议技术备忘（Protocol Reference）

本文档汇总三大国产互传协议在 Linux 局域网下的核心机制，所有协议细节均对照上游 GPL-3.0 仓库 [TakeruF/androp](https://github.com/TakeruF/androp) 整理。

---

## 1. 华为分享（HarmonyOS 5 / 6 / 7 局域网模式）— Milestone 1

### 上游参考实现（TakeruF/androp）
- 发现与运行时：`Sources/huawei_runtime.py`、`Sources/HuaweiLANDiscovery.swift`
- 认证与密钥：`scripts/huawei-auth-probe.py`
- 接收控制与通道：`scripts/huawei-receive-probe.py`、`scripts/huawei-receive-channels.py`
- 发送与批量分包：`scripts/huawei-transfer-probe.py`、`scripts/huawei-file-batch.py`

### 核心流程
1. **本机身份（Persistent Identity）**
   - 生成并持久化一份 RSA-2048 私钥（`~/.local/share/lindrop/huawei/identity.pem`）。
   - 由公钥 DER（SPKI）派生：
     - `protocol_v2_identity`（12 字符短 ID，用于 CoAP 发现 `UDID`）
     - `meta_node_id`（64 位 hex，用于通道握手）
   - 首次接收后手机会记住该身份，后续即使手机切回「仅分享过的设备可见」也能互相发现。
2. **局域网发现（UDP 5684 / CoAP）**
   - 绑定本机 UDP `5684`，开启 `SO_BROADCAST`，加入组播组 `224.0.0.1`（指定 `IP_MULTICAST_IF` 到物理网卡 IP）。
   - 广播/组播 CoAP POST `coap://<local>:5684/device_discover`，JSON 载荷包含：
     - `deviceId`: `{"UDID": "<identity>"}`
     - `devicename`: 电脑共享名称（≤60 字符）
     - `type`: `12`（PC）
     - `mode`: `10`（被动可被发现）或 `1`（主动发现中）
     - `serviceData`: `"port:<tcp_listen_port>,"`
     - `extendServiceData`: `"osType:2,nbVer:9,rssi:-58,abl:8"`
     - `wlanIp`: 本机局域网 IP
     - `capabilityBitmap`: `[256]`（OpenHarmony DSoftBus share bit 8）
     - `bType`: `5`
   - 收到手机发来的 CoAP Confirmable 发现包时，回复 4 字节 CoAP ACK（`\x60\x00 + msg_id`）并单播回复一次 `mode=10` 发现包。
3. **认证握手与加密文件传输（TCP + DFile）**
   - 监听一个随机本地 TCP 端口（在 `serviceData` 中通告）。
   - 手机连入后进行 RSA 公钥交换与会话密钥协商（证明对方持有对应私钥，同时产出 `huawei-key:<sha256(peer_pubkey)>` 作为受信任设备白名单指纹）。
   - 协商通过后交换文件元信息（文件数、总大小、预览/文件名），等待用户确认接收（受信任设备自动同意）。
   - 开启数据通道按 DFile 分片格式加密流式传输（AES-GCM 认证加密），落盘后双方校验完成确认（`dfile_done_ack`）。

---

## 2. 小米互传（HyperOS / Lyra）— Milestone 2

### 上游参考实现（TakeruF/androp）
- mDNS 发现与发布：`Sources/lyra_discovery.py`、`Sources/lyra_listen.py`
- 路由排序与会话：`Sources/lyra_routes.py`、`Sources/lyra_session.py`、`Sources/lyra_control.py`
- 收发传输：`Sources/lyra_receiver.py`、`Sources/lyra_sender.py`、`Sources/lyra_incoming_batch.py`、`Sources/lyra_express.py`

### 核心流程
1. **服务发现与广播（mDNS UDP 5353）**
   - 服务类型：`_lyra-mdns._udp.local.`
   - TXT 记录包含：`AppData=<base64(device_info + port)>`、`MediumType=128`、`CH=0`。
2. **传输层与信令**
   - 基于 UDP 上的轻量可靠传输帧（KCP 风格 Header：`conv/cmd/frag/seq/una/size`）承载控制通道和数据流。
   - **信任限制**：公开分享（Everyone）无持久化对端公钥认证，因此「仅限受信任设备」模式下关闭 Lyra 接收。

---

## 3. OPPO / vivo（互传联盟 MTA）— Milestone 3

### 上游参考实现（TakeruF/androp）
- 主流程与 BLE 扫描/GATT 状态机：`Sources/engine.py`、`Sources/peer_metadata.py`、`Sources/android_files.py`
- BLE 广播侧参考：`Sources/main.swift`（`CBPeripheralManager`）

### 核心流程
1. **电脑 → 手机（发送）**
   - 使用 BlueZ (`bluer`) 扫描 BLE Service UUID `00003333-0000-1000-8000-00805f9b34fb`（携带设备身份与名称 `3334`）。
   - 连接 GATT 服务，基于 P-256 ECDH + AES-CBC 加密交换本机临时 HTTPS/WebSocket 地址和端口。
   - 通过局域网 TLS WebSocket 完成文件元信息确认与 ZIP 流式下载。
2. **手机 → 电脑（被动接收）**
   - 使用 BlueZ (`bluer`) 作为 BLE Peripheral 注册 GATT 服务并广播 Service UUID `00008881-0000-1000-8000-00805f9b34fb`（特征值 `9894`/`9895`/`9896`/`9898`）。
   - 手机发现并写入加密网络信息后，电脑通过局域网 TLS WebSocket 拉取并校验解压文件。
