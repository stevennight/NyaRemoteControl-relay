# NyaRemoteControl-relay (`nya-relay`)

轻量、无数据库、零解密的 `NyaRemoteControl` 原生 P2P 打洞协调与盲 QUIC 数据包中继节点。

## 特性

- **零数据库、纯内存态**：无账号后台、无持久化存储；在线心跳记录 90 秒自动蒸发，中继会话空闲 60 秒自动回收。
- **零信任端到端安全**：
  - `relay_token`（支持逗号分隔多密钥）HMAC-SHA256 + 滑动窗口防重放，未授权探测静默丢弃；
  - 被控端注册强制校验 ECDSA P-256 证书指纹所有权签名，防止同 Token 下指纹抢注；
  - 个人设备簿在线发现元数据在客户端本地经 `discovery_key`（`ChaCha20-Poly1305`）端到端加密，服务端仅存盲化哈希与密文；
  - 所有会话流量保持原生 QUIC TLS 1.3 + 证书钉扎 + `PairingKey` 保护，`nya-relay` 不解密任何业务字节。
- **全网络适应**：同端口监听 UDP + TCP（默认 `47110`），附带可选相邻 UDP 探测端口（默认 `47111`，未放行自动降级）以快速判定对称型 NAT；内置单会话令牌桶平滑限速。

## 快速部署（Docker Compose）

> **注意（P2P 打洞必看）**：在 Linux 服务器上部署时，**强烈建议使用 `network_mode: host`**，并在云安全组与系统防火墙放行 `47110/udp`、`47110/tcp`（以及可选的对称 NAT 探测端口 `47111/udp`）。若使用默认 Docker 网桥端口映射（`ports:`），部分环境的 `docker-proxy`、1Panel/UFW/firewalld `MASQUERADE` 或 IPv6 转发会将客户端真实公网源地址 SNAT 为容器网关内网 IP（如 `172.17.0.1`），导致中继 UDP 虽在线但 P2P 打洞无法获知真实公网端口。

```yaml
services:
  nya-relay:
    image: ghcr.io/stevennight/nyaremotecontrol-relay:latest
    restart: unless-stopped
    network_mode: host
    environment:
      NYA_RELAY_LISTEN: "0.0.0.0:47110" # 如需同时监听 IPv4+IPv6 双栈可改为 "[::]:47110"
      NYA_RELAY_TOKENS: "your-strong-random-secret"
      NYA_RELAY_MAX_SESSION_KBPS: "0" # 0 = 不限速（自建推荐）；如需单会话限速可填如 20000 (20 Mbps)
```
