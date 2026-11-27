# VPNGate Mac — macOS 原生 SoftEther SSL-VPN 客户端

针对 [VPN Gate](https://www.vpngate.net/en/download.aspx) 官方仅提供 Windows 版客户端插件、而 macOS 上使用 OpenVPN 经常无法连接的问题，本项目将官方 **SoftEther VPN (`v4.44`)** 客户端核心移植适配至 **Apple Silicon (`arm64`) + macOS 原生内核 `utun` 虚拟网卡**，并配套原生 **SwiftUI** 图形界面客户端。

## 核心特性

1. **真·原生 SoftEther SSL-VPN 协议（非 OpenVPN）**
   - 直接编译并静态链接 `SoftEtherVPN_Stable` 官方 `vpnclient` 核心，完整支持 HTTPS/TLS 伪装的 **SSL-VPN (`Ethernet over HTTPS`)** 多通道传输与 **UDP 加速 (R-UDP)**。
   - 无需安装已废弃的第三方 `tuntaposx` 内核扩展（kext）：在 `VLanUnix.c` 内置了 **macOS 原生 `utun` 二/三层转换器（自带虚拟集线器 DHCP 客户端 + ARP 解析/应答 + IPv4 帧封装）**。
2. **自动拉取全部 SSL-VPN 节点**
   - 启动自动同步 `vpngate.net/en/` 与 `/api/iphone/` 双数据源，自动解析每个节点的真实 **SSL-VPN TCP 端口**（如 `443`、`995`、`1295`、`1635` 等）、带宽、评分与国家旗帜。
   - 支持 **「本机实测延迟」**（并发探测本机到各节点 SSL-VPN 端口的真实 TCP 握手耗时并自动排序）、镜像源地址自定义，以及手动添加私有 SoftEther SSL-VPN 节点。
3. **点击即连、一键切换与断线保护**
   - 首次点击连接时仅需通过一次 macOS 管理员验证（支持 Touch ID / 密码），之后在同一会话内**任意点击切换不同国家/节点或断开连接均无需重复输入密码**。
   - 采用 `0.0.0.0/1` + `128.0.0.0/1` 全局分流路由与节点 `/32` 物理网关锁定，自动备份并防泄漏覆盖系统 DNS，断开或异常退出时自动无损恢复原网络。
   - 同时提供主窗口与 macOS 右上角 **菜单栏图标 (Menu Bar Extra)** 快捷控制。

---

## 快速使用

编译完成的应用位于：

```text
build/VPNGate Mac.app
```

你可以直接在访达（Finder）中双击打开 `build/VPNGate Mac.app`，或将其拖入 `/Applications`（应用程序）文件夹，也可以在终端执行：

```bash
open "/Users/jiojio/Documents/codes/MacVPNclient/build/VPNGate Mac.app"
```

### 操作步骤
1. 打开 **VPNGate Mac**，客户端会自动拉取当前在线的全部 SSL-VPN 节点。
2. （可选）点击工具栏 **「本机实测延迟」**，自动筛选出当前网络环境下可直连且延迟最低的节点。
3. **单击「连接」按钮**（或直接**双击任意节点行**）即可建立 SSL-VPN 全局连接；首次连接时按提示授权管理员权限以创建系统 `utun` 网卡。
4. 需要更换节点时直接点击其他节点的 **「连接」**；不需要使用时点击顶部红色 **「断开连接」** 即可立即恢复本地网络。

---

## 重新编译方法

如需修改界面或核心源码后重新打包 `.app`，只需执行：

```bash
./scripts/build-app.sh
```
