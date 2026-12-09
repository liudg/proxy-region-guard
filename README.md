# AI 专线

Windows 专属代理通道与防泄露管理工具，为 **Claude（桌面端 + 终端 `claude` CLI）** 提供三重地区锁区与熔断保护，并为 **Antigravity（桌面端 + 终端 `agy` CLI）** 提供独立的纯专属代理绑定。

## 核心工作区

### 1. Claude 守护（桌面端 + 终端 `claude` CLI）
- 使用独立的私有 Mihomo 进程（默认本地端口 `127.0.0.1:27897`），默认开启本地 IPv4 强制桥接（经代理内 DoH 仅解析 A 记录并阻断 IPv6 切栈）。
- **启动前三重校验**：不论点击界面启动 Claude Desktop，还是在任意终端执行 `claude`（Claude Code），均先校验 **专属节点出口 + `claude.ai/cdn-cgi/trace` 离线 `.mmdb` 共识 + Windows 系统区域与时区**。未启动或任一校验不通过时直接在启动前阻断，零裸奔请求发出。
- **多会话共享出口锁定与毫秒级熔断**：桌面端与多个终端 `claude` CLI 会话共享锁定的初始出口 IP 基线。确认内核退出、出口 IP 漂移、地区或系统时区冲突时，先毫秒级掐断全部活跃连接，再通过 Win32 Job Object 与进程树核验连根终止会话；探测暂不可达时进入每 5 秒执行的后台复核并保留当前会话。
- **一键时区同步与还原**：内置一键同步系统时区/区域至 Claude 节点国家，以及安全还原中国时区（自动确认全部 Claude 会话已退出后再切回）。

### 2. Antigravity 专线（桌面端 + 终端 `agy` CLI）
- 使用独立的私有 Mihomo 进程（默认本地端口 `127.0.0.1:27898`），供 Antigravity 桌面端及已开启接管的 `agy` 命令行共用同一专属节点。
- **跨通道零泄露隔离**：Antigravity 专属代理通道在内核层硬性拒绝 `claude.ai`、`anthropic.com`、`claude.com` 域名，防止终端内跨工具调用时意外经非 Claude 节点漏出流量。
- **无侵入轻量运行**：仅对开启接管的 CLI 命令通过用户 `PATH` 原生垫片注入代理环境变量与回环 `NO_PROXY` 保护，不污染全局环境变量，不影响同终端 `git`、`npm` 等常规命令。运行期不限制系统时区、断网不强杀会话；从托盘退出后，Antigravity、`agy` 与私有代理内核继续运行。

## 独立节点快照与内核自愈

- 只读解析 Clash Verge 本地订阅及扩展配置，选择后保存节点、链式代理、明确外部 DNS 上游和证书文件的独立副本，不修改任何外部 Clash 配置。
- Clash Verge 更新或删除源节点时运行中的专属通道继续使用副本，点击“应用节点更新”才切换至新配置。
- 私有内核意外退出后在 60 秒内最多自动恢复三次（1、3、10 秒），当前专属通道适用于关闭 Clash Verge TUN 的环境。

## 安装与运行

### 终端用户（Windows 安装版）
从 GitHub Releases 下载并运行 **`ProxyRegionGuard-Setup-vX.Y.Z-win32-x64.exe`**，默认安装至 `C:\Program Files\ProxyRegionGuard` 并自动创建开始菜单与桌面快捷方式。后续支持应用内 Ed25519 验签增量热更新（同步刷新系统版本号）；卸载可在 Windows「设置 → 应用」中一键执行，自动停止本应用进程与私有内核、移除开机自启计划任务与用户 `PATH` 垫片，并可选择是否彻底清空 `%APPDATA%\proxy-region-guard`。

### 源码开发与打包
需要 Windows x64、Node.js（打包安装程序需安装 Inno Setup 6：`winget install JRSoftware.InnoSetup`）。首次安装依赖后运行：

```powershell
npm ci
npm start
```

也可以双击 [启动应用.bat](./启动应用.bat)。构建、开发、启动、测试和打包入口会自动校验并准备固定版本的 Mihomo 及原生 CLI 垫片模板。

```powershell
npm run prepare:core  # 单独准备内核
npm run dev           # 开发运行
npm run build         # 构建前后端与原生 CLI 垫片
npm run launch        # 运行已有构建
npm test              # 独立目录全量真实回归测试
npm run package       # 输出 Windows 安装包、全量包与签名热更包到 release/
```

## 验证

默认回归测试（`npm test`）使用独立临时目录、动态端口、真实 Mihomo 进程、真实原生 CLI 垫片与 Win32 Job Object、真实 HTTPS/SOCKS 连接及 Ed25519 签名，覆盖双通道持续连接隔离、跨通道 Claude 流量拦截、终端 CLI 启动门禁与漂移熔断、托盘退出持久化、进程接管、端口冲突、节点快照及自动更新全链路。
