# vpn-build-simple (singbox-lite Pro)

基于 [0xdabiaoge/singbox-lite](https://github.com/0xdabiaoge/singbox-lite) 深度定制并完全自托管在本仓库的一键自动化部署与扩展管理套件，适合在新购 Linux VPS 上零手工折腾直接部署多协议节点、节点级免费 Cloudflare WARP 分流、家宽 SOCKS5 落地出口组，以及 Clash YAML / Base64 订阅自动托管下载。

---

## 核心特性

- **全组件自有仓库自托管**：主脚本 `singbox.sh`、扩展核心 `sb_ext.py` 与配套脚本（`advanced_relay.sh`、`parser.sh`、`xray_manager.sh`）均已收编在本仓库内，运行时**不再从原上游拉取覆盖**。
- **跨系统无人值守一键搭建 (`--auto`)**：支持 Debian / Ubuntu / CentOS / Rocky / Alma / Alpine（x86_64 与 arm64）；自动补齐依赖、安装最新版 `sing-box` 并配置 systemd、创建 4 个主流协议主节点（`VLESS-Reality`、`Hysteria2`、`SS-2022`、`SOCKS5`）。
- **节点级免费 WARP 分流与稳定接入点优选**：
  - 支持按节点独立开启/关闭 WireGuard 免费 WARP 出口，支持 `google`（仅 Google / Gemini / Antigravity / AI 域名走 WARP）与 `all`（全流量走 WARP）模式。
  - 自动执行连续两次独立握手校验（优先 `188.114.*` 等稳定接入点），避免单一 Anycast IP 握手超时卡死。
- **多家宽 SOCKS5 / SS-2022 中转追加、测速与删除清理**：
  - 追加家宽或链式中转出口时自动实测 TCP 延迟、`ipinfo.io` 出口归属、Google 地区及 UDP 中继；支持 `socks5://` 与 `ss://`、新建独立 4 协议入站或绑定现有主节点；删除时同步清理入站、出站、路由、自签证书、防火墙端口与订阅内容。
- **标准化 Clash YAML 规则、完整 DNS/TUN 配置与 Base64 订阅自动托管**：
  - 每次变更自动刷新 `clash.yaml`、`sub.txt` 与 `home-sub.txt`，默认输出包含 `profile`、`unified-delay`、`tcp-concurrent`、`ntp`、`dns`、`tun` 的完整配置头及 617 条国内外/AI/流媒体/Apple/DNS 分流规则（并自动置顶服务器防回环直连规则，支持可选 `clash_relay` 链式前置组）。
  - 自动检测端口 80 是否已有 Nginx / Apache（`/www/server/nginx/html` 或 `/var/www/html`）；无现有 Web 服务时自动启用内置白名单 HTTP 服务 `sb-sub-http.service`（默认端口 `18080`，仅放行已授权 `<32位token>/(clash.yaml|sub.txt|home-sub.txt)`，其它路径一律 `404`）。
- **内核/网卡/协议网络加速与可选订阅流量额度（默认关闭）**：
  - `--auto` 默认开启 `BBR + FQ`（多队列 `mq` 自动保留）、socket 大缓冲区、`TFO`、`rx-udp-gro-forwarding` 等优化（可用 `--no-boost` 跳过）。
  - 支持按需开启基于 `/proc/net/dev` 的跨重启流量统计与 `Subscription-Userinfo` 响应头（默认关闭，仅内置 HTTP 托管时自动下发）。
- **双防火墙自动同步**：同时兼容 **UFW** 与 **firewalld**，自动放行和清理节点端口与订阅端口。

---

## 快速开始（新 VPS 执行命令）

### A. 当前仓库为 Private（私有）时使用（推荐）

由于私有仓库无法匿名请求 `raw.githubusercontent.com`，推荐直接上传本仓库目录或 `git clone` 后运行（无需任何 Token）：

#### 方式 1：本地 `scp` 上传整个仓库目录到新 VPS 并一键部署

在本地电脑（Windows PowerShell / macOS / Linux）运行：

```bash
scp -r -P 22 vpn-build-simple root@新VPS_IP:/opt/vpn-build-simple && ssh -p 22 root@新VPS_IP "bash /opt/vpn-build-simple/install-sb-pro.sh --auto"
```

如需同时追加家宽 SOCKS5 出口（共 8 节点、双策略组）：

```bash
ssh -p 22 root@新VPS_IP "bash /opt/vpn-build-simple/install-sb-pro.sh --auto --warp google --home 'socks5://用户名:密码@家宽IP:端口' --home-name '家宽出口'"
```

#### 方式 2：在新 VPS 上带 GitHub Token 远程拉取运行

```bash
export GITHUB_TOKEN="你的GitHub_PAT"
curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main/install-sb-pro.sh -o /tmp/install-sb-pro.sh && bash /tmp/install-sb-pro.sh --auto
```

---

### B. 仓库设为 Public（公开）时的一键命令

#### 场景 1：全新 VPS 一键全自动部署（4 协议 + WARP + Clash 下载链接）

```bash
curl -fsSL https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main/install-sb-pro.sh -o /tmp/install-sb-pro.sh && bash /tmp/install-sb-pro.sh --auto
```

#### 场景 2：全新 VPS 一键全自动部署 + 追加家宽 SOCKS5 出口（8 节点双分组）

```bash
curl -fsSL https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main/install-sb-pro.sh -o /tmp/install-sb-pro.sh && bash /tmp/install-sb-pro.sh --auto --warp google --home 'socks5://用户名:密码@家宽IP:端口' --home-name '家宽出口'
```

#### 场景 3：仅安装/升级脚本并进入交互菜单（不自动建新节点）

```bash
curl -fsSL https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main/install-sb-pro.sh -o /tmp/install-sb-pro.sh && bash /tmp/install-sb-pro.sh
```

---

## 安装脚本参数说明

`bash install-sb-pro.sh [选项]` 支持以下参数（可运行 `bash install-sb-pro.sh --help` 查看）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--auto` | 关闭 | 开启全新 VPS 无人值守部署流程 |
| `--home <socks5://...>` | 无 | 可选：传入 `socks5://` 或 `ss://` 出口地址，生成家宽/中转独立 4 协议入站组 |
| `--home-name <名称>` | `家宽出口` | 家宽策略组与节点前缀名称 |
| `--with-direct` | 关闭 | 在 `--auto` 模式下额外生成独立 4 协议"原生直连"分组 |
| `--direct-name <名称>` | `原生直连` | 原生直连分组名称 |
| `--warp <google\|all\|off>` | `google` | 主节点 WARP 出口模式：`google` 仅代理 Google/AI，`all` 全流量走 WARP，`off` 不启用 |
| `--start-port <端口>` | `10112` | `--auto` 自动生成主节点 4 协议时的起始端口（家宽组从后续空闲端口顺延） |
| `--http-port <端口>` | 自动探测（内置兜底 `18080`） | 显式指定内置订阅 HTTP 服务端口；省略且端口 80 已运行 Nginx/Apache 时自动复用 80 端口 |
| `--no-boost` | 关闭 | 跳过 `--auto` 模式下的自动网络加速优化 |
| `--quota-gb <数值>` | 关闭 | 可选：启用订阅流量统计与额度（如 `500`） |
| `--quota-mode <口径>` | `both` | 额度统计口径：`both` \| `tx` \| `rx` \| `max` |
| `--quota-unit <单位>` | `gib` | 额度单位口径：`gib` \| `gb` |
| `--quota-reset-day <1-28>` | `0` | 可选：每月自动重置日（`0` 不自动清零） |
| `--quota-expire <日期>` | 无 | 可选：到期时间（`YYYY-MM-DD` 或 Unix 时间戳） |
| `--quota-enforce` | 关闭 | 可选：超额后自动停用 `sing-box`（默认仅统计显示，不停服） |
| `--no-menu` | 关闭 | 仅安装或更新脚本，完成后不进入交互菜单 |
| `-h`, `--help` | - | 打印用法与示例 |

环境变量：`GITHUB_TOKEN`（私有仓库远程下载 PAT）、`REPO_RAW_BASE`（覆盖默认 raw 地址）。

---

## 日常管理菜单与命令行用法

部署完成后，在 VPS 终端输入 `sb` 即可打开管理菜单，新增【出口分流与订阅扩展】区域：

- **`[20] 给节点添加/管理免费 WARP 出口`**：按节点绑定/移除 WARP（`google` / `all`）、刷新凭据、实测状态（`4`）及自动优选可用 WARP 接入点（`5`）。
- **`[21] 追加家宽出口 (SOCKS5)`**：一键解析 `socks5://` 并测速后追加家宽出口，支持新建独立 4 协议组或绑定已有主节点。
- **`[22] 查看/删除已追加家宽出口`**：查看、测速、追加协议/绑定，或一键删除（同步清理入站、路由、证书、防火墙与订阅）。
- **`[23] 导出 Clash 配置与订阅下载链接`**：显示 `clash.yaml`、`sub.txt`、`home-sub.txt` 下载链接并支持重置订阅 Token。
- **`[24] 一键开启内核与协议网络加速 (BBR/FQ/QUIC优化)`**：自动应用 `BBR + FQ`（多队列网卡保留 `mq`）、缓冲区、`TFO`、`UDP GRO` 与 Hysteria2 带宽上限。
- **`[25] 流量统计与订阅额度 (默认关闭)`**：开启/关闭/调整 `Subscription-Userinfo` 流量额度与统计口径。
- **`[3] 查看节点链接`（已增强）**：末尾附加家宽节点链接、WARP 分流状态与 Clash 下载地址。

常用快捷命令：

```bash
sb ext status              # 查看所有节点出口状态与订阅下载链接
sb ext export              # 重新生成并打印 Clash / Base64 订阅下载链接
sb ext warp-fix            # 自动重新探测并切换到稳定的 WARP WireGuard 接入点
sb ext net-boost           # 应用并持久化内核、网卡与协议层网络加速
sb ext quota status        # 查看当前流量统计与额度状态（默认关闭）
sb ext quick-setup --help  # 查看自动化建站/追加参数
```

---

## Clash Verge 客户端导入说明

1. 复制脚本输出的 `Clash 配置下载链接`（形如 `http://<VPS_IP>[:端口]/sb-sub/<32位Token>/clash.yaml`）。
2. 打开 **Clash Verge** → 左侧 **订阅** → 粘贴链接并导入，启用该配置。
3. 在 **代理** 页面选择策略组：`节点选择`（总选择）、`家宽出口`（经家宽 IP 落地）、`原节点(WARP解锁)`（直连 VPS + Google/AI 走 WARP）。

---

## 仓库文件结构与注意事项

### 仓库文件

| 文件 | 说明 |
| --- | --- |
| `install-sb-pro.sh` | 跨系统部署入口脚本（优先读取同目录本地文件，缺省时从 `REPO_RAW_BASE` 拉取） |
| `singbox.sh` | 主控制脚本（已内置 `[20]`–`[25]` 菜单、`view-extra` 与 `sb ext`，更新源已指向本仓库） |
| `sb_ext.py` | 扩展核心脚本（WARP 分流优选、家宽管理、Clash 导出与内置安全 HTTP 服务） |
| `advanced_relay.sh` / `parser.sh` / `xray_manager.sh` | 从上游收编并自托管的配套功能脚本 |
| `.gitignore` | 忽略生成出的 `clash.yaml`、`config.json`、`ext_state.json`、`*.pem`/`*.key` 等敏感文件 |
| `README.md` | 本使用说明 |

### 注意事项

1. **脚本更新机制（`[13] 更新脚本`）**：
   - 主脚本 `singbox.sh` 与配套脚本中的 `GITHUB_RAW_BASE` 均已指向 `https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main`，不再受原上游改动影响。
   - 若仓库当前为 **Private 私有**，从菜单触发 `[13]` 无 Token 会提示无法拉取，此时只需在上传/更新后的仓库目录运行 `bash install-sb-pro.sh --no-menu` 即可无损升级全部脚本组件；`/usr/local/etc/sing-box/` 下的节点配置与订阅状态全程保留。
2. **订阅安全与隐私**：请勿将服务器生成的 `clash.yaml`、`sub.txt`、`home-sub.txt`、`config.json`、`relay.json` 或 `ext_state.json` 提交到任何仓库；若订阅链接泄露，可通过 `sb` → `[23]` 重置订阅 Token。
