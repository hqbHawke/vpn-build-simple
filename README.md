# vpn-build-simple (singbox-lite Pro)

基于 [0xdabiaoge/singbox-lite](https://github.com/0xdabiaoge/singbox-lite) 构建的单文件一键自动化部署与扩展管理脚本，适合在新购 Linux VPS 上零手工折腾直接部署多协议节点、节点级免费 Cloudflare WARP 分流、家宽 SOCKS5 落地出口组，以及 Clash YAML / Base64 订阅自动托管下载。

---

## 核心特性

- **单文件跨系统部署 (`install-sb-pro.sh`)**：内嵌完整扩展模块 [sb_ext.py](./sb_ext.py)，支持 Debian / Ubuntu / CentOS / Rocky / Alma / Alpine（x86_64 与 arm64）。
- **无人值守一键搭建 (`--auto`)**：自动补齐系统依赖（`curl` / `python3` / `openssl` / `jq` / `tar` / `gzip`）、自动安装最新版 `sing-box` 并配置 systemd、创建 4 个主流协议主节点（`VLESS-Reality`、`Hysteria2`、`SS-2022`、`SOCKS5`）。
- **节点级免费 WARP 分流与稳定接入点优选**：
  - 支持按节点独立开启或关闭 WireGuard 免费 WARP 出口，支持 `google`（仅 Google / Gemini / Antigravity / AI 域名走 WARP）与 `all`（全流量走 WARP）两种模式。
  - 注册或优选接入点时自动执行连续两次独立握手校验（优先 `188.114.*` 等稳定接入点），避免单一 Anycast IP 握手超时导致卡死。
- **多家宽 SOCKS5 追加、测速与删除清理**：
  - 追加家宽时自动实测 TCP 延迟、`ipinfo.io` 出口归属、Google 地区以及 UDP 中继支持情况。
  - 可为家宽新建独立 4 协议入站（自动顺延空闲端口并同步放行防火墙）或绑定现有主节点；删除时同步移除 `relay.json` 出站/规则/入站、自签证书、防火墙端口与订阅内容。
- **Clash YAML 与 Base64 订阅自动托管**：
  - 每次变更自动生成并刷新 `clash.yaml`、`sub.txt`（全节点 Base64）与 `home-sub.txt`（仅家宽组 Base64）。
  - 自动检测 VPS 上 80 端口是否已有 Nginx / Apache（`/www/server/nginx/html` 或 `/var/www/html`）；若无现有 Web 服务，则自动启动内置白名单 HTTP 服务 `sb-sub-http.service`（默认端口 `18080`，仅允许访问已授权 `<32位token>/(clash.yaml|sub.txt|home-sub.txt)`，其它路径与目录列表均返回 `404`）。
- **双防火墙自动同步**：同时兼容 **UFW** 与 **firewalld**，新增节点或开启内置 HTTP 服务时自动放行端口，删除家宽时自动清理对应规则。

---

## 快速开始（新 VPS 一键执行）

> 以下一键命令默认从公开仓库 raw 地址拉取；如果本仓库设为 **Private 私有**，请使用“场景 4”从本地上传脚本执行，或更换为你自己的发行版链接。

### 场景 1：全新 VPS 一键全自动部署（推荐）

自动安装 `sing-box` + 4 协议主节点 + 自动优选免费 WARP（默认仅 Google / AI 分流）+ 输出 Clash 订阅下载链接：

```bash
curl -fsSL https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main/install-sb-pro.sh -o /tmp/install-sb-pro.sh && bash /tmp/install-sb-pro.sh --auto
```

### 场景 2：全新 VPS 一键全自动部署 + 追加家宽 SOCKS5 出口

同时部署 4 个主节点（WARP 解锁 Google/AI）与 4 个家宽专用节点（共 8 节点、双策略组）：

```bash
curl -fsSL https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main/install-sb-pro.sh -o /tmp/install-sb-pro.sh && bash /tmp/install-sb-pro.sh --auto --warp google --home 'socks5://用户名:密码@家宽IP:端口' --home-name '家宽出口'
```

### 场景 3：仅安装/升级增强版 `sb` 脚本并进入交互菜单

不立即建新节点，安装好 `/usr/local/bin/sb`（含 `[20]`–`[23]` 菜单）与 `/usr/local/etc/sing-box/sb_ext.py` 后直接打开管理菜单（若已有 `config.json` 会顺带初始化订阅状态）：

```bash
curl -fsSL https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main/install-sb-pro.sh -o /tmp/install-sb-pro.sh && bash /tmp/install-sb-pro.sh
```

### 场景 4：私有仓库 / 离线本机直接推送到任意新 VPS 执行

如果你把仓库设为私有，或者想直接从本机发布到新机器（支持 Windows PowerShell / macOS / Linux）：

```bash
scp -P 22 install-sb-pro.sh root@新VPS_IP:/tmp/install-sb-pro.sh && ssh -p 22 root@新VPS_IP "bash /tmp/install-sb-pro.sh --auto"
```

如需同时绑定家宽：

```bash
scp -P 22 install-sb-pro.sh root@新VPS_IP:/tmp/install-sb-pro.sh && ssh -p 22 root@新VPS_IP "bash /tmp/install-sb-pro.sh --auto --warp google --home 'socks5://用户名:密码@家宽IP:端口'"
```

---

## 安装脚本参数说明

`bash install-sb-pro.sh [选项]` 支持以下命令行参数（可运行 `bash install-sb-pro.sh --help` 查看）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--auto` | 关闭 | 开启全新 VPS 无人值守部署流程 |
| `--home <socks5://...>` | 无 | 可选：传入 `socks5://user:pass@ip:port`，生成家宽独立 4 协议入站组 |
| `--home-name <名称>` | `家宽出口` | 家宽策略组与节点前缀名称 |
| `--warp <google\|all\|off>` | `google` | 主节点 WARP 出口模式：`google` 仅代理 Google/AI，`all` 全流量走 WARP，`off` 不启用 |
| `--start-port <端口>` | `10112` | `--auto` 自动生成主节点 4 协议时的起始端口（家宽组从后续空闲端口顺延） |
| `--http-port <端口>` | 自动探测（内置兜底 `18080`） | 显式指定内置订阅 HTTP 服务端口；省略且端口 80 已运行 Nginx/Apache 时自动复用 80 端口 |
| `--no-menu` | 关闭 | 仅安装或升级脚本，完成后不进入交互菜单 |
| `-h`, `--help` | - | 打印用法与示例 |

---

## 日常管理菜单与命令行用法

部署完成后，在 VPS 终端输入 `sb` 即可进入管理菜单，新增【出口分流与订阅扩展】区域：

- **`[20] 给节点添加/管理免费 WARP 出口`**
  - `1)` 给指定节点绑定 WARP 出口（支持 `google` 分流或 `all` 全局）
  - `2)` 移除指定节点的 WARP 出口（恢复直连）
  - `3)` 重新注册 / 刷新免费 WARP 凭据
  - `4)` 实测 WARP 出口状态（返回默认出口 IP 与 Google 识别地区）
  - `5)` 自动优选 / 切换可用 WARP 接入点（连续两次握手校验）
- **`[21] 追加家宽出口 (SOCKS5)`**
  - 支持 `socks5://user:pass@ip:port` 一键解析或分步输入，追加前自动检测 TCP 延迟、出口归属、Google 地区与 UDP；支持新建独立 4 协议入站或绑定已有主节点。
- **`[22] 查看/删除已追加家宽出口`**
  - `1)` 删除某个家宽出口（连带清理入站、规则、证书、防火墙端口及 Clash 订阅）
  - `2)` 给已有家宽追加协议入站或绑定/解绑已有节点
  - `3)` 实时测速指定家宽出口
- **`[23] 导出 Clash 配置与订阅下载链接`**
  - 显示 `clash.yaml`、`sub.txt`、`home-sub.txt` 下载链接，支持交互重置订阅 Token。
- **`[3] 查看节点链接`（已增强）**：末尾自动附带家宽节点链接、WARP 分流状态汇总及 Clash 下载地址。

常用快捷命令：

```bash
sb ext status              # 查看所有节点出口状态与订阅下载链接
sb ext export              # 重新生成并打印 Clash / Base64 订阅下载链接
sb ext warp-fix            # 自动重新探测并切换到稳定的 WARP WireGuard 接入点
sb ext quick-setup --help  # 查看自动化建站/追加参数
```

---

## Clash Verge 客户端使用说明

1. 复制脚本输出的 `Clash 配置下载链接`（形如 `http://<VPS_IP>[:端口]/sb-sub/<32位Token>/clash.yaml`）。
2. 打开 **Clash Verge** → 左侧 **订阅** → 粘贴链接并点击 **导入**，启用刚导入的配置文件。
3. 在 **代理** 页面选择所需策略组：
   - **`节点选择`**：总策略组（默认优先列出家宽组，再列出 `原节点(WARP解锁)`）。
   - **`家宽出口`**（追加家宽时出现）：包含对应 `Home-*` 多协议节点，流量经服务器中转至家宽 IP 出口。
   - **`原节点(WARP解锁)`**：直连 VPS，且规则中的 Google / Gemini / Antigravity / AI 域名经服务器内 WARP 分流。

---

## 文件结构与注意事项

### 仓库文件

| 文件 | 说明 |
| --- | --- |
| `install-sb-pro.sh` | 跨服务器通用一键部署脚本（已内嵌便携版 `sb_ext.py`，零硬编码敏感信息） |
| `sb_ext.py` | 独立扩展核心程序（也可单独复制更新服务器 `/usr/local/etc/sing-box/sb_ext.py`） |
| `.gitignore` | 忽略生成出的 `clash.yaml`、`config.json`、`ext_state.json`、`*.pem`/`*.key` 等敏感文件 |
| `README.md` | 使用说明文档 |

### 服务器运行路径

- 主菜单脚本：`/usr/local/bin/sb`（原版备份：`/usr/local/bin/sb.orig.bak`）
- 扩展脚本与持久化状态：`/usr/local/etc/sing-box/sb_ext.py`、`/usr/local/etc/sing-box/ext_state.json`
- 运行配置与家宽/WARP 分流配置：`/usr/local/etc/sing-box/config.json`、`/usr/local/etc/sing-box/relay.json`、`/usr/local/etc/sing-box/metadata.json`
- 服务单元：`/etc/systemd/system/sing-box.service`；内置订阅 HTTP 服务（无端口 80 Web 时启用）：`/etc/systemd/system/sb-sub-http.service`

### 注意事项

1. **误点上游更新后的恢复**：若在 `sb` 菜单中执行了 `[13] 更新脚本`，上游脚本会覆盖 `/usr/local/bin/sb`。此时你的配置与状态仍在 `/usr/local/etc/sing-box/` 不会丢失，重新运行 `bash install-sb-pro.sh --no-menu` 即可无损恢复 `[20]`–`[23]` 扩展菜单。
2. **订阅安全与隐私**：请勿将服务器生成的 `clash.yaml`、`sub.txt`、`home-sub.txt`、`config.json`、`relay.json` 或 `ext_state.json` 提交到公开仓库；如果订阅链接泄露，可通过 `sb` → `[23]` 重置订阅 Token 使旧链接失效。
