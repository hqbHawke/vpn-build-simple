#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# vpn-build-simple (singbox-lite Pro) 一键部署与升级脚本
# 仓库架构: 全组件自托管于 hqbHawke/vpn-build-simple，无第三方上游脚本运行时依赖
#   - singbox.sh        -> /usr/local/bin/sb (含 [20]-[23] 扩展菜单)
#   - sb_ext.py         -> /usr/local/etc/sing-box/sb_ext.py
#   - advanced_relay.sh / parser.sh / xray_manager.sh -> /usr/local/etc/sing-box/
# ==============================================================================

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

info()    { echo -e "${CYAN}[信息] $*${NC}"; }
success() { echo -e "${GREEN}[成功] $*${NC}"; }
warn()    { echo -e "${YELLOW}[注意] $*${NC}"; }
error()   { echo -e "${RED}[错误] $*${NC}" >&2; }

REPO_RAW_BASE="${REPO_RAW_BASE:-https://raw.githubusercontent.com/hqbHawke/vpn-build-simple/main}"
SCRIPT_LOCAL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SB_BIN="/usr/local/bin/sb"
SINGBOX_BIN="/usr/local/bin/sing-box"
SINGBOX_DIR="/usr/local/etc/sing-box"
SB_EXT_PY="${SINGBOX_DIR}/sb_ext.py"
SINGBOX_SERVICE="/etc/systemd/system/sing-box.service"

AUTO_MODE=false
NO_MENU=false
HOME_URI=""
HOME_NAME="家宽出口"
WITH_DIRECT=false
DIRECT_NAME="原生直连"
NO_BOOST=false
QUOTA_GB=""
QUOTA_MODE="both"
QUOTA_UNIT="gib"
QUOTA_RESET_DAY=""
QUOTA_EXPIRE=""
QUOTA_ENFORCE=false
WARP_MODE="google"
START_PORT="10112"
HTTP_PORT=""

usage() {
    cat <<'EOF'
用法:
  bash install-sb-pro.sh [选项]

常用选项:
  --auto                     全新 VPS 一键全自动部署 (安装 sing-box + 4协议 + WARP + Clash 下载链接)
  --home <socks5://...>      可选: 追加家宽 SOCKS5 出口并自动生成 4 个对应协议节点及策略组
  --home-name <名称>         家宽分组名称 (默认: 家宽出口)
  --with-direct              在 --auto 模式下额外生成独立 4 协议"原生直连"分组
  --direct-name <名称>       原生直连分组名称 (默认: 原生直连)
  --warp <google|all|off>    主节点 WARP 分流模式 (默认: google)
  --start-port <端口>        主节点 4 协议起始端口 (默认: 10112)
  --http-port <端口>         无 port-80 Nginx/Apache 时内置 HTTP 服务端口 (默认: 18080)
  --no-boost                 跳过自动网络加速优化 (默认 --auto 自动开启 BBR/FQ/UDP/协议优化)
  --quota-gb <数值>          可选: 启用订阅流量统计与额度 (默认关闭；如 500)
  --quota-mode <口径>        额度统计口径: both|tx|rx|max (默认: both)
  --quota-unit <单位>        额度单位口径: gib|gb (默认: gib，Clash Verge 显示为 GB)
  --quota-reset-day <1-28>   可选: 每月自动重置日 (默认 0，不自动清零)
  --quota-expire <日期>      可选: 到期时间 (YYYY-MM-DD 或 Unix 时间戳)
  --quota-enforce            可选: 超额后自动停用 sing-box (默认仅统计显示，不停服)
  --no-menu                  仅安装/更新脚本，不进入交互式 sb 菜单
  -h, --help                 显示本帮助信息

环境变量 (可选):
  GITHUB_TOKEN               若仓库为 Private 且未本地 clone，可设置 GitHub PAT 用于远程下载
  REPO_RAW_BASE              覆盖默认 GitHub raw 仓库前缀

示例:
  1) 私有仓库 git clone / scp 上传后全自动部署:
     bash install-sb-pro.sh --auto

  2) 带家宽 SOCKS5 全自动部署 (共 8 节点 + 双分组):
     bash install-sb-pro.sh --auto --warp google --home 'socks5://user:pass@1.2.3.4:1080'

  3) 仅安装/更新增强版 sb 脚本并进入交互菜单:
     bash install-sb-pro.sh
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --auto)
            AUTO_MODE=true
            shift
            ;;
        --no-menu)
            NO_MENU=true
            shift
            ;;
        --home)
            [[ $# -ge 2 ]] || { error "--home 需要参数"; exit 1; }
            HOME_URI="$2"
            shift 2
            ;;
        --home-name)
            [[ $# -ge 2 ]] || { error "--home-name 需要参数"; exit 1; }
            HOME_NAME="$2"
            shift 2
            ;;
        --with-direct)
            WITH_DIRECT=true
            shift
            ;;
        --direct-name)
            [[ $# -ge 2 ]] || { error "--direct-name 需要参数"; exit 1; }
            DIRECT_NAME="$2"
            shift 2
            ;;
        --no-boost)
            NO_BOOST=true
            shift
            ;;
        --quota-gb)
            [[ $# -ge 2 ]] || { error "--quota-gb 需要数值参数"; exit 1; }
            QUOTA_GB="$2"
            shift 2
            ;;
        --quota-mode)
            [[ $# -ge 2 ]] || { error "--quota-mode 需要 both|tx|rx|max"; exit 1; }
            case "$2" in
                both|tx|rx|max) QUOTA_MODE="$2" ;;
                *) error "无效的 --quota-mode 值: $2 (仅支持 both|tx|rx|max)"; exit 1 ;;
            esac
            shift 2
            ;;
        --quota-unit)
            [[ $# -ge 2 ]] || { error "--quota-unit 需要 gib|gb"; exit 1; }
            case "$2" in
                gib|gb) QUOTA_UNIT="$2" ;;
                *) error "无效的 --quota-unit 值: $2 (仅支持 gib|gb)"; exit 1 ;;
            esac
            shift 2
            ;;
        --quota-reset-day)
            [[ $# -ge 2 ]] || { error "--quota-reset-day 需要 0-28"; exit 1; }
            QUOTA_RESET_DAY="$2"
            shift 2
            ;;
        --quota-expire)
            [[ $# -ge 2 ]] || { error "--quota-expire 需要日期参数"; exit 1; }
            QUOTA_EXPIRE="$2"
            shift 2
            ;;
        --quota-enforce)
            QUOTA_ENFORCE=true
            shift
            ;;
        --warp)
            [[ $# -ge 2 ]] || { error "--warp 需要 google|all|off"; exit 1; }
            case "$2" in
                google|all|off) WARP_MODE="$2" ;;
                *) error "无效的 --warp 值: $2 (仅支持 google|all|off)"; exit 1 ;;
            esac
            shift 2
            ;;
        --start-port)
            [[ $# -ge 2 ]] || { error "--start-port 需要端口"; exit 1; }
            START_PORT="$2"
            shift 2
            ;;
        --http-port)
            [[ $# -ge 2 ]] || { error "--http-port 需要端口"; exit 1; }
            HTTP_PORT="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            error "未知参数: $1"
            usage
            exit 1
            ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    error "请使用 root 权限运行此脚本 (例如 sudo bash $0)"
    exit 1
fi

install_dependencies() {
    local need_cmds=(curl python3 openssl jq tar gzip)
    local missing=false
    for c in "${need_cmds[@]}"; do
        if ! command -v "$c" >/dev/null 2>&1; then
            missing=true
            break
        fi
    done

    if [[ "$missing" == false ]]; then
        return 0
    fi

    info "正在安装必要系统依赖 (curl, python3, openssl, jq, tar, gzip, ca-certificates)..."
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -y >/dev/null
        apt-get install -y curl python3 openssl jq tar gzip ca-certificates iproute2 >/dev/null
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y curl python3 openssl jq tar gzip ca-certificates iproute >/dev/null
    elif command -v yum >/dev/null 2>&1; then
        yum install -y curl python3 openssl jq tar gzip ca-certificates iproute >/dev/null
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache bash curl python3 openssl jq tar gzip ca-certificates iproute2 >/dev/null
    else
        error "未识别的包管理器，请手动安装: curl python3 openssl jq tar gzip"
        exit 1
    fi
}

download_file() {
    local url="$1"
    local dst="$2"
    local use_auth="${3:-false}"
    local token="${GITHUB_TOKEN:-}"

    if command -v curl >/dev/null 2>&1; then
        local curl_opts=(-LfsS --connect-timeout 15 --max-time 120)
        if [[ "$use_auth" == true && -n "$token" ]]; then
            curl_opts+=(-H "Authorization: Bearer ${token}")
        fi
        curl "${curl_opts[@]}" "$url" -o "$dst"
    elif command -v wget >/dev/null 2>&1; then
        local wget_opts=(-q -T 60)
        if [[ "$use_auth" == true && -n "$token" ]]; then
            wget_opts+=(--header="Authorization: Bearer ${token}")
        fi
        wget "${wget_opts[@]}" "$url" -O "$dst"
    else
        error "缺少 curl 或 wget"
        return 1
    fi
}

fetch_repo_file() {
    local filename="$1"
    local dst="$2"
    local local_src="${SCRIPT_LOCAL_DIR}/${filename}"

    if [[ -f "$local_src" ]]; then
        cp -f "$local_src" "$dst"
        return 0
    fi

    local remote_url="${REPO_RAW_BASE}/${filename}"
    if ! download_file "$remote_url" "$dst" true; then
        warn "远程拉取失败: ${remote_url}"
        warn "若当前 GitHub 仓库为 Private 私有，请先 git clone 或上传整个仓库目录再运行，或设置 GITHUB_TOKEN 环境变量。"
        return 1
    fi
    return 0
}

install_repo_components() {
    local stage_dir
    stage_dir=$(mktemp -d /tmp/sb-pro-stage.XXXXXX)

    mkdir -p "$SINGBOX_DIR"
    chmod 755 "$SINGBOX_DIR"

    # 1. 安装主脚本 singbox.sh -> /usr/local/bin/sb
    local tmp_sb="${stage_dir}/singbox.sh"
    info "正在获取并安装 singbox.sh -> ${SB_BIN}..."
    if ! fetch_repo_file "singbox.sh" "$tmp_sb"; then
        rm -rf "$stage_dir"
        error "无法获取核心脚本 singbox.sh"
        exit 1
    fi
    sed -i 's/\r$//' "$tmp_sb"
    bash -n "$tmp_sb"
    install -m 755 "$tmp_sb" "$SB_BIN"
    success "已安装 ${SB_BIN}"

    # 2. 安装扩展核心 sb_ext.py -> /usr/local/etc/sing-box/sb_ext.py
    local tmp_py="${stage_dir}/sb_ext.py"
    info "正在获取并校验 sb_ext.py -> ${SB_EXT_PY}..."
    if ! fetch_repo_file "sb_ext.py" "$tmp_py"; then
        rm -rf "$stage_dir"
        error "无法获取扩展脚本 sb_ext.py"
        exit 1
    fi
    sed -i 's/\r$//' "$tmp_py"
    python3 -m py_compile "$tmp_py"
    install -m 700 "$tmp_py" "$SB_EXT_PY"
    success "已安装 ${SB_EXT_PY}"

    # 3. 安装配套脚本组件 (advanced_relay.sh / parser.sh / xray_manager.sh)
    local comp tmp_comp
    for comp in advanced_relay.sh parser.sh xray_manager.sh; do
        tmp_comp="${stage_dir}/${comp}"
        if fetch_repo_file "$comp" "$tmp_comp"; then
            sed -i 's/\r$//' "$tmp_comp"
            if bash -n "$tmp_comp"; then
                install -m 755 "$tmp_comp" "${SINGBOX_DIR}/${comp}"
            else
                warn "配套脚本 ${comp} 语法校验未通过，已跳过覆盖。"
            fi
        else
            warn "配套脚本 ${comp} 获取失败，暂不安装（需要时可在仓库补齐后重跑或用 sb 菜单更新）。"
        fi
    done

    rm -rf "$stage_dir"
}

install_singbox_binary_if_missing() {
    if [[ -x "$SINGBOX_BIN" ]]; then
        info "检测到已安装 sing-box: $($SINGBOX_BIN version | head -n 1)"
    else
        local uname_arch arch_tag is_musl asset_url tmp_dir tgz bin_found
        uname_arch="$(uname -m)"
        case "$uname_arch" in
            x86_64|amd64) arch_tag="amd64" ;;
            aarch64|arm64) arch_tag="arm64" ;;
            *)
                error "暂不支持的 CPU 架构: $uname_arch"
                exit 1
                ;;
        esac
        is_musl=0
        if (ldd --version 2>&1 || true) | grep -qi musl; then
            is_musl=1
        fi

        info "正在获取 sing-box 最新版本 (架构: linux-${arch_tag})..."
        asset_url=$(python3 - "$arch_tag" "$is_musl" <<'__FETCH_SB_URL__'
import json
import sys
import urllib.request

arch_tag = sys.argv[1]
is_musl = sys.argv[2] == "1"
req = urllib.request.Request(
    "https://api.github.com/repos/SagerNet/sing-box/releases/latest",
    headers={"User-Agent": "install-sb-pro/1.0", "Accept": "application/vnd.github+json"},
)
with urllib.request.urlopen(req, timeout=20) as resp:
    data = json.loads(resp.read().decode("utf-8"))

suffix = f"linux-{arch_tag}-musl.tar.gz" if is_musl else f"linux-{arch_tag}.tar.gz"
for asset in data.get("assets", []):
    name = asset.get("name", "")
    if name.endswith(suffix) and (is_musl or "musl" not in name):
        print(asset.get("browser_download_url", ""))
        sys.exit(0)
sys.exit(1)
__FETCH_SB_URL__
        ) || {
            error "获取 sing-box 最新版下载地址失败"
            exit 1
        }

        tmp_dir=$(mktemp -d /tmp/sb-dl.XXXXXX)
        tgz="${tmp_dir}/sing-box.tar.gz"
        info "正在下载 sing-box: $asset_url"
        if ! download_file "$asset_url" "$tgz" false; then
            rm -rf "$tmp_dir"
            error "下载 sing-box 失败"
            exit 1
        fi
        tar -xzf "$tgz" -C "$tmp_dir"
        bin_found=$(find "$tmp_dir" -type f -name sing-box | head -n 1)
        if [[ -z "$bin_found" ]]; then
            rm -rf "$tmp_dir"
            error "解压后未找到 sing-box 二进制文件"
            exit 1
        fi
        install -m 755 "$bin_found" "$SINGBOX_BIN"
        rm -rf "$tmp_dir"
        success "已安装 sing-box: $($SINGBOX_BIN version | head -n 1)"
    fi

    if [[ ! -f "$SINGBOX_SERVICE" ]] && command -v systemctl >/dev/null 2>&1; then
        cat <<EOF > "$SINGBOX_SERVICE"
[Unit]
Description=sing-box service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target

[Service]
Environment="GOMEMLIMIT=1990MiB"
ExecStart=${SINGBOX_BIN} run -c ${SINGBOX_DIR}/config.json -c ${SINGBOX_DIR}/relay.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
EOF
        chmod 644 "$SINGBOX_SERVICE"
        systemctl daemon-reload
        systemctl enable sing-box >/dev/null 2>&1 || true
        success "已创建并启用 ${SINGBOX_SERVICE}"
    fi
}

main() {
    install_dependencies
    install_repo_components

    if [[ "$AUTO_MODE" == true ]]; then
        install_singbox_binary_if_missing
        local qs_args=(quick-setup --start-port "$START_PORT" --warp "$WARP_MODE")
        if [[ -n "$HOME_URI" ]]; then
            qs_args+=(--home "$HOME_URI" --home-name "$HOME_NAME")
        fi
        if [[ "$WITH_DIRECT" == true ]]; then
            qs_args+=(--with-direct --direct-name "$DIRECT_NAME")
        fi
        if [[ "$NO_BOOST" == true ]]; then
            qs_args+=(--no-boost)
        fi
        if [[ -n "$HTTP_PORT" ]]; then
            qs_args+=(--http-port "$HTTP_PORT")
        fi
        if [[ -n "$QUOTA_GB" ]]; then
            qs_args+=(--quota-gb "$QUOTA_GB" --quota-mode "$QUOTA_MODE" --quota-unit "$QUOTA_UNIT")
            if [[ -n "$QUOTA_RESET_DAY" ]]; then
                qs_args+=(--quota-reset-day "$QUOTA_RESET_DAY")
            fi
            if [[ -n "$QUOTA_EXPIRE" ]]; then
                qs_args+=(--quota-expire "$QUOTA_EXPIRE")
            fi
            if [[ "$QUOTA_ENFORCE" == true ]]; then
                qs_args+=(--quota-enforce)
            fi
        fi
        "$SB_BIN" ext "${qs_args[@]}"
        success "全自动部署完成！随时运行 'sb' 可进入增强版交互菜单。"
    else
        if [[ -s "${SINGBOX_DIR}/config.json" && -x "$SINGBOX_BIN" ]]; then
            "$SB_BIN" ext bootstrap || true
        fi
        if [[ "$NO_MENU" == false ]]; then
            exec "$SB_BIN"
        fi
    fi
}

main
