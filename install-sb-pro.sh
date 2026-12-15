#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# singbox-lite Pro 一键部署与升级脚本
# 功能:
#   1. 安装/升级上游 singbox-lite (/usr/local/bin/sb) 并集成扩展菜单 [20]-[23]
#   2. 部署无硬编码便携版 /usr/local/etc/sing-box/sb_ext.py
#   3. 支持 --auto 在全新 Linux VPS 上无人值守安装 sing-box、4协议+WARP、
#      可选家宽 SOCKS5 出口组、内置/Nginx Clash 订阅 HTTP 服务及防火墙自动放行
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

UPSTREAM_SB_URL="https://raw.githubusercontent.com/0xdabiaoge/singbox-lite/main/singbox.sh"
SB_BIN="/usr/local/bin/sb"
SB_ORIG_BAK="/usr/local/bin/sb.orig.bak"
SINGBOX_BIN="/usr/local/bin/sing-box"
SINGBOX_DIR="/usr/local/etc/sing-box"
SB_EXT_PY="${SINGBOX_DIR}/sb_ext.py"
SINGBOX_SERVICE="/etc/systemd/system/sing-box.service"

AUTO_MODE=false
NO_MENU=false
HOME_URI=""
HOME_NAME="家宽出口"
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
  --warp <google|all|off>    主节点 WARP 分流模式 (默认: google)
  --start-port <端口>        主节点 4 协议起始端口 (默认: 10112)
  --http-port <端口>         无 port-80 Nginx/Apache 时内置 HTTP 服务端口 (默认: 18080)
  --no-menu                  仅安装/更新脚本，不进入交互式 sb 菜单
  -h, --help                 显示本帮助信息

示例:
  1) 全新 VPS 一键部署 (4协议 + 仅Google走WARP + 自动生成 Clash 下载链接):
     bash install-sb-pro.sh --auto

  2) 全新 VPS 一键部署并追加家宽 SOCKS5 (共 8 节点 + 双分组):
     bash install-sb-pro.sh --auto --warp google --home 'socks5://user:pass@1.2.3.4:1080'

  3) 仅安装增强版 sb 脚本并进入交互菜单:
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
    if command -v curl >/dev/null 2>&1; then
        curl -LfsS --connect-timeout 15 --max-time 120 "$url" -o "$dst"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 60 "$url" -O "$dst"
    else
        error "缺少 curl 或 wget"
        return 1
    fi
}

install_and_patch_sb() {
    info "正在下载并修补 singbox-lite 主脚本..."
    local tmp_orig tmp_patched
    tmp_orig=$(mktemp /tmp/sb-orig.XXXXXX)
    tmp_patched=$(mktemp /tmp/sb-patched.XXXXXX)
    trap 'rm -f "${tmp_orig:-}" "${tmp_patched:-}"' RETURN

    if ! download_file "$UPSTREAM_SB_URL" "$tmp_orig"; then
        error "从 GitHub 下载 singbox.sh 失败: $UPSTREAM_SB_URL"
        exit 1
    fi
    cp -f "$tmp_orig" "$SB_ORIG_BAK"
    chmod 644 "$SB_ORIG_BAK"

    python3 - "$tmp_orig" "$tmp_patched" <<'__PATCH_SB_PY__'
import re
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
txt = open(src_path, "r", encoding="utf-8").read().replace("\r\n", "\n")

# 1) _view_nodes: 追加调用 view-extra 输出家宽链接、WARP 状态和 Clash 下载链接
if "sb_ext.py view-extra" not in txt:
    anchor_view = '    rm -f -- "$links_tmp"\n    VIEW_LINKS_TMP=""\n'
    if anchor_view not in txt:
        raise RuntimeError("未找到 _view_nodes 锚点 (VIEW_LINKS_TMP)")
    hook_view = (
        anchor_view
        + '    if [ -f /usr/local/etc/sing-box/sb_ext.py ]; then\n'
        + '        python3 /usr/local/etc/sing-box/sb_ext.py view-extra || true\n'
        + '    fi\n'
    )
    txt = txt.replace(anchor_view, hook_view, 1)

# 2) _main_menu: 增加 [20]-[23] 菜单项
if "【出口分流与订阅扩展】" not in txt:
    anchor_menu = '        echo -e "    ${GREEN}[19]${NC} Xray 节点管理"\n        echo ""\n'
    if anchor_menu not in txt:
        raise RuntimeError("未找到 _main_menu 锚点 ([19])")
    ext_menu = (
        anchor_menu
        + '\n        # 出口分流与订阅扩展\n'
        + '        echo -e "  ${CYAN}【出口分流与订阅扩展】${NC}"\n'
        + '        echo -e "    ${GREEN}[20]${NC} 给节点添加/管理免费 WARP 出口"\n'
        + '        echo -e "    ${GREEN}[21]${NC} 追加家宽出口 (SOCKS5)"\n'
        + '        echo -e "    ${GREEN}[22]${NC} 查看/删除已追加家宽出口"\n'
        + '        echo -e "    ${GREEN}[23]${NC} 导出 Clash 配置与订阅下载链接"\n'
        + '        echo ""\n'
    )
    txt = txt.replace(anchor_menu, ext_menu, 1)

txt_new, count_prompt = re.subn(
    r'read -p "  请输入选项 \[0-\d+\]: " choice',
    'read -p "  请输入选项 [0-23]: " choice',
    txt,
    count=1,
)
if count_prompt != 1:
    raise RuntimeError("未找到 _main_menu 输入提示语")
txt = txt_new

if "sb_ext.py warp-menu" not in txt:
    anchor_case = '            19) _xray_features ;;\n'
    if anchor_case not in txt:
        raise RuntimeError("未找到 _main_menu case 分支 (19)")
    ext_case = (
        anchor_case
        + '            20) _require_singbox && python3 /usr/local/etc/sing-box/sb_ext.py warp-menu ;;\n'
        + '            21) _require_singbox && python3 /usr/local/etc/sing-box/sb_ext.py home-add ;;\n'
        + '            22) _require_singbox && python3 /usr/local/etc/sing-box/sb_ext.py home-manage ;;\n'
        + '            23) _require_singbox && python3 /usr/local/etc/sing-box/sb_ext.py export-clash ;;\n'
    )
    txt = txt.replace(anchor_case, ext_case, 1)

# 3) CLI 参数: 支持 sb ext ...
if 'sb_ext.py "$@"' not in txt:
    anchor_cli = '        cleanup-logs)\n            _cleanup_runtime_logs\n            exit $?\n            ;;\n'
    if anchor_cli not in txt:
        raise RuntimeError("未找到 CLI 参数解析锚点 (cleanup-logs)")
    ext_cli = (
        anchor_cli
        + '        ext)\n'
        + '            shift\n'
        + '            python3 /usr/local/etc/sing-box/sb_ext.py "$@"\n'
        + '            exit $?\n'
        + '            ;;\n'
    )
    txt = txt.replace(anchor_cli, ext_cli, 1)

with open(dst_path, "w", encoding="utf-8", newline="\n") as f:
    f.write(txt)
__PATCH_SB_PY__

    bash -n "$tmp_patched"
    mv -f "$tmp_patched" "$SB_BIN"
    chmod 755 "$SB_BIN"
    success "已更新 ${SB_BIN} (原版备份至 ${SB_ORIG_BAK})"
}

write_sb_ext_py() {
    mkdir -p "$SINGBOX_DIR"
    chmod 755 "$SINGBOX_DIR"
    local tmp_py
    tmp_py=$(mktemp /tmp/sb-ext.XXXXXX.py)
    cat <<'__SB_EXT_EOF__' > "$tmp_py"
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""singbox-lite extension: per-node WARP exit, residential SOCKS5 exit management, and Clash export."""

import argparse
import base64
import copy
import fcntl
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SINGBOX_DIR = "/usr/local/etc/sing-box"
CONFIG_FILE = os.path.join(SINGBOX_DIR, "config.json")
RELAY_FILE = os.path.join(SINGBOX_DIR, "relay.json")
METADATA_FILE = os.path.join(SINGBOX_DIR, "metadata.json")
CLASH_BASE_FILE = os.path.join(SINGBOX_DIR, "clash.yaml")
STATE_FILE = os.path.join(SINGBOX_DIR, "ext_state.json")
LOCK_FILE = os.path.join(SINGBOX_DIR, ".singboxlite.lock")
EXPORT_LOCAL = os.path.join(SINGBOX_DIR, "clash-export.yaml")
BUILTIN_WEB_ROOT = "/usr/local/etc/sing-box/sub-web"
SUB_HTTP_SERVICE = "/etc/systemd/system/sb-sub-http.service"
SINGBOX_SERVICE = "/etc/systemd/system/sing-box.service"
SINGBOX_BIN = "/usr/local/bin/sing-box"

GOOGLE_AI_SUFFIXES = [
    "googleapis.com",
    "google.com",
    "antigravity.google",
    "gstatic.com",
    "googleusercontent.com",
    "g.co",
    "goog",
    "google.dev",
    "withgoogle.com",
    "deepmind.com",
    "deepmind.google",
    "ai.google.dev",
    "gemini.google",
    "gvt1.com",
    "gvt2.com",
    "pki.goog",
    "ggpht.com",
    "googlezip.net",
    "youtube.com",
    "googlevideo.com",
]

CLASH_GOOGLE_SUFFIXES = [
    "googleapis.com",
    "google.com",
    "antigravity.google",
    "gstatic.com",
    "googleusercontent.com",
    "g.co",
    "goog",
    "google.dev",
    "withgoogle.com",
    "deepmind.com",
    "deepmind.google",
    "ai.google.dev",
    "gemini.google",
    "gvt1.com",
    "gvt2.com",
    "pki.goog",
]

CYAN = "\033[0;36m"
GREEN = "\033[0;32m"
YELLOW = "\033[1;33m"
RED = "\033[0;31m"
NC = "\033[0m"


def info(msg):
    print(f"{CYAN}[信息] {msg}{NC}")


def success(msg):
    print(f"{GREEN}[成功] {msg}{NC}")


def warn(msg):
    print(f"{YELLOW}[注意] {msg}{NC}")


def error(msg):
    print(f"{RED}[错误] {msg}{NC}")


def read_json(path, default=None):
    if not os.path.exists(path):
        return {} if default is None else copy.deepcopy(default)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def atomic_write_text(path, content, mode=0o600):
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp.", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def atomic_write_json(path, obj, mode=0o600):
    atomic_write_text(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n", mode=mode)


class StateLock:
    def __init__(self, timeout=30):
        self.timeout = timeout
        self.fd = None

    def __enter__(self):
        if os.environ.get("SINGBOXLITE_LOCK_HELD") == "1":
            return self
        os.makedirs(SINGBOX_DIR, exist_ok=True)
        self.fd = open(LOCK_FILE, "w", encoding="utf-8")
        deadline = time.time() + self.timeout
        while True:
            try:
                fcntl.flock(self.fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.time() >= deadline:
                    self.fd.close()
                    self.fd = None
                    raise TimeoutError("等待 singbox-lite 状态锁超时")
                time.sleep(0.1)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd.fileno(), fcntl.LOCK_UN)
            finally:
                self.fd.close()
                self.fd = None


def run_sb_cmd(args, timeout=15):
    return subprocess.check_output([SINGBOX_BIN] + args, text=True, timeout=timeout).strip()


def cert_sha256_hex(cert_path):
    if not cert_path or not os.path.exists(cert_path):
        return ""
    out = subprocess.check_output(
        ["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", cert_path],
        text=True,
        timeout=10,
    ).strip()
    if "=" in out:
        return out.split("=", 1)[1].replace(":", "").lower()
    return ""


def detect_server_ip():
    meta = read_json(METADATA_FILE, {})
    for val in meta.values():
        if isinstance(val, dict) and val.get("clientServer"):
            return str(val["clientServer"])
    for url in ("https://icanhazip.com", "https://ipinfo.io/ip"):
        try:
            with urllib.request.urlopen(url, timeout=4) as resp:
                ip = resp.read().decode("utf-8").strip()
                if ip:
                    return ip
        except Exception:
            pass
    return "127.0.0.1"


def get_listening_ports():
    used = set()
    try:
        out = subprocess.check_output(["ss", "-tulnp"], text=True, timeout=8)
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 5:
                local_addr = parts[4]
                m = re.search(r":(\d+)$", local_addr)
                if m:
                    used.add(int(m.group(1)))
    except Exception:
        pass
    return used


def get_all_configured_ports(state):
    used = get_listening_ports()
    cfg = read_json(CONFIG_FILE, {})
    for ib in cfg.get("inbounds", []):
        if "listen_port" in ib:
            used.add(int(ib["listen_port"]))
    for hp in state.get("home_proxies", {}).values():
        for ib in hp.get("dedicated_inbounds", []):
            if "listen_port" in ib:
                used.add(int(ib["listen_port"]))
    return used


def get_singbox_configured_ports(state):
    ports = set()
    cfg = read_json(CONFIG_FILE, {})
    for ib in cfg.get("inbounds", []):
        if "listen_port" in ib:
            ports.add(int(ib["listen_port"]))
    for hp in state.get("home_proxies", {}).values():
        for ib in hp.get("dedicated_inbounds", []):
            if "listen_port" in ib:
                ports.add(int(ib["listen_port"]))
    return ports


def suggest_free_ports(state, count, start_from=10116):
    used = get_all_configured_ports(state)
    sb_ports = get_singbox_configured_ports(state)
    base = max(sb_ports) + 1 if sb_ports else start_from
    if base < start_from:
        base = start_from
    res = []
    p = base
    while len(res) < count and p <= 65535:
        if p not in used:
            res.append(p)
        p += 1
    if len(res) < count:
        p = 10000
        while len(res) < count and p <= 65535:
            if p not in used and p not in res:
                res.append(p)
            p += 1
    return res


WARP_CANDIDATE_ENDPOINTS = [
    ("188.114.97.170", 2408),
    ("188.114.96.1", 2408),
    ("188.114.97.66", 2408),
    ("188.114.98.224", 2408),
    ("162.159.192.4", 2408),
    ("162.159.195.1", 2408),
    ("162.159.192.10", 2408),
    ("162.159.192.2", 2408),
    ("162.159.192.3", 2408),
    ("188.114.97.170", 500),
    ("188.114.97.170", 4500),
]


def _is_ufw_active():
    if not shutil.which("ufw"):
        return False
    try:
        r = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=8)
        return r.returncode == 0 and "Status: active" in r.stdout
    except Exception:
        return False


def _is_firewalld_active():
    if not shutil.which("firewall-cmd"):
        return False
    try:
        r = subprocess.run(["firewall-cmd", "--state"], capture_output=True, text=True, timeout=8)
        return r.returncode == 0 and "running" in r.stdout
    except Exception:
        return False


def _inbound_port_protos(ib):
    port = int(ib.get("listen_port", 0) or 0)
    if port <= 0:
        return []
    proto_map = {
        "vless": ("tcp",),
        "socks": ("tcp",),
        "trojan": ("tcp",),
        "hysteria2": ("udp",),
        "tuic": ("udp",),
        "shadowsocks": ("tcp", "udp"),
    }
    return [(p, port) for p in proto_map.get(ib.get("type", ""), ("tcp", "udp"))]


def open_single_port(port, proto="tcp"):
    port = int(port or 0)
    if port <= 0:
        return
    if _is_ufw_active():
        subprocess.run(["ufw", "allow", f"{port}/{proto}"], capture_output=True, text=True, timeout=8)
    if _is_firewalld_active():
        subprocess.run(["firewall-cmd", f"--add-port={port}/{proto}"], capture_output=True, text=True, timeout=8)
        subprocess.run(["firewall-cmd", "--permanent", f"--add-port={port}/{proto}"], capture_output=True, text=True, timeout=8)


def open_firewall_ports(inbounds):
    if not inbounds:
        return
    ufw_on = _is_ufw_active()
    fwd_on = _is_firewalld_active()
    if not ufw_on and not fwd_on:
        return
    opened = []
    for ib in inbounds:
        for proto, port in _inbound_port_protos(ib):
            if ufw_on:
                subprocess.run(["ufw", "allow", f"{port}/{proto}"], capture_output=True, text=True, timeout=8)
            if fwd_on:
                subprocess.run(["firewall-cmd", f"--add-port={port}/{proto}"], capture_output=True, text=True, timeout=8)
                subprocess.run(["firewall-cmd", "--permanent", f"--add-port={port}/{proto}"], capture_output=True, text=True, timeout=8)
            opened.append(f"{port}/{proto}")
    if opened:
        info(f"已自动放行防火墙端口: {', '.join(opened)}")


def close_firewall_ports(inbounds):
    if not inbounds:
        return
    ufw_on = _is_ufw_active()
    fwd_on = _is_firewalld_active()
    if not ufw_on and not fwd_on:
        return
    closed = []
    for ib in inbounds:
        port = int(ib.get("listen_port", 0) or 0)
        if port <= 0:
            continue
        for proto in ("tcp", "udp"):
            removed = False
            if ufw_on:
                r = subprocess.run(
                    ["ufw", "--force", "delete", "allow", f"{port}/{proto}"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                if r.returncode == 0:
                    removed = True
            if fwd_on:
                r1 = subprocess.run(["firewall-cmd", f"--remove-port={port}/{proto}"], capture_output=True, text=True, timeout=8)
                subprocess.run(["firewall-cmd", "--permanent", f"--remove-port={port}/{proto}"], capture_output=True, text=True, timeout=8)
                if r1.returncode == 0:
                    removed = True
            if removed:
                closed.append(f"{port}/{proto}")
    if closed:
        info(f"已清理防火墙端口规则: {', '.join(closed)}")


def probe_warp_endpoint(endpoint):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        local_port = s.getsockname()[1]

    ep = copy.deepcopy(endpoint)
    ep.pop("detour", None)
    ep_tag = ep.get("tag") or "warp-ep"
    cfg = {
        "log": {"level": "error"},
        "dns": {"servers": [{"type": "udp", "tag": "dns-local", "server": "8.8.8.8"}]},
        "inbounds": [{"type": "socks", "tag": "t-in", "listen": "127.0.0.1", "listen_port": local_port}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "endpoints": [ep],
        "route": {
            "rules": [{"inbound": ["t-in"], "action": "route", "outbound": ep_tag}],
            "final": "direct",
            "default_domain_resolver": {"server": "dns-local", "strategy": "prefer_ipv4"},
        },
    }

    fd, tmp_path = tempfile.mkstemp(prefix=".warp-probe.", suffix=".json", dir="/tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f)

    proc = None
    try:
        proc = subprocess.Popen(
            [SINGBOX_BIN, "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.0)
        r = subprocess.run(
            ["curl", "-sS", "--max-time", "5", "--socks5-hostname", f"127.0.0.1:{local_port}", "https://www.cloudflare.com/cdn-cgi/trace"],
            capture_output=True,
            text=True,
            timeout=8,
        )
        trace = {}
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    trace[k.strip()] = v.strip()
        if trace.get("warp") in ("on", "plus"):
            return True, trace
        return False, {}
    except Exception:
        return False, {}
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def select_working_warp_endpoint(endpoint):
    base = copy.deepcopy(endpoint)
    base.pop("detour", None)
    peers = base.get("peers") or [{}]
    cur_addr = peers[0].get("address")
    cur_port = int(peers[0].get("port", 2408) or 2408)

    candidates = []
    if cur_addr and str(cur_addr).startswith("188.114."):
        candidates.append((cur_addr, cur_port))
    for addr, port in WARP_CANDIDATE_ENDPOINTS:
        if (addr, port) not in candidates:
            candidates.append((addr, port))
    if cur_addr and (cur_addr, cur_port) not in candidates:
        candidates.append((cur_addr, cur_port))

    info("正在自动探测可用 Cloudflare WARP 接入点（连续两次握手校验）...")
    for addr, port in candidates:
        cand_ep = copy.deepcopy(base)
        cand_ep.pop("detour", None)
        cand_ep["peers"][0]["address"] = addr
        cand_ep["peers"][0]["port"] = int(port)
        ok1, trace1 = probe_warp_endpoint(cand_ep)
        if not ok1:
            continue
        ok2, trace2 = probe_warp_endpoint(cand_ep)
        if ok2:
            trace = trace2 or trace1
            success(
                f"已选定稳定 WARP 接入点: {addr}:{port} | "
                f"WARP IP={trace.get('ip', '?')} | LOC={trace.get('loc', '?')} | COLO={trace.get('colo', '?')}"
            )
            return cand_ep, trace
    warn("所有候选 WARP 接入点连续握手探测均未通过，保留默认接入点配置。")
    return base, None


def _register_warp_raw():
    info("正在向 Cloudflare 注册免费 WARP 凭据...")
    kp = run_sb_cmd(["generate", "wg-keypair"])
    priv_key = None
    pub_key = None
    for line in kp.splitlines():
        if line.startswith("PrivateKey:"):
            priv_key = line.split(":", 1)[1].strip()
        elif line.startswith("PublicKey:"):
            pub_key = line.split(":", 1)[1].strip()
    if not priv_key or not pub_key:
        raise RuntimeError("无法生成 WireGuard 密钥对")

    reg_urls = [
        ("https://api.cloudflareclient.com/v0a2158/reg", "a-6.11-2223"),
        ("https://api.cloudflareclient.com/v0a4005/reg", "a-6.30-4005"),
        ("https://api.cloudflareclient.com/v0a774/reg", "a-6.3-06300"),
    ]
    reg_data = None
    last_err = ""
    for url, ver in reg_urls:
        try:
            payload = json.dumps({
                "key": pub_key,
                "install_id": "",
                "fcm_token": "",
                "warp_enabled": True,
                "tos": "2026-12-15T00:00:00.000+00:00",
                "type": "Android",
                "locale": "en_US",
            }).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": "okhttp/3.12.1",
                    "CF-Client-Version": ver,
                    "Accept": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=12) as resp:
                reg_data = json.loads(resp.read().decode("utf-8"))
            break
        except Exception as e:
            last_err = str(e)
    if not reg_data:
        raise RuntimeError(f"WARP 注册失败: {last_err}")

    cfg = reg_data["config"]
    v4 = cfg["interface"]["addresses"]["v4"]
    v6 = cfg["interface"]["addresses"]["v6"]
    peer = cfg["peers"][0]
    peer_pub = peer["public_key"]
    ep_raw = peer.get("endpoint", {}).get("v4") or peer.get("endpoint", {}).get("host") or "162.159.192.1:2408"
    ep_ip = ep_raw.split(":")[0]
    ep_port = 2408
    if ":" in ep_raw:
        try:
            pv = int(ep_raw.split(":")[1])
            if pv > 0:
                ep_port = pv
        except ValueError:
            pass
    reserved = list(base64.b64decode(cfg["client_id"]))

    endpoint = {
        "type": "wireguard",
        "tag": "warp-ep",
        "system": False,
        "address": [f"{v4}/32", f"{v6}/128"],
        "private_key": priv_key,
        "mtu": 1280,
        "peers": [
            {
                "address": ep_ip,
                "port": ep_port,
                "public_key": peer_pub,
                "allowed_ips": ["0.0.0.0/0", "::/0"],
                "reserved": reserved,
            }
        ],
    }
    return endpoint


def register_warp_endpoint():
    ep = _register_warp_raw()
    ep, _ = select_working_warp_endpoint(ep)
    return ep


def ensure_relay_wired():
    if not os.path.exists(RELAY_FILE):
        atomic_write_json(RELAY_FILE, {"inbounds": [], "outbounds": [], "route": {"rules": []}}, mode=0o600)
    if not os.path.exists(SINGBOX_SERVICE):
        return False
    with open(SINGBOX_SERVICE, "r", encoding="utf-8") as f:
        text = f.read()
    changed = False
    new_lines = []
    for line in text.splitlines(keepends=True):
        if line.startswith("ExecStart=") and "relay.json" not in line:
            line = line.rstrip("\r\n") + f" -c {RELAY_FILE}\n"
            changed = True
        new_lines.append(line)
    if changed:
        atomic_write_text(SINGBOX_SERVICE, "".join(new_lines), mode=0o644)
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True, timeout=15)
        info("已自动将 relay.json 挂载到 sing-box.service")
    return changed


def pick_free_http_port(preferred=18080):
    used = get_listening_ports()
    try:
        pref = int(preferred or 18080)
    except (TypeError, ValueError):
        pref = 18080
    if 1 <= pref <= 65535 and pref not in used:
        return pref
    p = 18080
    while p <= 65535:
        if p not in used:
            return p
        p += 1
    return 18080


def resolve_web_hosting(state, preferred_http_port=None):
    cur_mode = state.get("web_mode")
    cur_root = state.get("web_root")
    cur_port = state.get("http_port")

    if cur_mode and cur_root and cur_port:
        if preferred_http_port is None or int(cur_port) == int(preferred_http_port):
            if cur_mode == "builtin" or os.path.isdir(os.path.dirname(cur_root)):
                return False

    listening = get_listening_ports()
    if preferred_http_port is None and 80 in listening:
        for base_dir in ("/www/server/nginx/html", "/var/www/html"):
            if os.path.isdir(base_dir):
                state["web_mode"] = "external"
                state["web_root"] = os.path.join(base_dir, "sb-sub")
                state["http_port"] = 80
                return True

    if cur_mode == "builtin" and cur_port and (preferred_http_port is None or int(cur_port) == int(preferred_http_port)):
        http_port = int(cur_port)
    else:
        http_port = pick_free_http_port(preferred_http_port or 18080)

    state["web_mode"] = "builtin"
    state["web_root"] = BUILTIN_WEB_ROOT
    state["http_port"] = http_port
    return True


def ensure_builtin_http_service(web_root, http_port):
    if not shutil.which("systemctl") or os.geteuid() != 0:
        return
    os.makedirs(web_root, exist_ok=True)
    os.chmod(web_root, 0o755)
    script_path = os.path.join(SINGBOX_DIR, "sb_ext.py")
    unit_text = (
        "[Unit]\n"
        "Description=singbox-lite Clash subscription HTTP server\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart=/usr/bin/env python3 {script_path} serve-http --root {web_root} --port {int(http_port)}\n"
        "Restart=on-failure\n"
        "RestartSec=3s\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    existing = open(SUB_HTTP_SERVICE, "r", encoding="utf-8").read() if os.path.exists(SUB_HTTP_SERVICE) else ""
    unit_changed = existing != unit_text
    if unit_changed:
        atomic_write_text(SUB_HTTP_SERVICE, unit_text, mode=0o644)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True, timeout=15)
        subprocess.run(["systemctl", "enable", "sb-sub-http"], capture_output=True, text=True, timeout=15)
    act = subprocess.run(["systemctl", "is-active", "sb-sub-http"], capture_output=True, text=True, timeout=10)
    if unit_changed or act.stdout.strip() != "active":
        subprocess.run(["systemctl", "restart", "sb-sub-http"], capture_output=True, text=True, timeout=15)
        open_single_port(int(http_port), "tcp")
        info(f"已启动内置 Clash 订阅 HTTP 服务 (端口 {int(http_port)})")


def bootstrap_state(preferred_http_port=None):
    if os.path.exists(STATE_FILE):
        state = read_json(STATE_FILE, {})
        changed = False
        if not state.get("sub_token"):
            state["sub_token"] = secrets.token_hex(16)
            changed = True
        if not state.get("server_ip"):
            state["server_ip"] = detect_server_ip()
            changed = True
        if resolve_web_hosting(state, preferred_http_port=preferred_http_port):
            changed = True
        if changed:
            atomic_write_json(STATE_FILE, state, mode=0o600)
        return state

    cfg = read_json(CONFIG_FILE, {})
    relay = read_json(RELAY_FILE, {})
    server_ip = detect_server_ip()

    warp_ep = None
    for ep in relay.get("endpoints", []):
        if ep.get("tag") == "warp-ep":
            warp_ep = ep
            break

    relay_rules = relay.get("route", {}).get("rules", [])
    main_tags = [ib.get("tag") for ib in cfg.get("inbounds", []) if ib.get("tag")]

    outbounds_by_tag = {ob.get("tag"): ob for ob in relay.get("outbounds", []) if ob.get("tag")}
    inbounds_by_tag = {ib.get("tag"): ib for ib in relay.get("inbounds", []) if ib.get("tag")}

    home_proxies = {}
    home_bound_main_tags = set()
    home_idx = 1
    for rule in relay_rules:
        ob_tag = rule.get("outbound")
        if ob_tag in outbounds_by_tag and outbounds_by_tag[ob_tag].get("type") == "socks":
            ob = outbounds_by_tag[ob_tag]
            hid = f"home-{home_idx}"
            home_idx += 1
            ded_inbounds = []
            attached = []
            for itag in rule.get("inbound", []):
                if itag in inbounds_by_tag:
                    ib = copy.deepcopy(inbounds_by_tag[itag])
                    port = ib.get("listen_port", 0)
                    itype = ib.get("type", "")
                    prefix = "Home" if ob_tag == "home-socks" else f"Home{home_idx - 1}"
                    if itype == "vless":
                        pk = ""
                        ib["meta"] = {"name": f"{prefix}-VLESS-{port}", "public_key": pk}
                    elif itype == "hysteria2":
                        cert_p = ib.get("tls", {}).get("certificate_path", "")
                        ib["meta"] = {"name": f"{prefix}-Hysteria2-{port}", "pin_sha256": cert_sha256_hex(cert_p)}
                    elif itype == "shadowsocks":
                        ib["meta"] = {"name": f"{prefix}-SS-2022-{port}"}
                    elif itype == "socks":
                        ib["meta"] = {"name": f"{prefix}-SOCKS5-{port}"}
                    else:
                        ib["meta"] = {"name": itag}
                    ded_inbounds.append(ib)
                elif itag in main_tags:
                    attached.append(itag)
                    home_bound_main_tags.add(itag)
            home_proxies[hid] = {
                "tag": ob_tag,
                "name": "家宽出口" if ob_tag == "home-socks" else f"家宽出口-{home_idx - 1}",
                "group_name": "家宽出口" if ob_tag == "home-socks" else f"家宽出口-{home_idx - 1}",
                "server": ob.get("server", ""),
                "port": int(ob.get("server_port", 0)),
                "username": ob.get("username", ""),
                "password": ob.get("password", ""),
                "attached_inbounds": attached,
                "dedicated_inbounds": ded_inbounds,
            }

    warp_rules = {}
    if warp_ep is not None:
        has_global_google = any(
            r.get("outbound") == "warp-ep" and r.get("domain_suffix") and not r.get("inbound")
            for r in relay_rules
        )
        if has_global_google:
            for t in main_tags:
                if t not in home_bound_main_tags:
                    warp_rules[t] = "google"
        else:
            for r in relay_rules:
                if r.get("outbound") == "warp-ep":
                    mode = "google" if r.get("domain_suffix") else "all"
                    for t in r.get("inbound", []):
                        if t not in home_bound_main_tags:
                            warp_rules[t] = mode

    state = {
        "version": 1,
        "server_ip": server_ip,
        "sub_token": secrets.token_hex(16),
        "warp": {"endpoint": warp_ep} if warp_ep else {},
        "warp_rules": warp_rules,
        "home_proxies": home_proxies,
    }
    resolve_web_hosting(state, preferred_http_port=preferred_http_port)
    atomic_write_json(STATE_FILE, state, mode=0o600)
    return state


def strip_inbound_meta(ib):
    clean = copy.deepcopy(ib)
    clean.pop("meta", None)
    return clean


def build_relay_config(state):
    cfg = read_json(CONFIG_FILE, {})
    main_tags = {ib.get("tag") for ib in cfg.get("inbounds", []) if ib.get("tag")}

    inbounds = []
    outbounds = []
    home_bound_tags = set()
    rules = []

    for hid, hp in state.get("home_proxies", {}).items():
        ded_tags = []
        for ib in hp.get("dedicated_inbounds", []):
            inbounds.append(strip_inbound_meta(ib))
            if ib.get("tag"):
                ded_tags.append(ib["tag"])
        att_tags = [t for t in hp.get("attached_inbounds", []) if t in main_tags]
        all_hp_tags = ded_tags + att_tags
        home_bound_tags.update(all_hp_tags)

        ob = {
            "type": "socks",
            "tag": hp["tag"],
            "server": hp["server"],
            "server_port": int(hp["port"]),
            "version": "5",
        }
        if hp.get("username"):
            ob["username"] = hp["username"]
        if hp.get("password"):
            ob["password"] = hp["password"]
        outbounds.append(ob)

        if all_hp_tags:
            rules.append({
                "inbound": all_hp_tags,
                "action": "route",
                "outbound": hp["tag"],
            })

    all_existing_tags = main_tags | {ib.get("tag") for ib in inbounds if ib.get("tag")}
    warp_all_tags = []
    warp_google_tags = []
    for tag, mode in state.get("warp_rules", {}).items():
        if tag in all_existing_tags and tag not in home_bound_tags:
            if mode == "all":
                warp_all_tags.append(tag)
            elif mode == "google":
                warp_google_tags.append(tag)

    endpoints = []
    warp_ep = state.get("warp", {}).get("endpoint")
    if warp_ep and (warp_all_tags or warp_google_tags):
        ep_clean = copy.deepcopy(warp_ep)
        ep_clean.pop("detour", None)
        endpoints.append(ep_clean)
        if warp_all_tags:
            rules.append({
                "inbound": warp_all_tags,
                "action": "route",
                "outbound": "warp-ep",
            })
        if warp_google_tags:
            rules.append({
                "inbound": warp_google_tags,
                "domain_suffix": GOOGLE_AI_SUFFIXES,
                "action": "route",
                "outbound": "warp-ep",
            })

    relay = {
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules},
    }
    if endpoints:
        relay["endpoints"] = endpoints
    return relay


def yaml_sq(val):
    s = str(val)
    return "'" + s.replace("'", "''") + "'"


def url_encode(val):
    return urllib.parse.quote(str(val), safe="")


def ss_b64_nopad(method, password):
    raw = f"{method}:{password}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def inbound_to_proxy_and_link(ib, server_ip, name, extra_meta=None):
    extra_meta = extra_meta or {}
    itype = ib.get("type", "")
    port = int(ib.get("listen_port", 0))
    link_ip = f"[{server_ip}]" if ":" in server_ip else server_ip

    if itype == "vless":
        users = ib.get("users") or [{}]
        uuid = users[0].get("uuid", "")
        flow = users[0].get("flow", "")
        tls = ib.get("tls", {})
        reality = tls.get("reality", {})
        sni = tls.get("server_name") or reality.get("handshake", {}).get("server") or "www.analog.com"
        if reality.get("enabled"):
            pbk = extra_meta.get("publicKey") or extra_meta.get("public_key") or ""
            sids = reality.get("short_id") or [""]
            sid = extra_meta.get("shortId") or (sids[0] if sids else "")
            proxy = {
                "name": name,
                "type": "vless",
                "server": server_ip,
                "port": port,
                "uuid": uuid,
                "tls": True,
                "network": "tcp",
                "flow": flow or "xtls-rprx-vision",
                "servername": sni,
                "client-fingerprint": "chrome",
                "reality-opts": {
                    "public-key": pbk,
                    "short-id": sid,
                    "support-x25519mlkem768": True,
                },
            }
            link = (
                f"vless://{uuid}@{link_ip}:{port}?security=reality&encryption=none"
                f"&pbk={url_encode(pbk)}&fp=chrome&type=tcp&flow={proxy['flow']}"
                f"&sni={url_encode(sni)}&sid={sid}&support-x25519mlkem768=true#{url_encode(name)}"
            )
            return proxy, link
        transport = ib.get("transport", {})
        ttype = transport.get("type", "tcp")
        if ttype == "ws":
            ws_path = transport.get("path", "/")
            proxy = {
                "name": name,
                "type": "vless",
                "server": server_ip,
                "port": port,
                "uuid": uuid,
                "tls": bool(tls.get("enabled", True)),
                "network": "ws",
                "servername": sni,
                "ws-opts": {"path": ws_path, "headers": {"Host": sni}},
            }
            link = (
                f"vless://{uuid}@{link_ip}:{port}?security=tls&encryption=none&type=ws"
                f"&host={url_encode(sni)}&path={url_encode(ws_path)}&sni={url_encode(sni)}#{url_encode(name)}"
            )
            return proxy, link
        proxy = {
            "name": name,
            "type": "vless",
            "server": server_ip,
            "port": port,
            "uuid": uuid,
            "tls": bool(tls.get("enabled", False)),
            "network": "tcp",
        }
        link = f"vless://{uuid}@{link_ip}:{port}?encryption=none&type=tcp#{url_encode(name)}"
        return proxy, link

    if itype == "hysteria2":
        users = ib.get("users") or [{}]
        pw = users[0].get("password", "")
        tls = ib.get("tls", {})
        cert_path = tls.get("certificate_path", "")
        pin = extra_meta.get("pin_sha256") or cert_sha256_hex(cert_path)
        sni = extra_meta.get("sni") or "www.analog.com"
        proxy = {
            "name": name,
            "type": "hysteria2",
            "server": server_ip,
            "port": port,
            "password": pw,
            "sni": sni,
            "skip-cert-verify": True,
            "alpn": tls.get("alpn", ["h3"]),
            "up": int(extra_meta.get("up", 100)),
            "down": int(extra_meta.get("down", 100)),
        }
        obfs = ib.get("obfs", {})
        obfs_param = ""
        if obfs.get("type") == "salamander" and obfs.get("password"):
            proxy["obfs"] = "salamander"
            proxy["obfs-password"] = obfs["password"]
            obfs_param = f"&obfs=salamander&obfs-password={url_encode(obfs['password'])}"
        pin_param = f"&pinSHA256={pin}" if pin else ""
        link = f"hysteria2://{pw}@{link_ip}:{port}?sni={url_encode(sni)}&insecure=1{obfs_param}{pin_param}#{url_encode(name)}"
        return proxy, link

    if itype == "shadowsocks":
        method = ib.get("method", "")
        pw = ib.get("password", "")
        proxy = {
            "name": name,
            "type": "ss",
            "server": server_ip,
            "port": port,
            "cipher": method,
            "password": pw,
        }
        if ib.get("multiplex", {}).get("enabled"):
            proxy["smux"] = {"enabled": True, "padding": bool(ib["multiplex"].get("padding", True))}
        link = f"ss://{ss_b64_nopad(method, pw)}@{link_ip}:{port}#{url_encode(name)}"
        return proxy, link

    if itype == "socks":
        users = ib.get("users") or [{}]
        u = users[0].get("username", "")
        pw = users[0].get("password", "")
        proxy = {
            "name": name,
            "type": "socks5",
            "server": server_ip,
            "port": port,
            "username": u,
            "password": pw,
        }
        cred = base64.b64encode(f"{u}:{pw}".encode("utf-8")).decode("ascii")
        link = f"socks://{cred}@{link_ip}:{port}#{url_encode(name)}"
        return proxy, link

    if itype == "trojan":
        users = ib.get("users") or [{}]
        pw = users[0].get("password", "")
        tls = ib.get("tls", {})
        sni = tls.get("server_name") or server_ip
        transport = ib.get("transport", {})
        if transport.get("type") == "ws":
            ws_path = transport.get("path", "/")
            proxy = {
                "name": name,
                "type": "trojan",
                "server": server_ip,
                "port": port,
                "password": pw,
                "sni": sni,
                "network": "ws",
                "ws-opts": {"path": ws_path, "headers": {"Host": sni}},
            }
            link = (
                f"trojan://{url_encode(pw)}@{link_ip}:{port}?security=tls&type=ws"
                f"&host={url_encode(sni)}&path={url_encode(ws_path)}&sni={url_encode(sni)}#{url_encode(name)}"
            )
            return proxy, link
        proxy = {"name": name, "type": "trojan", "server": server_ip, "port": port, "password": pw, "sni": sni}
        link = f"trojan://{url_encode(pw)}@{link_ip}:{port}?security=tls&type=tcp&sni={url_encode(sni)}#{url_encode(name)}"
        return proxy, link

    if itype == "tuic":
        users = ib.get("users") or [{}]
        uuid = users[0].get("uuid", "")
        pw = users[0].get("password", "")
        sni = ib.get("tls", {}).get("server_name") or "www.analog.com"
        proxy = {
            "name": name,
            "type": "tuic",
            "server": server_ip,
            "port": port,
            "uuid": uuid,
            "password": pw,
            "sni": sni,
            "skip-cert-verify": True,
            "alpn": ["h3"],
            "congestion-controller": "bbr",
        }
        link = (
            f"tuic://{uuid}:{pw}@{link_ip}:{port}?sni={url_encode(sni)}"
            f"&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1#{url_encode(name)}"
        )
        return proxy, link

    return None, None


def format_clash_proxy_yaml(p):
    lines = [f"  - name: {yaml_sq(p['name'])}"]
    ptype = p["type"]
    lines.append(f"    type: {ptype}")
    lines.append(f"    server: {p['server']}")
    lines.append(f"    port: {int(p['port'])}")

    if ptype == "vless":
        lines.append(f"    uuid: {yaml_sq(p['uuid'])}")
        lines.append(f"    tls: {'true' if p.get('tls') else 'false'}")
        lines.append(f"    network: {p.get('network', 'tcp')}")
        if p.get("flow"):
            lines.append(f"    flow: {p['flow']}")
        if p.get("servername"):
            lines.append(f"    servername: {yaml_sq(p['servername'])}")
        if p.get("client-fingerprint"):
            lines.append(f"    client-fingerprint: {p['client-fingerprint']}")
        if "reality-opts" in p:
            ro = p["reality-opts"]
            lines.append("    reality-opts:")
            lines.append(f"      public-key: {yaml_sq(ro['public-key'])}")
            lines.append(f"      short-id: {yaml_sq(ro['short-id'])}")
            if ro.get("support-x25519mlkem768"):
                lines.append("      support-x25519mlkem768: true")
        if "ws-opts" in p:
            wo = p["ws-opts"]
            lines.append("    ws-opts:")
            lines.append(f"      path: {yaml_sq(wo['path'])}")
            lines.append("      headers:")
            for hk, hv in wo.get("headers", {}).items():
                lines.append(f"        {hk}: {yaml_sq(hv)}")
    elif ptype == "hysteria2":
        lines.append(f"    password: {yaml_sq(p['password'])}")
        lines.append(f"    sni: {yaml_sq(p['sni'])}")
        lines.append("    skip-cert-verify: true")
        lines.append("    alpn:")
        for a in p.get("alpn", ["h3"]):
            lines.append(f"      - {a}")
        if p.get("obfs"):
            lines.append(f"    obfs: {p['obfs']}")
            lines.append(f"    obfs-password: {yaml_sq(p['obfs-password'])}")
        lines.append(f"    up: {int(p.get('up', 100))}")
        lines.append(f"    down: {int(p.get('down', 100))}")
    elif ptype == "ss":
        lines.append(f"    cipher: {yaml_sq(p['cipher'])}")
        lines.append(f"    password: {yaml_sq(p['password'])}")
        if "smux" in p:
            lines.append("    smux:")
            lines.append("      enabled: true")
            lines.append(f"      padding: {'true' if p['smux'].get('padding') else 'false'}")
    elif ptype == "socks5":
        lines.append(f"    username: {yaml_sq(p['username'])}")
        lines.append(f"    password: {yaml_sq(p['password'])}")
    elif ptype == "trojan":
        lines.append(f"    password: {yaml_sq(p['password'])}")
        lines.append(f"    sni: {yaml_sq(p['sni'])}")
        if "ws-opts" in p:
            wo = p["ws-opts"]
            lines.append(f"    network: {p.get('network', 'ws')}")
            lines.append("    ws-opts:")
            lines.append(f"      path: {yaml_sq(wo['path'])}")
            lines.append("      headers:")
            for hk, hv in wo.get("headers", {}).items():
                lines.append(f"        {hk}: {yaml_sq(hv)}")
    elif ptype == "tuic":
        lines.append(f"    uuid: {yaml_sq(p['uuid'])}")
        lines.append(f"    password: {yaml_sq(p['password'])}")
        lines.append(f"    sni: {yaml_sq(p['sni'])}")
        lines.append("    skip-cert-verify: true")
        lines.append("    alpn:")
        for a in p.get("alpn", ["h3"]):
            lines.append(f"      - {a}")
        lines.append(f"    congestion-controller: {p.get('congestion-controller', 'bbr')}")
    return "\n".join(lines)


def get_clash_header():
    if os.path.exists(CLASH_BASE_FILE):
        with open(CLASH_BASE_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
        header = []
        for line in lines:
            if line.strip() == "proxies:":
                break
            header.append(line.rstrip("\n"))
        if header:
            return "\n".join(header)
    return "\n".join([
        "port: 7890",
        "socks-port: 7891",
        "mixed-port: 7892",
        "allow-lan: false",
        "bind-address: '*'",
        "mode: rule",
        "log-level: info",
        "ipv6: true",
        "find-process-mode: strict",
        "external-controller: '127.0.0.1:9090'",
    ])


def build_export_artifacts(state):
    cfg = read_json(CONFIG_FILE, {})
    meta = read_json(METADATA_FILE, {})
    server_ip = state.get("server_ip") or detect_server_ip()

    proxies = []
    main_names = []
    main_links = []

    for ib in cfg.get("inbounds", []):
        tag = ib.get("tag", "")
        if not tag or tag.startswith("argo-") or tag.endswith("-ss"):
            continue
        m = meta.get(tag, {})
        port = ib.get("listen_port", "")
        name = m.get("name") or f"{ib.get('type', 'node').upper()}-{port}"
        c_ip = m.get("clientServer") or server_ip
        p, link = inbound_to_proxy_and_link(ib, c_ip, name, m)
        if p:
            proxies.append(p)
            main_names.append(name)
        if m.get("share_link"):
            main_links.append(m["share_link"])
        elif link:
            main_links.append(link)

    home_groups = []
    home_links = []
    for hid, hp in state.get("home_proxies", {}).items():
        g_name = hp.get("group_name") or hp.get("name") or hid
        g_members = []
        for ib in hp.get("dedicated_inbounds", []):
            tag = ib.get("tag", "")
            ib_meta = ib.get("meta", {})
            name = ib_meta.get("name") or tag
            p, link = inbound_to_proxy_and_link(ib, server_ip, name, ib_meta)
            if p:
                proxies.append(p)
                g_members.append(name)
            if link:
                home_links.append(link)
        if g_members:
            home_groups.append((g_name, g_members))

    all_links = home_links + main_links

    lines = [get_clash_header(), "proxies:"]
    for p in proxies:
        lines.append(format_clash_proxy_yaml(p))

    lines.append("proxy-groups:")
    lines.append("  - name: 节点选择")
    lines.append("    type: select")
    lines.append("    proxies:")
    for g_name, _ in home_groups:
        lines.append(f"      - {yaml_sq(g_name)}")
    if main_names:
        lines.append("      - '原节点(WARP解锁)'")
    for p in proxies:
        lines.append(f"      - {yaml_sq(p['name'])}")

    for g_name, g_members in home_groups:
        lines.append(f"  - name: {yaml_sq(g_name)}")
        lines.append("    type: select")
        lines.append("    proxies:")
        for mname in g_members:
            lines.append(f"      - {yaml_sq(mname)}")

    if main_names:
        lines.append("  - name: '原节点(WARP解锁)'")
        lines.append("    type: select")
        lines.append("    proxies:")
        for mname in main_names:
            lines.append(f"      - {yaml_sq(mname)}")

    lines.append("rules:")
    lines.append(f"  - IP-CIDR,{server_ip}/32,DIRECT,no-resolve")
    for suf in CLASH_GOOGLE_SUFFIXES:
        lines.append(f"  - DOMAIN-SUFFIX,{suf},节点选择")
    lines.append("  - GEOIP,PRIVATE,DIRECT,no-resolve")
    lines.append("  - GEOIP,CN,DIRECT")
    lines.append("  - MATCH,节点选择")

    clash_yaml_str = "\n".join(lines) + "\n"
    sub_all_b64 = base64.b64encode(("\n".join(all_links) + ("\n" if all_links else "")).encode("utf-8")).decode("ascii")
    sub_home_b64 = base64.b64encode(("\n".join(home_links) + ("\n" if home_links else "")).encode("utf-8")).decode("ascii")
    return clash_yaml_str, sub_all_b64, sub_home_b64, len(proxies), len(home_groups)


def export_all(state):
    if resolve_web_hosting(state) and os.path.exists(STATE_FILE):
        atomic_write_json(STATE_FILE, state, mode=0o600)
    clash_yaml_str, sub_all_b64, sub_home_b64, node_count, group_count = build_export_artifacts(state)
    token = state["sub_token"]
    web_root = state.get("web_root") or BUILTIN_WEB_ROOT
    http_port = int(state.get("http_port") or 18080)

    os.makedirs(web_root, exist_ok=True)
    os.chmod(web_root, 0o755)
    token_dir = os.path.join(web_root, token)
    os.makedirs(token_dir, exist_ok=True)
    os.chmod(token_dir, 0o755)

    atomic_write_text(EXPORT_LOCAL, clash_yaml_str, mode=0o600)
    atomic_write_text(os.path.join(token_dir, "clash.yaml"), clash_yaml_str, mode=0o644)
    atomic_write_text(os.path.join(token_dir, "sub.txt"), sub_all_b64 + "\n", mode=0o644)
    atomic_write_text(os.path.join(token_dir, "home-sub.txt"), sub_home_b64 + "\n", mode=0o644)

    if state.get("web_mode") == "builtin":
        ensure_builtin_http_service(web_root, http_port)

    ip = state.get("server_ip") or detect_server_ip()
    host_part = f"[{ip}]" if ":" in ip else ip
    port_part = "" if http_port == 80 else f":{http_port}"
    base_url = f"http://{host_part}{port_part}/sb-sub/{token}"
    return {
        "clash_url": f"{base_url}/clash.yaml",
        "sub_url": f"{base_url}/sub.txt",
        "home_sub_url": f"{base_url}/home-sub.txt",
        "local_path": EXPORT_LOCAL,
        "node_count": node_count,
        "group_count": group_count,
    }


def apply_state(new_state, new_files=None):
    new_files = list(new_files or [])
    with StateLock():
        ensure_relay_wired()
        old_relay_exists = os.path.exists(RELAY_FILE)
        old_relay_text = open(RELAY_FILE, "r", encoding="utf-8").read() if old_relay_exists else None
        old_state_exists = os.path.exists(STATE_FILE)
        old_state_text = open(STATE_FILE, "r", encoding="utf-8").read() if old_state_exists else None

        relay_obj = build_relay_config(new_state)
        atomic_write_json(RELAY_FILE, relay_obj, mode=0o600)

        chk = subprocess.run(
            [SINGBOX_BIN, "check", "-c", CONFIG_FILE, "-c", RELAY_FILE],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if chk.returncode != 0:
            error("组合配置校验失败，正在回滚更改：")
            print(chk.stderr or chk.stdout)
            if old_relay_exists:
                atomic_write_text(RELAY_FILE, old_relay_text, mode=0o600)
            if old_state_exists:
                atomic_write_text(STATE_FILE, old_state_text, mode=0o600)
            for p in new_files:
                if os.path.exists(p):
                    os.remove(p)
            return False

        atomic_write_json(STATE_FILE, new_state, mode=0o600)
        rst = subprocess.run(["systemctl", "restart", "sing-box"], capture_output=True, text=True, timeout=20)
        time.sleep(1.5)
        act = subprocess.run(["systemctl", "is-active", "sing-box"], capture_output=True, text=True, timeout=10)
        if rst.returncode != 0 or act.stdout.strip() != "active":
            error("sing-box 重启失败，正在回滚配置...")
            if old_relay_exists:
                atomic_write_text(RELAY_FILE, old_relay_text, mode=0o600)
            if old_state_exists:
                atomic_write_text(STATE_FILE, old_state_text, mode=0o600)
            for p in new_files:
                if os.path.exists(p):
                    os.remove(p)
            subprocess.run(["systemctl", "restart", "sing-box"], capture_output=True, text=True, timeout=20)
            return False

        export_all(new_state)
        return True


def list_all_inbounds_with_status(state):
    cfg = read_json(CONFIG_FILE, {})
    meta = read_json(METADATA_FILE, {})
    items = []

    home_tag_owner = {}
    for hid, hp in state.get("home_proxies", {}).items():
        hlabel = hp.get("name") or hp.get("tag") or hid
        for ib in hp.get("dedicated_inbounds", []):
            if ib.get("tag"):
                home_tag_owner[ib["tag"]] = (hid, hlabel, True)
        for t in hp.get("attached_inbounds", []):
            home_tag_owner[t] = (hid, hlabel, False)

    warp_rules = state.get("warp_rules", {})

    def describe_status(tag):
        if tag in home_tag_owner:
            _, hlabel, _ = home_tag_owner[tag]
            return f"家宽:{hlabel}"
        mode = warp_rules.get(tag)
        if mode == "google":
            return "WARP(仅Google/AI)"
        if mode == "all":
            return "WARP(全局)"
        return "直连"

    for ib in cfg.get("inbounds", []):
        tag = ib.get("tag", "")
        if not tag or tag.endswith("-ss"):
            continue
        name = meta.get(tag, {}).get("name") or tag
        items.append({
            "tag": tag,
            "name": name,
            "type": ib.get("type", ""),
            "port": ib.get("listen_port", ""),
            "source": "main",
            "status": describe_status(tag),
            "home_locked": tag in home_tag_owner,
        })

    for hid, hp in state.get("home_proxies", {}).items():
        for ib in hp.get("dedicated_inbounds", []):
            tag = ib.get("tag", "")
            name = ib.get("meta", {}).get("name") or tag
            items.append({
                "tag": tag,
                "name": name,
                "type": ib.get("type", ""),
                "port": ib.get("listen_port", ""),
                "source": hid,
                "status": describe_status(tag),
                "home_locked": True,
            })
    return items


def parse_indices(raw, max_idx, allow_all=True):
    raw = raw.strip()
    if not raw:
        return []
    if allow_all and raw.lower() == "all":
        return list(range(1, max_idx + 1))
    tokens = re.split(r"[\s,]+", raw)
    res = []
    for tok in tokens:
        if not tok.isdigit():
            return None
        v = int(tok)
        if v < 1 or v > max_idx:
            return None
        if v not in res:
            res.append(v)
    return res


def probe_socks5(server, port, username="", password=""):
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((server, int(port)), timeout=5)
        tcp_ms = (time.perf_counter() - t0) * 1000.0
        s.close()
    except Exception as e:
        return {"ok": False, "error": f"TCP 连接失败: {e}"}

    auth = f"{username}:{password}@" if username or password else ""
    proxy_arg = f"{auth}{server}:{int(port)}"

    try:
        r = subprocess.run(
            ["curl", "-sS", "--max-time", "8", "--socks5-hostname", proxy_arg, "https://ipinfo.io/json"],
            capture_output=True, text=True, timeout=12
        )
        if r.returncode != 0:
            return {"ok": False, "tcp_ms": tcp_ms, "error": f"ipinfo 请求失败: {r.stderr.strip()}"}
        d = json.loads(r.stdout)
        ip_info = f"{d.get('ip', '?')} ({d.get('org', '?')}, {d.get('city', '?')}, {d.get('country', '?')})"
    except Exception as e:
        return {"ok": False, "tcp_ms": tcp_ms, "error": f"SOCKS5 HTTP 验证失败: {e}"}

    google_country = "未知"
    for attempt in range(2):
        try:
            r = subprocess.run(
                ["curl", "-sS", "--max-time", "10", "--socks5-hostname", proxy_arg, "https://policies.google.com/terms"],
                capture_output=True, text=True, timeout=14
            )
            m = re.search(r"Country version:</a>\s*([^<]+)", r.stdout)
            if m:
                google_country = m.group(1).strip()
                break
        except Exception:
            pass
        if attempt == 0:
            time.sleep(1.0)

    udp_ok = False
    try:
        usock = socket.create_connection((server, int(port)), timeout=5)
        usock.settimeout(4)
        if username or password:
            usock.sendall(b"\x05\x01\x02")
            if usock.recv(2) == b"\x05\x02":
                ub, pb = username.encode("utf-8"), password.encode("utf-8")
                usock.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
                if usock.recv(2) != b"\x01\x00":
                    raise RuntimeError("auth fail")
        else:
            usock.sendall(b"\x05\x01\x00")
            if usock.recv(2) != b"\x05\x00":
                raise RuntimeError("no-auth fail")
        usock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        uresp = usock.recv(64)
        if len(uresp) >= 10 and uresp[1] == 0 and uresp[3] == 1:
            bnd_ip = socket.inet_ntoa(uresp[4:8])
            bnd_port = struct.unpack("!H", uresp[8:10])[0]
            if bnd_ip == "0.0.0.0":
                bnd_ip = server
            dns_q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
            pkt = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53) + dns_q
            ud = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            ud.settimeout(4)
            ud.sendto(pkt, (bnd_ip, bnd_port))
            data, _ = ud.recvfrom(2048)
            ud.close()
            if len(data) > 12:
                udp_ok = True
        usock.close()
    except Exception:
        udp_ok = False

    return {
        "ok": True,
        "tcp_ms": tcp_ms,
        "ip_info": ip_info,
        "google_country": google_country,
        "udp_ok": udp_ok,
    }


def generate_dedicated_inbounds(state, prefix_id, label_prefix, proto_ids, ports):
    new_inbounds = []
    new_files = []

    for pid, port in zip(proto_ids, ports):
        if pid == "1":
            uuid = run_sb_cmd(["generate", "uuid"])
            rk = run_sb_cmd(["generate", "reality-keypair"])
            priv, pub = "", ""
            for line in rk.splitlines():
                if line.startswith("PrivateKey:"):
                    priv = line.split(":", 1)[1].strip()
                elif line.startswith("PublicKey:"):
                    pub = line.split(":", 1)[1].strip()
            sid = run_sb_cmd(["generate", "rand", "--hex", "8"])
            tag = f"vless-{prefix_id}-{port}"
            name = f"{label_prefix}-VLESS-{port}"
            new_inbounds.append({
                "type": "vless",
                "tag": tag,
                "listen": "::",
                "listen_port": int(port),
                "users": [{"uuid": uuid, "flow": "xtls-rprx-vision"}],
                "tls": {
                    "enabled": True,
                    "server_name": "www.analog.com",
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": "www.analog.com", "server_port": 443},
                        "private_key": priv,
                        "short_id": [sid],
                    },
                },
                "meta": {"name": name, "public_key": pub},
            })
        elif pid == "2":
            pw = run_sb_cmd(["generate", "rand", "--hex", "16"])
            tag = f"hy2-{prefix_id}-{port}"
            name = f"{label_prefix}-Hysteria2-{port}"
            cert_path = os.path.join(SINGBOX_DIR, f"{tag}.pem")
            key_path = os.path.join(SINGBOX_DIR, f"{tag}.key")
            cnf = (
                "[req]\n"
                "distinguished_name = req_distinguished_name\n"
                "x509_extensions = v3_req\n"
                "prompt = no\n"
                "[req_distinguished_name]\n"
                "CN = www.analog.com\n"
                "[v3_req]\n"
                "keyUsage = critical, digitalSignature, keyEncipherment\n"
                "extendedKeyUsage = serverAuth\n"
                "subjectAltName = @alt_names\n"
                "[alt_names]\n"
                "DNS.1 = www.analog.com\n"
                "DNS.2 = *.www.analog.com\n"
            )
            fd, cnf_path = tempfile.mkstemp(prefix=".openssl.", dir="/tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(cnf)
            try:
                subprocess.run([
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
                    "-days", "3650", "-keyout", key_path, "-out", cert_path, "-config", cnf_path,
                ], check=True, capture_output=True, text=True, timeout=20)
            finally:
                if os.path.exists(cnf_path):
                    os.remove(cnf_path)
            os.chmod(cert_path, 0o600)
            os.chmod(key_path, 0o600)
            new_files.extend([cert_path, key_path])
            pin = cert_sha256_hex(cert_path)
            new_inbounds.append({
                "type": "hysteria2",
                "tag": tag,
                "listen": "::",
                "listen_port": int(port),
                "users": [{"password": pw}],
                "tls": {
                    "enabled": True,
                    "alpn": ["h3"],
                    "certificate_path": cert_path,
                    "key_path": key_path,
                },
                "meta": {"name": name, "pin_sha256": pin},
            })
        elif pid == "3":
            method = "2022-blake3-aes-256-gcm"
            pw = run_sb_cmd(["generate", "rand", "--base64", "32"])
            tag = f"ss-{prefix_id}-{port}"
            name = f"{label_prefix}-SS-2022-{port}"
            new_inbounds.append({
                "type": "shadowsocks",
                "tag": tag,
                "listen": "::",
                "listen_port": int(port),
                "method": method,
                "password": pw,
                "meta": {"name": name},
            })
        elif pid == "4":
            u = run_sb_cmd(["generate", "rand", "--hex", "8"])
            pw = run_sb_cmd(["generate", "rand", "--hex", "16"])
            tag = f"socks-{prefix_id}-{port}"
            name = f"{label_prefix}-SOCKS5-{port}"
            new_inbounds.append({
                "type": "socks",
                "tag": tag,
                "listen": "::",
                "listen_port": int(port),
                "users": [{"username": u, "password": pw}],
                "meta": {"name": name},
            })
    return new_inbounds, new_files


def prompt_add_dedicated_inbounds(state, prefix_id, label_prefix):
    print("  协议列表: 1=VLESS-Reality  2=Hysteria2  3=SS-2022  4=SOCKS5")
    raw_p = input("请选择要生成的协议 (逗号或空格分隔，默认 1,2,3,4): ").strip() or "1,2,3,4"
    tokens = [t for t in re.split(r"[\s,]+", raw_p) if t]
    proto_ids = []
    for t in tokens:
        if t not in ("1", "2", "3", "4"):
            error(f"无效协议编号: {t}")
            return None, None
        if t not in proto_ids:
            proto_ids.append(t)
    if not proto_ids:
        error("未选择任何协议")
        return None, None

    suggested = suggest_free_ports(state, len(proto_ids))
    used_ports = get_all_configured_ports(state)
    sug_str = " ".join(str(x) for x in suggested)

    while True:
        raw_ports = input(f"请输入端口列表 (共 {len(proto_ids)} 个，空格或逗号分隔，直接回车用 {sug_str}): ").strip()
        if not raw_ports:
            ports = suggested
            break
        ptoks = [t for t in re.split(r"[\s,]+", raw_ports) if t]
        if len(ptoks) < len(proto_ids):
            error(f"端口数量不足，需要 {len(proto_ids)} 个")
            continue
        ok = True
        ports = []
        for t in ptoks[:len(proto_ids)]:
            if not t.isdigit() or not (1 <= int(t) <= 65535):
                error(f"无效端口: {t}")
                ok = False
                break
            pv = int(t)
            if pv in ports or pv in used_ports:
                error(f"端口 {pv} 已被占用或重复")
                ok = False
                break
            ports.append(pv)
        if ok:
            break

    return generate_dedicated_inbounds(state, prefix_id, label_prefix, proto_ids, ports)


def parse_socks_uri(raw):
    raw = raw.strip()
    if not raw:
        return None
    if not (raw.startswith("socks5://") or raw.startswith("socks://")):
        return None
    raw_no_frag = raw.split("#", 1)[0]
    parsed = urllib.parse.urlparse(raw_no_frag)
    host = parsed.hostname
    port = parsed.port
    if not host or not port:
        return None
    user = urllib.parse.unquote(parsed.username or "")
    pw = urllib.parse.unquote(parsed.password or "")
    if raw.startswith("socks://") and user and not pw:
        try:
            padded = user + "=" * ((4 - len(user) % 4) % 4)
            decoded = base64.b64decode(padded).decode("utf-8")
            if ":" in decoded:
                user, pw = decoded.split(":", 1)
        except Exception:
            pass
    return host, int(port), user, pw


def print_home_node_links(hp, server_ip):
    for ib in hp.get("dedicated_inbounds", []):
        ib_meta = ib.get("meta", {})
        name = ib_meta.get("name") or ib.get("tag")
        _, link = inbound_to_proxy_and_link(ib, server_ip, name, ib_meta)
        if ib.get("type") == "socks":
            u = ib["users"][0]["username"]
            pw = ib["users"][0]["password"]
            print(f"  - {name} ({ib['listen_port']}/tcp): {link}")
            print(f"    明文URI: socks5://{u}:{pw}@{server_ip}:{ib['listen_port']}#{url_encode(name)}")
        elif link:
            print(f"  - {name} ({ib['listen_port']}): {link}")


def cmd_warp_menu():
    state = bootstrap_state()
    while True:
        state = read_json(STATE_FILE, state)
        items = list_all_inbounds_with_status(state)
        print("\n========================================")
        info("     节点免费 WARP 出口分流管理")
        print("========================================")
        ep_cfg = state.get("warp", {}).get("endpoint")
        warp_ready = bool(ep_cfg)
        if warp_ready:
            p0 = (ep_cfg.get("peers") or [{}])[0]
            ep_desc = f"已就绪 ({p0.get('address', '?')}:{p0.get('port', 2408)})"
        else:
            ep_desc = "未注册"
        print(f"  WARP 凭据状态: {ep_desc}")
        print("  当前节点列表:")
        for idx, it in enumerate(items, 1):
            print(f"    {idx}) {it['name']} [{it['tag']}] ({it['type']}:{it['port']}) -> {it['status']}")
        print("----------------------------------------")
        print("  1) 给指定节点添加免费 WARP 出口")
        print("  2) 移除指定节点的 WARP 出口（恢复直连）")
        print("  3) 重新注册/刷新免费 WARP 凭据")
        print("  4) 实测 WARP 出口状态")
        print("  5) 自动优选/切换可用 WARP 接入点")
        print("  0) 返回主菜单")
        print("========================================")
        choice = input("请选择 [0-5]: ").strip()

        if choice == "0":
            return
        elif choice == "1":
            if not items:
                warn("当前没有可配置的节点")
                continue
            raw_sel = input("请输入要绑定 WARP 的节点编号 (逗号/空格分隔，或 all): ").strip()
            idxs = parse_indices(raw_sel, len(items))
            if not idxs:
                error("编号无效")
                continue
            mode_sel = input("分流模式 [1=仅Google/Antigravity/AI分流(推荐), 2=全局全流量走WARP] (默认1): ").strip() or "1"
            if mode_sel not in ("1", "2"):
                error("无效模式")
                continue
            mode_val = "google" if mode_sel == "1" else "all"

            new_state = copy.deepcopy(state)
            if not new_state.get("warp", {}).get("endpoint"):
                try:
                    ep = register_warp_endpoint()
                    new_state["warp"] = {"endpoint": ep}
                except Exception as e:
                    error(str(e))
                    continue

            changed = 0
            for i in idxs:
                it = items[i - 1]
                if it["home_locked"]:
                    warn(f"节点 {it['tag']} 当前已绑定家宽出口，已跳过（如需改用 WARP 请先在菜单 22 解绑）。")
                    continue
                new_state.setdefault("warp_rules", {})[it["tag"]] = mode_val
                changed += 1
            if changed == 0:
                continue
            if apply_state(new_state):
                success(f"已为 {changed} 个节点启用 WARP 出口（模式: {mode_val}）。")
        elif choice == "2":
            raw_sel = input("请输入要移除 WARP 的节点编号 (逗号/空格分隔，或 all): ").strip()
            idxs = parse_indices(raw_sel, len(items))
            if not idxs:
                error("编号无效")
                continue
            new_state = copy.deepcopy(state)
            removed = 0
            for i in idxs:
                it = items[i - 1]
                if it["tag"] in new_state.get("warp_rules", {}):
                    del new_state["warp_rules"][it["tag"]]
                    removed += 1
            if removed == 0:
                warn("所选节点当前未启用 WARP。")
                continue
            if apply_state(new_state):
                success(f"已从 {removed} 个节点移除 WARP 出口（已恢复直连）。")
        elif choice == "3":
            try:
                ep = register_warp_endpoint()
            except Exception as e:
                error(str(e))
                continue
            new_state = copy.deepcopy(state)
            new_state["warp"] = {"endpoint": ep}
            if apply_state(new_state):
                success("WARP 凭据已刷新并重新应用。")
        elif choice == "4":
            ep = state.get("warp", {}).get("endpoint")
            if not ep:
                warn("尚未注册 WARP 凭据，请先执行选项 1 或 3。")
                continue
            cfg = read_json(CONFIG_FILE, {})
            socks_ib = None
            for ib in cfg.get("inbounds", []):
                t = ib.get("tag", "")
                if ib.get("type") == "socks" and t in state.get("warp_rules", {}):
                    socks_ib = ib
                    break
            if socks_ib:
                u = socks_ib["users"][0]["username"]
                pw = socks_ib["users"][0]["password"]
                port = socks_ib["listen_port"]
                res = probe_socks5("127.0.0.1", port, u, pw)
                if res.get("ok"):
                    success(f"经本地 WARP 分流节点({socks_ib['tag']})实测：默认出口 = {res['ip_info']} | Google 地区 = {res['google_country']}")
                    if res["google_country"] == "未知":
                        warn("Google 探测未成功，建议执行选项 5 自动优选 WARP 接入点。")
                else:
                    error(f"实测失败: {res.get('error')}")
            else:
                info("当前没有绑定 WARP 的 SOCKS5 入站，仅检查配置文件与服务状态：")
                chk = subprocess.run([SINGBOX_BIN, "check", "-c", CONFIG_FILE, "-c", RELAY_FILE], capture_output=True, text=True)
                print("sing-box check:", "通过" if chk.returncode == 0 else chk.stderr)
        elif choice == "5":
            ep = state.get("warp", {}).get("endpoint")
            if not ep:
                warn("尚未注册 WARP 凭据，请先执行选项 1 或 3。")
                continue
            updated_ep, trace = select_working_warp_endpoint(ep)
            new_state = copy.deepcopy(state)
            new_state["warp"] = {"endpoint": updated_ep}
            if apply_state(new_state):
                p0 = (updated_ep.get("peers") or [{}])[0]
                if trace:
                    success(f"已切换并保存 WARP 接入点 {p0.get('address')}:{p0.get('port')}（WARP IP={trace.get('ip', '?')}）。")
                else:
                    warn("未能验证到可用接入点，已保留当前配置。")
        else:
            error("无效选项")


def cmd_home_add():
    state = bootstrap_state()
    print("\n========================================")
    info("         追加家宽出口 (SOCKS5)")
    print("========================================")
    raw_uri = input("请输入 SOCKS5 地址 (如 socks5://user:pass@ip:port，直接回车分步输入): ").strip()
    if raw_uri:
        parsed = parse_socks_uri(raw_uri)
        if not parsed:
            error("SOCKS5 地址格式无效")
            return
        server, port, username, password = parsed
    else:
        server = input("请输入家宽 IP/域名: ").strip()
        if not server:
            error("地址不能为空")
            return
        port_s = input("请输入家宽端口: ").strip()
        if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            error("端口无效")
            return
        port = int(port_s)
        username = input("请输入用户名 (可为空): ").strip()
        password = input("请输入密码 (可为空): ").strip()

    existing_hps = state.get("home_proxies", {})
    next_num = 1
    while f"home-{next_num}" in existing_hps:
        next_num += 1
    hid = f"home-{next_num}"
    default_name = f"家宽出口-{next_num}" if existing_hps else "家宽出口"
    name = input(f"请输入家宽备注/分组名称 (默认: {default_name}): ").strip() or default_name

    info(f"正在检测家宽连通性 ({server}:{port})...")
    probe = probe_socks5(server, port, username, password)
    if probe.get("ok"):
        success(
            f"连通正常！TCP延迟={probe['tcp_ms']:.1f}ms | 出口={probe['ip_info']} | "
            f"Google地区={probe['google_country']} | UDP={'支持' if probe['udp_ok'] else '不支持'}"
        )
    else:
        warn(f"连通性检测未通过: {probe.get('error')}")
        cont = input("连通性检测未通过，是否仍要继续保存? (y/N): ").strip().lower()
        if cont != "y":
            info("已取消追加。")
            return

    print("\n请选择入站绑定方式:")
    print("  1) 为该家宽新增一组独立协议入站 (VLESS/Hysteria2/SS-2022/SOCKS5)")
    print("  2) 将已有节点绑定到该家宽出口")
    print("  3) 仅保存该家宽出口（暂不绑定入站）")
    bind_mode = input("请选择 [1-3] (默认1): ").strip() or "1"

    ded_inbounds = []
    attached = []
    new_files = []
    prefix_id = f"home{next_num}"

    if bind_mode == "1":
        ded_inbounds, new_files = prompt_add_dedicated_inbounds(state, prefix_id, name)
        if ded_inbounds is None:
            return
    elif bind_mode == "2":
        cfg = read_json(CONFIG_FILE, {})
        meta = read_json(METADATA_FILE, {})
        main_ibs = [ib for ib in cfg.get("inbounds", []) if ib.get("tag") and not ib["tag"].endswith("-ss")]
        if not main_ibs:
            warn("当前没有可绑定的主节点")
        else:
            for idx, ib in enumerate(main_ibs, 1):
                t = ib["tag"]
                print(f"  {idx}) {meta.get(t, {}).get('name', t)} [{t}] ({ib['type']}:{ib['listen_port']})")
            idxs = parse_indices(input("请输入要绑定的节点编号 (逗号/空格分隔): ").strip(), len(main_ibs), allow_all=False)
            if not idxs:
                error("编号无效")
                return
            for i in idxs:
                attached.append(main_ibs[i - 1]["tag"])
    elif bind_mode != "3":
        error("无效选项")
        return

    ob_tag = "home-socks" if not existing_hps else f"home-socks-{next_num}"
    new_state = copy.deepcopy(state)
    for t in attached:
        new_state.get("warp_rules", {}).pop(t, None)
    new_state.setdefault("home_proxies", {})[hid] = {
        "tag": ob_tag,
        "name": name,
        "group_name": name,
        "server": server,
        "port": int(port),
        "username": username,
        "password": password,
        "attached_inbounds": attached,
        "dedicated_inbounds": ded_inbounds,
    }

    if apply_state(new_state, new_files=new_files):
        open_firewall_ports(ded_inbounds)
        success(f"家宽出口 [{name}] ({server}:{port}) 已添加并生效！")
        if ded_inbounds:
            info("新增节点分享链接:")
            print_home_node_links(new_state["home_proxies"][hid], new_state["server_ip"])
        urls = export_all(new_state)
        info(f"Clash 配置文件下载链接: {urls['clash_url']}")


def cmd_home_manage():
    state = bootstrap_state()
    while True:
        state = read_json(STATE_FILE, state)
        hps = list(state.get("home_proxies", {}).items())
        print("\n========================================")
        info("       查看 / 管理已追加的家宽出口")
        print("========================================")
        if not hps:
            warn("当前未配置任何家宽出口。")
        else:
            for idx, (hid, hp) in enumerate(hps, 1):
                ded_desc = ", ".join(f"{ib['tag']}({ib['listen_port']})" for ib in hp.get("dedicated_inbounds", [])) or "无"
                att_desc = ", ".join(hp.get("attached_inbounds", [])) or "无"
                print(f"  {idx}) {hp['name']} [{hp['tag']}] -> {hp['server']}:{hp['port']}")
                print(f"     专用入站: {ded_desc} | 绑定主节点: {att_desc}")
        print("----------------------------------------")
        print("  1) 删除某个已追加的家宽出口")
        print("  2) 给已有家宽追加协议入站或绑定/解绑已有节点")
        print("  3) 测速某个家宽出口")
        print("  0) 返回主菜单")
        print("========================================")
        choice = input("请选择 [0-3]: ").strip()

        if choice == "0":
            return
        if not hps:
            warn("没有可操作的家宽出口")
            continue

        if choice == "1":
            sel = input(f"请输入要删除的家宽编号 [1-{len(hps)}]: ").strip()
            if not sel.isdigit() or not (1 <= int(sel) <= len(hps)):
                error("编号无效")
                continue
            hid, hp = hps[int(sel) - 1]
            certs_to_del = []
            for ib in hp.get("dedicated_inbounds", []):
                tls = ib.get("tls", {})
                for k in ("certificate_path", "key_path"):
                    if tls.get(k):
                        certs_to_del.append(tls[k])
            print(f"  将删除家宽: {hp['name']} ({hp['server']}:{hp['port']})")
            print(f"  将同时移除专用入站 {len(hp.get('dedicated_inbounds', []))} 个。")
            conf = input("确认删除该家宽出口及其专用入站节点? (y/N): ").strip().lower()
            if conf != "y":
                info("已取消删除。")
                continue
            new_state = copy.deepcopy(state)
            del new_state["home_proxies"][hid]
            if apply_state(new_state):
                for cp in certs_to_del:
                    if os.path.exists(cp):
                        os.remove(cp)
                close_firewall_ports(hp.get("dedicated_inbounds", []))
                success(f"已删除家宽出口 [{hp['name']}] 并更新 Clash 订阅。")
        elif choice == "2":
            sel = input(f"请选择家宽编号 [1-{len(hps)}]: ").strip()
            if not sel.isdigit() or not (1 <= int(sel) <= len(hps)):
                error("编号无效")
                continue
            hid, hp = hps[int(sel) - 1]
            sub_c = input("请选择操作 [1=新增独立协议入站, 2=绑定已有节点, 3=解绑已有节点, 0=取消]: ").strip()
            new_state = copy.deepcopy(state)
            target_hp = new_state["home_proxies"][hid]
            if sub_c == "1":
                num = hid.split("-")[-1]
                prefix_id = f"home{num}"
                ded_ibs, new_files = prompt_add_dedicated_inbounds(state, prefix_id, hp["name"])
                if ded_ibs is None:
                    continue
                target_hp.setdefault("dedicated_inbounds", []).extend(ded_ibs)
                if apply_state(new_state, new_files=new_files):
                    open_firewall_ports(ded_ibs)
                    success("已为该家宽追加新协议入站！")
            elif sub_c == "2":
                cfg = read_json(CONFIG_FILE, {})
                main_ibs = [ib for ib in cfg.get("inbounds", []) if ib.get("tag") and not ib["tag"].endswith("-ss")]
                for idx, ib in enumerate(main_ibs, 1):
                    print(f"  {idx}) {ib['tag']} ({ib['type']}:{ib['listen_port']})")
                idxs = parse_indices(input("请输入要绑定的节点编号 (逗号/空格分隔): ").strip(), len(main_ibs), allow_all=False)
                if not idxs:
                    error("编号无效")
                    continue
                for i in idxs:
                    t = main_ibs[i - 1]["tag"]
                    if t not in target_hp.setdefault("attached_inbounds", []):
                        target_hp["attached_inbounds"].append(t)
                    new_state.get("warp_rules", {}).pop(t, None)
                if apply_state(new_state):
                    success("已绑定所选节点到该家宽出口。")
            elif sub_c == "3":
                att = target_hp.get("attached_inbounds", [])
                if not att:
                    warn("该家宽未绑定已有主节点")
                    continue
                for idx, t in enumerate(att, 1):
                    print(f"  {idx}) {t}")
                idxs = parse_indices(input("请输入要解绑的编号 (逗号/空格分隔): ").strip(), len(att), allow_all=True)
                if not idxs:
                    error("编号无效")
                    continue
                to_rem = {att[i - 1] for i in idxs}
                target_hp["attached_inbounds"] = [t for t in att if t not in to_rem]
                if apply_state(new_state):
                    success("已解绑所选主节点。")
        elif choice == "3":
            sel = input(f"请输入要测速的家宽编号 [1-{len(hps)}]: ").strip()
            if not sel.isdigit() or not (1 <= int(sel) <= len(hps)):
                error("编号无效")
                continue
            _, hp = hps[int(sel) - 1]
            info(f"正在测速 {hp['name']} ({hp['server']}:{hp['port']})...")
            res = probe_socks5(hp["server"], hp["port"], hp.get("username", ""), hp.get("password", ""))
            if res.get("ok"):
                success(
                    f"TCP延迟={res['tcp_ms']:.1f}ms | 出口={res['ip_info']} | "
                    f"Google地区={res['google_country']} | UDP={'支持' if res['udp_ok'] else '不支持'}"
                )
            else:
                error(f"测速失败: {res.get('error')}")
        else:
            error("无效选项")


def print_export_urls(urls):
    print("\n========================================")
    info("      Clash 配置与订阅下载链接")
    print("========================================")
    print(f"  Clash 配置下载链接 : {GREEN}{urls['clash_url']}{NC}")
    print(f"  全节点 Base64 订阅 : {CYAN}{urls['sub_url']}{NC}")
    print(f"  家宽组 Base64 订阅 : {CYAN}{urls['home_sub_url']}{NC}")
    print(f"  服务器本地副本     : {urls['local_path']}")
    print(f"  包含节点总数       : {urls['node_count']} 个 (家宽分组 {urls['group_count']} 个)")
    print("========================================")


def cmd_export_clash(interactive=True):
    with StateLock():
        state = bootstrap_state()
        urls = export_all(state)
    print_export_urls(urls)
    if interactive:
        rot = input("是否重置订阅 Token（旧链接将失效）? (y/N): ").strip().lower()
        if rot == "y":
            with StateLock():
                state = read_json(STATE_FILE)
                web_root = state.get("web_root") or BUILTIN_WEB_ROOT
                old_dir = os.path.join(web_root, state["sub_token"])
                if os.path.isdir(old_dir):
                    shutil.rmtree(old_dir, ignore_errors=True)
                state["sub_token"] = secrets.token_hex(16)
                atomic_write_json(STATE_FILE, state, mode=0o600)
                urls = export_all(state)
            success("订阅 Token 已重置，新下载链接如下：")
            print_export_urls(urls)


def cmd_view_extra():
    if not os.path.exists(STATE_FILE):
        with StateLock():
            state = bootstrap_state()
            urls = export_all(state)
    else:
        state = read_json(STATE_FILE)
        urls = export_all(state)

    hps = state.get("home_proxies", {})
    if hps:
        print("")
        info("--- 家宽出口专用节点 (扩展管理) ---")
        for _, hp in hps.items():
            print(f"  [{hp['name']}] 出口: {hp['server']}:{hp['port']}")
            print_home_node_links(hp, state.get("server_ip") or detect_server_ip())

    warp_rules = state.get("warp_rules", {})
    if warp_rules:
        summary = ", ".join(f"{k}:{v}" for k, v in warp_rules.items())
        info(f"当前 WARP 分流节点: {summary}")

    print_export_urls(urls)


def cmd_status():
    state = bootstrap_state()
    items = list_all_inbounds_with_status(state)
    print("=== 节点与出口状态 ===")
    for it in items:
        print(f"  {it['tag']} ({it['type']}:{it['port']}) -> {it['status']}")
    urls = export_all(state)
    print(f"CLASH_URL={urls['clash_url']}")
    print(f"SUB_URL={urls['sub_url']}")
    print(f"HOME_SUB_URL={urls['home_sub_url']}")


def cmd_warp_fix():
    state = bootstrap_state()
    new_state = copy.deepcopy(state)
    ep = new_state.get("warp", {}).get("endpoint")
    if not ep:
        try:
            ep = _register_warp_raw()
        except Exception as e:
            error(str(e))
            sys.exit(1)
    updated_ep, trace = select_working_warp_endpoint(ep)
    new_state["warp"] = {"endpoint": updated_ep}
    if not apply_state(new_state) or trace is None:
        error("未能确认可用的 WARP 接入点")
        sys.exit(1)
    p0 = (updated_ep.get("peers") or [{}])[0]
    success(f"WARP 接入点已生效: {p0.get('address')}:{p0.get('port')} -> WARP IP={trace.get('ip', '?')}")


SUB_PATH_RE = re.compile(r"^/sb-sub/([0-9a-f]{32})/(clash\.yaml|sub\.txt|home-sub\.txt)$")


def cmd_serve_http(root_dir, port):
    root_abs = os.path.abspath(root_dir)

    class SubHandler(BaseHTTPRequestHandler):
        def _handle(self, send_body=True):
            req_path = self.path.split("?", 1)[0]
            m = SUB_PATH_RE.match(req_path)
            if not m:
                self.send_error(404, "Not Found")
                return
            token, fname = m.group(1), m.group(2)
            fpath = os.path.abspath(os.path.join(root_abs, token, fname))
            if not fpath.startswith(root_abs + os.sep) or not os.path.isfile(fpath):
                self.send_error(404, "Not Found")
                return
            with open(fpath, "rb") as f:
                data = f.read()
            ctype = "text/yaml; charset=utf-8" if fname == "clash.yaml" else "text/plain; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if fname == "clash.yaml":
                self.send_header("Content-Disposition", 'inline; filename="clash.yaml"')
            self.end_headers()
            if send_body:
                self.wfile.write(data)

        def do_GET(self):
            self._handle(send_body=True)

        def do_HEAD(self):
            self._handle(send_body=False)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("0.0.0.0", int(port)), SubHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def ensure_base_singbox_files():
    os.makedirs(SINGBOX_DIR, exist_ok=True)
    if not os.path.exists(CONFIG_FILE):
        base_cfg = {
            "ntp": {
                "enabled": True,
                "server": "time.apple.com",
                "server_port": 123,
                "interval": "1m",
                "write_to_system": False,
                "connect_timeout": "3s",
            },
            "dns": {
                "servers": [{"type": "local", "tag": "dns-local", "prefer_go": True}],
                "final": "dns-local",
                "strategy": "prefer_ipv4",
            },
            "inbounds": [],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [],
                "final": "direct",
                "default_domain_resolver": {"server": "dns-local", "strategy": "prefer_ipv4"},
            },
        }
        atomic_write_json(CONFIG_FILE, base_cfg, mode=0o600)
    if not os.path.exists(METADATA_FILE):
        atomic_write_json(METADATA_FILE, {}, mode=0o600)


def ensure_main_four_inbounds(state, start_port=10112):
    cfg = read_json(CONFIG_FILE, {})
    meta = read_json(METADATA_FILE, {})
    existing_main = [
        ib for ib in cfg.get("inbounds", [])
        if ib.get("tag") and not ib["tag"].startswith("argo-") and not ib["tag"].endswith("-ss")
    ]
    if existing_main:
        return [], []

    server_ip = state.get("server_ip") or detect_server_ip()
    ports = suggest_free_ports(state, 4, start_from=int(start_port))
    proto_ibs, created_files = generate_dedicated_inbounds(state, "in", "Main", ["1", "2", "3", "4"], ports)
    label_map = {
        "vless": ("VLESS-Reality", "vless-reality"),
        "hysteria2": ("Hysteria2", "hysteria2"),
        "shadowsocks": ("SS-2022", "shadowsocks"),
        "socks": ("SOCKS5", "socks"),
    }

    for ib in proto_ibs:
        itype = ib.get("type", "")
        port = ib.get("listen_port")
        pretty, variant = label_map[itype]
        node_name = f"{pretty}-{port}"
        ib_meta = ib.get("meta", {})
        clean_ib = strip_inbound_meta(ib)
        cfg.setdefault("inbounds", []).append(clean_ib)

        _, share_link = inbound_to_proxy_and_link(clean_ib, server_ip, node_name, ib_meta)
        entry = {
            "name": node_name,
            "owner": "singbox-main",
            "variant": variant,
            "clientServer": server_ip,
            "yaml": True,
        }
        if share_link:
            entry["share_link"] = share_link
        if itype == "vless":
            entry["publicKey"] = ib_meta.get("public_key", "")
            sids = clean_ib.get("tls", {}).get("reality", {}).get("short_id", [""])
            entry["shortId"] = sids[0] if sids else ""
        elif itype == "hysteria2":
            entry["up"] = "100"
            entry["down"] = "100"
        meta[clean_ib["tag"]] = entry

    atomic_write_json(CONFIG_FILE, cfg, mode=0o600)
    atomic_write_json(METADATA_FILE, meta, mode=0o600)
    open_firewall_ports(cfg["inbounds"])
    success(f"已创建主节点 4 协议入站 (端口: {', '.join(str(p) for p in ports)})")
    return cfg["inbounds"], created_files


def cmd_quick_setup(args):
    ensure_base_singbox_files()
    ensure_relay_wired()

    state = bootstrap_state(preferred_http_port=args.http_port)
    _, created_files = ensure_main_four_inbounds(state, start_port=args.start_port)
    state = bootstrap_state(preferred_http_port=args.http_port)
    new_state = copy.deepcopy(state)

    cfg = read_json(CONFIG_FILE, {})
    main_tags = [
        ib.get("tag") for ib in cfg.get("inbounds", [])
        if ib.get("tag") and not ib["tag"].startswith("argo-") and not ib["tag"].endswith("-ss")
    ]

    if args.warp in ("google", "all"):
        ep = new_state.get("warp", {}).get("endpoint")
        if not ep:
            ep = _register_warp_raw()
        updated_ep, _ = select_working_warp_endpoint(ep)
        new_state["warp"] = {"endpoint": updated_ep}
        home_locked = set()
        for hp in new_state.get("home_proxies", {}).values():
            home_locked.update(hp.get("attached_inbounds", []))
        rules = new_state.setdefault("warp_rules", {})
        for tag in main_tags:
            if tag not in home_locked:
                rules[tag] = args.warp
        info(f"已为 {len(main_tags)} 个主节点配置 WARP 出口 (模式: {args.warp})")

    newly_opened_inbounds = []
    if args.home:
        parsed = parse_socks_uri(args.home)
        if not parsed:
            error(f"无效的家宽 SOCKS5 地址: {args.home}")
            sys.exit(1)
        h_srv, h_port, h_user, h_pw = parsed
        info(f"正在检测家宽出口连通性 ({h_srv}:{h_port})...")
        hp_probe = probe_socks5(h_srv, h_port, h_user, h_pw)
        if hp_probe.get("ok"):
            success(
                f"家宽连通正常！TCP延迟={hp_probe['tcp_ms']:.1f}ms | 出口={hp_probe['ip_info']} | "
                f"Google地区={hp_probe['google_country']} | UDP={'支持' if hp_probe['udp_ok'] else '不支持'}"
            )
        else:
            warn(f"家宽连通性检测告警: {hp_probe.get('error')}（将继续保存配置）")

        existing_hps = new_state.setdefault("home_proxies", {})
        dup_id = None
        for hid, hp in existing_hps.items():
            if hp.get("server") == h_srv and int(hp.get("port", 0)) == h_port and hp.get("username", "") == h_user:
                dup_id = hid
                break
        if dup_id:
            info(f"家宽出口 ({h_srv}:{h_port}) 已存在于 {dup_id}，跳过重复创建。")
        else:
            next_num = 1
            while f"home-{next_num}" in existing_hps:
                next_num += 1
            hid = f"home-{next_num}"
            ob_tag = "home-socks" if not existing_hps else f"home-socks-{next_num}"
            prefix_id = f"home{next_num}"
            label = args.home_name or (f"家宽出口-{next_num}" if existing_hps else "家宽出口")
            ports = suggest_free_ports(new_state, 4, start_from=max(int(args.start_port) + 4, 10116))
            ded_ibs, home_files = generate_dedicated_inbounds(new_state, prefix_id, label, ["1", "2", "3", "4"], ports)
            created_files.extend(home_files)
            newly_opened_inbounds.extend(ded_ibs)
            existing_hps[hid] = {
                "tag": ob_tag,
                "name": label,
                "group_name": label,
                "server": h_srv,
                "port": h_port,
                "username": h_user,
                "password": h_pw,
                "attached_inbounds": [],
                "dedicated_inbounds": ded_ibs,
            }
            success(f"已追加家宽出口 [{label}] ({h_srv}:{h_port})，专用端口: {', '.join(str(p) for p in ports)}")

    if not apply_state(new_state, new_files=created_files):
        error("quick-setup 应用配置失败")
        sys.exit(1)

    if newly_opened_inbounds:
        open_firewall_ports(newly_opened_inbounds)

    urls = export_all(new_state)

    for ib in cfg.get("inbounds", []):
        if ib.get("type") == "socks" and ib.get("users"):
            u = ib["users"][0]["username"]
            pw = ib["users"][0]["password"]
            res = probe_socks5("127.0.0.1", ib["listen_port"], u, pw)
            if res.get("ok"):
                success(f"主节点本地 SOCKS5({ib['listen_port']}) 实测: 默认={res['ip_info']} | Google={res['google_country']}")
            break
    for _, hp in new_state.get("home_proxies", {}).items():
        for ib in hp.get("dedicated_inbounds", []):
            if ib.get("type") == "socks" and ib.get("users"):
                u = ib["users"][0]["username"]
                pw = ib["users"][0]["password"]
                res = probe_socks5("127.0.0.1", ib["listen_port"], u, pw)
                if res.get("ok"):
                    success(f"家宽本地 SOCKS5({ib['listen_port']}) 实测: 出口={res['ip_info']} | Google={res['google_country']}")
                break

    print_export_urls(urls)


def main():
    if len(sys.argv) < 2:
        print("Usage: sb_ext.py <bootstrap|quick-setup|warp-menu|warp-fix|home-add|home-manage|export-clash|export|view-extra|status|serve-http>")
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "bootstrap":
        with StateLock():
            ensure_relay_wired()
            state = bootstrap_state()
            relay_obj = build_relay_config(state)
            atomic_write_json(RELAY_FILE, relay_obj, mode=0o600)
            chk = subprocess.run([SINGBOX_BIN, "check", "-c", CONFIG_FILE, "-c", RELAY_FILE], capture_output=True, text=True)
            if chk.returncode != 0:
                error(chk.stderr or chk.stdout)
                sys.exit(1)
            urls = export_all(state)
        success("sb_ext bootstrap 完成")
        print(f"CLASH_URL={urls['clash_url']}")
        print(f"SUB_URL={urls['sub_url']}")
        print(f"HOME_SUB_URL={urls['home_sub_url']}")
    elif cmd == "quick-setup":
        p = argparse.ArgumentParser(prog="sb ext quick-setup")
        p.add_argument("--start-port", type=int, default=10112)
        p.add_argument("--warp", choices=["google", "all", "off"], default="google")
        p.add_argument("--home", default="")
        p.add_argument("--home-name", default="家宽出口")
        p.add_argument("--http-port", type=int, default=None)
        cmd_quick_setup(p.parse_args(sys.argv[2:]))
    elif cmd == "serve-http":
        p = argparse.ArgumentParser(prog="sb_ext.py serve-http")
        p.add_argument("--root", default=BUILTIN_WEB_ROOT)
        p.add_argument("--port", type=int, default=18080)
        a = p.parse_args(sys.argv[2:])
        cmd_serve_http(a.root, a.port)
    elif cmd == "warp-menu":
        cmd_warp_menu()
    elif cmd == "warp-fix":
        cmd_warp_fix()
    elif cmd == "home-add":
        cmd_home_add()
    elif cmd == "home-manage":
        cmd_home_manage()
    elif cmd == "export-clash":
        cmd_export_clash(interactive=True)
    elif cmd == "export":
        cmd_export_clash(interactive=False)
    elif cmd == "view-extra":
        cmd_view_extra()
    elif cmd == "status":
        cmd_status()
    else:
        error(f"未知扩展命令: {cmd}")
        sys.exit(1)


if __name__ == "__main__":
    main()
__SB_EXT_EOF__
    python3 -m py_compile "$tmp_py"
    mv -f "$tmp_py" "$SB_EXT_PY"
    chmod 700 "$SB_EXT_PY"
    rm -f "${tmp_py}c" 2>/dev/null || true
    success "已写入并校验 ${SB_EXT_PY}"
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
        if ldd --version 2>&1 | grep -qi musl; then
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
        if ! download_file "$asset_url" "$tgz"; then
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
    install_and_patch_sb
    write_sb_ext_py

    if [[ "$AUTO_MODE" == true ]]; then
        install_singbox_binary_if_missing
        local qs_args=(quick-setup --start-port "$START_PORT" --warp "$WARP_MODE")
        if [[ -n "$HOME_URI" ]]; then
            qs_args+=(--home "$HOME_URI" --home-name "$HOME_NAME")
        fi
        if [[ -n "$HTTP_PORT" ]]; then
            qs_args+=(--http-port "$HTTP_PORT")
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
