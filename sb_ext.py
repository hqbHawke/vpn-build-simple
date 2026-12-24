#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""singbox-lite extension: per-node WARP exit, residential SOCKS5 exit management, and Clash export."""

import argparse
import base64
import copy
import datetime
import fcntl
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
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
TRAFFIC_FILE = os.path.join(SINGBOX_DIR, "traffic_state.json")
TRAFFIC_LOCK_FILE = os.path.join(SINGBOX_DIR, ".traffic.lock")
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
    for ib in state.get("direct_group", {}).get("dedicated_inbounds", []):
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
    for ib in state.get("direct_group", {}).get("dedicated_inbounds", []):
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
        "dns": {"servers": [{"type": "udp", "tag": "dns-local", "server": "1.1.1.1"}]},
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
        if ob_tag in outbounds_by_tag and outbounds_by_tag[ob_tag].get("type") in ("socks", "shadowsocks"):
            ob = outbounds_by_tag[ob_tag]
            ob_type = ob.get("type", "socks")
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
                "outbound_type": ob_type,
                "server": ob.get("server", ""),
                "port": int(ob.get("server_port", 0)),
                "method": ob.get("method", "") if ob_type == "shadowsocks" else "",
                "username": ob.get("username", "") if ob_type == "socks" else "",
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

        ob_type = hp.get("outbound_type") or ("shadowsocks" if hp.get("method") else "socks")
        if ob_type == "shadowsocks":
            ob = {
                "type": "shadowsocks",
                "tag": hp["tag"],
                "server": hp["server"],
                "server_port": int(hp["port"]),
                "method": hp.get("method", ""),
                "password": hp.get("password", ""),
            }
        else:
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

    direct_grp = state.get("direct_group") or {}
    direct_tags = []
    for ib in direct_grp.get("dedicated_inbounds", []):
        inbounds.append(strip_inbound_meta(ib))
        if ib.get("tag"):
            direct_tags.append(ib["tag"])
    direct_tag_set = set(direct_tags)
    if direct_tags:
        rules.append({
            "inbound": direct_tags,
            "action": "route",
            "outbound": "direct",
        })

    all_existing_tags = main_tags | {ib.get("tag") for ib in inbounds if ib.get("tag")}
    warp_all_tags = []
    warp_google_tags = []
    for tag, mode in state.get("warp_rules", {}).items():
        if tag in all_existing_tags and tag not in home_bound_tags and tag not in direct_tag_set:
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
            "down": int(extra_meta.get("down", 300)),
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
            "udp": True,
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
        lines.append(f"    down: {int(p.get('down', 300))}")
    elif ptype == "ss":
        lines.append(f"    cipher: {yaml_sq(p['cipher'])}")
        lines.append(f"    password: {yaml_sq(p['password'])}")
        if p.get("udp"):
            lines.append("    udp: true")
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
    if p.get("dialer-proxy"):
        lines.append(f"    dialer-proxy: {yaml_sq(p['dialer-proxy'])}")
    return "\n".join(lines)


DEFAULT_CLASH_HEADER = "\n".join([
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
    "profile:",
    "  store-selected: true",
    "  store-fake-ip: true",
    "unified-delay: true",
    "tcp-concurrent: true",
    "ntp:",
    "  enable: true",
    "  write-to-system: false",
    "  server: ntp.aliyun.com",
    "  port: 123",
    "  interval: 30",
    "dns:",
    "  enable: true",
    "  respect-rules: true",
    "  use-system-hosts: true",
    "  prefer-h3: false",
    "  listen: '0.0.0.0:1053'",
    "  ipv6: true",
    "  enhanced-mode: fake-ip",
    "  fake-ip-range: 198.18.0.1/16",
    "  use-hosts: true",
    "  fake-ip-filter:",
    "    - +.lan",
    "    - +.local",
    "    - localhost.ptlogin2.qq.com",
    "    - +.msftconnecttest.com",
    "    - +.msftncsi.com",
    "  nameserver:",
    "    - 1.1.1.1",
    "    - 8.8.8.8",
    "    - 'https://1.1.1.1/dns-query'",
    "    - 'https://dns.quad9.net/dns-query'",
    "  default-nameserver:",
    "    - 1.1.1.1",
    "    - 8.8.8.8",
    "  proxy-server-nameserver:",
    "    - 223.5.5.5",
    "    - 119.29.29.29",
    "  fallback:",
    "    - 'https://1.0.0.1/dns-query'",
    "    - 'https://9.9.9.10/dns-query'",
    "  fallback-filter:",
    "    geoip: true",
    "    geoip-code: CN",
    "    ipcidr:",
    "      - 240.0.0.0/4",
    "tun:",
    "  enable: true",
    "  stack: system",
    "  auto-route: true",
    "  auto-detect-interface: true",
    "  strict-route: false",
    "  dns-hijack:",
    "    - 'any:53'",
    "  device: SakuraiTunnel",
    "  endpoint-independent-nat: true",
])

DEFAULT_CLASH_RULE_TEMPLATES = [
    "DOMAIN,doh.pub,DIRECT",
    "DOMAIN,dns.alidns.com,DIRECT",
    "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
    "IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
    "IP-CIDR,114.114.114.114/32,DIRECT,no-resolve",
    "DOMAIN,cloudflare-dns.com,{PROXY}",
    "DOMAIN,dns.google,{PROXY}",
    "IP-CIDR,1.1.1.1/32,{PROXY},no-resolve",
    "IP-CIDR,8.8.8.8/32,{PROXY},no-resolve",
    "DOMAIN-SUFFIX,services.googleapis.cn,{PROXY}",
    "DOMAIN-SUFFIX,xn--ngstr-lra8j.com,{PROXY}",
    "DOMAIN,safebrowsing.urlsec.qq.com,DIRECT",
    "DOMAIN,safebrowsing.googleapis.com,DIRECT",
    "DOMAIN,developer.apple.com,{PROXY}",
    "DOMAIN-SUFFIX,digicert.com,{PROXY}",
    "DOMAIN,ocsp.apple.com,{PROXY}",
    "DOMAIN,ocsp.comodoca.com,{PROXY}",
    "DOMAIN,ocsp.usertrust.com,{PROXY}",
    "DOMAIN,ocsp.sectigo.com,{PROXY}",
    "DOMAIN,ocsp.verisign.net,{PROXY}",
    "DOMAIN-SUFFIX,apple-dns.net,{PROXY}",
    "DOMAIN,testflight.apple.com,{PROXY}",
    "DOMAIN,sandbox.itunes.apple.com,{PROXY}",
    "DOMAIN,itunes.apple.com,{PROXY}",
    "DOMAIN-SUFFIX,apps.apple.com,{PROXY}",
    "DOMAIN-SUFFIX,blobstore.apple.com,{PROXY}",
    "DOMAIN,cvws.icloud-content.com,{PROXY}",
    "DOMAIN-SUFFIX,mzstatic.com,DIRECT",
    "DOMAIN-SUFFIX,itunes.apple.com,DIRECT",
    "DOMAIN-SUFFIX,icloud.com,DIRECT",
    "DOMAIN-SUFFIX,icloud-content.com,DIRECT",
    "DOMAIN-SUFFIX,me.com,DIRECT",
    "DOMAIN-SUFFIX,aaplimg.com,DIRECT",
    "DOMAIN-SUFFIX,cdn20.com,DIRECT",
    "DOMAIN-SUFFIX,cdn-apple.com,DIRECT",
    "DOMAIN-SUFFIX,akadns.net,DIRECT",
    "DOMAIN-SUFFIX,akamaiedge.net,DIRECT",
    "DOMAIN-SUFFIX,edgekey.net,DIRECT",
    "DOMAIN-SUFFIX,mwcloudcdn.com,DIRECT",
    "DOMAIN-SUFFIX,mwcname.com,DIRECT",
    "DOMAIN-SUFFIX,apple.com,DIRECT",
    "DOMAIN-SUFFIX,apple-cloudkit.com,DIRECT",
    "DOMAIN-SUFFIX,apple-mapkit.com,DIRECT",
    "DOMAIN,cn.bing.com,DIRECT",
    "DOMAIN-SUFFIX,126.com,DIRECT",
    "DOMAIN-SUFFIX,126.net,DIRECT",
    "DOMAIN-SUFFIX,127.net,DIRECT",
    "DOMAIN-SUFFIX,163.com,DIRECT",
    "DOMAIN-SUFFIX,360buyimg.com,DIRECT",
    "DOMAIN-SUFFIX,36kr.com,DIRECT",
    "DOMAIN-SUFFIX,acfun.tv,DIRECT",
    "DOMAIN-SUFFIX,air-matters.com,DIRECT",
    "DOMAIN-SUFFIX,aixifan.com,DIRECT",
    "DOMAIN-KEYWORD,alicdn,DIRECT",
    "DOMAIN-KEYWORD,alipay,DIRECT",
    "DOMAIN-KEYWORD,taobao,DIRECT",
    "DOMAIN-SUFFIX,amap.com,DIRECT",
    "DOMAIN-SUFFIX,autonavi.com,DIRECT",
    "DOMAIN-SUFFIX,douyin.com,DIRECT",
    "DOMAIN-SUFFIX,bytedance.com,DIRECT",
    "DOMAIN-SUFFIX,toutiao.com,DIRECT",
    "DOMAIN-SUFFIX,snssdk.com,DIRECT",
    "DOMAIN-SUFFIX,amemv.com,DIRECT",
    "DOMAIN-SUFFIX,ixigua.com,DIRECT",
    "DOMAIN-KEYWORD,baidu,DIRECT",
    "DOMAIN-SUFFIX,bdimg.com,DIRECT",
    "DOMAIN-SUFFIX,bdstatic.com,DIRECT",
    "DOMAIN-SUFFIX,bilibili.com,DIRECT",
    "DOMAIN-SUFFIX,bilivideo.com,DIRECT",
    "DOMAIN-SUFFIX,hdslb.com,DIRECT",
    "DOMAIN-SUFFIX,biliapi.com,DIRECT",
    "DOMAIN-SUFFIX,biliapi.net,DIRECT",
    "DOMAIN-SUFFIX,caiyunapp.com,DIRECT",
    "DOMAIN-SUFFIX,clouddn.com,DIRECT",
    "DOMAIN-SUFFIX,cnbeta.com,DIRECT",
    "DOMAIN-SUFFIX,cnbetacdn.com,DIRECT",
    "DOMAIN-SUFFIX,cootekservice.com,DIRECT",
    "DOMAIN-SUFFIX,csdn.net,DIRECT",
    "DOMAIN-SUFFIX,ctrip.com,DIRECT",
    "DOMAIN-SUFFIX,dgtle.com,DIRECT",
    "DOMAIN-SUFFIX,dianping.com,DIRECT",
    "DOMAIN-SUFFIX,douban.com,DIRECT",
    "DOMAIN-SUFFIX,doubanio.com,DIRECT",
    "DOMAIN-SUFFIX,duokan.com,DIRECT",
    "DOMAIN-SUFFIX,easou.com,DIRECT",
    "DOMAIN-SUFFIX,ele.me,DIRECT",
    "DOMAIN-SUFFIX,feng.com,DIRECT",
    "DOMAIN-SUFFIX,fir.im,DIRECT",
    "DOMAIN-SUFFIX,frdic.com,DIRECT",
    "DOMAIN-SUFFIX,g-cores.com,DIRECT",
    "DOMAIN-SUFFIX,godic.net,DIRECT",
    "DOMAIN-SUFFIX,gtimg.com,DIRECT",
    "DOMAIN,cdn.hockeyapp.net,DIRECT",
    "DOMAIN-SUFFIX,hongxiu.com,DIRECT",
    "DOMAIN-SUFFIX,hxcdn.net,DIRECT",
    "DOMAIN-SUFFIX,iciba.com,DIRECT",
    "DOMAIN-SUFFIX,ifeng.com,DIRECT",
    "DOMAIN-SUFFIX,ifengimg.com,DIRECT",
    "DOMAIN-SUFFIX,ipip.net,DIRECT",
    "DOMAIN-SUFFIX,iqiyi.com,DIRECT",
    "DOMAIN-SUFFIX,jd.com,DIRECT",
    "DOMAIN-SUFFIX,jianshu.com,DIRECT",
    "DOMAIN-SUFFIX,knewone.com,DIRECT",
    "DOMAIN-SUFFIX,le.com,DIRECT",
    "DOMAIN-SUFFIX,lecloud.com,DIRECT",
    "DOMAIN-SUFFIX,lemicp.com,DIRECT",
    "DOMAIN-SUFFIX,licdn.com,DIRECT",
    "DOMAIN-SUFFIX,luoo.net,DIRECT",
    "DOMAIN-SUFFIX,meituan.com,DIRECT",
    "DOMAIN-SUFFIX,meituan.net,DIRECT",
    "DOMAIN-SUFFIX,mi.com,DIRECT",
    "DOMAIN-SUFFIX,miaopai.com,DIRECT",
    "DOMAIN-SUFFIX,microsoft.com,DIRECT",
    "DOMAIN-SUFFIX,microsoftonline.com,DIRECT",
    "DOMAIN-SUFFIX,miui.com,DIRECT",
    "DOMAIN-SUFFIX,miwifi.com,DIRECT",
    "DOMAIN-SUFFIX,mob.com,DIRECT",
    "DOMAIN-SUFFIX,netease.com,DIRECT",
    "DOMAIN-SUFFIX,office.com,DIRECT",
    "DOMAIN-SUFFIX,office365.com,DIRECT",
    "DOMAIN-KEYWORD,officecdn,DIRECT",
    "DOMAIN-SUFFIX,oschina.net,DIRECT",
    "DOMAIN-SUFFIX,ppsimg.com,DIRECT",
    "DOMAIN-SUFFIX,pstatp.com,DIRECT",
    "DOMAIN-SUFFIX,qcloud.com,DIRECT",
    "DOMAIN-SUFFIX,qdaily.com,DIRECT",
    "DOMAIN-SUFFIX,qdmm.com,DIRECT",
    "DOMAIN-SUFFIX,qhimg.com,DIRECT",
    "DOMAIN-SUFFIX,qhres.com,DIRECT",
    "DOMAIN-SUFFIX,qidian.com,DIRECT",
    "DOMAIN-SUFFIX,qihucdn.com,DIRECT",
    "DOMAIN-SUFFIX,qiniu.com,DIRECT",
    "DOMAIN-SUFFIX,qiniucdn.com,DIRECT",
    "DOMAIN-SUFFIX,qiyipic.com,DIRECT",
    "DOMAIN-SUFFIX,qq.com,DIRECT",
    "DOMAIN-SUFFIX,qqurl.com,DIRECT",
    "DOMAIN-SUFFIX,rarbg.to,DIRECT",
    "DOMAIN-SUFFIX,ruguoapp.com,DIRECT",
    "DOMAIN-SUFFIX,segmentfault.com,DIRECT",
    "DOMAIN-SUFFIX,sinaapp.com,DIRECT",
    "DOMAIN-SUFFIX,sinaimg.cn,DIRECT",
    "DOMAIN-SUFFIX,smzdm.com,DIRECT",
    "DOMAIN-SUFFIX,snapdrop.net,DIRECT",
    "DOMAIN-SUFFIX,sogou.com,DIRECT",
    "DOMAIN-SUFFIX,sogoucdn.com,DIRECT",
    "DOMAIN-SUFFIX,sohu.com,DIRECT",
    "DOMAIN-SUFFIX,soku.com,DIRECT",
    "DOMAIN-SUFFIX,speedtest.net,DIRECT",
    "DOMAIN-SUFFIX,sspai.com,DIRECT",
    "DOMAIN-SUFFIX,suning.com,DIRECT",
    "DOMAIN-SUFFIX,taobao.com,DIRECT",
    "DOMAIN-SUFFIX,tencent.com,DIRECT",
    "DOMAIN-SUFFIX,tenpay.com,DIRECT",
    "DOMAIN-SUFFIX,tianyancha.com,DIRECT",
    "DOMAIN-SUFFIX,tmall.com,DIRECT",
    "DOMAIN-SUFFIX,tudou.com,DIRECT",
    "DOMAIN-SUFFIX,umetrip.com,DIRECT",
    "DOMAIN-SUFFIX,upaiyun.com,DIRECT",
    "DOMAIN-SUFFIX,upyun.com,DIRECT",
    "DOMAIN-SUFFIX,veryzhun.com,DIRECT",
    "DOMAIN-SUFFIX,weather.com,DIRECT",
    "DOMAIN-SUFFIX,weibo.com,DIRECT",
    "DOMAIN-SUFFIX,xiami.com,DIRECT",
    "DOMAIN-SUFFIX,xiami.net,DIRECT",
    "DOMAIN-SUFFIX,xiaomicp.com,DIRECT",
    "DOMAIN-SUFFIX,ximalaya.com,DIRECT",
    "DOMAIN-SUFFIX,xmcdn.com,DIRECT",
    "DOMAIN-SUFFIX,xunlei.com,DIRECT",
    "DOMAIN-SUFFIX,yhd.com,DIRECT",
    "DOMAIN-SUFFIX,yihaodianimg.com,DIRECT",
    "DOMAIN-SUFFIX,yinxiang.com,DIRECT",
    "DOMAIN-SUFFIX,ykimg.com,DIRECT",
    "DOMAIN-SUFFIX,youdao.com,DIRECT",
    "DOMAIN-SUFFIX,youku.com,DIRECT",
    "DOMAIN-SUFFIX,zealer.com,DIRECT",
    "DOMAIN-SUFFIX,zhihu.com,DIRECT",
    "DOMAIN-SUFFIX,zhimg.com,DIRECT",
    "DOMAIN-SUFFIX,zimuzu.tv,DIRECT",
    "DOMAIN-SUFFIX,zoho.com,DIRECT",
    "DOMAIN-SUFFIX,openai.com,{PROXY}",
    "DOMAIN-SUFFIX,ai.com,{PROXY}",
    "DOMAIN-SUFFIX,chatgpt.com,{PROXY}",
    "DOMAIN-SUFFIX,oaistatic.com,{PROXY}",
    "DOMAIN-SUFFIX,oaiusercontent.com,{PROXY}",
    "DOMAIN-SUFFIX,claude.ai,{PROXY}",
    "DOMAIN-SUFFIX,anthropic.com,{PROXY}",
    "DOMAIN-SUFFIX,bard.google.com,{PROXY}",
    "DOMAIN-SUFFIX,gemini.google.com,{PROXY}",
    "DOMAIN-SUFFIX,perplexity.ai,{PROXY}",
    "DOMAIN-SUFFIX,poe.com,{PROXY}",
    "DOMAIN-SUFFIX,you.com,{PROXY}",
    "DOMAIN-SUFFIX,character.ai,{PROXY}",
    "DOMAIN-SUFFIX,midjourney.com,{PROXY}",
    "DOMAIN-SUFFIX,suno.ai,{PROXY}",
    "DOMAIN-SUFFIX,udio.com,{PROXY}",
    "DOMAIN-SUFFIX,netflix.com,{PROXY}",
    "DOMAIN-SUFFIX,netflix.net,{PROXY}",
    "DOMAIN-SUFFIX,nflximg.com,{PROXY}",
    "DOMAIN-SUFFIX,nflximg.net,{PROXY}",
    "DOMAIN-SUFFIX,nflxvideo.net,{PROXY}",
    "DOMAIN-SUFFIX,nflxso.net,{PROXY}",
    "DOMAIN-SUFFIX,nflxext.com,{PROXY}",
    "DOMAIN-SUFFIX,disney.com,{PROXY}",
    "DOMAIN-SUFFIX,disneyplus.com,{PROXY}",
    "DOMAIN-SUFFIX,disney-plus.net,{PROXY}",
    "DOMAIN-SUFFIX,disneystreaming.com,{PROXY}",
    "DOMAIN-SUFFIX,dssott.com,{PROXY}",
    "DOMAIN-SUFFIX,youtube.com,{PROXY}",
    "DOMAIN-SUFFIX,youtubei.googleapis.com,{PROXY}",
    "DOMAIN-SUFFIX,yt.be,{PROXY}",
    "DOMAIN-SUFFIX,googlevideo.com,{PROXY}",
    "DOMAIN-SUFFIX,spotifycdn.com,{PROXY}",
    "DOMAIN-SUFFIX,scdn.co,{PROXY}",
    "DOMAIN-SUFFIX,tiktok.com,{PROXY}",
    "DOMAIN-SUFFIX,tiktokcdn.com,{PROXY}",
    "DOMAIN-SUFFIX,tiktokv.com,{PROXY}",
    "DOMAIN-SUFFIX,musical.ly,{PROXY}",
    "DOMAIN-SUFFIX,ttvnw.net,{PROXY}",
    "DOMAIN-SUFFIX,hbo.com,{PROXY}",
    "DOMAIN-SUFFIX,hbomax.com,{PROXY}",
    "DOMAIN-SUFFIX,primevideo.com,{PROXY}",
    "DOMAIN-SUFFIX,aiv-cdn.net,{PROXY}",
    "DOMAIN-SUFFIX,telegram.me,{PROXY}",
    "DOMAIN-SUFFIX,telegram.dog,{PROXY}",
    "DOMAIN-SUFFIX,t.me,{PROXY}",
    "DOMAIN-SUFFIX,telesco.pe,{PROXY}",
    "DOMAIN-SUFFIX,twitter.com,{PROXY}",
    "DOMAIN-SUFFIX,x.com,{PROXY}",
    "DOMAIN-SUFFIX,t.co,{PROXY}",
    "DOMAIN-SUFFIX,instagram.com,{PROXY}",
    "DOMAIN-SUFFIX,cdninstagram.com,{PROXY}",
    "DOMAIN-SUFFIX,facebook.com,{PROXY}",
    "DOMAIN-SUFFIX,fb.com,{PROXY}",
    "DOMAIN-SUFFIX,facebook.net,{PROXY}",
    "DOMAIN-SUFFIX,whatsapp.com,{PROXY}",
    "DOMAIN-SUFFIX,whatsapp.net,{PROXY}",
    "DOMAIN-SUFFIX,discord.com,{PROXY}",
    "DOMAIN-SUFFIX,discord.gg,{PROXY}",
    "DOMAIN-SUFFIX,discordapp.com,{PROXY}",
    "DOMAIN-SUFFIX,discordapp.net,{PROXY}",
    "DOMAIN-SUFFIX,reddit.com,{PROXY}",
    "DOMAIN-SUFFIX,redd.it,{PROXY}",
    "DOMAIN-SUFFIX,redditmedia.com,{PROXY}",
    "DOMAIN-SUFFIX,steampowered.com,{PROXY}",
    "DOMAIN-SUFFIX,steamcontent.com,{PROXY}",
    "DOMAIN-SUFFIX,steamstatic.com,{PROXY}",
    "DOMAIN-SUFFIX,epicgames.com,{PROXY}",
    "DOMAIN-SUFFIX,unrealengine.com,{PROXY}",
    "DOMAIN-SUFFIX,nintendo.com,{PROXY}",
    "DOMAIN-SUFFIX,nintendo.net,{PROXY}",
    "DOMAIN-SUFFIX,battle.net,{PROXY}",
    "DOMAIN-SUFFIX,blizzard.com,{PROXY}",
    "DOMAIN-SUFFIX,riotgames.com,{PROXY}",
    "DOMAIN-SUFFIX,leagueoflegends.com,{PROXY}",
    "DOMAIN-KEYWORD,amazon,{PROXY}",
    "DOMAIN-KEYWORD,google,{PROXY}",
    "DOMAIN-KEYWORD,gmail,{PROXY}",
    "DOMAIN-KEYWORD,youtube,{PROXY}",
    "DOMAIN-KEYWORD,facebook,{PROXY}",
    "DOMAIN-SUFFIX,fb.me,{PROXY}",
    "DOMAIN-SUFFIX,fbcdn.net,{PROXY}",
    "DOMAIN-KEYWORD,twitter,{PROXY}",
    "DOMAIN-KEYWORD,instagram,{PROXY}",
    "DOMAIN-KEYWORD,dropbox,{PROXY}",
    "DOMAIN-SUFFIX,twimg.com,{PROXY}",
    "DOMAIN-KEYWORD,blogspot,{PROXY}",
    "DOMAIN-SUFFIX,youtu.be,{PROXY}",
    "DOMAIN-KEYWORD,whatsapp,{PROXY}",
    "DOMAIN-KEYWORD,admarvel,{PROXY}",
    "DOMAIN-KEYWORD,admaster,{PROXY}",
    "DOMAIN-KEYWORD,adsage,{PROXY}",
    "DOMAIN-KEYWORD,adsmogo,{PROXY}",
    "DOMAIN-KEYWORD,adsrvmedia,{PROXY}",
    "DOMAIN-KEYWORD,adwords,{PROXY}",
    "DOMAIN-KEYWORD,adservice,{PROXY}",
    "DOMAIN-SUFFIX,appsflyer.com,{PROXY}",
    "DOMAIN-KEYWORD,domob,{PROXY}",
    "DOMAIN-SUFFIX,doubleclick.net,{PROXY}",
    "DOMAIN-KEYWORD,duomeng,{PROXY}",
    "DOMAIN-KEYWORD,dwtrack,{PROXY}",
    "DOMAIN-KEYWORD,guanggao,{PROXY}",
    "DOMAIN-KEYWORD,lianmeng,{PROXY}",
    "DOMAIN-SUFFIX,mmstat.com,{PROXY}",
    "DOMAIN-KEYWORD,mopub,{PROXY}",
    "DOMAIN-KEYWORD,omgmta,{PROXY}",
    "DOMAIN-KEYWORD,openx,{PROXY}",
    "DOMAIN-KEYWORD,partnerad,{PROXY}",
    "DOMAIN-KEYWORD,pingfore,{PROXY}",
    "DOMAIN-KEYWORD,supersonicads,{PROXY}",
    "DOMAIN-KEYWORD,uedas,{PROXY}",
    "DOMAIN-KEYWORD,umeng,{PROXY}",
    "DOMAIN-KEYWORD,usage,{PROXY}",
    "DOMAIN-SUFFIX,vungle.com,{PROXY}",
    "DOMAIN-KEYWORD,wlmonitor,{PROXY}",
    "DOMAIN-KEYWORD,zjtoolbar,{PROXY}",
    "DOMAIN-SUFFIX,9to5mac.com,{PROXY}",
    "DOMAIN-SUFFIX,abpchina.org,{PROXY}",
    "DOMAIN-SUFFIX,adblockplus.org,{PROXY}",
    "DOMAIN-SUFFIX,adobe.com,{PROXY}",
    "DOMAIN-SUFFIX,akamaized.net,{PROXY}",
    "DOMAIN-SUFFIX,alfredapp.com,{PROXY}",
    "DOMAIN-SUFFIX,amplitude.com,{PROXY}",
    "DOMAIN-SUFFIX,ampproject.org,{PROXY}",
    "DOMAIN-SUFFIX,android.com,{PROXY}",
    "DOMAIN-SUFFIX,angularjs.org,{PROXY}",
    "DOMAIN-SUFFIX,aolcdn.com,{PROXY}",
    "DOMAIN-SUFFIX,apkpure.com,{PROXY}",
    "DOMAIN-SUFFIX,appledaily.com,{PROXY}",
    "DOMAIN-SUFFIX,appshopper.com,{PROXY}",
    "DOMAIN-SUFFIX,appspot.com,{PROXY}",
    "DOMAIN-SUFFIX,arcgis.com,{PROXY}",
    "DOMAIN-SUFFIX,archive.org,{PROXY}",
    "DOMAIN-SUFFIX,armorgames.com,{PROXY}",
    "DOMAIN-SUFFIX,aspnetcdn.com,{PROXY}",
    "DOMAIN-SUFFIX,att.com,{PROXY}",
    "DOMAIN-SUFFIX,awsstatic.com,{PROXY}",
    "DOMAIN-SUFFIX,azureedge.net,{PROXY}",
    "DOMAIN-SUFFIX,azurewebsites.net,{PROXY}",
    "DOMAIN-SUFFIX,bing.com,{PROXY}",
    "DOMAIN-SUFFIX,bintray.com,{PROXY}",
    "DOMAIN-SUFFIX,bit.com,{PROXY}",
    "DOMAIN-SUFFIX,bit.ly,{PROXY}",
    "DOMAIN-SUFFIX,bitbucket.org,{PROXY}",
    "DOMAIN-SUFFIX,bjango.com,{PROXY}",
    "DOMAIN-SUFFIX,bkrtx.com,{PROXY}",
    "DOMAIN-SUFFIX,blog.com,{PROXY}",
    "DOMAIN-SUFFIX,blogcdn.com,{PROXY}",
    "DOMAIN-SUFFIX,blogger.com,{PROXY}",
    "DOMAIN-SUFFIX,blogsmithmedia.com,{PROXY}",
    "DOMAIN-SUFFIX,blogspot.com,{PROXY}",
    "DOMAIN-SUFFIX,blogspot.hk,{PROXY}",
    "DOMAIN-SUFFIX,bloomberg.com,{PROXY}",
    "DOMAIN-SUFFIX,box.com,{PROXY}",
    "DOMAIN-SUFFIX,box.net,{PROXY}",
    "DOMAIN-SUFFIX,cachefly.net,{PROXY}",
    "DOMAIN-SUFFIX,chromium.org,{PROXY}",
    "DOMAIN-SUFFIX,cl.ly,{PROXY}",
    "DOMAIN-SUFFIX,cloudflare.com,{PROXY}",
    "DOMAIN-SUFFIX,cloudfront.net,{PROXY}",
    "DOMAIN-SUFFIX,cloudmagic.com,{PROXY}",
    "DOMAIN-SUFFIX,cmail19.com,{PROXY}",
    "DOMAIN-SUFFIX,cnet.com,{PROXY}",
    "DOMAIN-SUFFIX,cocoapods.org,{PROXY}",
    "DOMAIN-SUFFIX,comodoca.com,{PROXY}",
    "DOMAIN-SUFFIX,crashlytics.com,{PROXY}",
    "DOMAIN-SUFFIX,culturedcode.com,{PROXY}",
    "DOMAIN-SUFFIX,d.pr,{PROXY}",
    "DOMAIN-SUFFIX,danilo.to,{PROXY}",
    "DOMAIN-SUFFIX,dayone.me,{PROXY}",
    "DOMAIN-SUFFIX,db.tt,{PROXY}",
    "DOMAIN-SUFFIX,deskconnect.com,{PROXY}",
    "DOMAIN-SUFFIX,disq.us,{PROXY}",
    "DOMAIN-SUFFIX,disqus.com,{PROXY}",
    "DOMAIN-SUFFIX,disquscdn.com,{PROXY}",
    "DOMAIN-SUFFIX,dnsimple.com,{PROXY}",
    "DOMAIN-SUFFIX,docker.com,{PROXY}",
    "DOMAIN-SUFFIX,dribbble.com,{PROXY}",
    "DOMAIN-SUFFIX,droplr.com,{PROXY}",
    "DOMAIN-SUFFIX,duckduckgo.com,{PROXY}",
    "DOMAIN-SUFFIX,dueapp.com,{PROXY}",
    "DOMAIN-SUFFIX,dytt8.net,{PROXY}",
    "DOMAIN-SUFFIX,edgecastcdn.net,{PROXY}",
    "DOMAIN-SUFFIX,edgesuite.net,{PROXY}",
    "DOMAIN-SUFFIX,engadget.com,{PROXY}",
    "DOMAIN-SUFFIX,entrust.net,{PROXY}",
    "DOMAIN-SUFFIX,eurekavpt.com,{PROXY}",
    "DOMAIN-SUFFIX,evernote.com,{PROXY}",
    "DOMAIN-SUFFIX,fabric.io,{PROXY}",
    "DOMAIN-SUFFIX,fast.com,{PROXY}",
    "DOMAIN-SUFFIX,fastly.net,{PROXY}",
    "DOMAIN-SUFFIX,fc2.com,{PROXY}",
    "DOMAIN-SUFFIX,feedburner.com,{PROXY}",
    "DOMAIN-SUFFIX,feedly.com,{PROXY}",
    "DOMAIN-SUFFIX,feedsportal.com,{PROXY}",
    "DOMAIN-SUFFIX,fiftythree.com,{PROXY}",
    "DOMAIN-SUFFIX,firebaseio.com,{PROXY}",
    "DOMAIN-SUFFIX,flexibits.com,{PROXY}",
    "DOMAIN-SUFFIX,flickr.com,{PROXY}",
    "DOMAIN-SUFFIX,flipboard.com,{PROXY}",
    "DOMAIN-SUFFIX,g.co,{PROXY}",
    "DOMAIN-SUFFIX,gabia.net,{PROXY}",
    "DOMAIN-SUFFIX,geni.us,{PROXY}",
    "DOMAIN-SUFFIX,gfx.ms,{PROXY}",
    "DOMAIN-SUFFIX,ggpht.com,{PROXY}",
    "DOMAIN-SUFFIX,ghostnoteapp.com,{PROXY}",
    "DOMAIN-SUFFIX,git.io,{PROXY}",
    "DOMAIN-KEYWORD,github,{PROXY}",
    "DOMAIN-SUFFIX,globalsign.com,{PROXY}",
    "DOMAIN-SUFFIX,gmodules.com,{PROXY}",
    "DOMAIN-SUFFIX,godaddy.com,{PROXY}",
    "DOMAIN-SUFFIX,golang.org,{PROXY}",
    "DOMAIN-SUFFIX,gongm.in,{PROXY}",
    "DOMAIN-SUFFIX,goo.gl,{PROXY}",
    "DOMAIN-SUFFIX,goodreaders.com,{PROXY}",
    "DOMAIN-SUFFIX,goodreads.com,{PROXY}",
    "DOMAIN-SUFFIX,gravatar.com,{PROXY}",
    "DOMAIN-SUFFIX,gstatic.com,{PROXY}",
    "DOMAIN-SUFFIX,gvt0.com,{PROXY}",
    "DOMAIN-SUFFIX,hockeyapp.net,{PROXY}",
    "DOMAIN-SUFFIX,hotmail.com,{PROXY}",
    "DOMAIN-SUFFIX,icons8.com,{PROXY}",
    "DOMAIN-SUFFIX,ifixit.com,{PROXY}",
    "DOMAIN-SUFFIX,ift.tt,{PROXY}",
    "DOMAIN-SUFFIX,ifttt.com,{PROXY}",
    "DOMAIN-SUFFIX,iherb.com,{PROXY}",
    "DOMAIN-SUFFIX,imageshack.us,{PROXY}",
    "DOMAIN-SUFFIX,img.ly,{PROXY}",
    "DOMAIN-SUFFIX,imgur.com,{PROXY}",
    "DOMAIN-SUFFIX,imore.com,{PROXY}",
    "DOMAIN-SUFFIX,instapaper.com,{PROXY}",
    "DOMAIN-SUFFIX,ipn.li,{PROXY}",
    "DOMAIN-SUFFIX,is.gd,{PROXY}",
    "DOMAIN-SUFFIX,issuu.com,{PROXY}",
    "DOMAIN-SUFFIX,itgonglun.com,{PROXY}",
    "DOMAIN-SUFFIX,itun.es,{PROXY}",
    "DOMAIN-SUFFIX,ixquick.com,{PROXY}",
    "DOMAIN-SUFFIX,j.mp,{PROXY}",
    "DOMAIN-SUFFIX,js.revsci.net,{PROXY}",
    "DOMAIN-SUFFIX,jshint.com,{PROXY}",
    "DOMAIN-SUFFIX,jtvnw.net,{PROXY}",
    "DOMAIN-SUFFIX,justgetflux.com,{PROXY}",
    "DOMAIN-SUFFIX,kat.cr,{PROXY}",
    "DOMAIN-SUFFIX,klip.me,{PROXY}",
    "DOMAIN-SUFFIX,libsyn.com,{PROXY}",
    "DOMAIN-SUFFIX,linkedin.com,{PROXY}",
    "DOMAIN-SUFFIX,line-apps.com,{PROXY}",
    "DOMAIN-SUFFIX,linode.com,{PROXY}",
    "DOMAIN-SUFFIX,lithium.com,{PROXY}",
    "DOMAIN-SUFFIX,littlehj.com,{PROXY}",
    "DOMAIN-SUFFIX,live.com,{PROXY}",
    "DOMAIN-SUFFIX,live.net,{PROXY}",
    "DOMAIN-SUFFIX,livefilestore.com,{PROXY}",
    "DOMAIN-SUFFIX,llnwd.net,{PROXY}",
    "DOMAIN-SUFFIX,macid.co,{PROXY}",
    "DOMAIN-SUFFIX,macromedia.com,{PROXY}",
    "DOMAIN-SUFFIX,macrumors.com,{PROXY}",
    "DOMAIN-SUFFIX,mashable.com,{PROXY}",
    "DOMAIN-SUFFIX,mathjax.org,{PROXY}",
    "DOMAIN-SUFFIX,medium.com,{PROXY}",
    "DOMAIN-SUFFIX,mega.co.nz,{PROXY}",
    "DOMAIN-SUFFIX,mega.nz,{PROXY}",
    "DOMAIN-SUFFIX,megaupload.com,{PROXY}",
    "DOMAIN-SUFFIX,microsofttranslator.com,{PROXY}",
    "DOMAIN-SUFFIX,mindnode.com,{PROXY}",
    "DOMAIN-SUFFIX,mobile01.com,{PROXY}",
    "DOMAIN-SUFFIX,modmyi.com,{PROXY}",
    "DOMAIN-SUFFIX,msedge.net,{PROXY}",
    "DOMAIN-SUFFIX,myfontastic.com,{PROXY}",
    "DOMAIN-SUFFIX,name.com,{PROXY}",
    "DOMAIN-SUFFIX,nextmedia.com,{PROXY}",
    "DOMAIN-SUFFIX,nsstatic.net,{PROXY}",
    "DOMAIN-SUFFIX,nssurge.com,{PROXY}",
    "DOMAIN-SUFFIX,nyt.com,{PROXY}",
    "DOMAIN-SUFFIX,nytimes.com,{PROXY}",
    "DOMAIN-SUFFIX,omnigroup.com,{PROXY}",
    "DOMAIN-SUFFIX,onedrive.com,{PROXY}",
    "DOMAIN-SUFFIX,onenote.com,{PROXY}",
    "DOMAIN-SUFFIX,ooyala.com,{PROXY}",
    "DOMAIN-SUFFIX,openvpn.net,{PROXY}",
    "DOMAIN-SUFFIX,openwrt.org,{PROXY}",
    "DOMAIN-SUFFIX,orkut.com,{PROXY}",
    "DOMAIN-SUFFIX,osxdaily.com,{PROXY}",
    "DOMAIN-SUFFIX,outlook.com,{PROXY}",
    "DOMAIN-SUFFIX,ow.ly,{PROXY}",
    "DOMAIN-SUFFIX,paddleapi.com,{PROXY}",
    "DOMAIN-SUFFIX,parallels.com,{PROXY}",
    "DOMAIN-SUFFIX,parse.com,{PROXY}",
    "DOMAIN-SUFFIX,pdfexpert.com,{PROXY}",
    "DOMAIN-SUFFIX,periscope.tv,{PROXY}",
    "DOMAIN-SUFFIX,pinboard.in,{PROXY}",
    "DOMAIN-SUFFIX,pinterest.com,{PROXY}",
    "DOMAIN-SUFFIX,pixelmator.com,{PROXY}",
    "DOMAIN-SUFFIX,pixiv.net,{PROXY}",
    "DOMAIN-SUFFIX,playpcesor.com,{PROXY}",
    "DOMAIN-SUFFIX,playstation.com,{PROXY}",
    "DOMAIN-SUFFIX,playstation.com.hk,{PROXY}",
    "DOMAIN-SUFFIX,playstation.net,{PROXY}",
    "DOMAIN-SUFFIX,playstationnetwork.com,{PROXY}",
    "DOMAIN-SUFFIX,pushwoosh.com,{PROXY}",
    "DOMAIN-SUFFIX,rime.im,{PROXY}",
    "DOMAIN-SUFFIX,servebom.com,{PROXY}",
    "DOMAIN-SUFFIX,sfx.ms,{PROXY}",
    "DOMAIN-SUFFIX,shadowsocks.org,{PROXY}",
    "DOMAIN-SUFFIX,sharethis.com,{PROXY}",
    "DOMAIN-SUFFIX,shazam.com,{PROXY}",
    "DOMAIN-SUFFIX,skype.com,{PROXY}",
    "DOMAIN-SUFFIX,smartdns.com,{PROXY}",
    "DOMAIN-SUFFIX,smartmailcloud.com,{PROXY}",
    "DOMAIN-SUFFIX,sndcdn.com,{PROXY}",
    "DOMAIN-SUFFIX,sony.com,{PROXY}",
    "DOMAIN-SUFFIX,soundcloud.com,{PROXY}",
    "DOMAIN-SUFFIX,sourceforge.net,{PROXY}",
    "DOMAIN-SUFFIX,spotify.com,{PROXY}",
    "DOMAIN-SUFFIX,squarespace.com,{PROXY}",
    "DOMAIN-SUFFIX,sstatic.net,{PROXY}",
    "DOMAIN-SUFFIX,st.luluku.pw,{PROXY}",
    "DOMAIN-SUFFIX,stackoverflow.com,{PROXY}",
    "DOMAIN-SUFFIX,startpage.com,{PROXY}",
    "DOMAIN-SUFFIX,staticflickr.com,{PROXY}",
    "DOMAIN-SUFFIX,steamcommunity.com,{PROXY}",
    "DOMAIN-SUFFIX,symauth.com,{PROXY}",
    "DOMAIN-SUFFIX,symcb.com,{PROXY}",
    "DOMAIN-SUFFIX,symcd.com,{PROXY}",
    "DOMAIN-SUFFIX,tapbots.com,{PROXY}",
    "DOMAIN-SUFFIX,tapbots.net,{PROXY}",
    "DOMAIN-SUFFIX,tdesktop.com,{PROXY}",
    "DOMAIN-SUFFIX,techcrunch.com,{PROXY}",
    "DOMAIN-SUFFIX,techsmith.com,{PROXY}",
    "DOMAIN-SUFFIX,thepiratebay.org,{PROXY}",
    "DOMAIN-SUFFIX,theverge.com,{PROXY}",
    "DOMAIN-SUFFIX,time.com,{PROXY}",
    "DOMAIN-SUFFIX,timeinc.net,{PROXY}",
    "DOMAIN-SUFFIX,tiny.cc,{PROXY}",
    "DOMAIN-SUFFIX,tinypic.com,{PROXY}",
    "DOMAIN-SUFFIX,tmblr.co,{PROXY}",
    "DOMAIN-SUFFIX,todoist.com,{PROXY}",
    "DOMAIN-SUFFIX,trello.com,{PROXY}",
    "DOMAIN-SUFFIX,trustasiassl.com,{PROXY}",
    "DOMAIN-SUFFIX,tumblr.co,{PROXY}",
    "DOMAIN-SUFFIX,tumblr.com,{PROXY}",
    "DOMAIN-SUFFIX,tweetdeck.com,{PROXY}",
    "DOMAIN-SUFFIX,tweetmarker.net,{PROXY}",
    "DOMAIN-SUFFIX,twitch.tv,{PROXY}",
    "DOMAIN-SUFFIX,txmblr.com,{PROXY}",
    "DOMAIN-SUFFIX,typekit.net,{PROXY}",
    "DOMAIN-SUFFIX,ubertags.com,{PROXY}",
    "DOMAIN-SUFFIX,ublock.org,{PROXY}",
    "DOMAIN-SUFFIX,ubnt.com,{PROXY}",
    "DOMAIN-SUFFIX,ulyssesapp.com,{PROXY}",
    "DOMAIN-SUFFIX,urchin.com,{PROXY}",
    "DOMAIN-SUFFIX,usertrust.com,{PROXY}",
    "DOMAIN-SUFFIX,v.gd,{PROXY}",
    "DOMAIN-SUFFIX,v2ex.com,{PROXY}",
    "DOMAIN-SUFFIX,vimeo.com,{PROXY}",
    "DOMAIN-SUFFIX,vimeocdn.com,{PROXY}",
    "DOMAIN-SUFFIX,vine.co,{PROXY}",
    "DOMAIN-SUFFIX,vivaldi.com,{PROXY}",
    "DOMAIN-SUFFIX,vox-cdn.com,{PROXY}",
    "DOMAIN-SUFFIX,vsco.co,{PROXY}",
    "DOMAIN-SUFFIX,vultr.com,{PROXY}",
    "DOMAIN-SUFFIX,w.org,{PROXY}",
    "DOMAIN-SUFFIX,w3schools.com,{PROXY}",
    "DOMAIN-SUFFIX,webtype.com,{PROXY}",
    "DOMAIN-SUFFIX,wikiwand.com,{PROXY}",
    "DOMAIN-SUFFIX,wikileaks.org,{PROXY}",
    "DOMAIN-SUFFIX,wikimedia.org,{PROXY}",
    "DOMAIN-SUFFIX,wikipedia.com,{PROXY}",
    "DOMAIN-SUFFIX,wikipedia.org,{PROXY}",
    "DOMAIN-SUFFIX,windows.com,{PROXY}",
    "DOMAIN-SUFFIX,windows.net,{PROXY}",
    "DOMAIN-SUFFIX,wire.com,{PROXY}",
    "DOMAIN-SUFFIX,wordpress.com,{PROXY}",
    "DOMAIN-SUFFIX,workflowy.com,{PROXY}",
    "DOMAIN-SUFFIX,wp.com,{PROXY}",
    "DOMAIN-SUFFIX,wsj.com,{PROXY}",
    "DOMAIN-SUFFIX,wsj.net,{PROXY}",
    "DOMAIN-SUFFIX,xda-developers.com,{PROXY}",
    "DOMAIN-SUFFIX,xeeno.com,{PROXY}",
    "DOMAIN-SUFFIX,xiti.com,{PROXY}",
    "DOMAIN-SUFFIX,yahoo.com,{PROXY}",
    "DOMAIN-SUFFIX,yimg.com,{PROXY}",
    "DOMAIN-SUFFIX,ying.com,{PROXY}",
    "DOMAIN-SUFFIX,yoyo.org,{PROXY}",
    "DOMAIN-SUFFIX,ytimg.com,{PROXY}",
    "DOMAIN-SUFFIX,telegra.ph,{PROXY}",
    "DOMAIN-SUFFIX,telegram.org,{PROXY}",
    "IP-CIDR,91.105.192.0/23,{PROXY},no-resolve",
    "IP-CIDR,91.108.4.0/22,{PROXY},no-resolve",
    "IP-CIDR,91.108.8.0/21,{PROXY},no-resolve",
    "IP-CIDR,91.108.16.0/22,{PROXY},no-resolve",
    "IP-CIDR,91.108.20.0/22,{PROXY},no-resolve",
    "IP-CIDR,91.108.56.0/22,{PROXY},no-resolve",
    "IP-CIDR,149.154.160.0/20,{PROXY},no-resolve",
    "IP-CIDR,185.76.151.0/24,{PROXY},no-resolve",
    "IP-CIDR6,2001:67c:4e8::/48,{PROXY},no-resolve",
    "IP-CIDR6,2001:b28:f23c::/48,{PROXY},no-resolve",
    "IP-CIDR6,2001:b28:f23d::/48,{PROXY},no-resolve",
    "IP-CIDR6,2001:b28:f23f::/48,{PROXY},no-resolve",
    "IP-CIDR6,2a0a:f280::/32,{PROXY},no-resolve",
    "IP-CIDR,120.232.181.162/32,{PROXY},no-resolve",
    "IP-CIDR,120.241.147.226/32,{PROXY},no-resolve",
    "IP-CIDR,120.253.253.226/32,{PROXY},no-resolve",
    "IP-CIDR,120.253.255.162/32,{PROXY},no-resolve",
    "IP-CIDR,120.253.255.34/32,{PROXY},no-resolve",
    "IP-CIDR,120.253.255.98/32,{PROXY},no-resolve",
    "IP-CIDR,180.163.150.162/32,{PROXY},no-resolve",
    "IP-CIDR,180.163.150.34/32,{PROXY},no-resolve",
    "IP-CIDR,180.163.151.162/32,{PROXY},no-resolve",
    "IP-CIDR,180.163.151.34/32,{PROXY},no-resolve",
    "IP-CIDR,203.208.39.0/24,{PROXY},no-resolve",
    "IP-CIDR,203.208.40.0/24,{PROXY},no-resolve",
    "IP-CIDR,203.208.41.0/24,{PROXY},no-resolve",
    "IP-CIDR,203.208.43.0/24,{PROXY},no-resolve",
    "IP-CIDR,203.208.50.0/24,{PROXY},no-resolve",
    "IP-CIDR,220.181.174.162/32,{PROXY},no-resolve",
    "IP-CIDR,220.181.174.226/32,{PROXY},no-resolve",
    "IP-CIDR,220.181.174.34/32,{PROXY},no-resolve",
    "DOMAIN,injections.adguard.org,DIRECT",
    "DOMAIN,local.adguard.org,DIRECT",
    "DOMAIN-SUFFIX,lan,DIRECT",
    "DOMAIN-SUFFIX,local,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT",
    "IP-CIDR,172.16.0.0/12,DIRECT",
    "IP-CIDR,192.168.0.0/16,DIRECT",
    "IP-CIDR,10.0.0.0/8,DIRECT",
    "IP-CIDR,17.0.0.0/8,DIRECT",
    "IP-CIDR,100.64.0.0/10,DIRECT",
    "IP-CIDR,224.0.0.0/4,DIRECT",
    "IP-CIDR6,fe80::/10,DIRECT",
    "IP-CIDR6,2620:149:a44::/48,DIRECT,no-resolve",
    "IP-CIDR6,2403:300:a42::/48,DIRECT,no-resolve",
    "IP-CIDR6,2403:300:a51::/48,DIRECT,no-resolve",
    "IP-CIDR6,2a01:b740:a42::/48,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,cn,DIRECT",
    "DOMAIN-KEYWORD,-cn,DIRECT",
    "GEOIP,CN,DIRECT",
    "MATCH,{PROXY}",
]


def build_clash_rules(primary_group, direct_ips=None):
    rule_lines = []
    template_set = set(DEFAULT_CLASH_RULE_TEMPLATES)
    seen_cidrs = set()
    for raw_ip in direct_ips or []:
        ip_s = str(raw_ip or "").strip()
        if not ip_s:
            continue
        try:
            addr = ipaddress.ip_address(ip_s)
        except ValueError:
            continue
        if addr.version == 4:
            cidr_rule = f"IP-CIDR,{addr}/32,DIRECT,no-resolve"
        else:
            cidr_rule = f"IP-CIDR6,{addr}/128,DIRECT,no-resolve"
        if cidr_rule not in seen_cidrs and cidr_rule not in template_set:
            seen_cidrs.add(cidr_rule)
            rule_lines.append(f"  - {yaml_sq(cidr_rule)}")
    for tpl in DEFAULT_CLASH_RULE_TEMPLATES:
        rendered = tpl.replace("{PROXY}", str(primary_group))
        rule_lines.append(f"  - {yaml_sq(rendered)}")
    return rule_lines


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
            top_keys = {ln.strip() for ln in header if ln and not ln[0].isspace()}
            if "dns:" in top_keys and "tun:" in top_keys:
                return "\n".join(header)
    return DEFAULT_CLASH_HEADER


def build_export_artifacts(state):
    cfg = read_json(CONFIG_FILE, {})
    meta = read_json(METADATA_FILE, {})
    server_ip = state.get("server_ip") or detect_server_ip()

    proxies = []
    main_proxies = []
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
            main_proxies.append(p)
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

    direct_grp = state.get("direct_group") or {}
    direct_name = direct_grp.get("name") or "原生直连"
    direct_names = []
    direct_links = []
    for ib in direct_grp.get("dedicated_inbounds", []):
        tag = ib.get("tag", "")
        ib_meta = ib.get("meta", {})
        name = ib_meta.get("name") or tag
        p, link = inbound_to_proxy_and_link(ib, server_ip, name, ib_meta)
        if p:
            proxies.append(p)
            direct_names.append(name)
        if link:
            direct_links.append(link)

    all_links = home_links + main_links + direct_links
    warp_group_name = "WARP解锁" if direct_names else "原节点(WARP解锁)"

    clash_relay = state.get("clash_relay") or {}
    front_group = str(clash_relay.get("front_group") or "").strip()
    front_proxies = [copy.deepcopy(fp) for fp in (clash_relay.get("front_proxies") or []) if isinstance(fp, dict) and fp.get("name")]
    front_names = [fp["name"] for fp in front_proxies]
    relay_direct_ips = []
    if front_group and front_proxies and main_proxies:
        relay_prefix = str(clash_relay.get("prefix") or "中转-")
        relay_name_map = clash_relay.get("name_map") or {}
        relay_order = clash_relay.get("relay_order") or []
        main_by_name = {mp["name"]: mp for mp in main_proxies}
        ordered_main = [main_by_name[n] for n in relay_order if n in main_by_name]
        ordered_set = {mp["name"] for mp in ordered_main}
        for mp in main_proxies:
            if mp["name"] not in ordered_set:
                ordered_main.append(mp)
        relayed_proxies = []
        relayed_names = []
        for mp in ordered_main:
            rp = copy.deepcopy(mp)
            orig_name = mp["name"]
            r_name = str(relay_name_map.get(orig_name) or f"{relay_prefix}{orig_name}")
            rp["name"] = r_name
            rp["dialer-proxy"] = front_group
            relayed_proxies.append(rp)
            relayed_names.append(r_name)
        proxies = relayed_proxies + proxies + front_proxies
        main_names = relayed_names + main_names
        for fp in front_proxies:
            srv = str(fp.get("server") or "").strip()
            if srv and srv not in relay_direct_ips:
                relay_direct_ips.append(srv)
    else:
        front_group = ""
        front_names = []

    lines = [get_clash_header(), "proxies:"]
    for p in proxies:
        lines.append(format_clash_proxy_yaml(p))

    lines.append("proxy-groups:")
    if len(home_groups) == 1:
        g_name, g_members = home_groups[0]
        primary_group = g_name
        lines.append(f"  - name: {yaml_sq(g_name)}")
        lines.append("    type: select")
        lines.append("    proxies:")
        for mname in g_members:
            lines.append(f"      - {yaml_sq(mname)}")
        if main_names:
            lines.append(f"      - {yaml_sq(warp_group_name)}")
        if direct_names:
            lines.append(f"      - {yaml_sq(direct_name)}")
        if main_names:
            lines.append(f"  - name: {yaml_sq(warp_group_name)}")
            lines.append("    type: select")
            lines.append("    proxies:")
            for mname in main_names:
                lines.append(f"      - {yaml_sq(mname)}")
        if direct_names:
            lines.append(f"  - name: {yaml_sq(direct_name)}")
            lines.append("    type: select")
            lines.append("    proxies:")
            for mname in direct_names:
                lines.append(f"      - {yaml_sq(mname)}")
    elif len(home_groups) == 0:
        primary_group = "节点选择"
        lines.append("  - name: 节点选择")
        lines.append("    type: select")
        lines.append("    proxies:")
        if direct_names:
            if main_names:
                lines.append(f"      - {yaml_sq(warp_group_name)}")
            lines.append(f"      - {yaml_sq(direct_name)}")
            if main_names:
                lines.append(f"  - name: {yaml_sq(warp_group_name)}")
                lines.append("    type: select")
                lines.append("    proxies:")
                for mname in main_names:
                    lines.append(f"      - {yaml_sq(mname)}")
            lines.append(f"  - name: {yaml_sq(direct_name)}")
            lines.append("    type: select")
            lines.append("    proxies:")
            for mname in direct_names:
                lines.append(f"      - {yaml_sq(mname)}")
        else:
            for mname in (main_names or [p["name"] for p in proxies]):
                lines.append(f"      - {yaml_sq(mname)}")
    else:
        primary_group = "节点选择"
        lines.append("  - name: 节点选择")
        lines.append("    type: select")
        lines.append("    proxies:")
        for g_name, _ in home_groups:
            lines.append(f"      - {yaml_sq(g_name)}")
        if main_names:
            lines.append(f"      - {yaml_sq(warp_group_name)}")
        if direct_names:
            lines.append(f"      - {yaml_sq(direct_name)}")
        for g_name, g_members in home_groups:
            lines.append(f"  - name: {yaml_sq(g_name)}")
            lines.append("    type: select")
            lines.append("    proxies:")
            for mname in g_members:
                lines.append(f"      - {yaml_sq(mname)}")
        if main_names:
            lines.append(f"  - name: {yaml_sq(warp_group_name)}")
            lines.append("    type: select")
            lines.append("    proxies:")
            for mname in main_names:
                lines.append(f"      - {yaml_sq(mname)}")
        if direct_names:
            lines.append(f"  - name: {yaml_sq(direct_name)}")
            lines.append("    type: select")
            lines.append("    proxies:")
            for mname in direct_names:
                lines.append(f"      - {yaml_sq(mname)}")

    if front_group and front_names:
        lines.append(f"  - name: {yaml_sq(front_group)}")
        lines.append("    type: select")
        lines.append("    proxies:")
        for fname in front_names:
            lines.append(f"      - {yaml_sq(fname)}")

    direct_ips = list(relay_direct_ips)
    if server_ip and server_ip not in direct_ips:
        direct_ips.append(server_ip)

    lines.append("rules:")
    lines.extend(build_clash_rules(primary_group, direct_ips=direct_ips))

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
    direct_grp = state.get("direct_group") or {}
    direct_label = direct_grp.get("name") or "原生直连"
    direct_tag_set = {
        ib.get("tag") for ib in direct_grp.get("dedicated_inbounds", []) if ib.get("tag")
    }

    def describe_status(tag):
        if tag in home_tag_owner:
            _, hlabel, _ = home_tag_owner[tag]
            return f"家宽:{hlabel}"
        if tag in direct_tag_set:
            return direct_label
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
            "home_locked": tag in home_tag_owner or tag in direct_tag_set,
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

    for ib in direct_grp.get("dedicated_inbounds", []):
        tag = ib.get("tag", "")
        name = ib.get("meta", {}).get("name") or tag
        items.append({
            "tag": tag,
            "name": name,
            "type": ib.get("type", ""),
            "port": ib.get("listen_port", ""),
            "source": "direct",
            "status": direct_label,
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
                "tcp_fast_open": True,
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
                "up_mbps": 500,
                "down_mbps": 1000,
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
                "tcp_fast_open": True,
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
                "tcp_fast_open": True,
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


def parse_home_uri(raw):
    raw = raw.strip()
    if not raw:
        return None
    if raw.startswith("socks5://") or raw.startswith("socks://"):
        parsed = parse_socks_uri(raw)
        if not parsed:
            return None
        host, port, user, pw = parsed
        return {
            "outbound_type": "socks",
            "server": host,
            "port": int(port),
            "username": user,
            "password": pw,
            "method": "",
        }
    if raw.startswith("ss://"):
        body = raw[5:].split("#", 1)[0].split("?", 1)[0]
        if "@" not in body:
            try:
                padded = body + "=" * ((4 - len(body) % 4) % 4)
                body = base64.urlsafe_b64decode(padded).decode("utf-8")
            except Exception:
                return None
        if "@" not in body:
            return None
        userinfo, hostport = body.rsplit("@", 1)
        if hostport.startswith("[") and "]:" in hostport:
            host, port_s = hostport[1:].split("]:", 1)
        elif ":" in hostport:
            host, port_s = hostport.rsplit(":", 1)
        else:
            return None
        if not host or not port_s.isdigit():
            return None
        port = int(port_s)
        if not (1 <= port <= 65535):
            return None
        if ":" in userinfo:
            m_raw, pw_raw = userinfo.split(":", 1)
            method = urllib.parse.unquote(m_raw)
            pw = urllib.parse.unquote(pw_raw)
        else:
            try:
                padded = userinfo + "=" * ((4 - len(userinfo) % 4) % 4)
                decoded = base64.urlsafe_b64decode(padded).decode("utf-8")
            except Exception:
                return None
            if ":" not in decoded:
                return None
            method, pw = decoded.split(":", 1)
        if not method or not pw:
            return None
        return {
            "outbound_type": "shadowsocks",
            "server": host,
            "port": port,
            "username": "",
            "password": pw,
            "method": method,
        }
    return None


def probe_ss_outbound(server, port, method, password):
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((server, int(port)), timeout=5)
        tcp_ms = (time.perf_counter() - t0) * 1000.0
        s.close()
    except Exception as e:
        return {"ok": False, "error": f"TCP 连接失败: {e}"}

    if not os.path.exists(SINGBOX_BIN):
        return {"ok": False, "tcp_ms": tcp_ms, "error": "sing-box 二进制不存在，无法探测 SS 出站"}

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ls:
        ls.bind(("127.0.0.1", 0))
        local_port = ls.getsockname()[1]

    cfg = {
        "log": {"level": "error"},
        "dns": {"servers": [{"type": "udp", "tag": "dns-local", "server": "1.1.1.1"}]},
        "inbounds": [{"type": "socks", "tag": "t-in", "listen": "127.0.0.1", "listen_port": local_port}],
        "outbounds": [
            {
                "type": "shadowsocks",
                "tag": "ss-out",
                "server": server,
                "server_port": int(port),
                "method": method,
                "password": password,
            },
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [{"inbound": ["t-in"], "action": "route", "outbound": "ss-out"}],
            "final": "direct",
            "default_domain_resolver": {"server": "dns-local", "strategy": "prefer_ipv4"},
        },
    }

    fd, tmp_path = tempfile.mkstemp(prefix=".ss-probe.", suffix=".json", dir="/tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f)

    proc = None
    try:
        proc = subprocess.Popen(
            [SINGBOX_BIN, "run", "-c", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 3.0
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                cs = socket.create_connection(("127.0.0.1", local_port), timeout=0.3)
                cs.close()
                ready = True
                break
            except Exception:
                time.sleep(0.1)
        if not ready:
            return {"ok": False, "tcp_ms": tcp_ms, "error": "临时 sing-box SS 探测实例启动超时或失败"}
        res = probe_socks5("127.0.0.1", local_port)
        res["tcp_ms"] = tcp_ms
        return res
    except Exception as e:
        return {"ok": False, "tcp_ms": tcp_ms, "error": f"SS 出站探测异常: {e}"}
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


def probe_home_spec(spec):
    if spec.get("outbound_type") == "shadowsocks" or (not spec.get("outbound_type") and spec.get("method")):
        return probe_ss_outbound(spec["server"], spec["port"], spec.get("method", ""), spec.get("password", ""))
    return probe_socks5(spec["server"], spec["port"], spec.get("username", ""), spec.get("password", ""))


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


def _prompt_home_endpoint():
    raw_uri = input("请输入家宽/中转出口地址 (支持 socks5://user:pass@ip:port 或 ss://..., 直接回车分步输入): ").strip()
    if raw_uri:
        parsed = parse_home_uri(raw_uri)
        if not parsed:
            error("出口地址格式无效（仅支持 socks5:// / socks:// / ss://）")
            return None
        return parsed
    server = input("请输入家宽 IP/域名: ").strip()
    if not server:
        error("地址不能为空")
        return None
    port_s = input("请输入家宽端口: ").strip()
    if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
        error("端口无效")
        return None
    username = input("请输入用户名 (可为空): ").strip()
    password = input("请输入密码 (可为空): ").strip()
    return {
        "outbound_type": "socks",
        "server": server,
        "port": int(port_s),
        "username": username,
        "password": password,
        "method": "",
    }


def _probe_and_confirm_home(spec):
    info(f"正在检测家宽/中转出口连通性 ({spec['server']}:{spec['port']})...")
    probe = probe_home_spec(spec)
    if probe.get("ok"):
        success(
            f"连通正常！TCP延迟={probe['tcp_ms']:.1f}ms | 出口={probe['ip_info']} | "
            f"Google地区={probe['google_country']} | UDP={'支持' if probe['udp_ok'] else '不支持'}"
        )
        return True
    warn(f"连通性检测未通过: {probe.get('error')}")
    cont = input("连通性检测未通过，是否仍要继续保存? (y/N): ").strip().lower()
    if cont != "y":
        info("已取消操作。")
        return False
    return True


def cmd_home_add():
    state = bootstrap_state()
    print("\n========================================")
    info("       追加家宽 / 中转出口 (SOCKS5 / SS)")
    print("========================================")
    spec = _prompt_home_endpoint()
    if not spec:
        return

    existing_hps = state.get("home_proxies", {})
    next_num = 1
    while f"home-{next_num}" in existing_hps:
        next_num += 1
    hid = f"home-{next_num}"
    default_name = f"家宽出口-{next_num}" if existing_hps else "家宽出口"
    name = input(f"请输入家宽备注/分组名称 (默认: {default_name}): ").strip() or default_name

    if not _probe_and_confirm_home(spec):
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
        "outbound_type": spec["outbound_type"],
        "server": spec["server"],
        "port": int(spec["port"]),
        "method": spec.get("method", ""),
        "username": spec.get("username", ""),
        "password": spec.get("password", ""),
        "attached_inbounds": attached,
        "dedicated_inbounds": ded_inbounds,
    }

    if apply_state(new_state, new_files=new_files):
        open_firewall_ports(ded_inbounds)
        success(f"家宽出口 [{name}] ({spec['server']}:{spec['port']}) 已添加并生效！")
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
        print("  4) 修改/替换某个家宽出口地址 (保留现有端口与节点)")
        print("  0) 返回主菜单")
        print("========================================")
        choice = input("请选择 [0-4]: ").strip()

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
            res = probe_home_spec(hp)
            if res.get("ok"):
                success(
                    f"TCP延迟={res['tcp_ms']:.1f}ms | 出口={res['ip_info']} | "
                    f"Google地区={res['google_country']} | UDP={'支持' if res['udp_ok'] else '不支持'}"
                )
            else:
                error(f"测速失败: {res.get('error')}")
        elif choice == "4":
            sel = input(f"请输入要更换出口的家宽编号 [1-{len(hps)}]: ").strip()
            if not sel.isdigit() or not (1 <= int(sel) <= len(hps)):
                error("编号无效")
                continue
            hid, hp = hps[int(sel) - 1]
            info(f"当前家宽 [{hp['name']}] 出口: {hp['server']}:{hp['port']}")
            spec = _prompt_home_endpoint()
            if not spec:
                continue
            if not _probe_and_confirm_home(spec):
                continue
            new_state = copy.deepcopy(state)
            target_hp = new_state["home_proxies"][hid]
            target_hp["outbound_type"] = spec["outbound_type"]
            target_hp["server"] = spec["server"]
            target_hp["port"] = int(spec["port"])
            target_hp["method"] = spec.get("method", "")
            target_hp["username"] = spec.get("username", "")
            target_hp["password"] = spec.get("password", "")
            if apply_state(new_state):
                success(f"已更新家宽 [{hp['name']}] 出口为 {spec['server']}:{spec['port']} 并重新生效（原有节点/端口保持不变）！")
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

    dgrp = state.get("direct_group", {})
    if dgrp.get("dedicated_inbounds"):
        print("")
        info(f"--- {dgrp.get('name', '原生直连')}专用节点 (扩展管理) ---")
        print_home_node_links(dgrp, state.get("server_ip") or detect_server_ip())

    warp_rules = state.get("warp_rules", {})
    if warp_rules:
        summary = ", ".join(f"{k}:{v}" for k, v in warp_rules.items())
        info(f"当前 WARP 分流节点: {summary}")

    quota_line = format_quota_brief(state)
    if quota_line:
        info(quota_line)

    print_export_urls(urls)


def cmd_status():
    state = bootstrap_state()
    items = list_all_inbounds_with_status(state)
    print("=== 节点与出口状态 ===")
    for it in items:
        print(f"  {it['tag']} ({it['type']}:{it['port']}) -> {it['status']}")
    quota_line = format_quota_brief(state)
    if quota_line:
        print(quota_line)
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
QUOTA_MODES = ("both", "tx", "rx", "max")
QUOTA_UNITS = ("gib", "gb")
QUOTA_SAVE_INTERVAL = 30
QUOTA_CHECKPOINT_INTERVAL = 300


class TrafficLock:
    def __enter__(self):
        os.makedirs(SINGBOX_DIR, exist_ok=True)
        self.fp = open(TRAFFIC_LOCK_FILE, "w", encoding="utf-8")
        fcntl.flock(self.fp.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            fcntl.flock(self.fp.fileno(), fcntl.LOCK_UN)
        finally:
            self.fp.close()


def _unit_bytes(unit):
    return 1000 ** 3 if str(unit or "gib").lower() == "gb" else 1024 ** 3


def _format_bytes(num_bytes, unit="gib"):
    val = float(max(0, int(num_bytes)))
    base = 1000.0 if str(unit or "gib").lower() == "gb" else 1024.0
    suffixes = ("B", "KB", "MB", "GB", "TB") if base == 1000.0 else ("B", "KiB", "MiB", "GiB", "TiB")
    idx = 0
    while val >= base and idx < len(suffixes) - 1:
        val /= base
        idx += 1
    if idx == 0:
        return f"{int(val)} {suffixes[idx]}"
    return f"{val:.2f} {suffixes[idx]}"


def _default_quota_cfg():
    return {
        "enabled": False,
        "total_gb": 0.0,
        "unit": "gib",
        "mode": "both",
        "iface": "",
        "reset_day": 0,
        "expire_ts": 0,
        "enforce": False,
    }


def get_quota_cfg(state=None):
    if state is None:
        state = read_json(STATE_FILE, {}) if os.path.exists(STATE_FILE) else {}
    raw = (state or {}).get("quota")
    cfg = _default_quota_cfg()
    if isinstance(raw, dict):
        cfg["enabled"] = bool(raw.get("enabled", False))
        try:
            cfg["total_gb"] = max(0.0, float(raw.get("total_gb") or 0.0))
        except (TypeError, ValueError):
            cfg["total_gb"] = 0.0
        unit = str(raw.get("unit") or "gib").lower()
        cfg["unit"] = unit if unit in QUOTA_UNITS else "gib"
        mode = str(raw.get("mode") or "both").lower()
        cfg["mode"] = mode if mode in QUOTA_MODES else "both"
        cfg["iface"] = str(raw.get("iface") or "").strip()
        try:
            rday = int(raw.get("reset_day") or 0)
        except (TypeError, ValueError):
            rday = 0
        cfg["reset_day"] = rday if 1 <= rday <= 28 else 0
        try:
            cfg["expire_ts"] = max(0, int(raw.get("expire_ts") or 0))
        except (TypeError, ValueError):
            cfg["expire_ts"] = 0
        cfg["enforce"] = bool(raw.get("enforce", False))
    return cfg


def parse_expire_ts(raw):
    text = str(raw or "").strip()
    if not text or text in ("0", "none", "off", "-"):
        return 0
    if text.isdigit():
        return int(text)
    for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.datetime.strptime(text, fmt)
            if fmt == "%Y-%m-%d":
                dt = dt.replace(hour=23, minute=59, second=59)
            return int(dt.replace(tzinfo=datetime.timezone.utc).timestamp())
        except ValueError:
            pass
    raise ValueError(f"无效到期时间格式: {text} (支持 YYYY-MM-DD、YYYY-MM-DD HH:MM:SS 或 Unix 时间戳)")


def compute_cycle_key(reset_day, now_ts=None):
    if not reset_day or not (1 <= int(reset_day) <= 28):
        return ""
    rday = int(reset_day)
    dt = datetime.datetime.fromtimestamp(time.time() if now_ts is None else now_ts, tz=datetime.timezone.utc)
    if dt.day >= rday:
        y, m = dt.year, dt.month
    else:
        if dt.month == 1:
            y, m = dt.year - 1, 12
        else:
            y, m = dt.year, dt.month - 1
    return f"{y:04d}-{m:02d}-{rday:02d}"


def read_net_dev_bytes(iface=None):
    target = (iface or "").strip() or _detect_default_iface()
    if not os.path.exists("/proc/net/dev"):
        return target, 0, 0
    candidates = {}
    with open("/proc/net/dev", "r", encoding="utf-8") as f:
        for line in f.readlines()[2:]:
            if ":" not in line:
                continue
            name, rest = line.split(":", 1)
            name = name.strip()
            cols = rest.split()
            if len(cols) >= 9 and cols[0].isdigit() and cols[8].isdigit():
                candidates[name] = (int(cols[0]), int(cols[8]))
    if target and target in candidates:
        rx, tx = candidates[target]
        return target, rx, tx
    for name, vals in candidates.items():
        if name != "lo":
            return name, vals[0], vals[1]
    return target or "", 0, 0


def _split_initial_bytes(used_bytes, mode):
    b = max(0, int(used_bytes))
    if mode == "tx":
        return 0, b
    if mode == "rx" or mode == "max":
        return b, 0
    half = b // 2
    return half, b - half


def _compute_quota_report(cfg, tstate):
    acc_rx = max(0, int(tstate.get("acc_rx") or 0))
    acc_tx = max(0, int(tstate.get("acc_tx") or 0))
    mode = cfg.get("mode", "both")
    if mode == "tx":
        upload, download = acc_tx, 0
    elif mode == "rx":
        upload, download = 0, acc_rx
    elif mode == "max":
        upload, download = 0, max(acc_rx, acc_tx)
    else:
        upload, download = acc_tx, acc_rx
    used = upload + download
    total = int(round(float(cfg.get("total_gb") or 0.0) * _unit_bytes(cfg.get("unit", "gib"))))
    expire_ts = int(cfg.get("expire_ts") or 0)
    parts = [f"upload={upload}", f"download={download}", f"total={total}"]
    if expire_ts > 0:
        parts.append(f"expire={expire_ts}")
    header = "; ".join(parts)
    return {
        "iface": tstate.get("iface", ""),
        "acc_rx": acc_rx,
        "acc_tx": acc_tx,
        "upload": upload,
        "download": download,
        "used": used,
        "total": total,
        "remaining": max(0, total - used),
        "exceeded": total > 0 and used >= total,
        "cycle_key": tstate.get("cycle_key", ""),
        "expire_ts": expire_ts,
        "header": header,
        "updated_at": int(tstate.get("updated_at") or 0),
        "quota_exceeded_stopped": bool(tstate.get("quota_exceeded_stopped", False)),
    }


def _control_singbox_service(action):
    if not shutil.which("systemctl") or os.geteuid() != 0:
        return False
    r = subprocess.run(["systemctl", action, "sing-box"], capture_output=True, text=True, timeout=20)
    return r.returncode == 0


def sync_traffic(cfg=None, save=True, force_save=False, enforce_check=True, now_ts=None):
    if cfg is None:
        cfg = get_quota_cfg()
    if not cfg.get("enabled"):
        return None
    ts = int(time.time() if now_ts is None else now_ts)
    with TrafficLock():
        iface, cur_rx, cur_tx = read_net_dev_bytes(cfg.get("iface"))
        tstate = read_json(TRAFFIC_FILE, None) if os.path.exists(TRAFFIC_FILE) else None
        cycle_key = compute_cycle_key(cfg.get("reset_day", 0), now_ts=ts)
        dirty = False
        restarted_on_rollover = False

        if not isinstance(tstate, dict) or not tstate:
            tstate = {
                "iface": iface,
                "cycle_key": cycle_key,
                "acc_rx": 0,
                "acc_tx": 0,
                "last_rx": cur_rx,
                "last_tx": cur_tx,
                "updated_at": ts,
                "quota_exceeded_stopped": False,
            }
            dirty = True
        else:
            prev_cycle = str(tstate.get("cycle_key") or "")
            if cycle_key and prev_cycle != cycle_key:
                was_stopped = bool(tstate.get("quota_exceeded_stopped", False))
                tstate["cycle_key"] = cycle_key
                tstate["iface"] = iface
                tstate["acc_rx"] = 0
                tstate["acc_tx"] = 0
                tstate["last_rx"] = cur_rx
                tstate["last_tx"] = cur_tx
                tstate["updated_at"] = ts
                tstate["quota_exceeded_stopped"] = False
                dirty = True
                if was_stopped and enforce_check:
                    restarted_on_rollover = True
            else:
                prev_iface = str(tstate.get("iface") or "")
                last_rx = int(tstate.get("last_rx") or 0)
                last_tx = int(tstate.get("last_tx") or 0)
                if prev_iface and iface and prev_iface != iface:
                    # Interface name changed; start sampling new interface without losing accumulated bytes
                    delta_rx = 0
                    delta_tx = 0
                    tstate["iface"] = iface
                    dirty = True
                else:
                    delta_rx = cur_rx if cur_rx < last_rx else (cur_rx - last_rx)
                    delta_tx = cur_tx if cur_tx < last_tx else (cur_tx - last_tx)
                    if not prev_iface and iface:
                        tstate["iface"] = iface
                        dirty = True
                tstate["acc_rx"] = max(0, int(tstate.get("acc_rx") or 0)) + delta_rx
                tstate["acc_tx"] = max(0, int(tstate.get("acc_tx") or 0)) + delta_tx
                tstate["last_rx"] = cur_rx
                tstate["last_tx"] = cur_tx
                prev_updated = int(tstate.get("updated_at") or 0)
                if force_save or (delta_rx + delta_tx) >= 1024 * 1024 or (ts - prev_updated) >= QUOTA_SAVE_INTERVAL:
                    tstate["updated_at"] = ts
                    dirty = True

        report = _compute_quota_report(cfg, tstate)

        if enforce_check:
            if restarted_on_rollover:
                _control_singbox_service("start")
            if cfg.get("enforce") and report["exceeded"]:
                if not tstate.get("quota_exceeded_stopped"):
                    if _control_singbox_service("stop"):
                        tstate["quota_exceeded_stopped"] = True
                        report["quota_exceeded_stopped"] = True
                        dirty = True
            elif tstate.get("quota_exceeded_stopped") and not report["exceeded"]:
                if _control_singbox_service("start"):
                    tstate["quota_exceeded_stopped"] = False
                    report["quota_exceeded_stopped"] = False
                    dirty = True

        if save and (dirty or force_save):
            atomic_write_json(TRAFFIC_FILE, tstate, mode=0o600)

        return report


def reset_traffic_state(cfg, used_gb=0.0, include_current=False, now_ts=None):
    ts = int(time.time() if now_ts is None else now_ts)
    with TrafficLock():
        old = read_json(TRAFFIC_FILE, {}) if os.path.exists(TRAFFIC_FILE) else {}
        was_stopped = bool((old or {}).get("quota_exceeded_stopped", False))
        iface, cur_rx, cur_tx = read_net_dev_bytes(cfg.get("iface"))
        if include_current:
            acc_rx, acc_tx = cur_rx, cur_tx
        else:
            used_bytes = int(round(max(0.0, float(used_gb or 0.0)) * _unit_bytes(cfg.get("unit", "gib"))))
            acc_rx, acc_tx = _split_initial_bytes(used_bytes, cfg.get("mode", "both"))
        tstate = {
            "iface": iface,
            "cycle_key": compute_cycle_key(cfg.get("reset_day", 0), now_ts=ts),
            "acc_rx": acc_rx,
            "acc_tx": acc_tx,
            "last_rx": cur_rx,
            "last_tx": cur_tx,
            "updated_at": ts,
            "quota_exceeded_stopped": False,
        }
        atomic_write_json(TRAFFIC_FILE, tstate, mode=0o600)
        report = _compute_quota_report(cfg, tstate)
        if was_stopped and not report["exceeded"]:
            _control_singbox_service("start")
        return report


def format_quota_brief(state=None):
    cfg = get_quota_cfg(state)
    if not cfg.get("enabled"):
        return ""
    report = sync_traffic(cfg=cfg, save=True, enforce_check=False)
    if not report:
        return ""
    unit = cfg.get("unit", "gib")
    used_s = _format_bytes(report["used"], unit)
    total_s = _format_bytes(report["total"], unit)
    pct = (report["used"] * 100.0 / report["total"]) if report["total"] > 0 else 0.0
    en_s = "硬限制(超额停服)" if cfg.get("enforce") else "仅统计显示"
    return f"流量额度: {used_s} / {total_s} ({pct:.2f}%) | 计费={cfg['mode']} | {en_s}"


def print_quota_status():
    state = read_json(STATE_FILE, {}) if os.path.exists(STATE_FILE) else {}
    cfg = get_quota_cfg(state)
    print("\n=== 订阅流量额度与统计状态 ===")
    if not cfg.get("enabled"):
        print("  状态       : 未启用（默认关闭）")
        print("  启用示例   : sb ext quota enable --total-gb 500")
        return
    report = sync_traffic(cfg=cfg, save=True, enforce_check=False)
    unit = cfg.get("unit", "gib")
    pct = (report["used"] * 100.0 / report["total"]) if report["total"] > 0 else 0.0
    expire_s = "未设置"
    if cfg.get("expire_ts"):
        expire_s = datetime.datetime.fromtimestamp(cfg["expire_ts"], tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    rday_s = f"每月 {cfg['reset_day']} 日 (当前周期 {report['cycle_key']})" if cfg.get("reset_day") else "不自动清零"
    mode_desc = {
        "both": "both (双向 RX+TX，与多数 VPS 一致)",
        "tx": "tx (仅出站上传)",
        "rx": "rx (仅入站下载)",
        "max": "max (取 RX/TX 较大值)",
    }.get(cfg["mode"], cfg["mode"])
    unit_desc = "GiB (1024^3，Clash Verge 显示为 GB)" if unit == "gib" else "GB (1000^3，十进制)"
    print(f"  状态       : 已启用{' [已超额停服]' if report['quota_exceeded_stopped'] else ''}")
    print(f"  监控网卡   : {report['iface'] or '未检测到'}")
    print(f"  计费口径   : {mode_desc}")
    print(f"  单位口径   : {unit_desc}")
    print(f"  原始累计   : RX={_format_bytes(report['acc_rx'], unit)} | TX={_format_bytes(report['acc_tx'], unit)}")
    print(f"  已用/总额  : {_format_bytes(report['used'], unit)} / {_format_bytes(report['total'], unit)} ({pct:.2f}%)")
    print(f"  剩余额度   : {_format_bytes(report['remaining'], unit)}")
    print(f"  重置周期   : {rday_s}")
    print(f"  到期时间   : {expire_s}")
    print(f"  超额策略   : {'停用 sing-box（保留 SSH 与订阅页）' if cfg['enforce'] else '仅在 Clash 显示统计，不停服'}")
    print(f"  响应头预览 : Subscription-Userinfo: {report['header']}")
    if state.get("web_mode") != "builtin":
        warn("当前非 builtin 订阅 HTTP 服务，Subscription-Userinfo 响应头仅在 sb-sub-http 下自动下发。")


def _save_quota_cfg(cfg):
    with StateLock():
        state = bootstrap_state() if os.path.exists(STATE_FILE) else {"version": 1}
        state["quota"] = cfg
        atomic_write_json(STATE_FILE, state, mode=0o600)


def _disable_quota():
    cfg = get_quota_cfg()
    cfg["enabled"] = False
    cfg["enforce"] = False
    _save_quota_cfg(cfg)
    if os.path.exists(TRAFFIC_FILE):
        with TrafficLock():
            tstate = read_json(TRAFFIC_FILE, {})
            if isinstance(tstate, dict) and tstate.get("quota_exceeded_stopped"):
                if _control_singbox_service("start"):
                    tstate["quota_exceeded_stopped"] = False
                    atomic_write_json(TRAFFIC_FILE, tstate, mode=0o600)


def cmd_quota_menu():
    while True:
        print_quota_status()
        print("\n  [1] 启用 / 修改月流量额度 (仅统计显示)")
        print("  [2] 手动校准已用流量 (对齐面板)")
        print("  [3] 清零当前已用流量")
        print("  [4] 切换计费口径 (both / tx / rx / max)")
        print("  [5] 切换超额硬限制 (仅显示 / 超额停服)")
        print("  [6] 设置每月重置日 / 到期日期")
        print("  [7] 关闭流量统计与额度")
        print("  [0] 返回上级菜单")
        ch = input("  请选择 [0-7]: ").strip()
        if ch == "0":
            return
        cfg = get_quota_cfg()
        if ch == "1":
            raw_gb = input(f"  请输入总额度 GB (当前 {cfg['total_gb']:g}，如 500): ").strip()
            try:
                val = float(raw_gb)
                if val <= 0:
                    raise ValueError
            except ValueError:
                error("请输入大于 0 的数字")
                continue
            was_enabled = cfg["enabled"]
            cfg["enabled"] = True
            cfg["total_gb"] = val
            _save_quota_cfg(cfg)
            if not was_enabled or not os.path.exists(TRAFFIC_FILE):
                inc = input("  是否计入当前网卡已累计流量? (y/N): ").strip().lower() == "y"
                reset_traffic_state(cfg, used_gb=0.0, include_current=inc)
            else:
                sync_traffic(cfg=cfg, save=True, force_save=True, enforce_check=False)
            success(f"已启用额度统计: {val:g} {cfg['unit'].upper()} (刷新 Clash 订阅即可看到)")
        elif ch == "2":
            if not cfg["enabled"]:
                warn("请先启用流量统计。")
                continue
            raw_u = input("  请输入当前面板已用流量 GB (如 12.5): ").strip()
            try:
                val = max(0.0, float(raw_u))
            except ValueError:
                error("请输入有效的非负数字")
                continue
            reset_traffic_state(cfg, used_gb=val, include_current=False)
            success(f"已将当前已用流量校准为 {val:g} {cfg['unit'].upper()}")
        elif ch == "3":
            if not cfg["enabled"]:
                warn("请先启用流量统计。")
                continue
            ok = input("  确认将已用流量清零? (y/N): ").strip().lower()
            if ok == "y":
                reset_traffic_state(cfg, used_gb=0.0, include_current=False)
                success("已清零当前已用流量。")
        elif ch == "4":
            print("  可选口径: both(双向 RX+TX) / tx(仅出站) / rx(仅入站) / max(较大值)")
            m = input(f"  请输入口径 (当前 {cfg['mode']}): ").strip().lower()
            if m not in QUOTA_MODES:
                error("无效口径")
                continue
            cfg["mode"] = m
            _save_quota_cfg(cfg)
            if cfg["enabled"]:
                sync_traffic(cfg=cfg, save=True, force_save=True, enforce_check=False)
            success(f"计费口径已更新为 {m}")
        elif ch == "5":
            cfg["enforce"] = not cfg["enforce"]
            _save_quota_cfg(cfg)
            success(f"超额策略已切换为: {'停用 sing-box' if cfg['enforce'] else '仅统计显示'}")
        elif ch == "6":
            r_raw = input(f"  每月重置日 1-28 (0 为不重置，当前 {cfg['reset_day']}，回车跳过): ").strip()
            e_raw = input("  到期日期 YYYY-MM-DD (0 为清除，回车跳过): ").strip()
            try:
                if r_raw != "":
                    rv = int(r_raw)
                    if not (0 <= rv <= 28):
                        raise ValueError("重置日需在 0-28 之间")
                    cfg["reset_day"] = rv
                if e_raw != "":
                    cfg["expire_ts"] = parse_expire_ts(e_raw)
            except ValueError as e:
                error(str(e))
                continue
            _save_quota_cfg(cfg)
            if cfg["enabled"]:
                sync_traffic(cfg=cfg, save=True, force_save=True, enforce_check=False)
            success("周期与到期设置已更新。")
        elif ch == "7":
            _disable_quota()
            success("已关闭流量统计与 Subscription-Userinfo 响应头（默认状态）。")
        else:
            error("无效选项")


def cmd_quota(argv):
    if not argv:
        print_quota_status()
        return
    sub = argv[0]
    rest = argv[1:]
    if sub == "status":
        print_quota_status()
    elif sub == "menu":
        cmd_quota_menu()
    elif sub == "disable":
        _disable_quota()
        success("已关闭流量统计与额度响应头。")
    elif sub == "sync":
        cfg = get_quota_cfg()
        if not cfg.get("enabled"):
            info("流量统计当前未启用，跳过同步。")
            return
        sync_traffic(cfg=cfg, save=True, force_save=True, enforce_check=True)
        print_quota_status()
    elif sub == "reset":
        p = argparse.ArgumentParser(prog="sb ext quota reset")
        p.add_argument("--used-gb", type=float, default=0.0)
        p.add_argument("--include-current", action="store_true")
        a = p.parse_args(rest)
        cfg = get_quota_cfg()
        if not cfg.get("enabled"):
            error("请先启用流量统计 (sb ext quota enable --total-gb 500)")
            sys.exit(1)
        reset_traffic_state(cfg, used_gb=a.used_gb, include_current=a.include_current)
        success("已重置流量计数。")
        print_quota_status()
    elif sub in ("enable", "set"):
        p = argparse.ArgumentParser(prog=f"sb ext quota {sub}")
        p.add_argument("--total-gb", type=float, default=None)
        p.add_argument("--mode", choices=list(QUOTA_MODES), default=None)
        p.add_argument("--unit", choices=list(QUOTA_UNITS), default=None)
        p.add_argument("--iface", default=None)
        p.add_argument("--used-gb", type=float, default=None)
        p.add_argument("--include-current", action="store_true")
        p.add_argument("--reset-day", type=int, default=None)
        p.add_argument("--expire", default=None)
        eg = p.add_mutually_exclusive_group()
        eg.add_argument("--enforce", action="store_true", default=None)
        eg.add_argument("--no-enforce", action="store_true", default=None)
        a = p.parse_args(rest)
        cfg = get_quota_cfg()
        if sub == "enable":
            if a.total_gb is None or a.total_gb <= 0:
                if cfg["total_gb"] <= 0:
                    error("enable 必须提供大于 0 的 --total-gb (例如 --total-gb 500)")
                    sys.exit(1)
            else:
                cfg["total_gb"] = float(a.total_gb)
            cfg["enabled"] = True
        else:
            if a.total_gb is not None:
                if a.total_gb <= 0:
                    error("--total-gb 必须大于 0")
                    sys.exit(1)
                cfg["total_gb"] = float(a.total_gb)
        if a.mode is not None:
            cfg["mode"] = a.mode
        if a.unit is not None:
            cfg["unit"] = a.unit
        if a.iface is not None:
            cfg["iface"] = a.iface.strip()
        if a.reset_day is not None:
            if not (0 <= a.reset_day <= 28):
                error("--reset-day 必须在 0-28 之间")
                sys.exit(1)
            cfg["reset_day"] = a.reset_day
        if a.expire is not None:
            try:
                cfg["expire_ts"] = parse_expire_ts(a.expire)
            except ValueError as e:
                error(str(e))
                sys.exit(1)
        if a.enforce:
            cfg["enforce"] = True
        elif a.no_enforce:
            cfg["enforce"] = False
        _save_quota_cfg(cfg)
        if cfg["enabled"]:
            if a.include_current:
                reset_traffic_state(cfg, used_gb=0.0, include_current=True)
            elif a.used_gb is not None:
                reset_traffic_state(cfg, used_gb=a.used_gb, include_current=False)
            elif not os.path.exists(TRAFFIC_FILE):
                reset_traffic_state(cfg, used_gb=0.0, include_current=False)
            else:
                sync_traffic(cfg=cfg, save=True, force_save=True, enforce_check=True)
        success("流量额度配置已保存。")
        print_quota_status()
    else:
        error(f"未知 quota 子命令: {sub} (支持: status|enable|disable|set|reset|sync|menu)")
        sys.exit(1)


def cmd_serve_http(root_dir, port):
    root_abs = os.path.abspath(root_dir)
    stop_event = threading.Event()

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
            quota_header = None
            try:
                qcfg = get_quota_cfg()
                if qcfg.get("enabled"):
                    report = sync_traffic(cfg=qcfg, save=True, enforce_check=False)
                    if report and report.get("header"):
                        quota_header = report["header"]
            except Exception:
                quota_header = None
            ctype = "text/yaml; charset=utf-8" if fname == "clash.yaml" else "text/plain; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if quota_header:
                self.send_header("Subscription-Userinfo", quota_header)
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

    def _checkpoint_loop():
        while not stop_event.wait(QUOTA_CHECKPOINT_INTERVAL):
            try:
                qcfg = get_quota_cfg()
                if qcfg.get("enabled"):
                    sync_traffic(cfg=qcfg, save=True, force_save=True, enforce_check=True)
            except Exception:
                pass

    server = ThreadingHTTPServer(("0.0.0.0", int(port)), SubHandler)

    def _on_signal(signum, frame):
        if not stop_event.is_set():
            stop_event.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _on_signal)
        except Exception:
            pass

    ckpt_thread = threading.Thread(target=_checkpoint_loop, daemon=True)
    ckpt_thread.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        try:
            qcfg = get_quota_cfg()
            if qcfg.get("enabled"):
                sync_traffic(cfg=qcfg, save=True, force_save=True, enforce_check=False)
        except Exception:
            pass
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
            entry["down"] = "300"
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
        spec = parse_home_uri(args.home)
        if not spec:
            error(f"无效的家宽/中转出口地址 (仅支持 socks5:// / socks:// / ss://): {args.home}")
            sys.exit(1)
        h_srv, h_port = spec["server"], spec["port"]
        h_type = spec["outbound_type"]
        info(f"正在检测家宽/中转出口连通性 ({h_type} -> {h_srv}:{h_port})...")
        hp_probe = probe_home_spec(spec)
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
            hp_type = hp.get("outbound_type") or ("shadowsocks" if hp.get("method") else "socks")
            if (
                hp_type == h_type
                and hp.get("server") == h_srv
                and int(hp.get("port", 0)) == h_port
                and hp.get("username", "") == spec.get("username", "")
                and hp.get("method", "") == spec.get("method", "")
            ):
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
                "outbound_type": h_type,
                "server": h_srv,
                "port": h_port,
                "method": spec.get("method", ""),
                "username": spec.get("username", ""),
                "password": spec.get("password", ""),
                "attached_inbounds": [],
                "dedicated_inbounds": ded_ibs,
            }
            success(f"已追加家宽出口 [{label}] ({h_srv}:{h_port})，专用端口: {', '.join(str(p) for p in ports)}")

    if getattr(args, "with_direct", False):
        d_name = getattr(args, "direct_name", "原生直连") or "原生直连"
        existing_d = new_state.get("direct_group", {})
        if existing_d.get("dedicated_inbounds"):
            info(f"原生直连组 [{existing_d.get('name', d_name)}] 已存在，跳过重复创建。")
        else:
            d_ports = suggest_free_ports(new_state, 4, start_from=max(int(args.start_port) + 8, 10120))
            d_ibs, d_files = generate_dedicated_inbounds(new_state, "direct", "Direct", ["1", "2", "3", "4"], d_ports)
            created_files.extend(d_files)
            newly_opened_inbounds.extend(d_ibs)
            new_state["direct_group"] = {"name": d_name, "dedicated_inbounds": d_ibs}
            success(f"已创建原生直连组 [{d_name}]，专用端口: {', '.join(str(p) for p in d_ports)}")

    if not getattr(args, "no_boost", False):
        apply_network_boost(restart_singbox=False, state_override=new_state)

    quota_gb = float(getattr(args, "quota_gb", 0.0) or 0.0)
    if quota_gb > 0:
        q_rday = int(getattr(args, "quota_reset_day", 0) or 0)
        if not (0 <= q_rday <= 28):
            error("--quota-reset-day 必须在 0-28 之间")
            sys.exit(1)
        try:
            q_expire = parse_expire_ts(getattr(args, "quota_expire", ""))
        except ValueError as e:
            error(str(e))
            sys.exit(1)
        new_state["quota"] = {
            "enabled": True,
            "total_gb": quota_gb,
            "unit": getattr(args, "quota_unit", "gib") or "gib",
            "mode": getattr(args, "quota_mode", "both") or "both",
            "iface": "",
            "reset_day": q_rday,
            "expire_ts": q_expire,
            "enforce": bool(getattr(args, "quota_enforce", False)),
        }

    if not apply_state(new_state, new_files=created_files):
        error("quick-setup 应用配置失败")
        sys.exit(1)

    if quota_gb > 0:
        reset_traffic_state(new_state["quota"], used_gb=0.0, include_current=False)
        info(f"已启用订阅流量额度统计: {quota_gb:g} {new_state['quota']['unit'].upper()} (口径: {new_state['quota']['mode']})")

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
    for ib in new_state.get("direct_group", {}).get("dedicated_inbounds", []):
        if ib.get("type") == "socks" and ib.get("users"):
            u = ib["users"][0]["username"]
            pw = ib["users"][0]["password"]
            res = probe_socks5("127.0.0.1", ib["listen_port"], u, pw)
            if res.get("ok"):
                success(f"原生直连本地 SOCKS5({ib['listen_port']}) 实测: 出口={res['ip_info']} | Google={res['google_country']}")
            break

    print_export_urls(urls)


SYSCTL_BOOST_FILE = "/etc/sysctl.d/99-sb-netboost.conf"
MODULES_BOOST_FILE = "/etc/modules-load.d/sb-netboost.conf"
NIC_BOOST_SERVICE = "/etc/systemd/system/sb-netboost-nic.service"

CEILING_INT_KEYS = {
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.core.rmem_default",
    "net.core.wmem_default",
    "net.core.optmem_max",
    "net.core.netdev_max_backlog",
    "net.core.somaxconn",
    "net.ipv4.tcp_max_syn_backlog",
    "net.netfilter.nf_conntrack_max",
    "net.core.netdev_budget",
    "net.core.netdev_budget_usecs",
}


def _detect_mem_gb():
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1]) / (1024.0 * 1024.0)
    except Exception:
        pass
    return 1.0


def build_net_boost_params(high_mem):
    params = [
        ("net.core.default_qdisc", "fq"),
        ("net.ipv4.tcp_congestion_control", "bbr"),
        ("net.core.rmem_max", "33554432" if high_mem else "16777216"),
        ("net.core.wmem_max", "33554432" if high_mem else "16777216"),
        ("net.core.rmem_default", "1048576" if high_mem else "524288"),
        ("net.core.wmem_default", "1048576" if high_mem else "524288"),
        ("net.core.optmem_max", "2097152" if high_mem else "262144"),
        ("net.ipv4.tcp_rmem", "4096 262144 33554432" if high_mem else "4096 131072 16777216"),
        ("net.ipv4.tcp_wmem", "4096 131072 33554432" if high_mem else "4096 65536 16777216"),
        ("net.ipv4.udp_rmem_min", "16384"),
        ("net.ipv4.udp_wmem_min", "16384"),
        ("net.core.netdev_max_backlog", "65536" if high_mem else "16384"),
        ("net.core.somaxconn", "65535" if high_mem else "32768"),
        ("net.ipv4.tcp_max_syn_backlog", "32768" if high_mem else "16384"),
        ("net.ipv4.tcp_fastopen", "3"),
        ("net.ipv4.tcp_slow_start_after_idle", "0"),
        ("net.ipv4.tcp_mtu_probing", "1"),
        ("net.ipv4.tcp_notsent_lowat", "16384"),
        ("net.ipv4.tcp_tw_reuse", "1"),
        ("net.ipv4.tcp_fin_timeout", "15"),
        ("net.ipv4.tcp_keepalive_time", "600"),
        ("net.ipv4.tcp_keepalive_intvl", "30"),
        ("net.ipv4.tcp_keepalive_probes", "5"),
        ("net.ipv4.tcp_window_scaling", "1"),
        ("net.ipv4.tcp_sack", "1"),
        ("net.ipv4.tcp_timestamps", "1"),
        ("net.ipv4.ip_local_port_range", "10240 65535"),
    ]
    if high_mem:
        for k, v in (
            ("net.core.netdev_budget", "600"),
            ("net.core.netdev_budget_usecs", "8000"),
            ("net.netfilter.nf_conntrack_max", "1048576"),
        ):
            if os.path.exists("/proc/sys/" + k.replace(".", "/")):
                params.append((k, v))
    elif os.path.exists("/proc/sys/net/netfilter/nf_conntrack_max"):
        params.append(("net.netfilter.nf_conntrack_max", "524288"))
    return params


def _read_sysctl(key):
    r = subprocess.run(["sysctl", "-n", key], capture_output=True, text=True, timeout=5)
    return " ".join(r.stdout.split()) if r.returncode == 0 else "N/A"


def _detect_default_iface():
    r = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5)
    if r.returncode == 0:
        m = re.search(r"\bdev\s+(\S+)", r.stdout)
        if m:
            return m.group(1)
    return ""


def _boost_inbound_list(inbounds):
    changed = False
    for ib in inbounds or []:
        itype = ib.get("type", "")
        if itype in ("vless", "shadowsocks", "socks", "trojan"):
            if ib.get("tcp_fast_open") is not True:
                ib["tcp_fast_open"] = True
                changed = True
        elif itype == "hysteria2":
            if int(ib.get("up_mbps") or 0) < 500:
                ib["up_mbps"] = 500
                changed = True
            if int(ib.get("down_mbps") or 0) < 1000:
                ib["down_mbps"] = 1000
                changed = True
    return changed


def apply_network_boost(restart_singbox=True, state_override=None):
    mem_gb = _detect_mem_gb()
    high_mem = mem_gb >= 8.0
    profile_label = f"高配模式 {mem_gb:.1f}GB (32MB 缓冲 + 多队列保留 + UDP GRO)" if high_mem else f"标准模式 {mem_gb:.1f}GB (16MB 缓冲)"
    info(f"正在启用 Linux 内核、网卡卸载与 sing-box 协议层网络加速 [{profile_label}]...")

    summary_keys = [
        "net.ipv4.tcp_congestion_control",
        "net.core.default_qdisc",
        "net.core.rmem_max",
        "net.core.wmem_max",
        "net.core.optmem_max",
        "net.core.netdev_max_backlog",
        "net.core.somaxconn",
        "net.ipv4.tcp_fastopen",
        "net.ipv4.tcp_slow_start_after_idle",
        "net.ipv4.tcp_mtu_probing",
        "net.ipv4.tcp_notsent_lowat",
    ]
    before_vals = {k: _read_sysctl(k) for k in summary_keys}

    for mod in ("tcp_bbr", "sch_fq"):
        subprocess.run(["modprobe", mod], capture_output=True, text=True, timeout=8)
    try:
        os.makedirs(os.path.dirname(MODULES_BOOST_FILE), exist_ok=True)
        atomic_write_text(MODULES_BOOST_FILE, "tcp_bbr\nsch_fq\n", mode=0o644)
    except Exception as e:
        warn(f"写入开机模块列表失败: {e}")

    accepted = []
    skipped = []
    for k, target_v in build_net_boost_params(high_mem):
        v = target_v
        cur = _read_sysctl(k)
        if k in CEILING_INT_KEYS and cur != "N/A" and cur.isdigit() and v.isdigit():
            if int(cur) > int(v):
                v = cur
        elif k in ("net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem") and cur != "N/A":
            cur_parts = cur.split()
            tgt_parts = v.split()
            if len(cur_parts) == 3 and len(tgt_parts) == 3:
                try:
                    if int(cur_parts[2]) > int(tgt_parts[2]):
                        v = f"{tgt_parts[0]} {tgt_parts[1]} {cur_parts[2]}"
                except ValueError:
                    pass
        r = subprocess.run(["sysctl", "-w", f"{k}={v}"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            accepted.append((k, v))
        else:
            skipped.append(k)

    conf_lines = ["# Managed by sb_ext.py net-boost"] + [f"{k} = {v}" for k, v in accepted]
    atomic_write_text(SYSCTL_BOOST_FILE, "\n".join(conf_lines) + "\n", mode=0o644)
    subprocess.run(["sysctl", "-p", SYSCTL_BOOST_FILE], capture_output=True, text=True, timeout=10)

    iface = _detect_default_iface()
    qdisc_desc = "未检测到默认网卡"
    if iface and shutil.which("tc"):
        tq_pre = subprocess.run(["tc", "qdisc", "show", "dev", iface], capture_output=True, text=True, timeout=5)
        tq_lines = [ln.strip() for ln in tq_pre.stdout.splitlines() if ln.strip()]
        if any(ln.startswith("qdisc mq ") for ln in tq_lines):
            for ln in tq_lines:
                if ln.startswith("qdisc ") and " parent " in ln and not ln.startswith("qdisc fq "):
                    m_par = re.search(r"\bparent\s+(\S+)", ln)
                    if m_par:
                        subprocess.run(
                            ["tc", "qdisc", "replace", "dev", iface, "parent", m_par.group(1), "fq"],
                            capture_output=True, text=True, timeout=5,
                        )
            tq_post = subprocess.run(["tc", "qdisc", "show", "dev", iface], capture_output=True, text=True, timeout=5)
            post_lines = [ln.strip() for ln in tq_post.stdout.splitlines() if ln.strip()]
            fq_cnt = sum(1 for ln in post_lines if ln.startswith("qdisc fq "))
            root_ln = next((ln for ln in post_lines if ln.startswith("qdisc mq ")), "qdisc mq")
            qdisc_desc = f"{root_ln} (保留多队列 + {fq_cnt}x fq)"
        else:
            subprocess.run(["tc", "qdisc", "replace", "dev", iface, "root", "fq"], capture_output=True, text=True, timeout=8)
            tq_post = subprocess.run(["tc", "qdisc", "show", "dev", iface], capture_output=True, text=True, timeout=5)
            qdisc_desc = tq_post.stdout.strip().splitlines()[0] if tq_post.stdout.strip() else "N/A"

    ethtool_bin = shutil.which("ethtool")
    gro_status = []
    enabled_gro_flags = []
    if iface and ethtool_bin:
        for flag in ("rx-udp-gro-forwarding", "rx-gro-list"):
            r = subprocess.run([ethtool_bin, "-K", iface, flag, "on"], capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                enabled_gro_flags.append(flag)
                gro_status.append(f"{flag}=on")
            else:
                gro_status.append(f"{flag}=skip")
        if enabled_gro_flags and shutil.which("systemctl") and os.geteuid() == 0:
            exec_lines = "".join(f"ExecStart=-{ethtool_bin} -K {iface} {flg} on\n" for flg in enabled_gro_flags)
            nic_unit = (
                "[Unit]\n"
                f"Description=singbox-lite NIC UDP GRO offload ({iface})\n"
                "After=network-online.target\n"
                "Wants=network-online.target\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                "RemainAfterExit=yes\n"
                f"{exec_lines}\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            )
            old_nic = open(NIC_BOOST_SERVICE, "r", encoding="utf-8").read() if os.path.exists(NIC_BOOST_SERVICE) else ""
            if old_nic != nic_unit:
                atomic_write_text(NIC_BOOST_SERVICE, nic_unit, mode=0o644)
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True, timeout=15)
            subprocess.run(["systemctl", "enable", "sb-netboost-nic"], capture_output=True, text=True, timeout=15)

    after_vals = {k: _read_sysctl(k) for k in summary_keys}
    print("\n=== 内核与网卡网络加速前后对比 ===")
    for k in summary_keys:
        print(f"  {k}: {before_vals[k]} -> {after_vals[k]}")
    if iface:
        print(f"  网卡 ({iface}) qdisc: {qdisc_desc}")
        if gro_status:
            print(f"  网卡 ({iface}) UDP GRO: {', '.join(gro_status)}")
    if skipped:
        warn(f"当前内核跳过不支持的参数: {', '.join(skipped)}")

    # Protocol-level optimizations (TFO + Hysteria2 bandwidth caps)
    state = state_override if state_override is not None else bootstrap_state()
    old_cfg_text = open(CONFIG_FILE, "r", encoding="utf-8").read() if os.path.exists(CONFIG_FILE) else None
    cfg = read_json(CONFIG_FILE, {})
    cfg_changed = _boost_inbound_list(cfg.get("inbounds", []))

    st_changed = False
    for hp in state.get("home_proxies", {}).values():
        if _boost_inbound_list(hp.get("dedicated_inbounds", [])):
            st_changed = True
    if _boost_inbound_list(state.get("direct_group", {}).get("dedicated_inbounds", [])):
        st_changed = True

    if cfg_changed:
        atomic_write_json(CONFIG_FILE, cfg, mode=0o600)

    if state_override is None and (cfg_changed or st_changed):
        if restart_singbox:
            if not apply_state(state):
                if cfg_changed and old_cfg_text is not None:
                    atomic_write_text(CONFIG_FILE, old_cfg_text, mode=0o600)
                error("协议层加速应用失败，已回滚 config.json")
                return False
        else:
            if st_changed:
                atomic_write_json(STATE_FILE, state, mode=0o600)
    elif cfg_changed and restart_singbox:
        chk = subprocess.run([SINGBOX_BIN, "check", "-c", CONFIG_FILE, "-c", RELAY_FILE], capture_output=True, text=True, timeout=15)
        if chk.returncode != 0:
            if old_cfg_text is not None:
                atomic_write_text(CONFIG_FILE, old_cfg_text, mode=0o600)
            error(f"config.json 校验失败已回滚: {chk.stderr or chk.stdout}")
            return False
        subprocess.run(["systemctl", "restart", "sing-box"], capture_output=True, text=True, timeout=20)
        time.sleep(1.5)

    success("网络加速配置已应用并持久化完成！")
    return True


def cmd_net_boost():
    if not apply_network_boost(restart_singbox=True):
        sys.exit(1)


def cmd_home_set(hid, raw_uri):
    state = bootstrap_state()
    hps = state.get("home_proxies", {})
    if hid not in hps:
        error(f"未找到家宽 ID: {hid} (当前可用: {', '.join(hps.keys()) or '无'})")
        sys.exit(1)
    spec = parse_home_uri(raw_uri)
    if not spec:
        error(f"无效的出口地址 (仅支持 socks5:// / socks:// / ss://): {raw_uri}")
        sys.exit(1)
    info(f"正在检测新家宽/中转出口连通性 ({spec['outbound_type']} -> {spec['server']}:{spec['port']})...")
    probe = probe_home_spec(spec)
    if probe.get("ok"):
        success(
            f"连通正常！TCP延迟={probe['tcp_ms']:.1f}ms | 出口={probe['ip_info']} | "
            f"Google地区={probe['google_country']} | UDP={'支持' if probe['udp_ok'] else '不支持'}"
        )
    else:
        warn(f"连通性检测告警: {probe.get('error')}（将继续更新配置）")
    new_state = copy.deepcopy(state)
    target_hp = new_state["home_proxies"][hid]
    target_hp["outbound_type"] = spec["outbound_type"]
    target_hp["server"] = spec["server"]
    target_hp["port"] = int(spec["port"])
    target_hp["method"] = spec.get("method", "")
    target_hp["username"] = spec.get("username", "")
    target_hp["password"] = spec.get("password", "")
    if not apply_state(new_state):
        error("更新家宽出口配置失败")
        sys.exit(1)
    success(f"已将 [{target_hp['name']}] ({hid}) 出口更换为 {spec['server']}:{spec['port']}")
    urls = export_all(new_state)
    print_export_urls(urls)


def main():
    if len(sys.argv) < 2:
        print("Usage: sb_ext.py <bootstrap|quick-setup|net-boost|quota|warp-menu|warp-fix|home-add|home-manage|home-set|export-clash|export|view-extra|status|serve-http>")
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
        p.add_argument("--with-direct", action="store_true")
        p.add_argument("--direct-name", default="原生直连")
        p.add_argument("--no-boost", action="store_true")
        p.add_argument("--http-port", type=int, default=None)
        p.add_argument("--quota-gb", type=float, default=0.0)
        p.add_argument("--quota-mode", choices=list(QUOTA_MODES), default="both")
        p.add_argument("--quota-unit", choices=list(QUOTA_UNITS), default="gib")
        p.add_argument("--quota-reset-day", type=int, default=0)
        p.add_argument("--quota-expire", default="")
        p.add_argument("--quota-enforce", action="store_true")
        cmd_quick_setup(p.parse_args(sys.argv[2:]))
    elif cmd == "net-boost":
        cmd_net_boost()
    elif cmd == "quota":
        cmd_quota(sys.argv[2:])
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
    elif cmd == "home-set":
        if len(sys.argv) < 4:
            error("Usage: sb_ext.py home-set <home-id> <socks5://...|ss://...>")
            sys.exit(1)
        cmd_home_set(sys.argv[2], sys.argv[3])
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
