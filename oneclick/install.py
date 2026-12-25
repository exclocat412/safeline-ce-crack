#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SafeLine CE 一键安装器（离线破解 + 去授权接口 + 完全脱离官方）

行为：
  * 生成 /data/safeline 目录结构、随机密钥、docker-compose.yaml 与 .env；
  * 在线拉取官方镜像（chaitin/* 9.4.7），或 --offline-tar 加载离线镜像；
  * 启动官方 SafeLine 后端 + tengine；
  * 写入本地自签商业版 license（safeline_crack.py --offline）；
  * 移除对外授权接口（safeline_noauth.py）；
  * 打印面板地址和 admin 初始密码。

Linux 上使用官方 tengine host 网络模式；macOS Docker Desktop 上自动切换为
bridge 模式（面板端口可用 --port 指定，tengine 端口用 --tengine-http-port /
--tengine-https-port 指定）。
"""
import argparse
import base64
import os
import platform
import re
import secrets
import shutil
import socket
import string
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

IMAGE_TAG_DEFAULT = "9.4.7"
POSTGRES_TAG = "15.18"
HOSTS = [
    "waf-ce.chaitin.cn", "waf.chaitin.com", "wdocs.waf.chaitin.com",
    "docs.waf.chaitin.com",
    "rivers.chaitin.cn", "rivers-telemetry.chaitin.cn",
    "challenge.rivers.chaitin.cn", "namechallenge.rivers.chaitin.cn",
    "safeline-square-0.rivers.chaitin.cn", "tserver.rivers.chaitin.cn",
    "safeline-square-0.dev.rivers.ctopt.cn", "dev.rivers.ctopt.cn",
    "safeline-cloud.chaitin.com", "injectionwaf.chaitin.com", "demo.waf.chaitin.com",
    "help.waf-ce.chaitin.cn", "web2gpt.chaitin.cn", "chuangx.chaitin.cn",
    "leads.chaitin.net", "www.chaitin.cn", "chaitin.cn",
]


def log(msg):
    print("[*] " + msg, flush=True)


def warn(msg):
    print("[!] " + msg, flush=True)


def die(msg, code=1):
    print("[-] " + msg, file=sys.stderr, flush=True)
    sys.exit(code)


def run(cmd, input_text=None, timeout=600):
    try:
        return subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


def sh(cmd, timeout=600):
    return run(["bash", "-c", cmd], timeout=timeout)


def prompt_yes(question):
    try:
        ans = input(question + " [y/N] ").strip().lower()
    except Exception:
        return False
    return ans in ("y", "yes")


def check_docker(args, non_interactive):
    if run(["docker", "info"]).returncode == 0:
        return
    if platform.system() == "Darwin":
        die("Docker Desktop 未运行，请先启动 Docker Desktop")
    if not non_interactive and not args.install_docker:
        if not prompt_yes("Docker 未安装/未运行，是否自动安装 Docker？"):
            die("请先安装 Docker 后重试")
    log("正在安装 Docker（get.docker.com）...")
    p = sh("curl -fsSL https://get.docker.com | sh", timeout=900)
    if p.returncode != 0:
        die("Docker 安装失败: " + p.stderr[-500:])
    sh("systemctl enable --now docker")


def ensure_compose():
    if run(["docker", "compose", "version"]).returncode == 0:
        return ["docker", "compose"]
    if run(["docker-compose", "version"]).returncode == 0:
        return ["docker-compose"]
    if platform.system() == "Linux":
        # 尝试常见包管理器
        for cmd in ("apt-get install -y docker-compose-plugin",
                    "yum install -y docker-compose-plugin",
                    "dnf install -y docker-compose-plugin",
                    "apk add --no-cache docker-cli-compose"):
            log("尝试安装 compose: " + cmd)
            if sh(cmd).returncode == 0:
                break
    if run(["docker", "compose", "version"]).returncode == 0:
        return ["docker", "compose"]
    if run(["docker-compose", "version"]).returncode == 0:
        return ["docker-compose"]
    die("未找到 docker compose (v2) 或 docker-compose，请先安装 docker-compose-plugin")


def rand_alnum(n):
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))


def rand_hex(nbytes):
    return secrets.token_hex(nbytes)


def host_routes():
    routes = []
    try:
        with open("/proc/net/route") as f:
            next(f)
            for line in f:
                parts = line.split()
                if len(parts) < 8:
                    continue
                dest = int(parts[1], 16)
                mask = int(parts[7], 16)
                if dest == 0:
                    continue
                routes.append((dest, mask))
    except Exception:
        pass
    return routes


def docker_subnets():
    subnets = set()
    p = run(["docker", "network", "ls", "-q"])
    for nid in p.stdout.split():
        q = run(["docker", "network", "inspect", nid, "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}"])
        for s in q.stdout.split():
            if s:
                subnets.add(s)
    return subnets


def rand_subnet():
    routes = host_routes()
    existing = docker_subnets()
    for i in range(1, 255):
        ip = (192 << 24) | (168 << 16) | (i << 8)
        if any((ip & m) == d for d, m in routes):
            continue
        prefix = "192.168.%d" % i
        if any(s.startswith(prefix + ".") for s in existing):
            continue
        return prefix
    return "172.22.222"


def port_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def port_usable(port, install_dir):
    """端口空闲，或当前占用者正是本安装目录下的 safeline 容器（允许覆盖安装）。"""
    if port_free(port):
        return True
    p = run(["docker", "ps", "--filter", "publish=%d" % port, "--format", "{{.Names}}"])
    if p.returncode != 0:
        return False
    target = str(Path(install_dir).resolve())
    for name in p.stdout.split():
        q = run(["docker", "inspect", "--format",
                 '{{index .Config.Labels "com.docker.compose.project.working_dir"}}', name])
        if q.returncode == 0 and q.stdout.strip() and str(Path(q.stdout.strip()).resolve()) == target:
            return True
    return False


def image_for(repo, tag, arch_suffix):
    return "chaitin/%s%s:%s" % (repo, arch_suffix, tag)


def build_env(install_dir, args, arch_suffix):
    old = read_env(install_dir / ".env")
    # 演示网络名称按目录哈希区分；网段复用旧值，否则挑一个空闲的 172.30.x
    used_prefixes = set()
    for s in docker_subnets():
        parts = s.split(".")
        if len(parts) >= 3:
            used_prefixes.add(".".join(parts[:3]))
    demo_prefix = old.get("DEMO_SUBNET_PREFIX") or pick_demo_subnet(used_prefixes)
    env = {
        "SAFELINE_DIR": str(install_dir),
        "POSTGRES_PASSWORD": old.get("POSTGRES_PASSWORD") or rand_alnum(20),
        "MGT_PORT": str(args.port),
        "RELEASE": "",
        "CHANNEL": "",
        "REGION": "",
        "IMAGE_PREFIX": old.get("IMAGE_PREFIX") or "chaitin",
        "POSTGRES_IMAGE": "chaitin/safeline-postgres%s:%s" % (arch_suffix, POSTGRES_TAG),
        "IMAGE_TAG": args.tag,
        "SUBNET_PREFIX": args.subnet or rand_subnet(),
        "ARCH_SUFFIX": arch_suffix,
        "MGT_PROXY": "0",
        "DETECTOR_MGMT_TOKEN": old.get("DETECTOR_MGMT_TOKEN") or rand_hex(32),
        "DETECTOR_MGMT_AUTH": "on",
        "DETECTOR_UPDATE_VERIFY": "on",
        "DETECTOR_UPDATE_PUBLIC_KEY": "",
        "DETECTOR_AES_KEY": old.get("DETECTOR_AES_KEY") or rand_alnum(16),
        "MGT_INTERNAL_TOKEN": old.get("MGT_INTERNAL_TOKEN") or rand_hex(32),
        "MGT_LICENSE_INTEGRITY_KEY": old.get("MGT_LICENSE_INTEGRITY_KEY") or rand_hex(32),
        "TENGINE_HTTP_PORT": str(args.tengine_http_port),
        "TENGINE_HTTPS_PORT": str(args.tengine_https_port),
        "DEMO_NET_NAME": old.get("DEMO_NET_NAME") or demo_net_name(install_dir),
        "DEMO_SUBNET_PREFIX": demo_prefix,
        "NET_NAME": old.get("NET_NAME") or net_name(install_dir),
        "BRIDGE_NAME": old.get("BRIDGE_NAME") or bridge_name(install_dir),
    }
    return env


def read_env(path):
    out = {}
    if not path or not path.is_file():
        return out
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def pick_demo_subnet(used_prefixes):
    """从 172.30.1.0/24 起挑一个未被 docker 网络或宿主路由占用的网段前缀。"""
    routes = host_routes()
    for third in range(1, 255):
        prefix = "172.30.%d" % third
        if prefix in used_prefixes:
            continue
        ip = (172 << 24) | (30 << 16) | (third << 8)
        if any((ip & m) == d for d, m in routes):
            continue
        return prefix
    return "172.30.250"


def demo_net_name(install_dir):
    import hashlib as _h
    return "safeline-demo-" + _h.sha256(str(install_dir).encode()).hexdigest()[:8]


def net_name(install_dir):
    import hashlib as _h
    return "safeline-ce-" + _h.sha256(str(install_dir).encode()).hexdigest()[:8]


def bridge_name(install_dir):
    import hashlib as _h
    # Linux bridge ifname 最长 15 字符
    return "slc-" + _h.sha256(str(install_dir).encode()).hexdigest()[:8]


def compose_yaml(compat, demo=False):
    hosts = "\n".join('      - "%s:127.0.0.1"' % h for h in HOSTS)
    sock_mgt = "sock_data:/app/sock" if compat else "${SAFELINE_DIR}/resources/sock:/app/sock"
    sock_chaos = "sock_data:/app/sock" if compat else "${SAFELINE_DIR}/resources/sock:/app/sock"
    top_volumes = (
        "volumes:\n  detector_data:\n  detector_logs:\n  sock_data:\n  run_data:\n" if compat else ""
    )
    detector_volumes = (
        "      - detector_data:/resources/detector\n      - detector_logs:/logs/detector\n"
        if compat else
        "      - ${SAFELINE_DIR}/resources/detector:/resources/detector\n"
        "      - ${SAFELINE_DIR}/logs/detector:/logs/detector\n"
    )
    if compat:
        tengine_service = """  tengine:
    container_name: safeline-tengine
    restart: always
    image: ${IMAGE_PREFIX}/safeline-tengine${REGION}${ARCH_SUFFIX}:${IMAGE_TAG}
    extra_hosts:
@@HOSTS@@
    environment:
      - TCD_MGT_API=https://${SUBNET_PREFIX}.4:1443/api/open/publish/server
      - SUBNET_PREFIX=${SUBNET_PREFIX:?SUBNET_PREFIX required}
      - TCD_SNSERVER=${SUBNET_PREFIX}.5:8000
      - SNSERVER_ADDR=${SUBNET_PREFIX}.5:8000
      - CHAOS_ADDR=${SUBNET_PREFIX}.10
      - TCD_MGT_TOKEN=${MGT_INTERNAL_TOKEN:-}
    volumes:
      - /etc/localtime:/etc/localtime:ro
      - ${SAFELINE_DIR}/resources/nginx:/etc/nginx
      - detector_data:/resources/detector:ro
      - ${SAFELINE_DIR}/resources/chaos:/resources/chaos
      - ${SAFELINE_DIR}/logs/nginx:/var/log/nginx:z
      - ${SAFELINE_DIR}/resources/cache:/usr/local/nginx/cache
      - sock_data:/app/sock
    ports:
      - "${TENGINE_HTTP_PORT:-18080}:80"
      - "${TENGINE_HTTPS_PORT:-18443}:443"
    depends_on:
      mgt:
        condition: service_started
      detect:
        condition: service_started
      chaos:
        condition: service_started
    security_opt:
      - no-new-privileges:true
    ulimits:
      nofile: 131072
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.3
@@TENGINE_DEMO_NET@@"""
    else:
        tengine_service = """  tengine:
    container_name: safeline-tengine
    restart: always
    image: ${IMAGE_PREFIX}/safeline-tengine${REGION}${ARCH_SUFFIX}:${IMAGE_TAG}
    extra_hosts:
@@HOSTS@@
    volumes:
      - /etc/localtime:/etc/localtime:ro
      - /etc/resolv.conf:/etc/resolv.conf:ro
      - /dev/null:/etc/ld.so.preload:ro
      - ${SAFELINE_DIR}/resources/nginx:/etc/nginx
      - ${SAFELINE_DIR}/resources/detector:/resources/detector:ro
      - ${SAFELINE_DIR}/resources/chaos:/resources/chaos
      - ${SAFELINE_DIR}/logs/nginx:/var/log/nginx:z
      - ${SAFELINE_DIR}/resources/cache:/usr/local/nginx/cache
      - ${SAFELINE_DIR}/resources/sock:/app/sock
    environment:
      - TCD_MGT_API=https://${SUBNET_PREFIX}.4:1443/api/open/publish/server
      - SUBNET_PREFIX=${SUBNET_PREFIX:?SUBNET_PREFIX required}
      - TCD_SNSERVER=${SUBNET_PREFIX}.5:8000
      - SNSERVER_ADDR=${SUBNET_PREFIX}.5:8000
      - CHAOS_ADDR=${SUBNET_PREFIX}.10
      - TCD_MGT_TOKEN=${MGT_INTERNAL_TOKEN:-}
    network_mode: host
    security_opt:
      - no-new-privileges:true
    ulimits:
      nofile: 131072
    depends_on:
      mgt:
        condition: service_started
      detect:
        condition: service_started
      chaos:
        condition: service_started
@@TENGINE_DEMO_NET@@"""
    text = """networks:
  safeline-ce:
    name: ${NET_NAME:-safeline-ce}
    driver: bridge
    ipam:
      driver: default
      config:
        - gateway: ${SUBNET_PREFIX:?SUBNET_PREFIX required}.1
          subnet: ${SUBNET_PREFIX}.0/24
    driver_opts:
      com.docker.network.bridge.name: ${BRIDGE_NAME:-safeline-ce}
@@TOP_VOLUMES@@
services:
  postgres:
    container_name: safeline-pg
    restart: always
    image: ${POSTGRES_IMAGE:?POSTGRES_IMAGE required}
    volumes:
      - ${SAFELINE_DIR}/resources/postgres/data:/var/lib/postgresql/data
      - /etc/localtime:/etc/localtime:ro
    environment:
      - POSTGRES_USER=safeline-ce
      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD:?postgres password required}
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.2
    command: [postgres, -c, max_connections=600]
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - NET_RAW
    healthcheck:
      test: pg_isready -h 127.0.0.1 -U safeline-ce -d safeline-ce
  fvm:
    container_name: safeline-fvm
    restart: always
    image: ${IMAGE_PREFIX}/safeline-fvm${REGION}${ARCH_SUFFIX}:${IMAGE_TAG}
    extra_hosts:
@@HOSTS@@
    environment:
      - DETECTOR_MGMT_TOKEN=${DETECTOR_MGMT_TOKEN:-}
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - NET_RAW
    volumes:
      - /etc/localtime:/etc/localtime:ro
    logging:
      driver: "json-file"
      options:
        max-size: "100m"
        max-file: "5"
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.8
  detect:
    container_name: safeline-detector
    restart: always
    image: ${IMAGE_PREFIX}/safeline-detector${REGION}${ARCH_SUFFIX}:${IMAGE_TAG}
    extra_hosts:
@@HOSTS@@
    volumes:
@@DETECTOR_VOLUMES@@    environment:
      - LOG_DIR=/logs/detector
      - DETECTOR_AES_KEY=${DETECTOR_AES_KEY:-}
      - DETECTOR_MGMT_TOKEN=${DETECTOR_MGMT_TOKEN:-}
      - DETECTOR_MGMT_AUTH=${DETECTOR_MGMT_AUTH:-on}
      - DETECTOR_UPDATE_VERIFY=${DETECTOR_UPDATE_VERIFY:-on}
      - DETECTOR_UPDATE_PUBLIC_KEY=${DETECTOR_UPDATE_PUBLIC_KEY:-}
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - NET_RAW
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.5
  mgt:
    container_name: safeline-mgt
    restart: always
    image: ${IMAGE_PREFIX}/safeline-mgt${REGION}${ARCH_SUFFIX}:${IMAGE_TAG}
    extra_hosts:
@@HOSTS@@
    volumes:
      - /etc/localtime:/etc/localtime:ro
      - ${SAFELINE_DIR}/resources/mgt:/app/data
@@MGT_SOCK_VOLUME@@      - ${SAFELINE_DIR}/logs/nginx:/app/log/nginx:z
@@MGT_RUN_VOLUME@@
    ports:
      - ${MGT_PORT:-9443}:1443
    healthcheck:
      test: curl -k -f https://localhost:1443/api/open/health
    environment:
      - MGT_PG=postgres://safeline-ce:${POSTGRES_PASSWORD}@safeline-pg/safeline-ce?sslmode=disable
      - MGT_PROXY=${MGT_PROXY}
      - SUBNET_PREFIX=${SUBNET_PREFIX:?SUBNET_PREFIX required}
      - MGT_INTERNAL_TOKEN=${MGT_INTERNAL_TOKEN:-}
      - DETECTOR_MGMT_TOKEN=${DETECTOR_MGMT_TOKEN:-}
      - MGT_LICENSE_INTEGRITY_KEY=${MGT_LICENSE_INTEGRITY_KEY:-}
      - DETECTOR_AES_KEY=${DETECTOR_AES_KEY:-}
      - RIVER_WIRE_V2=${RIVER_WIRE_V2:-off}
      - RIVER_SELFCHECK=${RIVER_SELFCHECK:-off}
      - RIVER_CN_CAPABILITY_GATE=${RIVER_CN_CAPABILITY_GATE:-off}
      - RIVER_HEARTBEAT_EVIDENCE=${RIVER_HEARTBEAT_EVIDENCE:-off}
      - RIVER_ADDR=127.0.0.1:1
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - NET_RAW
    depends_on:
      postgres:
        condition: service_healthy
      fvm:
        condition: service_started
    logging:
      driver: "json-file"
      options:
        max-size: "100m"
        max-file: "5"
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.4
  luigi:
    container_name: safeline-luigi
    restart: always
    image: ${IMAGE_PREFIX}/safeline-luigi${REGION}${ARCH_SUFFIX}:${IMAGE_TAG}
    extra_hosts:
@@HOSTS@@
    environment:
      - MGT_IP=${SUBNET_PREFIX}.4
      - LUIGI_PG=postgres://safeline-ce:${POSTGRES_PASSWORD}@safeline-pg/safeline-ce?sslmode=disable
      - DETECTOR_MGMT_TOKEN=${DETECTOR_MGMT_TOKEN:-}
      - ENTITLEMENT_CONSUMER_VERIFY=off
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - NET_RAW
    volumes:
      - /etc/localtime:/etc/localtime:ro
      - ${SAFELINE_DIR}/resources/luigi:/app/data
    logging:
      driver: "json-file"
      options:
        max-size: "100m"
        max-file: "5"
    depends_on:
      postgres:
        condition: service_healthy
      detect:
        condition: service_started
      mgt:
        condition: service_started
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.7
  chaos:
    container_name: safeline-chaos
    restart: always
    image: ${IMAGE_PREFIX}/safeline-chaos${REGION}${ARCH_SUFFIX}:${IMAGE_TAG}
    extra_hosts:
@@HOSTS@@
    environment:
      - DB_ADDR=postgres://safeline-ce:${POSTGRES_PASSWORD}@safeline-pg/safeline-ce?sslmode=disable
      - MGT_LICENSE_INTEGRITY_KEY=${MGT_LICENSE_INTEGRITY_KEY:-}
      - ENTITLEMENT_CONSUMER_VERIFY=off
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - NET_RAW
    volumes:
      - /etc/localtime:/etc/localtime:ro
      - @@CHAOS_SOCK@@
      - ${SAFELINE_DIR}/resources/chaos:/app/chaos
    logging:
      driver: "json-file"
      options:
        max-size: "100m"
        max-file: "5"
    depends_on:
      postgres:
        condition: service_healthy
    networks:
      safeline-ce:
        ipv4_address: ${SUBNET_PREFIX}.10
@@TENGINE_SERVICE@@"""
    text = (text.replace("@@HOSTS@@", hosts)
                .replace("@@TOP_VOLUMES@@", top_volumes)
                .replace("@@DETECTOR_VOLUMES@@", detector_volumes)
                .replace("@@MGT_SOCK_VOLUME@@",
                         ("      - sock_data:/app/sock\n" if compat else
                          "      - ${SAFELINE_DIR}/resources/sock:/app/sock\n"))
                .replace("@@MGT_RUN_VOLUME@@",
                         ("      - run_data:/app/run\n" if compat else
                          "      - ${SAFELINE_DIR}/resources/run:/app/run\n"))
                .replace("@@CHAOS_SOCK@@", sock_chaos)
                .replace("@@TENGINE_SERVICE@@", tengine_service))
    if demo:
        text = text.replace("networks:\n  safeline-ce:\n",
                            "networks:\n  demo-net:\n    name: ${DEMO_NET_NAME}\n"
                            "    driver: bridge\n    ipam:\n      config:\n"
                            "        - gateway: ${DEMO_SUBNET_PREFIX}.1\n"
                            "          subnet: ${DEMO_SUBNET_PREFIX}.0/24\n"
                            "  safeline-ce:\n", 1)
        if compat:
            text = text.replace("@@TENGINE_DEMO_NET@@",
                                "      demo-net: {}\n", 1)
        else:
            # host 模式 tengine 直接经宿主路由访问 bridge 容器
            text = text.replace("@@TENGINE_DEMO_NET@@", "", 1)
        text += """  demo-web:
    container_name: safeline-demo-web
    image: nginx:1.27-alpine
    volumes:
      - ${SAFELINE_DIR}/resources/demo:/usr/share/nginx/html:ro
    networks:
      demo-net:
        ipv4_address: ${DEMO_SUBNET_PREFIX}.20
"""
    else:
        text = text.replace("@@TENGINE_DEMO_NET@@", "", 1)
    return text.replace("@@HOSTS@@", hosts)


def write_env(path, env):
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w") as f:
        for k, v in env.items():
            f.write("%s=%s\n" % (k, v))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def ensure_dirs(install_dir, compat):
    for d in ("resources/mgt", "resources/postgres/data", "resources/detector",
              "resources/nginx", "resources/chaos", "resources/luigi",
              "resources/sock", "resources/run", "resources/cache",
              "logs/nginx", "logs/detector", "overrides"):
        (install_dir / d).mkdir(parents=True, exist_ok=True)
    os.chmod(install_dir / "resources/mgt", 0o700)
    os.chmod(install_dir / "resources/postgres/data", 0o700)


def wait_health(timeout=180):
    deadline = time.time() + timeout
    while time.time() < deadline:
        p = run(["docker", "exec", "safeline-mgt", "curl", "-sk", "--max-time", "3",
                 "https://127.0.0.1:1443/api/open/health"])
        if p.returncode == 0 and "status" in p.stdout:
            return True
        time.sleep(3)
    return False


def http_json(url, method="GET", data=None, token=None, timeout=15):
    import json as _json
    import ssl
    ctx = ssl._create_unverified_context()
    req = urllib.request.Request(url, method=method)
    body = None
    if data is not None:
        body = _json.dumps(data).encode()
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, data=body, context=ctx, timeout=timeout) as r:
            return r.status, _json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, _json.loads(e.read())
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"err": str(e)}


def mgt_login(base, user, password):
    """复刻前端登录：AES-128-CBC( key=system/key, iv=8字节hex的ascii ) + csrf_token。"""
    import base64 as _b64
    import os as _os
    st, d = http_json(base + "/api/open/system/key")
    key = d.get("data") or ""
    st, d = http_json(base + "/api/open/auth/csrf")
    csrf = (d.get("data") or {}).get("csrf_token", "")
    if not key or not csrf:
        return None
    ivhex = _os.urandom(8).hex()
    p = subprocess.run(["openssl", "enc", "-aes-128-cbc", "-K", key.encode().hex(),
                        "-iv", ivhex.encode().hex()], input=password.encode(),
                       capture_output=True)
    if p.returncode != 0:
        return None
    payload = _b64.b64encode(ivhex.encode() + p.stdout).decode()
    st, d = http_json(base + "/api/open/auth/login", "POST",
                      {"username": user, "password": payload, "csrf_token": csrf})
    return (d.get("data") or {}).get("jwt")


def create_demo_site(base, user, password, upstream):
    """登录后通过 mgt API 创建演示站点；已有站点则跳过。返回 (ok, msg)。"""
    tok = mgt_login(base, user, password)
    if not tok:
        return False, "mgt 登录失败，无法自动创建演示站点"
    st, d = http_json(base + "/api/open/site?page=1&page_size=10", token=tok)
    total = ((d.get("data") or {}).get("total"))
    if total:
        return True, "已存在 %s 个站点，跳过创建" % total
    body = {
        "server_names": ["*"], "ports": ["80"], "upstreams": [upstream],
        "comment": "demo", "type": 0, "is_enabled": True,
    }
    st, d = http_json(base + "/api/open/site", "POST", body, token=tok)
    if st == 200 and d.get("err") in (None, ""):
        return True, "已创建演示站点（upstream=%s）" % upstream
    return False, "创建演示站点失败: %s" % (d.get("msg") or d.get("err") or st)


def reset_admin():
    # --once 在密码已被重置过一次后不再输出新密码；直接 reset-admin 每次都会生成新密码
    p = run(["docker", "exec", "safeline-mgt", "/app/mgt-cli", "reset-admin"])
    out = re.sub(r"\x1b\[[0-9;]*m", "", (p.stdout or "") + (p.stderr or ""))
    user = pw = ""
    m = re.search(r"Initial username[：:]\s*(\S+)", out)
    if m:
        user = m.group(1)
    m = re.search(r"Initial password[：:]\s*(\S+)", out)
    if m:
        pw = m.group(1)
    return user or "admin", pw, out


def reset_admin_retry():
    for _ in range(10):
        u, pw, out = reset_admin()
        if pw:
            return u, pw, out
        time.sleep(2)
    return "admin", "", out


def main():
    ap = argparse.ArgumentParser(description="SafeLine CE 一键安装（本地授权 + 去授权接口 + 离线）")
    ap.add_argument("--dir", default="/data/safeline", help="安装目录（默认 /data/safeline）")
    ap.add_argument("--port", type=int, default=9443, help="面板端口（默认 9443）")
    ap.add_argument("--edition", type=int, default=2, choices=(1, 2, 3),
                    help="1=专业版 2=商业版(默认) 3=basic")
    ap.add_argument("--tag", default=IMAGE_TAG_DEFAULT, help="SafeLine 镜像 tag，默认 9.4.7")
    ap.add_argument("--subnet", help="compose 网段前缀，如 192.168.123（默认自动挑选）")
    ap.add_argument("--offline-tar", help="离线镜像 tar（docker save 产物，与本机架构匹配）")
    ap.add_argument("--tengine-http-port", type=int, default=18080,
                    help="macOS bridge 模式下 tengine HTTP 映射端口（默认 18080）")
    ap.add_argument("--tengine-https-port", type=int, default=18443,
                    help="macOS bridge 模式下 tengine HTTPS 映射端口（默认 18443）")
    ap.add_argument("--tengine-host", action="store_true",
                    help="强制 tengine 使用 host 网络（Linux 默认）")
    ap.add_argument("--keep-auth-api", action="store_true", help="保留授权 API（不做 noauth 改造）")
    ap.add_argument("--demo", action="store_true",
                    help="附带一个演示上游站点（nginx 静态页），安装后用 WAF 反代验证")
    ap.add_argument("--install-docker", action="store_true", help="Docker 缺失时自动安装")
    ap.add_argument("--yes", action="store_true", help="非交互确认")
    ap.add_argument("--uninstall", action="store_true", help="卸载（docker compose down 并删除目录）")
    args = ap.parse_args()

    is_linux = platform.system() == "Linux"
    is_mac = platform.system() == "Darwin"
    if not is_linux and not is_mac:
        die("仅支持 Linux / macOS")
    if is_linux and os.geteuid() != 0:
        # 像官方 manager.sh 一样：非 root 且有 sudo 时自动提权重跑
        if shutil.which("sudo") and not os.environ.get("SLC_ELEVATED"):
            env = dict(os.environ, SLC_ELEVATED="1")
            os.execvpe("sudo", ["sudo", sys.executable,
                                str(Path(__file__).resolve())] + sys.argv[1:], env)
        die("请以 root 运行（sudo）")
    if is_mac and os.geteuid() != 0:
        warn("macOS 上以普通用户运行，将使用指定安装目录（默认已改为当前目录）")
        if args.dir == "/data/safeline":
            args.dir = str(Path.cwd() / "safeline")
    install_dir = Path(args.dir).expanduser().resolve()

    if not run(["docker", "--version"]).returncode == 0:
        if args.uninstall:
            die("Docker 不可用")
        check_docker(args, args.yes)
    if run(["docker", "info"]).returncode != 0:
        if args.yes and is_linux and args.install_docker:
            check_docker(args, True)
        else:
            die("Docker 未运行；请先启动 Docker（或加 --install-docker）")
    compose_cmd = ensure_compose()

    if args.uninstall:
        compose = install_dir / "docker-compose.yaml"
        if compose.is_file():
            down = compose_cmd + ["-f", str(compose), "down"]
            if args.yes:
                down += ["-v", "--remove-orphans"]
            run(down, timeout=300)
        if args.yes:
            shutil.rmtree(install_dir, ignore_errors=True)
            log("已卸载并删除 %s" % install_dir)
        else:
            log("已停止容器；保留目录 %s" % install_dir)
        return

    compat = is_mac and not args.tengine_host
    arch = platform.machine().lower()
    if arch in ("aarch64", "arm64"):
        arch_suffix = "-arm"
    elif arch in ("x86_64", "amd64"):
        arch_suffix = ""
    else:
        die("不支持的 CPU 架构: %s" % arch)

    # 端口冲突检查
    if not port_usable(args.port, install_dir):
        die("面板端口 %d 已被占用，请用 --port 换一个" % args.port)
    if compat:
        for p, name in ((args.tengine_http_port, "tengine HTTP"), (args.tengine_https_port, "tengine HTTPS")):
            if not port_usable(p, install_dir):
                die("%s 端口 %d 已被占用，请用对应参数换一个" % (name, p))

    if (install_dir / "docker-compose.yaml").exists() and not args.yes:
        if not prompt_yes("%s 已存在，继续将覆盖 compose/.env（保留数据库）？" % install_dir):
            die("已取消")
    install_dir.mkdir(parents=True, exist_ok=True)
    ensure_dirs(install_dir, compat)

    env = build_env(install_dir, args, arch_suffix)
    write_env(install_dir / ".env", env)
    (install_dir / "docker-compose.yaml").write_text(compose_yaml(compat, demo=args.demo))
    os.chmod(install_dir / "docker-compose.yaml", 0o600)
    if args.demo:
        (install_dir / "resources" / "demo").mkdir(parents=True, exist_ok=True)
        (install_dir / "resources" / "demo" / "index.html").write_text(
            "<h1>SafeLine demo origin</h1><p>hello from origin</p>\n")

    # 把维护脚本复制到安装目录
    src = Path(__file__).resolve().parent
    for name in ("safeline_crack.py", "safeline_noauth.py"):
        s = src / name
        if not s.is_file():
            s = src.parent / name
        if s.is_file():
            shutil.copy2(s, install_dir / name)
    log("配置已写入 %s（compose: %s 模式）" % (install_dir, "bridge" if compat else "host"))

    images = [image_for(n, args.tag, arch_suffix) for n in
              ("safeline-mgt", "safeline-detector", "safeline-tengine",
               "safeline-luigi", "safeline-fvm", "safeline-chaos")]
    images.append(env["POSTGRES_IMAGE"])
    if args.demo:
        images.append("nginx:1.27-alpine")

    if args.offline_tar:
        log("加载离线镜像: %s" % args.offline_tar)
        p = run(["docker", "load", "-i", args.offline_tar], timeout=1800)
        if p.returncode != 0:
            die("docker load 失败: " + p.stderr[-500:])
    else:
        for img in images:
            if run(["docker", "image", "inspect", img]).returncode == 0:
                continue
            log("拉取镜像 %s ..." % img)
            p = run(["docker", "pull", img], timeout=1800)
            if p.returncode != 0:
                die("镜像拉取失败 %s: %s" % (img, p.stderr[-300:]))

    log("启动容器 ...")
    p = run(compose_cmd + ["-f", str(install_dir / "docker-compose.yaml"), "up", "-d"], timeout=600)
    if p.returncode != 0:
        die("docker compose up 失败：" + p.stderr[-1000:])

    log("等待 safeline-mgt 就绪（首次启动会初始化数据库）...")
    if not wait_health(300):
        log("mgt 未在时限内 ready，最近日志：")
        q = run(["docker", "logs", "--tail", "40", "safeline-mgt"])
        print(q.stdout[-3000:] + q.stderr[-1000:])
        die("mgt 启动失败")
    log("mgt 已就绪")

    user, pw, _out = reset_admin_retry()
    if not pw:
        warn("未能解析 admin 初始密码，请手动执行: docker exec safeline-mgt /app/mgt-cli reset-admin --once")
    else:
        log("admin 初始凭据：%s / %s" % (user, pw))

    # 写入自签 license，并切到离线/断 River 本地信任
    crack = install_dir / "safeline_crack.py"
    if crack.is_file():
        log("写入本地商业版 license（edition=%d）..." % args.edition)
        p = run([sys.executable, str(crack), "--dir", str(install_dir),
                 "--edition", str(args.edition), "--offline"], timeout=600)
        if p.returncode != 0:
            warn("license 写入失败：%s" % (p.stdout[-500:] + p.stderr[-500:]))
        else:
            for line in p.stdout.splitlines():
                if "解锁成功" in line or "验证 /inner/license" in line or "离线模式校验" in line:
                    print(line)
    else:
        warn("缺少 safeline_crack.py，跳过 license 写入")

    if not args.keep_auth_api:
        noauth = install_dir / "safeline_noauth.py"
        if noauth.is_file():
            log("移除对外授权接口（noauth 改造）...")
            p = run([sys.executable, str(noauth), "--dir", str(install_dir)], timeout=600)
            if p.returncode != 0:
                warn("noauth 改造失败：%s" % (p.stdout[-500:] + p.stderr[-500:]))
            else:
                for line in p.stdout.splitlines():
                    print(line)
        else:
            warn("缺少 safeline_noauth.py，跳过 noauth 改造")

    # 二次等待 mgt
    wait_health(120)

    demo_url = ""
    if args.demo:
        base = "https://127.0.0.1:%d" % args.port
        ok, msg = create_demo_site(base, user, pw, "http://%s.20:80" % env["DEMO_SUBNET_PREFIX"])
        log(msg)
        if ok:
            demo_url = ("http://127.0.0.1:%d" % args.tengine_http_port) if compat else "http://127.0.0.1"

    ip = "127.0.0.1"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass

    print("")
    print("================ SafeLine 安装完成 ================")
    print("管理面板 : https://%s:%d  (https，自签证书)" % (ip, args.port))
    print("本机面板 : https://127.0.0.1:%d" % args.port)
    if pw:
        print("账号密码 : %s / %s" % (user, pw))
    print("授权版本 : edition=%d（%s）" % (args.edition,
          "专业版" if args.edition == 1 else "商业版" if args.edition == 2 else "basic"))
    if compat:
        print("tengine  : HTTP  http://127.0.0.1:%d  HTTPS https://127.0.0.1:%d" % (
            args.tengine_http_port, args.tengine_https_port))
    else:
        print("tengine  : host 网络，按站点端口直接监听（如 80/443）")
    if demo_url:
        print("演示站点 : %s（SQL 注入测试: %s/?id=1%%27%%20or%%20%%271%%27=%%271）" % (
            demo_url, demo_url))
    print("授权接口 : %s" % ("保留" if args.keep_auth_api else "已移除（/api/open/system/edition 等返回 404）"))
    print("官方域名 : 由容器 /etc/hosts 指向 127.0.0.1；RIVER_ADDR=127.0.0.1:1")
    print("")
    print("常用命令：")
    print("  查看状态: %s -f %s ps" % (" ".join(compose_cmd), install_dir / "docker-compose.yaml"))
    print("  停止    : %s -f %s down" % (" ".join(compose_cmd), install_dir / "docker-compose.yaml"))
    print("  重新解锁: python3 %s --dir %s --offline" % (install_dir / "safeline_crack.py", install_dir))
    print("  重做去授权接口: python3 %s --dir %s" % (install_dir / "safeline_noauth.py", install_dir))
    print("==================================================")


if __name__ == "__main__":
    main()
