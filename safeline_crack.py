#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SafeLine（雷池）WAF 社区版「付费版授权解锁」本地研究工具
适用于 9.4.x（验证样本：chaitin/safeline-mgt-arm:9.4.7，官方 latest 同源构建）

原理（详见 README.md）：
  * mgt 的本地 license 记录保存在 Postgres 的 mgt_options(key='license')（旧版本在
    /app/data/mgt.db 的 options 表）。
  * 记录是一个 JSON（license.License），其中 hash = HMAC-SHA256(
        MGT_LICENSE_INTEGRITY_KEY,
        "<code>|<state>|<org_id>|<org_name>|<expired_at>[|<version>]"
        "|<updated_at.Unix>|<timeout>|<conflict>|<river>"
        "|" + backup_detail.String()
    ) 的 hex。
  * MGT_LICENSE_INTEGRITY_KEY 就写在安装目录的 docker-compose .env 里（或作为容器环境变量存在），
    所以本地管理员可以自签任意 edition 的 license。
  * 当 RIVER_CN_CAPABILITY_GATE=off（compose 默认）且 ENTITLEMENT_CONSUMER_VERIFY=off（默认）时，
    mgt 直接采信本地 license 的 Detail.Version 作为 edition，不需要联网签发 entitlement token。

用法（在安装了 SafeLine 的 Docker 宿主机上以 root 运行）:
    python3 safeline_crack.py                 # 自动定位 /data/safeline，解锁到 business(2)
    python3 safeline_crack.py --edition 1     # 专业版(pro)
    python3 safeline_crack.py --dir /data/safeline --key <key>
    python3 safeline_crack.py --revert        # 恢复上一次的 license 记录
    python3 safeline_crack.py --offline       # 同时屏蔽官方域名/云情报/在线校验，完全不接触官方
"""
import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PG_CONTAINER = "safeline-pg"
MGT_CONTAINER = "safeline-mgt"
FALLBACK_KEY = b"9JEf$Ce^V39VbSag"          # licenseIntegrityKey() 在 env 为空时的内置回退 key
BACKUP_NAME = ".safeline-crack-backup.json"
OFFICIAL_HOSTS = [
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
OFFLINE_OPTIONS = {
    "threat_info_config": '{"enable":false,"use_commercial_lib":false,"group_id":1,"rule_id":1}',
    "share_fingerprint": "false",
}


def log(msg):
    print("[*] " + msg, flush=True)


def warn(msg):
    print("[!] " + msg, flush=True)


def die(msg, code=1):
    print("[-] " + msg, file=sys.stderr, flush=True)
    sys.exit(code)


def run(cmd, input_text=None, check=False, timeout=120):
    """执行本机命令，返回 CompletedProcess。cmd 可以是字符串列表。"""
    try:
        p = subprocess.run(cmd, input=input_text, capture_output=True, text=True,
                           timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))
    if check and p.returncode != 0:
        die("命令失败: %s\n%s\n%s" % (" ".join(cmd), p.stdout[-1000:], p.stderr[-1000:]))
    return p


def docker_ok():
    return run(["docker", "info"]).returncode == 0


def container_exists(name):
    return run(["docker", "inspect", name]).returncode == 0


def find_install_dir(explicit):
    if explicit:
        return Path(explicit).expanduser().resolve()
    p = run(["docker", "inspect", "--format",
             '{{index .Config.Labels "com.docker.compose.project.working_dir"}}', MGT_CONTAINER])
    d = p.stdout.strip()
    if p.returncode == 0 and d and d not in ("<no value>", "") and Path(d).is_dir():
        return Path(d)
    for cand in ("/data/safeline", "/opt/safeline", str(Path.home() / "safeline")):
        if Path(cand).is_dir() and any((Path(cand) / f).is_file() for f in
                                       ("docker-compose.yaml", "compose.yaml", ".env")):
            return Path(cand)
    return None


def parse_env_file(path):
    out = {}
    if not path or not path.is_file():
        return out
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k] = v
    return out


def container_env(name):
    p = run(["docker", "exec", name, "env"])
    out = {}
    if p.returncode != 0:
        return out
    for line in p.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def resolve_key(args, install_dir):
    """返回 (key_bytes, source)。复刻 licenseIntegrityKey(): 非空 env 原样作为 ASCII 字节；为空用回退 key。"""
    if args.key:
        k = args.key.strip()
        if len(k) < 16:
            warn("自定义 key 长度 <16，与服务端逻辑可能不一致（正常应为 16 字节或 32/64 位 hex 字符串）")
        return k.encode(), "--key"
    env = container_env(MGT_CONTAINER)
    k = env.get("MGT_LICENSE_INTEGRITY_KEY", "")
    src = "容器环境变量"
    if not k and install_dir:
        k = parse_env_file(install_dir / ".env").get("MGT_LICENSE_INTEGRITY_KEY", "")
        src = ".env"
    k = k.strip()
    if k:
        if len(k) < 16:
            warn("MGT_LICENSE_INTEGRITY_KEY 长度 <16，可能与二进制内部派生逻辑不一致")
        return k.encode(), src
    warn("未找到 MGT_LICENSE_INTEGRITY_KEY，使用二进制内置回退 key（仅当安装时 env 为空）")
    return FALLBACK_KEY, "内置回退 key"


def detail_string(d):
    """复刻 (*license.Detail).String(): code|state|org_id|org_name|expired_at[|version]"""
    s = "%s|%s|%s|%s|%d" % (d["code"], d["state"], d["org_id"], d["org_name"], d["expired_at"])
    if d.get("version", 0) != 0:
        s += "|%d" % d["version"]
    return s


def make_license(key, edition, days):
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    detail = {
        "code": "SL-CE-SUID-CRACKED",
        "version": int(edition),
        "state": "approved",
        "org_id": "safeline-crack",
        "org_name": "SafeLine Cracked",
        "expired_at": int(now.timestamp()) + int(days) * 86400,
    }
    backup_detail = {"code": "", "version": 0, "state": "", "org_id": "", "org_name": "", "expired_at": 0}
    lic = {
        "detail": detail,
        "hash": "",
        "timeout": False,
        "conflict": False,
        "river": False,
        "downgraded": False,
        "version_downgrade": False,
        "updated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "backup_detail": backup_detail,
    }
    # 复刻 signWithKey(): "%s|%d|%t|%t|%t|%s"
    msg = "%s|%d|%s|%s|%s|%s" % (
        detail_string(detail), int(now.timestamp()),
        "false", "false", "false", detail_string(backup_detail),
    )
    lic["hash"] = hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()
    return lic, msg


# ---------- Postgres ----------

def pg_query(sql):
    return run(["docker", "exec", "-i", PG_CONTAINER, "psql", "-U", "safeline-ce",
                "-d", "safeline-ce", "-v", "ON_ERROR_STOP=1", "-tA", "-c", sql])


def pg_license_available():
    p = pg_query("select value from mgt_options where key='license'")
    return p.returncode == 0


def pg_get_license():
    p = pg_query("select value from mgt_options where key='license'")
    return p.stdout.strip() if p.returncode == 0 else ""


def pg_set_license(raw_json):
    tag = "slcj"
    while ("$%s$" % tag) in raw_json:
        tag += "x"
    sql = (
        "INSERT INTO mgt_options (created_at, updated_at, key, value) "
        "VALUES (now(), now(), 'license', $%s$%s$%s$) "
        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();"
        % (tag, raw_json, tag)
    )
    p = run(["docker", "exec", "-i", PG_CONTAINER, "psql", "-U", "safeline-ce",
             "-d", "safeline-ce", "-v", "ON_ERROR_STOP=1"], input_text=sql)
    if p.returncode != 0:
        die("写 Postgres 失败: %s" % p.stderr.strip())


def pg_set_option(key, value):
    tag = "slco"
    while ("$%s$" % tag) in value:
        tag += "x"
    sql = (
        "INSERT INTO mgt_options (created_at, updated_at, key, value) "
        "VALUES (now(), now(), '%s', $%s$%s$%s$) "
        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();"
        % (key, tag, value, tag)
    )
    p = run(["docker", "exec", "-i", PG_CONTAINER, "psql", "-U", "safeline-ce",
             "-d", "safeline-ce", "-v", "ON_ERROR_STOP=1"], input_text=sql)
    if p.returncode != 0:
        die("写 Postgres 选项 %s 失败: %s" % (key, p.stderr.strip()))


def apply_offline_options_pg():
    for k, v in OFFLINE_OPTIONS.items():
        pg_set_option(k, v)
    log("已关闭云威胁情报/指纹共享：%s" % ", ".join(OFFLINE_OPTIONS))


# ---------- SQLite 旧版回退 ----------

def sqlite_set_license(raw_json):
    """旧版本 license 存在 /app/data/mgt.db 的 options 表。需要短暂停 mgt 并改宿主机副本。"""
    tmp = Path(tempfile.mkdtemp(prefix="slc_"))
    try:
        db = tmp / "mgt.db"
        run(["docker", "cp", "%s:/app/data/mgt.db" % MGT_CONTAINER, str(db)], check=True)
        conn = sqlite3.connect(str(db))
        cur = conn.execute("update options set string_value=? where key='license'", (raw_json,))
        if cur.rowcount == 0:
            conn.execute("insert into options(key,string_value,int_value,bool_value) values('license',?,0,0)",
                         (raw_json,))
        conn.commit()
        conn.close()
        run(["docker", "cp", str(db), "%s:/app/data/mgt.db" % MGT_CONTAINER], check=True)
        # 清理旧的 WAL/SHM，避免覆盖后的旧页被重放
        for suffix in ("-wal", "-shm"):
            run(["docker", "exec", MGT_CONTAINER, "rm", "-f", "/app/data/mgt.db" + suffix])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def sqlite_get_license(install_dir):
    tmp = Path(tempfile.mkdtemp(prefix="slc_"))
    try:
        db = tmp / "mgt.db"
        run(["docker", "cp", "%s:/app/data/mgt.db" % MGT_CONTAINER, str(db)], check=True)
        conn = sqlite3.connect(str(db))
        row = conn.execute("select string_value from options where key='license'").fetchone()
        conn.close()
        return row[0] if row else ""
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def sqlite_set_options(option_pairs):
    """旧版本回退：在 mgt 已停止时批量写 options 表。"""
    tmp = Path(tempfile.mkdtemp(prefix="slc_"))
    try:
        db = tmp / "mgt.db"
        run(["docker", "cp", "%s:/app/data/mgt.db" % MGT_CONTAINER, str(db)], check=True)
        conn = sqlite3.connect(str(db))
        for key, value in option_pairs.items():
            cur = conn.execute("update options set string_value=? where key=?", (value, key))
            if cur.rowcount == 0:
                conn.execute(
                    "insert into options(key,string_value,int_value,bool_value) values(?,?,0,0)",
                    (key, value),
                )
        conn.commit()
        conn.close()
        run(["docker", "cp", str(db), "%s:/app/data/mgt.db" % MGT_CONTAINER], check=True)
        for suffix in ("-wal", "-shm"):
            run(["docker", "exec", MGT_CONTAINER, "rm", "-f", "/app/data/mgt.db" + suffix])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------- 环境/门控 ----------

def find_compose_file(install_dir):
    if not install_dir:
        return None
    for f in ("docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml"):
        if (install_dir / f).is_file():
            return f
    return None


def patch_compose_river_addr(install_dir):
    """官方 compose 没把 RIVER_ADDR 传进 mgt 容器，只在 .env 里加没用；这里往 mgt 服务 environment 注入。
    返回是否实际修改了文件。"""
    compose = find_compose_file(install_dir)
    if not compose:
        die("未找到 compose 文件，无法注入 RIVER_ADDR")
    path = install_dir / compose
    lines = path.read_text(errors="replace").splitlines()
    bak = path.with_name(path.name + ".bak-slc")
    if not bak.exists():
        shutil.copy2(path, bak)
    # 定位 safeline-mgt 服务块
    idx = None
    for i, line in enumerate(lines):
        if re.match(r"^\s*container_name:\s*safeline-mgt\s*$", line):
            idx = i
            break
    if idx is None:
        die("compose 中未找到 container_name: safeline-mgt")
    # 找该服务内的 environment:
    j = None
    for i in range(idx + 1, len(lines)):
        s = lines[i].strip()
        if s == "environment:":
            j = i
            break
        # 遇到下一个同缩进的服务级键且已离开 mgt 块（简单判定：顶格/两空格的服务名）
        if re.match(r"^  [A-Za-z0-9_.-]+:\s*$", lines[i]):
            break
    if j is None:
        die("compose 的 safeline-mgt 服务中未找到 environment:")
    env_indent = len(lines[j]) - len(lines[j].lstrip())
    k = j + 1
    while k < len(lines) and (lines[k].strip() == "" or lines[k].lstrip().startswith("#")):
        k += 1
    if k < len(lines) and lines[k].lstrip().startswith("- "):
        item_indent = len(lines[k]) - len(lines[k].lstrip())
        # 已有 RIVER_ADDR 则只替换
        block_end = k
        while block_end < len(lines):
            ln = lines[block_end]
            if ln.strip() and len(ln) - len(ln.lstrip()) <= env_indent:
                break
            block_end += 1
        for t in range(k, block_end):
            if "RIVER_ADDR=" in lines[t]:
                newline = " " * item_indent + "- RIVER_ADDR=127.0.0.1:1"
                if lines[t] != newline:
                    lines[t] = newline
                    path.write_text("\n".join(lines) + "\n")
                    return True
                return False
        lines.insert(j + 1, " " * item_indent + "- RIVER_ADDR=127.0.0.1:1")
    else:
        # 映射写法 environment: { RIVER_ADDR: ... } 或逐行 key: value
        for t in range(j + 1, min(j + 40, len(lines))):
            if "RIVER_ADDR" in lines[t]:
                lines[t] = " " * (env_indent + 2) + "RIVER_ADDR: 127.0.0.1:1"
                path.write_text("\n".join(lines) + "\n")
                return True
        lines.insert(j + 1, " " * (env_indent + 2) + "RIVER_ADDR: 127.0.0.1:1")
    path.write_text("\n".join(lines) + "\n")
    return True


def patch_compose_extra_hosts(install_dir):
    """把官方域名在 mgt/detector/luigi/chaos/fvm 内解析到 127.0.0.1，阻止任何官方出站连接。
    返回是否实际修改了 compose。"""
    compose = find_compose_file(install_dir)
    if not compose:
        die("未找到 compose 文件，无法注入 official hosts 屏蔽")
    path = install_dir / compose
    lines = path.read_text(errors="replace").splitlines()
    bak = path.with_name(path.name + ".bak-slc")
    if not bak.exists():
        shutil.copy2(path, bak)
    targets = ["safeline-mgt", "safeline-detector", "safeline-luigi",
               "safeline-chaos", "safeline-fvm", "safeline-tengine"]
    changed = False
    for cname in targets:
        idx = None
        for i, line in enumerate(lines):
            if re.match(r"^\s*container_name:\s*%s\s*$" % re.escape(cname), line):
                idx = i
                break
        if idx is None:
            continue
        indent = len(lines[idx]) - len(lines[idx].lstrip())
        end = idx + 1
        while end < len(lines):
            l = lines[end]
            if l.strip() == "" or l.lstrip().startswith("#"):
                end += 1
                continue
            if len(l) - len(l.lstrip()) < indent:
                break
            end += 1
        extra_idx = None
        for t in range(idx, end):
            if re.match(r"^\s*extra_hosts:\s*$", lines[t]):
                extra_idx = t
                break
        if extra_idx is None:
            img = None
            for t in range(idx, end):
                if re.match(r"^\s*image:\s*", lines[t]):
                    img = t
                    break
            if img is None:
                continue
            ins = [" " * indent + "extra_hosts:"] + [
                " " * (indent + 2) + '- "%s:127.0.0.1"' % h for h in OFFICIAL_HOSTS
            ]
            lines[img + 1:img + 1] = ins
            changed = True
        else:
            eh_indent = len(lines[extra_idx]) - len(lines[extra_idx].lstrip())
            j = extra_idx + 1
            while j < end:
                l = lines[j]
                if l.strip() and (len(l) - len(l.lstrip()) <= eh_indent):
                    break
                j += 1
            existing_hosts = set()
            for l in lines[extra_idx:j]:
                mm = re.search(r'["\']?([^"\'\s]+):127\.0\.0\.1', l)
                if mm:
                    existing_hosts.add(mm.group(1))
            missing = [h for h in OFFICIAL_HOSTS if h not in existing_hosts]
            if missing:
                add = [" " * (eh_indent + 2) + '- "%s:127.0.0.1"' % h for h in missing]
                lines[j:j] = add
                changed = True
    if changed:
        path.write_text("\n".join(lines) + "\n")
    return changed


def ensure_local_trust(install_dir, keep_river=False, offline=False):
    """默认 compose 已关闭 CN capability gate 和 entitlement 验签；若被显式打开则写回 .env 并重建。

    另外把 RIVER_ADDR 指向一个不可达的本地端口：否则 mgt 会把伪造的 license code 发给官方
    rivers.chaitin.cn 做 ValidateCode，约 2 分钟后官方返回 VALIDATE_CODE_STATE_INVALID，
    license 会被改写成 state=rejected、edition 归 0。断开 river 后本地自签 license 保持 approved。
    """
    env = container_env(MGT_CONTAINER)
    need = {}
    gate = env.get("RIVER_CN_CAPABILITY_GATE", "off").lower()
    ev = env.get("ENTITLEMENT_CONSUMER_VERIFY", "off").lower()
    wire = env.get("RIVER_WIRE_V2", "off").lower()
    if gate not in ("off", "0", "false", ""):
        need["RIVER_CN_CAPABILITY_GATE"] = "off"
    if ev in ("on", "1", "true", "enabled", "enable"):
        need["ENTITLEMENT_CONSUMER_VERIFY"] = "off"
    if wire in ("on", "1", "true"):
        need["RIVER_WIRE_V2"] = "off"
    need_addr = (not keep_river) and env.get("RIVER_ADDR", "").strip() != "127.0.0.1:1"
    need_offline = False
    if offline:
        if not install_dir:
            die("离线模式需要安装目录以修改 compose")
        need_offline = patch_compose_extra_hosts(install_dir)
    if not need and not need_addr and not need_offline:
        return
    warn("需要调整本地信任配置：%s%s%s；将修改配置并重建容器" % (
        need, " RIVER_ADDR=127.0.0.1:1" if need_addr else "",
        " official-hosts→127.0.0.1" if need_offline else ""))
    if not install_dir:
        die("未找到安装目录，无法修改 .env；请手动在 .env 设置上述变量后重建容器")
    if need:
        envfile = install_dir / ".env"
        lines = envfile.read_text(errors="replace").splitlines() if envfile.is_file() else []
        done = set()
        for i, line in enumerate(lines):
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
            if m and m.group(1) in need:
                lines[i] = "%s=%s" % (m.group(1), need[m.group(1)])
                done.add(m.group(1))
        for k, v in need.items():
            if k not in done:
                lines.append("%s=%s" % (k, v))
        envfile.write_text("\n".join(lines) + "\n")
    if need_addr:
        if patch_compose_river_addr(install_dir):
            log("已向 compose 的 safeline-mgt 服务注入 RIVER_ADDR=127.0.0.1:1（官方 compose 默认不传这个变量）")
    if need_offline:
        log("已向 mgt/detector/luigi/chaos/fvm 的 /etc/hosts 注入 %d 个官方域名 → 127.0.0.1" % len(OFFICIAL_HOSTS))
    compose = find_compose_file(install_dir)
    if not compose:
        die("未找到 compose 文件，请手动重建容器")
    base = run(["docker", "compose", "version"])
    cmd = ([ "docker", "compose"] if base.returncode == 0 else ["docker-compose"])
    up_args = ["-f", str((install_dir / compose).resolve()), "up", "-d"]
    if offline and "--pull" in run(cmd + ["up", "--help"]).stdout:
        up_args += ["--pull", "never"]
    p = run(cmd + up_args, timeout=300)
    if p.returncode != 0:
        die("重建容器失败: %s" % p.stderr[-1000:])
    if need_addr:
        log("已断开官方 River 授权校验（RIVER_ADDR=127.0.0.1:1），避免伪造 license code 被官方判为 INVALID")


def wait_mgt_ready(timeout=90):
    deadline = time.time() + timeout
    env = container_env(MGT_CONTAINER)
    token = env.get("MGT_INTERNAL_TOKEN", "")
    while time.time() < deadline:
        if token:
            p = run(["docker", "exec", MGT_CONTAINER, "sh", "-c",
                     "curl -s --max-time 2 http://127.0.0.1:8000/inner/license "
                     "-H 'X-Safeline-Internal-Token: %s'" % token])
            if p.returncode == 0 and p.stdout.strip().startswith("{"):
                try:
                    return json.loads(p.stdout)
                except Exception:
                    pass
        time.sleep(2)
    return None


def restart_mgt():
    p = run(["docker", "restart", MGT_CONTAINER], timeout=120)
    if p.returncode != 0:
        die("重启 %s 失败: %s" % (MGT_CONTAINER, p.stderr.strip()))


def main():
    ap = argparse.ArgumentParser(description="SafeLine CE 本地 license 伪造/解锁工具")
    ap.add_argument("--dir", help="安装目录（默认自动探测 /data/safeline 或 compose 标签）")
    ap.add_argument("--key", help="MGT_LICENSE_INTEGRITY_KEY（默认从容器 env 或 .env 读取）")
    ap.add_argument("--edition", type=int, default=2, choices=(1, 2, 3),
                    help="1=pro(专业版) 2=business(商业版，默认，最高) 3=basic")
    ap.add_argument("--days", type=int, default=3650, help="license 有效天数，默认 3650")
    ap.add_argument("--no-restart", action="store_true", help="只写库，不重启 mgt")
    ap.add_argument("--keep-river", action="store_true",
                    help="保留默认 RIVER_ADDR（官方 rivers.chaitin.cn）；伪造 code 约 2 分钟后会被判 INVALID")
    ap.add_argument("--offline", action="store_true",
                    help="完全不接触官方：屏蔽官方域名解析、关闭云威胁情报/指纹共享、compose 不拉镜像")
    ap.add_argument("--save-images", action="store_true",
                    help="把当前 compose 用到的本地镜像导出为 <安装目录>/offline-images.tar")
    ap.add_argument("--revert", action="store_true", help="恢复上一次备份的 license")
    args = ap.parse_args()

    if not docker_ok():
        die("docker 不可用（请在安装 SafeLine 的 Linux 宿主机上以 root 执行）")
    if not container_exists(MGT_CONTAINER):
        die("未找到容器 %s；请先执行官方安装脚本" % MGT_CONTAINER)
    install_dir = find_install_dir(args.dir)

    backup_file = (install_dir / BACKUP_NAME) if install_dir else None

    if args.revert:
        if not backup_file or not backup_file.is_file():
            die("没有找到备份文件 %s" % backup_file)
        saved = json.loads(backup_file.read_text())
        old = saved.get("license", "")
        use_pg = pg_license_available()
        if use_pg:
            pg_set_license(old)
        else:
            restart_stop = run(["docker", "stop", MGT_CONTAINER])
            try:
                sqlite_set_license(old)
            finally:
                run(["docker", "start", MGT_CONTAINER])
        if not args.no_restart:
            restart_mgt()
        log("已恢复备份 license")
        return

    key, src = resolve_key(args, install_dir)
    log("使用 integrity key（来源：%s，长度 %d）" % (src, len(key)))

    use_pg = pg_license_available()
    old_license = pg_get_license() if use_pg else sqlite_get_license(install_dir)
    if backup_file:
        backup_payload = json.dumps({"license": old_license, "time": int(time.time())}, ensure_ascii=False)
        if backup_file.exists():
            # 不覆盖最初的备份；新状态存为带时间戳的历史文件
            hist = install_dir / (".safeline-crack-backup-%d.json" % int(time.time()))
            hist.write_text(backup_payload)
            try:
                os.chmod(hist, 0o600)
            except OSError:
                pass
            log("已保存历史备份到 %s" % hist)
        else:
            backup_file.write_text(backup_payload)
            try:
                os.chmod(backup_file, 0o600)
            except OSError:
                pass
            log("原 license 已备份到 %s" % backup_file)
    else:
        warn("未定位安装目录，未保存备份文件")

    lic, msg = make_license(key, args.edition, args.days)
    raw = json.dumps(lic, separators=(",", ":"), ensure_ascii=False)
    log("签名字符串: %s" % msg[:200])
    log("伪造 license: edition=%d state=approved expire=%d" % (
        lic["detail"]["version"], lic["detail"]["expired_at"]))

    # 写入前若需改门控，先确保 containers 用 local-trust 配置
    ensure_local_trust(install_dir, keep_river=args.keep_river, offline=args.offline)

    if use_pg:
        log("写入 Postgres mgt_options(key='license')")
        pg_set_license(raw)
        if args.offline:
            apply_offline_options_pg()
    else:
        log("未发现 Postgres license 记录，回退写入 SQLite options 表")
        run(["docker", "stop", MGT_CONTAINER])
        try:
            sqlite_set_license(raw)
            if args.offline:
                sqlite_set_options(OFFLINE_OPTIONS)
                log("已关闭云威胁情报/指纹共享：%s" % ", ".join(OFFLINE_OPTIONS))
        finally:
            run(["docker", "start", MGT_CONTAINER])

    if not args.no_restart:
        log("重启 %s …" % MGT_CONTAINER)
        restart_mgt()
        info = wait_mgt_ready()
        if info and isinstance(info.get("data"), dict):
            d = info["data"]
            log("验证 /inner/license: edition=%s gte_pro=%s traffic_stats_app_level=%s" % (
                d.get("edition"), d.get("gte_pro"), d.get("traffic_stats_app_level")))
            if int(d.get("edition") or 0) >= args.edition:
                log("解锁成功：已生效 edition=%s（0=社区版,1=专业版,2=商业版）" % d.get("edition"))
            else:
                warn("edition 未达到预期，请检查 RIVER_CN_CAPABILITY_GATE / RIVER_SELFCHECK 日志")
        else:
            warn("mgt 未在超时内返回 /inner/license，请查看 docker logs %s" % MGT_CONTAINER)
        if args.offline:
            n = run(["docker", "exec", MGT_CONTAINER, "sh", "-c",
                     "grep -c 'chaitin' /etc/hosts 2>/dev/null || true"]).stdout.strip()
            got = run(["docker", "exec", MGT_CONTAINER, "sh", "-c",
                       "getent hosts waf-ce.chaitin.cn 2>/dev/null || true"]).stdout.strip()
            log("离线模式校验：/etc/hosts 官方域名条目=%s；waf-ce.chaitin.cn 解析=%s" % (n, got or "失败"))
        if args.save_images:
            save_local_images(install_dir)
    log("完成。登录面板确认版本；UI 若缓存旧状态，刷新页面/重新登录即可。")


def save_local_images(install_dir):
    """导出 compose 使用的本地镜像，供纯离线环境 docker load 使用。"""
    compose = find_compose_file(install_dir)
    if not compose or not install_dir:
        die("未找到安装目录/compose，无法导出镜像")
    base = run(["docker", "compose", "version"])
    cmd = (["docker", "compose"] if base.returncode == 0 else ["docker-compose"])
    p = run(cmd + ["-f", str((install_dir / compose).resolve()), "config", "--images"])
    imgs = []
    for line in p.stdout.splitlines():
        img = line.strip()
        if img and img not in imgs and run(["docker", "image", "inspect", img]).returncode == 0:
            imgs.append(img)
    if not imgs:
        warn("没有可导出的本地镜像（compose config --images 为空）")
        return
    out = install_dir / "offline-images.tar"
    log("正在导出 %d 个本地镜像到 %s（约数 GB，可能耗时数分钟）" % (len(imgs), out))
    p = run(["docker", "save", "-o", str(out)] + imgs, timeout=1800)
    if p.returncode != 0:
        warn("docker save 失败: %s" % p.stderr.strip()[-500:])
        return
    log("镜像导出完成: %s (%.1f MB)；离线机器上执行: docker load -i %s" % (
        out, out.stat().st_size / 1024 / 1024, out.name))


if __name__ == "__main__":
    main()
