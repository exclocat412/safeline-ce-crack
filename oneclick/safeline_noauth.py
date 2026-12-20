#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SafeLine CE「去授权接口」改造

效果：
  * 外部 /api 上所有 license / authorize / edition 接口一律 404：
      /api/open/system/authorize*
      /api/open/system/edition
      /api/open/system/license/*
      /api/open/test/ack-river-warning
      /api/open/Commercial/downgrade
  * 前端 index.html 注入页内 stub：这些接口不再发出任何 HTTP 请求，
    授权状态固定为 enterprise(2)，并且隐藏「N 天后到期」徽标。
  * 面板其余功能正常；mgt 内部 /inner/license 仍保留（luigi/chaos 内部服务使用，不对外暴露）。

用法（安装 SafeLine 的宿主机 root）:
    python3 safeline_noauth.py
    python3 safeline_noauth.py --dir /data/safeline
"""
import argparse
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

MGT = "safeline-mgt"

NGINX_BLOCK = """
    # ---- license APIs removed externally (404); frontend uses in-page stub ----
    location = /api/open/Commercial/downgrade { return 404; }
    location = /api/open/test/ack-river-warning { return 404; }
    location ~ ^/api/open/system/(authorize|edition|license)(/|$) { return 404; }
"""

STUB = r'''<script>
/* slc license-less stub: intercept license APIs in-page (no network calls) */
(function(){
  var LICENSE_PATHS = {
    '/api/open/system/authorize': 1,
    '/api/open/system/edition': 1,
    '/api/open/system/license/status': 1,
    '/api/open/system/license/expiry/acknowledge': 1,
    '/api/open/system/license/expired/confirm-downgrade': 1,
    '/api/open/test/ack-river-warning': 1,
    '/api/open/Commercial/downgrade': 1
  };
  var AUTH = {
    user_id: 1, role: 1, state: 'approved', version: 2,
    licensed_edition: 2, effective_edition: 2,
    org_id: '', org_name: '', river_url: '',
    expired_at: 4102444800, timeout: false, pwd_updated_at: 0,
    river_disconnected_duration: 0, river_warning_shown_today: false,
    prompt_type: 'none', days_until_expiry: 36500, license_expiry_phase: 'none',
    authorization: {status:'valid', edition:2, licensed_edition:2, effective_edition:2, state:'approved'}
  };
  function resp(path, method){
    if (path === '/api/open/system/authorize') {
      return method === 'GET'
        ? {data: JSON.parse(JSON.stringify(AUTH)), err: null, msg: ''}
        : {data: {}, err: null, msg: ''};
    }
    if (path === '/api/open/system/edition') {
      return {data: {version:2, licensed_edition:2, effective_edition:2, state:'approved', authorization:AUTH.authorization}, err:null, msg:''};
    }
    if (path === '/api/open/system/license/status') {
      return {data: {state:'valid', expired_at:4102444800, days_until_expiry:36500, license_expiry_phase:'none', prompt_type:'none', river_disconnected_duration:0, licensed_edition:2, effective_edition:2, authorization:AUTH.authorization}, err:null, msg:''};
    }
    if (path === '/api/open/Commercial/downgrade') {
      return {data:{status:false, required:false}, err:null, msg:''};
    }
    if (LICENSE_PATHS[path]) return {data:{}, err:null, msg:''};
    return null;
  }
  function getPath(u){ try { return new URL(u, location.href).pathname; } catch(e){ return u ? String(u).split('?')[0] : ''; } }
  var origFetch = window.fetch ? window.fetch.bind(window) : null;
  if (origFetch) {
    window.fetch = function(input, init){
      var url = (typeof input === 'string') ? input : (input && input.url) || '';
      var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      var b = resp(getPath(url), method);
      if (b) return Promise.resolve(new Response(JSON.stringify(b), {status:200, headers:{'Content-Type':'application/json'}}));
      return origFetch(input, init);
    };
  }
  var XO = XMLHttpRequest.prototype.open, XS = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(method, url){ this.__slc_m = (method||'GET').toUpperCase(); this.__slc_u = url; return XO.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function(){
    var b = resp(getPath(this.__slc_u), this.__slc_m || 'GET');
    if (b) {
      var self = this, txt = JSON.stringify(b);
      Object.defineProperty(this, 'readyState', {value:4, configurable:true});
      Object.defineProperty(this, 'status', {value:200, configurable:true});
      Object.defineProperty(this, 'responseText', {value:txt, configurable:true});
      Object.defineProperty(this, 'response', {value:txt, configurable:true});
      this.getResponseHeader = function(h){ return /content-type/i.test(h||'') ? 'application/json' : null; };
      this.getAllResponseHeaders = function(){ return 'content-type: application/json\r\n'; };
      setTimeout(function(){ try { self.onreadystatechange && self.onreadystatechange(); self.onload && self.onload(); } catch(e){} }, 0);
      return;
    }
    return XS.apply(this, arguments);
  };
  function hideExpiry(){
    try {
      var nodes = document.querySelectorAll('div,span,p,li');
      for (var i = 0; i < nodes.length; i++) {
        var el = nodes[i];
        if (el.children.length <= 2 && /^\s*\d+\s*天后到期\s*$/.test(el.textContent || '')) {
          el.style.display = 'none';
        }
      }
    } catch(e){}
  }
  try {
    new MutationObserver(hideExpiry).observe(document.documentElement, {childList:true, subtree:true, characterData:true});
    document.addEventListener('DOMContentLoaded', hideExpiry);
    hideExpiry();
  } catch(e){}
})();
</script>
'''


def run(cmd, input_text=None, timeout=300):
    try:
        return subprocess.run(cmd, input=input_text, capture_output=True, text=True,
                              timeout=timeout)
    except Exception as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


def die(msg):
    print("[-] " + msg, file=sys.stderr)
    sys.exit(1)


def log(msg):
    print("[*] " + msg, flush=True)


def find_install_dir(explicit):
    if explicit:
        return Path(explicit).expanduser().resolve()
    p = run(["docker", "inspect", "--format",
             '{{index .Config.Labels "com.docker.compose.project.working_dir"}}', MGT])
    d = p.stdout.strip()
    if p.returncode == 0 and d and d not in ("", "<no value>") and Path(d).is_dir():
        return Path(d)
    for cand in ("/data/safeline", "/opt/safeline"):
        if Path(cand).is_dir():
            return Path(cand)
    return None


def find_compose_file(install_dir):
    for f in ("docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml"):
        if (install_dir / f).is_file():
            return f
    return None


def get_mgt_image():
    p = run(["docker", "inspect", "--format", "{{.Config.Image}}", MGT])
    if p.returncode != 0 or not p.stdout.strip():
        die("无法获取 safeline-mgt 镜像")
    return p.stdout.strip()


def extract_from_image(image, dst_dir):
    """从原始镜像里取 default.conf 与 index.html，避免重复改造已挂载的文件。"""
    p = run(["docker", "create", image])
    if p.returncode != 0:
        die("docker create 失败: " + p.stderr.strip())
    cid = p.stdout.strip()
    try:
        for src, name in (("/etc/nginx/conf.d/default.conf", "mgt_nginx_default.conf"),
                          ("/app/static/index.html", "mgt_static_index.html")):
            q = run(["docker", "cp", cid + ":" + src, str(dst_dir / name)])
            if q.returncode != 0:
                die("docker cp %s 失败: %s" % (src, q.stderr.strip()))
    finally:
        run(["docker", "rm", "-f", cid])


def patch_nginx(text):
    if "location ~ ^/api/open/system/(authorize|edition|license)(/|$)" in text:
        return text
    # 插入到第一个 server 的 location /api 之前
    m = re.search(r"\n(?:\s*)location /api\s*\{", text)
    if not m:
        die("mgt 的 default.conf 里找不到 location /api，无法注入 404 规则")
    return text[:m.start()] + "\n" + NGINX_BLOCK + text[m.start():]


def patch_index(text):
    if "slc license-less stub" in text:
        return text
    m = re.search(r"\n?\s*<script type=\"module\"", text)
    if not m:
        die("index.html 里找不到 module script 标签")
    return text[:m.start()] + "\n" + STUB + text[m.start():]


def ensure_compose_mounts(install_dir):
    compose = find_compose_file(install_dir)
    if not compose:
        die("找不到 compose 文件")
    path = install_dir / compose
    lines = path.read_text(errors="replace").splitlines()
    bak = path.with_name(path.name + ".bak-slc")
    if not bak.exists():
        shutil.copy2(path, bak)
    changed = False
    for i, line in enumerate(lines):
        if "container_name: safeline-mgt" not in line:
            continue
        indent = len(line) - len(line.lstrip())
        # 找 mgt 服务块范围
        end = i + 1
        while end < len(lines):
            l = lines[end]
            if l.strip() and len(l) - len(l.lstrip()) < indent:
                break
            end += 1
        data_idx = None
        for j in range(i, end):
            if "/app/data" in lines[j] and lines[j].lstrip().startswith("-"):
                data_idx = j
                break
        if data_idx is None:
            continue
        block = "\n".join(lines[i:end])
        v_indent = len(lines[data_idx]) - len(lines[data_idx].lstrip())
        additions = []
        for name, target in (
            ("mgt_nginx_default.conf", "/etc/nginx/conf.d/default.conf:ro"),
            ("mgt_static_index.html", "/app/static/index.html:ro"),
        ):
            if name in block:
                continue
            host = str((install_dir / "overrides" / name).resolve())
            additions.append(" " * v_indent + "- %s:%s" % (host, target))
        if additions:
            lines[data_idx + 1:data_idx + 1] = additions
            changed = True
        break
    if changed:
        path.write_text("\n".join(lines) + "\n")
    return changed


def main():
    ap = argparse.ArgumentParser(description="SafeLine CE 去授权接口")
    ap.add_argument("--dir", help="安装目录（默认自动探测）")
    args = ap.parse_args()

    if run(["docker", "inspect", MGT]).returncode != 0:
        die("未找到容器 safeline-mgt")
    install_dir = find_install_dir(args.dir)
    if not install_dir:
        die("找不到安装目录，请用 --dir 指定，例如 /data/safeline")
    overrides = install_dir / "overrides"
    overrides.mkdir(exist_ok=True)

    image = get_mgt_image()
    log("从镜像 %s 提取原始文件 → %s" % (image, overrides))
    extract_from_image(image, overrides)
    conf_p = overrides / "mgt_nginx_default.conf"
    idx_p = overrides / "mgt_static_index.html"
    conf_p.write_text(patch_nginx(conf_p.read_text()))
    idx_p.write_text(patch_index(idx_p.read_text()))
    log("已生成：nginx 404 规则 + 前端 license 接口 stub")

    if ensure_compose_mounts(install_dir):
        log("已向 compose 的 safeline-mgt 服务添加静态覆盖挂载（备份 .bak-slc 已保留）")
    else:
        log("compose 已包含覆盖挂载，跳过修改")

    compose = find_compose_file(install_dir)
    base = run(["docker", "compose", "version"])
    cmd = ["docker", "compose"] if base.returncode == 0 else ["docker-compose"]
    p = run(cmd + ["-f", str((install_dir / compose).resolve()), "up", "-d"], timeout=300)
    if p.returncode != 0:
        die("重建 mgt 失败: " + p.stderr[-800:])
    log("已重建 safeline-mgt，等待启动…")
    time.sleep(10)

    tok = run(["docker", "exec", MGT, "sh", "-c", "cat /proc/1/environ >/dev/null 2>&1; true"])
    for ep in ("/api/open/system/edition", "/api/open/system/authorize",
               "/api/open/system/license/status", "/api/open/Commercial/downgrade",
               "/api/open/test/ack-river-warning"):
        q = run(["docker", "exec", MGT, "sh", "-c",
                 "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:1443" + ep])
        log("%-42s → HTTP %s" % (ep, q.stdout.strip() or "?"))
    q = run(["docker", "exec", MGT, "sh", "-c",
             "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:1443/api/open/system"])
    log("%-42s → HTTP %s（正常 API 仍需可用）" % ("/api/open/system", q.stdout.strip() or "?"))
    log("完成：授权接口已从对外 API 面移除，前端不再请求这些接口。")


if __name__ == "__main__":
    main()
