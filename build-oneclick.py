#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从源码构建单文件 safeline-oneclick.sh（嵌入无扩展名 tar，避免 macOS xattr 警告）。"""
import base64
import os
import shutil
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "safeline-oneclick.sh"

SHELL = r'''#!/usr/bin/env bash
set -euo pipefail
if ! command -v python3 >/dev/null 2>&1; then
  echo "[*] python3 未安装，尝试自动安装..."
  if [ -f /etc/os-release ]; then
    . /etc/os-release
    case "${ID:-}" in
      ubuntu|debian) apt-get update && apt-get install -y python3 ;;
      centos|rhel|fedora|rocky|almalinux) yum install -y python3 ;;
      alpine) apk add --no-cache python3 ;;
      *) echo "无法自动安装 python3，请手动安装后重试" >&2; exit 1 ;;
    esac
  else
    echo "无法识别系统，请手动安装 python3" >&2; exit 1
  fi
fi
SLC_TMP="$(mktemp -d /tmp/safeline-oneclick.XXXXXX)"
trap 'rm -rf "$SLC_TMP"' EXIT
base64 -d > "$SLC_TMP/payload.tar.gz" <<'__SLC_PAYLOAD__'
__PAYLOAD__
__SLC_PAYLOAD__
tar -xzf "$SLC_TMP/payload.tar.gz" -C "$SLC_TMP"
exec python3 "$SLC_TMP/oneclick/install.py" "$@"
'''


def main():
    with tempfile.TemporaryDirectory(prefix="safeline-build-") as td:
        stage = Path(td) / "oneclick"
        stage.mkdir()
        shutil.copy2(ROOT / "oneclick" / "install.py", stage / "install.py")
        shutil.copy2(ROOT / "safeline_crack.py", stage / "safeline_crack.py")
        shutil.copy2(ROOT / "safeline_noauth.py", stage / "safeline_noauth.py")
        tar_path = Path(td) / "payload.tar.gz"
        with tarfile.open(tar_path, "w:gz", format=tarfile.GNU_FORMAT) as tf:
            tf.add(stage, arcname="oneclick", recursive=False)
            for name in ("install.py", "safeline_crack.py", "safeline_noauth.py"):
                fp = stage / name
                ti = tf.gettarinfo(fp, arcname="oneclick/" + name)
                ti.pax_headers = {}
                with open(fp, "rb") as f:
                    tf.addfile(ti, f)
        payload = base64.b64encode(tar_path.read_bytes()).decode()
    OUT.write_text(SHELL.replace("__PAYLOAD__", payload))
    OUT.chmod(0o755)
    print("[+] built %s (%d bytes)" % (OUT, OUT.stat().st_size))


if __name__ == "__main__":
    main()
