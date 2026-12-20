#!/usr/bin/env bash
set -euo pipefail
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ "$(uname -s)" != "Darwin" ] && [ "$(id -u)" -ne 0 ]; then
  echo "请以 root 运行: sudo bash $0" >&2
  exit 1
fi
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
exec python3 "$SELF_DIR/install.py" "$@"
