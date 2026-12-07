#!/usr/bin/env bash
# Dựng môi trường dev cho sshare trên macOS. Chạy lại nhiều lần vẫn an toàn.
set -euo pipefail
cd "$(dirname "$0")/.."

# 1. Tìm Python >= 3.13
PY=""
for cand in python3.14 python3.13 python3; do
  if command -v "$cand" >/dev/null 2>&1 &&
     "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 13) else 1)'; then
    PY="$cand"; break
  fi
done
if [ -z "$PY" ]; then
  echo "Không tìm thấy Python >= 3.13. Cài bằng: brew install python@3.13" >&2
  exit 1
fi
echo "==> Dùng $($PY --version) ($(command -v "$PY"))"

# 2. Virtualenv + package
if [ ! -d .venv ]; then
  "$PY" -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -e ".[dev]"

# 3. .env với mật khẩu DB ngẫu nhiên (không commit file này)
if [ ! -f .env ]; then
  PW=$(python -c 'import secrets; print(secrets.token_urlsafe(24))')
  sed "s/change-me/$PW/g" .env.example > .env
  chmod 600 .env
  echo "==> Đã tạo .env"
fi

# 4. Kiểm tra
pytest -q
ruff check src tests

# 5. Docker (chỉ báo, không bắt buộc ở D1-D5)
if command -v docker >/dev/null 2>&1; then
  echo "==> Docker có sẵn. Khởi động DB khi cần: docker compose up -d db"
else
  echo "==> Chưa thấy docker. Mở OrbStack hoặc Docker Desktop trước D6."
fi
echo "==> Xong. Kích hoạt: source .venv/bin/activate"
