# Cryptography-and-its-applications — sshare

Hệ chia sẻ tệp mã hóa đầu cuối, crypto-agile (project môn Mật mã ứng dụng).
Spec: `docs/spec_sshare.md`.

## Cấu trúc
```
src/sshare/crypto/   interface + suite mật mã (chỉ dùng thư viện đã kiểm chứng)
src/sshare/client/   CLI `sshare` (mọi thao tác mã hóa/giải mã)
src/sshare/server/   FastAPI (chỉ lưu bản mã + phong bì)
attacks/             demo tấn công — CHỈ ĐỂ HỌC
bench/               benchmark
tests/               pytest
config.yaml  docker-compose.yml  .env.example
```

## Cài môi trường (macOS)
Cần: Python ≥ 3.13 (Homebrew), Docker (OrbStack hoặc Docker Desktop).

```bash
./scripts/setup.sh          # tạo .venv, cài package, tạo .env, chạy test
source .venv/bin/activate
docker compose up -d db     # PostgreSQL cho server (cần từ D6)
sshare version
uvicorn sshare.server.main:app --reload   # http://127.0.0.1:8000/health
```

## Kiểm tra
```bash
pytest -q
ruff check src tests && ruff format --check src tests
```
