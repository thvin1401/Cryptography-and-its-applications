# Spec: sshare – Hệ chia sẻ tệp mã hóa đầu cuối (crypto-agile)

Phiên bản spec: v1 (2026-12-07). Đề tài project môn Mật mã ứng dụng.
Hạn mục tiêu: xong toàn bộ spec này trong tuần 07–13/12 và 14–20/12/2026.
Bản gốc trong Claude Project: `claude/spec_sshare.md`.

## 1. Mục tiêu
Người dùng tải tệp lên một máy chủ và chia sẻ tệp cho nhau. Máy chủ **không đọc được nội dung tệp**
và **không sửa được tệp mà không bị phát hiện**. Mọi thao tác mã hóa và giải mã diễn ra trên client.

- Client: CLI Python (`sshare`).
- Server: FastAPI + PostgreSQL, chạy bằng docker-compose.
- Mật mã: chỉ dùng thư viện đã kiểm chứng (`cryptography`, `hashlib`, `hmac`, `secrets`). Code tự viết chỉ có trong `attacks/` và ghi rõ "chỉ để học".

## 2. Mô hình kẻ tấn công
| Kẻ tấn công | Khả năng | Yêu cầu của hệ thống |
|---|---|---|
| Nghe lén mạng | Thấy mọi gói tin | Không biết gì về nội dung tệp và khóa |
| Đánh cắp DB/storage | Có toàn bộ bản mã và metadata | Không giải mã được; chỉ còn cách brute-force mật khẩu offline, và scrypt làm việc này chậm |
| Máy chủ độc hại | Sửa, đổi thứ tự, cắt bớt chunk; thay phong bì; đưa `pk` giả | Mọi thay đổi bị phát hiện khi giải mã; `pk` giả bị phát hiện qua fingerprint đã ghim |
| Người dùng bị thu hồi | Từng có `K_F` cũ | Không đọc được phiên bản tệp sau khi thu hồi |

**Ngoài phạm vi:** máy client bị chiếm quyền; giấu metadata (kích thước, ai chia sẻ với ai, thời điểm); chống chối bỏ (cần chữ ký số, xem mục 11).

## 3. Thiết kế mật mã – suite v1
Tên suite: `X25519-HKDF-SHA256-AES256GCM`

### 3.1 Mật khẩu → khóa
```
salt_pw    ← 16 byte ngẫu nhiên (lưu trên server, công khai)
master     = scrypt(password, salt_pw, n=2^15, r=8, p=1, len=32)
auth_key   = HKDF(master, info="sshare/v1/auth")   # gửi cho server để đăng nhập
kek_pw     = HKDF(master, info="sshare/v1/kek")    # không bao giờ rời client
```
- Server chỉ lưu `scrypt(auth_key, salt_srv)`, so sánh bằng `hmac.compare_digest`.
- Tách khóa bằng HKDF (T4): server biết `auth_key` nhưng không suy ra được `kek_pw`.

### 3.2 Cặp khóa người dùng
- `(sk_U, pk_U)` là X25519, sinh trên client.
- `sk_U` được lưu dưới dạng `AES-GCM(kek_pw, nonce, sk_U, AAD="sshare/v1/sk|" ‖ username)`, cả cục bộ và trên server để đăng nhập từ máy khác.
- `kid = username ‖ "-" ‖ ngày tạo`, dùng khi xoay vòng khóa.

### 3.3 Mã hóa tệp theo chunk (kiểu STREAM)
```
K_F       ← secrets.token_bytes(32)
K_content = HKDF(K_F, info="sshare/v1/content")
K_meta    = HKDF(K_F, info="sshare/v1/meta")
prefix    ← 7 byte ngẫu nhiên
nonce_i   = prefix ‖ i (4 byte big-endian) ‖ last (1 byte: 0x00 / 0x01)   # 12 byte
header    = {v, suite, file_id, chunk_size, prefix}
c_i       = AES-GCM(K_content, nonce_i, chunk_i, AAD = SHA-256(header_canonical))
meta      = AES-GCM(K_meta, nonce_m, {filename, size, mime}, AAD = file_id)
```
- Cờ `last` trong nonce chống cắt bớt tệp; chỉ số `i` chống đổi thứ tự; header nằm trong AAD để chống thay header.
- Nonce không bao giờ lặp: mỗi tệp có `K_F` riêng, còn chỉ số chunk tăng dần.
- `chunk_size` mặc định là 64 KiB.

### 3.4 Bọc `K_F` cho người nhận B (Auth mode, giống HPKE)
```
e ← X25519 mới;  E = pub(e)
ss_eph  = X25519(e,    pk_B)
ss_auth = X25519(sk_A, pk_B)                    # xác thực người gửi A
KEK     = HKDF(ss_eph ‖ ss_auth,
               info = "sshare/v1/wrap" ‖ suite ‖ E ‖ pk_A ‖ pk_B ‖ file_id)
W_B     = AES-GCM(KEK, nonce_w, K_F, AAD = file_id ‖ kid_A ‖ kid_B)
```
- Người gửi luôn bọc thêm cho chính mình để tự tải lại tệp được.
- Tính chất: B biết tệp do A tạo. Tuy nhiên B không chứng minh được điều đó với người thứ ba, vì không có non-repudiation; ghi rõ điểm này trong báo cáo.

### 3.5 Xác minh public key: fingerprint + pinning
- `fp = SHA-256("sshare/v1/fp" ‖ pk)`, lấy 20 byte đầu, hiển thị dạng base32 thành các nhóm 4 ký tự.
- Client lưu `known_keys.json` theo dạng `{username: {kid, pk, fp, verified_at}}`.
- Nếu server trả về `pk` khác bản đã ghim thì **dừng** và cảnh báo.
- Chưa xác minh thì chỉ cho chia sẻ khi có cờ `--unverified`, kèm cảnh báo.

### 3.6 Phong bì (JSON, base64url)
```json
{
  "v": 1,
  "suite": "X25519-HKDF-SHA256-AES256GCM",
  "file_id": "...",
  "header": {"chunk_size": 65536, "prefix": "...", "n_chunks": 12},
  "meta": {"nonce": "...", "ct": "..."},
  "sender": {"kid": "alice-20261207"},
  "recipients": [
    {"kid": "bob-20261207", "epk": "...", "nonce": "...", "wrapped": "..."}
  ]
}
```

### 3.7 Crypto-agility
- Có các interface trong `crypto/interfaces.py`: `AEAD`, `KDF`, `PasswordKDF`, `KEM` (`encap/decap`, có biến thể auth), `Hasher`, `Signer` (để trống).
- `crypto/suites.py`: một registry ánh xạ tên suite sang bộ cài đặt cụ thể.
- `config.yaml` chọn suite mặc định cho tệp mới. Khi giải mã, suite được đọc từ phong bì, không đọc từ config.
- Suite thứ hai để chứng minh tính agile: `RSA3072-OAEP-SHA256-AES256GCM` cho phần bọc khóa (dùng cho demo T6).

### 3.8 Thu hồi và escrow
- `revoke`: sinh `K_F'` và `prefix'` mới, mã hóa lại toàn bộ, bọc lại cho những người còn quyền, rồi xóa phiên bản cũ trên server.
- Escrow (tùy chọn): bọc thêm `K_F` cho `pk_escrow` đặt trong config.

## 4. CLI
| Lệnh | Việc làm |
|---|---|
| `sshare register <user>` | Sinh salt, khóa và cặp X25519; gửi `pk`, `sk` đã bọc, `auth_key` |
| `sshare login <user>` | Lấy salt → dẫn xuất `auth_key` → nhận token phiên |
| `sshare fingerprint [user]` | Hiện fingerprint của mình hoặc của người khác |
| `sshare verify <user>` | Nhập hoặc so fingerprint, rồi ghim khóa |
| `sshare upload <file> [--share u1,u2]` | Mã hóa, bọc khóa, tải lên |
| `sshare list` | Liệt kê tệp mình đọc được (giải mã `meta` tại client) |
| `sshare download <file_id> [-o path]` | Tải về, mở phong bì, giải mã, kiểm tag từng chunk |
| `sshare share <file_id> <user>` | Thêm `W_user` (không mã hóa lại) |
| `sshare revoke <file_id> <user>` | Mã hóa lại và bọc lại |
| `sshare rotate-key` | Sinh cặp khóa mới với `kid` mới và bọc lại các tệp của mình |

## 5. API server (FastAPI)
- `POST /register`, `GET /salt/{user}`, `POST /login` → token phiên (`secrets.token_urlsafe(32)`)
- `GET /users/{user}/pk`
- `POST /files` (phong bì + chunk), `GET /files`, `GET /files/{id}`, `GET /files/{id}/chunks/{i}`
- `POST /files/{id}/recipients`, `PUT /files/{id}` (khi thu hồi), `DELETE /files/{id}`

Server không xử lý mật mã ngoài việc kiểm tra đăng nhập. Khi demo chạy HTTP cục bộ, cần ghi chú rằng triển khai thật phải dùng TLS để bảo vệ token.

## 6. Database
- `users(username, salt_pw, auth_hash, salt_srv, pk, kid, sk_wrapped, created_at)`
- `files(file_id, owner, envelope_json, version, created_at)`
- `chunks(file_id, version, idx, ct)`
- `recipients(file_id, version, kid, epk, nonce, wrapped)`
- `sessions(token_hash, username, expires_at)`

## 7. Crypto inventory
| Thành phần | Thuật toán | Khóa/kích thước | Tuần |
|---|---|---|---|
| Khóa từ mật khẩu | scrypt | 32 B | T4 |
| Tách khóa | HKDF-SHA256 | 32 B | T4 |
| Nội dung tệp, meta, `sk` đã bọc | AES-256-GCM | 32 B, nonce 12 B | T2, T4 |
| Bọc `K_F` | X25519 (eph + static) + HKDF + AES-GCM | 32 B | T5, T6 |
| Fingerprint | SHA-256 rút gọn 160 bit | – | T3 |
| Sinh khóa, nonce, token | `secrets` | – | T1 |
| So sánh bí mật | `hmac.compare_digest` | – | T3 |

## 8. Demo tấn công (thư mục `attacks/`, mỗi demo gồm lỗi → khai thác → bản vá → test)
1. Lặp nonce GCM: XOR hai bản rõ (two-time pad, T1/T2).
2. Bỏ chỉ số chunk và cờ last khỏi nonce/AAD: đổi thứ tự hoặc cắt chunk mà không bị phát hiện (T3/T4).
3. AES-CBC không MAC + lộ lỗi padding: padding oracle giải mã một chunk (T4).
4. Máy chủ thay `pk_B` khi chưa ghim: MITM lấy `K_F` (T5); vá bằng fingerprint.
5. Bọc `K_F` bằng textbook RSA: tính tất định và meet-in-the-middle với khóa ngắn (T6); vá bằng OAEP.
6. (Tùy chọn) so sánh token bằng `==` và đo thời gian (T3).

## 9. Kế hoạch 2 tuần
Mỗi bước: Claude đưa khung code + test, người dùng tự viết, Claude review.

| Ngày | Việc | Xong khi |
|---|---|---|
| D1 (T2 07/12) | Repo, `interfaces.py`, `suites.py`, `config.yaml`, định dạng phong bì | `pytest` chạy, có test vector rỗng |
| D2 | AEAD, KDF, PasswordKDF qua thư viện; bọc `sk` bằng mật khẩu | Round-trip + sai mật khẩu → lỗi |
| D3 | Mã hóa chunk (3.3) | Test đổi thứ tự, cắt, sửa header, sửa 1 bit đều fail |
| D4 | KEM auth mode + wrap/unwrap (3.4); fingerprint/pinning (3.5) | Test sai người nhận, sai người gửi, `pk` bị thay → fail |
| D5 | CLI chạy cục bộ (không server): encrypt/decrypt ra thư mục | Demo Alice → Bob qua thư mục chung |
| D6–D7 (14–15/12) | FastAPI + PostgreSQL + docker-compose; register/login/upload/list/download | E2E test qua API |
| D8 | share / revoke / rotate-key / escrow | Test người bị thu hồi không đọc được phiên bản mới |
| D9 | `attacks/` + benchmark + bảng inventory | Mỗi demo có test chứng minh tấn công thành công và bản vá chặn được |
| D10 (~19–20/12) | Báo cáo, kịch bản demo, dự phòng | Chạy demo từ đầu trên máy sạch |

## 10. Ánh xạ kiến thức
- **T1:** `secrets`, nonce không lặp, demo two-time pad.
- **T2:** AES-256 (Grover), giới hạn số lần mã hóa trên một khóa → mỗi tệp một khóa.
- **T3:** SHA-256 fingerprint, chống va chạm, `compare_digest`.
- **T4:** AEAD/CCA, AAD, tách khóa bằng HKDF, scrypt, padding oracle.
- **T5:** X25519 DH, MITM.
- **T6:** hybrid encryption kiểu ElGamal/Hash-DH, RSA-OAEP so với textbook RSA.

## 11. Mở rộng (ngoài spec v1)
- **Chữ ký số** (nếu còn thời gian): Ed25519 ký phong bì để có non-repudiation; cắm vào interface `Signer`.
- **Giai đoạn B – PQC (đồ án):** suite `X25519+MLKEM768-HKDF-SHA256-AES256GCM` (combiner hybrid), ML-DSA cho `Signer`, benchmark so sánh.
