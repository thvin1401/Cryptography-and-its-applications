# attacks/ — CHỈ ĐỂ HỌC

Các demo tấn công của spec mục 8. Mỗi demo gồm: phiên bản có lỗi → khai thác → bản vá → test.
Code ở đây cố tình sai hoặc tự cài đặt primitive để minh họa; không import từ `src/sshare`
vào mục đích dùng thật.

1. `nonce_reuse_gcm.py` – lặp nonce GCM (T1/T2)
2. `chunk_reorder.py` – thiếu chỉ số chunk / cờ last (T3/T4)
3. `padding_oracle_cbc.py` – CBC không MAC (T4)
4. `mitm_pubkey.py` – server thay pk khi chưa ghim (T5)
5. `textbook_rsa_wrap.py` – bọc khóa bằng textbook RSA (T6)
