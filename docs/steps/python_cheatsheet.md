# Python cho người quen Java/C# – bản dùng cho sshare

Chỉ gồm cú pháp cần cho D1–D5. Ví dụ dùng dữ liệu khác bài để không lộ lời giải.
Thử nhanh bất kỳ dòng nào bằng `python` (REPL) trong `.venv`.

---

## 1. Kiểu dữ liệu và "truthiness"

```python
x: int = 5          # type hint CHỈ để đọc/IDE, Python KHÔNG kiểm tra lúc chạy
x = "hello"         # vẫn chạy bình thường -> phải tự kiểm tra kiểu bằng isinstance

isinstance(5, int)          # True
isinstance("5", int)        # False
isinstance(True, int)       # True  <- BẪY: bool là lớp con của int
isinstance(x, (int, float)) # kiểm tra nhiều kiểu cùng lúc

type(True) is bool          # True: cách loại riêng bool
```

Giá trị "falsy" (được coi là False trong `if`): `None`, `False`, `0`, `""`, `b""`, `[]`, `{}`, `()`, `set()`.

```python
name = ""
if not name:          # True vì "" là falsy
    ...
"   ".strip()          # ""  -> chuỗi toàn khoảng trắng sau strip thành rỗng
```

So sánh: `==` so giá trị (như `.equals()`), `is` so danh tính (như `==` với object trong Java).
Dùng `is` chỉ cho `None`: `if x is None:`.

---

## 2. Toán tử

| Python | Java/C# | Ghi chú |
|---|---|---|
| `and`, `or`, `not` | `&&`, `\|\|`, `!` | Viết bằng chữ |
| `a // b` | `a / b` (số nguyên) | Chia lấy phần nguyên |
| `a / b` | – | Luôn ra float: `7 / 2 == 3.5` |
| `a % b` | `a % b` | **Khác dấu**: Python `-5 % 4 == 3`, Java `-5 % 4 == -1` |
| `a ** b` | `Math.pow` | `2 ** 15 == 32768`, số nguyên chính xác, không tràn |
| `&` `\|` `^` `~` | giống | AND, OR, **XOR**, NOT theo bit |
| `<<` `>>` | giống | `1 << 10 == 1024` |
| `x in c` | `c.contains(x)` | Dùng cho list, set, dict (kiểm tra key), str |
| `a <= x <= b` | `a <= x && x <= b` | So sánh nối chuỗi được |

Mẹo bit (hữu ích cho "lũy thừa của 2"): với `x > 0`, phép `x & (x - 1)` xóa bit 1 thấp nhất của `x`.
Hãy thử `12 & 11`, `16 & 15` trong REPL rồi tự suy ra điều kiện.

```python
bin(12)            # '0b1100'  xem biểu diễn nhị phân
(1000).bit_length()  # 10      số bit cần để biểu diễn
```

Số nguyên Python không giới hạn kích thước (không có overflow như `int`/`long` của Java).

---

## 3. bytes (dùng rất nhiều từ D2)

```python
b = b"abc"                 # literal bytes
b = bytes([0x41, 0x42])    # b'AB'
z = bytes(4)               # b'\x00\x00\x00\x00'  (4 byte 0)
r = b"\x01" * 3            # b'\x01\x01\x01'
len(b)                     # số byte
b[0]                       # 65 -> phần tử là INT, không phải byte
b[1:3]                     # cắt lát (slice) -> bytes
b[-2:]                     # 2 byte cuối
b1 + b2                    # nối (tạo bytes mới; bytes là bất biến)
b.hex()                    # '4142'
bytes.fromhex("4142")      # b'AB'
"việt".encode("utf-8")     # str -> bytes
b"abc".decode("ascii")     # bytes -> str
```

Số nguyên <-> bytes (sẽ cần cho chỉ số chunk 4 byte ở D3):

```python
(258).to_bytes(4, "big")              # b'\x00\x00\x01\x02'
int.from_bytes(b"\x00\x00\x01\x02", "big")   # 258
(2**32).to_bytes(4, "big")            # OverflowError: không vừa 4 byte
```

**XOR hai chuỗi byte** (two-time pad, T1):

```python
a = b"\x0f\xf0"
k = b"\xff\xff"
x = bytes(p ^ q for p, q in zip(a, k))   # b'\xf0\x0f'
```

Bẫy: `zip` **dừng ở chuỗi ngắn hơn**, không báo lỗi. Nếu độ dài khác nhau là lỗi logic, hãy
kiểm tra `len` trước, hoặc dùng `zip(a, k, strict=True)` (ném `ValueError` khi lệch).

---

## 4. Collection

```python
d = {"a": 1}
d["b"] = 2
d["zz"]                  # KeyError (giống Map.get trả null? KHÔNG: Python ném lỗi)
d.get("zz")              # None
d.get("zz", 0)           # 0 (giá trị mặc định)
"a" in d                 # True: kiểm tra KEY
sorted(d)                # ['a', 'b'] -> list các key đã sắp xếp
d.pop("a")               # xóa và trả về giá trị

xs = ["x", "y", "x"]
set(xs)                  # {'x', 'y'}  -> loại trùng; so len để phát hiện trùng
tuple(xs)                # ('x', 'y', 'x') bất biến
[s.upper() for s in xs]  # list comprehension (như stream().map())
any(s == "" for s in xs)   # như stream().anyMatch()
all(len(s) == 1 for s in xs)
```

So sánh tập key chính xác (hữu ích khi parse JSON "strict"):

```python
data = {"id": 1, "name": "a"}
set(data) == {"id", "name"}      # True: đúng và đủ key, không thừa không thiếu
```

---

## 5. Exception

```python
class MyError(ValueError):       # kế thừa: class Con(Cha)
    """docstring thay cho body rỗng"""

try:
    value = d["missing"]
except KeyError:
    raise MyError("thiếu khóa") from None
except (TypeError, ValueError) as e:     # bắt nhiều loại; e là biến lỗi
    raise MyError(f"dữ liệu sai: {e}") from e
```

- `raise X from e`: giữ lỗi gốc (để debug).
- `raise X from None`: **giấu** lỗi gốc khỏi traceback. Dùng khi không muốn lộ chi tiết nội bộ
  (liên hệ T4: lỗi phân biệt được = oracle).
- Không có checked exception như Java; không cần khai báo `throws`.
- `json.JSONDecodeError` là lớp con của `ValueError`; `OSError` bao lỗi file (không tồn tại, không
  có quyền...).

---

## 6. Class, dataclass, method đặc biệt

```python
from dataclasses import dataclass, replace

@dataclass(frozen=True)      # tự sinh __init__, __eq__, __repr__; frozen = bất biến
class Point:
    x: int
    y: int

p = Point(1, 2)
p == Point(1, 2)             # True (so theo giá trị, tự sinh)
p.x = 5                      # FrozenInstanceError (lớp con của AttributeError)
q = replace(p, y=9)          # bản sao có sửa 1 trường (như "with" của C# record)
```

```python
class Box:
    def __init__(self) -> None:     # constructor; self = this (phải viết tường minh)
        self._items: dict[str, int] = {}   # "_" đầu tên = quy ước private

    def __contains__(self, key: object) -> bool:   # cho phép: key in box
        return key in self._items

    def __len__(self) -> int:                      # cho phép: len(box)
        return len(self._items)
```

Tham số chỉ-truyền-theo-tên (sau dấu `*`):

```python
def save(path, *, overwrite=False): ...
save("a.txt", overwrite=True)    # OK
save("a.txt", True)              # TypeError
```

---

## 7. Chuỗi

```python
name = "bob"
f"user={name}"           # 'user=bob'   (f-string, như $"..." của C#)
f"user={name!r}"         # "user='bob'" (!r = repr, hiện cả dấu nháy -> rõ khi chuỗi rỗng/khoảng trắng)
"a,b".split(",")         # ['a', 'b']
"abc".startswith("a")
"xx==".rstrip("=")       # 'xx'   (bỏ ký tự ở cuối)
b"xx==".rstrip(b"=")     # b'xx'  (bản bytes: tham số cũng phải là bytes)
```

Regex:

```python
import re
PATTERN = re.compile(r"[0-9]+")     # r"..." = raw string, không xử lý "\"
PATTERN.match("12a")       # khớp TỪ ĐẦU, không cần hết chuỗi -> vẫn khớp "12"
PATTERN.fullmatch("12a")   # None: phải khớp TOÀN BỘ chuỗi  <- thường là cái bạn cần
```

---

## 8. File, YAML, JSON

```python
from pathlib import Path
p = Path("~/notes") / "a.txt"      # toán tử / để nối đường dẫn
p = p.expanduser()                 # thay ~ bằng thư mục home
text = p.read_text(encoding="utf-8")

import yaml
data = yaml.safe_load("a: 1\nb: [x, y]")   # {'a': 1, 'b': ['x', 'y']}
yaml.safe_load("")                         # None  <- file rỗng không ra dict!

import json
json.dumps({"b": 1, "a": 2})                               # '{"b": 1, "a": 2}'
json.dumps({"b": 1, "a": 2}, sort_keys=True, separators=(",", ":"))  # '{"a":2,"b":1}'
json.loads('{"a": true}')                                  # {'a': True}
json.loads('[1, 2')                                        # json.JSONDecodeError
```

Kiểu sau khi `json.loads`: object -> `dict`, array -> `list`, số -> `int`/`float`, `true` -> `True`.
Đừng giả định đã đúng kiểu: dữ liệu từ server là không đáng tin.

---

## 9. base64 và ngẫu nhiên

```python
import base64
base64.urlsafe_b64encode(b"\xff\xfe")   # b'__4='   -> TRẢ VỀ bytes, có '=' padding
base64.urlsafe_b64decode("__4=")        # b'\xff\xfe'
base64.urlsafe_b64decode("__4")         # binascii.Error (lớp con của ValueError): thiếu padding
```

Số ký tự padding cần thêm để độ dài chia hết cho 4: thử in `(-n) % 4` với n = 0..7 và nhớ mục 2
(`%` của Python không bao giờ âm với số chia dương).

```python
import secrets
secrets.token_bytes(16)      # 16 byte từ CSPRNG -> dùng cho khóa, nonce, id
secrets.token_urlsafe(32)    # chuỗi ngẫu nhiên an toàn cho URL (token phiên ở D6)
import random                # KHÔNG dùng cho mật mã (T1: PRNG dự đoán được)
```

---

## 10. pytest

```bash
pytest -q tests/test_d1_suites.py              # một file
pytest -q -k b64                               # chỉ test có "b64" trong tên
pytest -q -x                                   # dừng ở lỗi đầu tiên
pytest -q tests/test_d1_envelope.py::test_json_roundtrip   # đúng một test
pytest -q --lf                                 # chỉ chạy lại các test vừa fail
```

Đọc lỗi: dòng `E ...` cho biết giá trị thực tế khác mong đợi thế nào; dòng `>` là dòng assert bị fail.
