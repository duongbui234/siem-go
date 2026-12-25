# 11: Kiểu một máy

**Status:** done
**Loại:** feat
**Khu vực:** ops
**Thiết kế:** mục 3.8 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/11-image-tinh.md`, binary tĩnh (`CGO_ENABLED=0`), `-trimpath`, mã commit trong `debug.ReadBuildInfo`

**What to build:** Hai lệnh là có một siem-go chạy bằng Compose trên một máy, cạnh lab mà không đụng cổng nào.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `scripts/single-check.sh`

- [x] `scripts/single-check.sh`: dựng, tạo nguồn, gửi, tìm thấy, `down`, `up`, vẫn còn; dọn sạch khi xong
- [x] Chạy lại bước cài đặt không ghi đè; tệp bí mật là 0600; bí mật không có trong `docker inspect`
- [x] Kafka fsync mọi topic, kể cả topic nội bộ; Guard kiểm `flush.messages=1` ở hai topic chính
- [x] Image chạy bằng uid 65532; `docker compose config` trong `make check`; image vào phần quét lỗ hổng
- [x] Cổng khớp `plan.md` mục 7

## Comments

**25/12/2026, Claude:** xong. Khác LLD, đã ghi vào LLD mục 3.8:

- `siem-go` chạy ở mạng của máy chủ, không ở mạng Compose: `api` chỉ chịu nghe loopback (T-25) nên cổng 8087 không tới được qua cổng Docker. Kafka vẫn không mở cổng, có địa chỉ cố định 10.91.84.10.
- Thêm `compose.sh`, `up.sh`, `compose.env`, và `SIEM_SECRETS_DIR` để đọc bí mật từ tệp. `siem-go` không được đưa mật khẩu quản trị.
- Kiểu cài khác `lab` mà cầm mật khẩu công khai của repo thì không khởi động: việc này ở `quy-tac-code.md` hẹn tới lúc có cách chạy ngoài lab, tức là ticket này.
- Repo trước đây chưa có phần quét lỗ hổng image nào. `make image-vuln` lấy hai binary ra khỏi image rồi chạy `govulncheck`; CI chạy nó cùng `make single-check` ở một job riêng (**job đó chưa chạy lần nào trên GitHub**).
- Chưa có nguồn thì `/readyz` là 503 (T-33), nên `up.sh` in lệnh tạo nguồn thay vì đứng chờ.

Đã thử trên cổng thật của `plan.md`, với shell còn giữ `make lab-env`: 27 giây từ `make single-up` tới lúc chạy; `loggen` gửi một đợt dò mật khẩu 37 dòng, ra một cảnh báo ở cổng 8087 trong 33 giây; đối soát đếm đủ 37; giết tiến trình thì tự bật lại; đặt `flush.messages=1000` cho `events.norm` thì `siem-go` không chạy nữa cho tới khi `siemctl migrate up` sửa. `single-check` chạy 65 tới 155 giây tuỳ máy đang bận tới đâu; đã thử ngắt bằng TERM, `kill -9` rồi chạy lại, và hai lượt cùng lúc: không để lại gì, không đụng lab. Bản đầu của script để sót hai volume không tên của image Kafka mỗi lượt; đã sửa ở `compose.yaml` và có phép kiểm. Chưa thử: khởi động lại cả máy (ticket 12), cắt điện (ticket 13).

**25/12/2026, Claude, lượt soát:** các lỗi tìm thấy, đã sửa trong cùng commit:

- `setup.sh` ghi mật khẩu rỗng mà vẫn thoát 0 khi `openssl` hỏng giữa chừng. Mất `ca.key` hay `ingest.key` thì nó sinh khoá mới không khớp chứng chỉ đang có, hoặc dừng mà không nói gì.
- Chưa bài nào soi container `siemctl`, là nơi cầm mật khẩu quản trị, và chưa bài nào canh câu "`siem-go` không cầm mật khẩu quản trị". Token mà `siemctl` in ra còn nằm lại trong log của Docker khi người gõ quên `--rm`.
- `single-check` in "đã dọn sạch" mà không kiểm, và hai lượt có `TMPDIR` khác nhau thì không thấy khoá của nhau.

Thử thêm trên một bản cài riêng: 60.000 dòng ở 1.000 EPS, không container nào chạm trần bộ nhớ; giết cả bốn container cùng lúc rồi bật `siem-go` trước ba kho: nó chờ, không thoát, và kho đủ 62.499 sự kiện đã nhận 200, đối soát báo thiếu 0.
