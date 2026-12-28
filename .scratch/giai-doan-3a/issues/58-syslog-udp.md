# 58: Syslog UDP, mất gói thì có đếm

**Status:** done
**Loại:** feat
**Khu vực:** ingest, siemctl
**Thiết kế:** mục 3A.7 (syslog), 6 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); T-35. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.11
**Bài học:** `docs/bai-hoc/giai-doan-3a/58-packetconn.md`, `net.PacketConn` không có kết nối: một goroutine đọc, chép byte ra trước khi đọc gói kế; bộ đệm của nhân

**What to build:** Tường lửa và bộ định tuyến chỉ biết UDP gửi được vào. Gói nào mất thì có số, vì UDP không nằm trong lời hứa "không mất".

**Blocked by:** 57 (syslog TCP)

**Kiểm nhanh:** `logger -d -n 127.0.0.1 -P 5514 thu`, tìm dòng đó, xem số gói đã bỏ

- [x] `TestUDP_UndeclaredAddress_T35`; `TestUDP_NarrowestWins`
      (`TestUDP_NarrowestWins` có từ ticket 57, kiểm phần tra địa chỉ dùng chung cho hai cổng)
- [x] Một gói là một bản ghi; gói rỗng, gói 64 KiB, gói có nhiều dòng
      (gói lớn nhất thử là 65.507 byte, gói lớn nhất qua IPv4)
- [x] Kafka nghẽn: đầy 8 MiB thì bỏ và đếm; gói nhân đã bỏ cũng được đếm, thành hai số riêng
      (bài thử đặt trần hàng đợi 64 KiB thay vì 8 MiB mặc định, cùng một đường mã)
- [x] Mất 0,1% ở 1.000 gói mỗi giây trở lên thì có báo động; số đo lại sau khi có mã, so với phép thử 8
      (báo động đã tới máy nhận giả của kịch bản `mat-goi-udp`, chưa có thư thật; số đo ở LLD 10 mục 3.0)
- [x] `FuzzUDP`; địa chỉ gửi giả mạo được, và tài liệu nói thẳng điều đó
- [x] Bộ đệm nhận thật dưới 8 MiB thì có cảnh báo lúc khởi động, kèm lệnh `sysctl`
      (bài thử ép cảnh báo bằng cách xin 1 GiB; máy này có `rmem_max` 4 MiB nên khởi động thật không cảnh báo)
- [x] Tài liệu nói UDP chỉ đúng ở mạng của máy: qua cổng ánh xạ của Docker địa chỉ gửi bị đổi và mất gói không đếm được
      (phần Docker dựa trên phép thử 8, không thử lại trên mã này)

## Kết quả (29/12/2026)

Kiểm nhanh đã chạy bằng một bản cài tạm của `internal/e2e`: khai `127.0.0.1/32`, `logger -d` vào kho với `source_auth = address`, `siem_ingest_udp_packets_total{result="taken"}` bằng 1.

Đo trên mã thật, 10 phút mỗi mức: 1.000 và 3.000 gói mỗi giây qua loopback, mất 0 trong số gói đã tới socket.

Còn lại: chưa đo card mạng thật và bên gửi ở máy khác (mục 8 của kế hoạch 3A vẫn đòi gửi UDP từ một máy khác); số gói bỏ chỉ đọc được ở metric, ở sự cố `udp-loss:` và ở bảng `siem.udp_counts`, chưa có trang hay lệnh nào hiện; không có chặn khẩn cho địa chỉ khi PostgreSQL chết (TD-65).
