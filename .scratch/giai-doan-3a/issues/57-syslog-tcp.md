# 57: Syslog TCP thường, theo địa chỉ đã khai

**Status:** done
**Loại:** feat
**Khu vực:** ingest, source, siemctl, web
**Thiết kế:** mục 3A.7 (syslog) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); T-21, T-35. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.11
**Bài học:** `docs/bai-hoc/giai-doan-3a/57-netip-dai-hep-nhat.md`, tra dải IP hẹp nhất; ngừng đọc là một cách bắt bên gửi chậm lại

**What to build:** Thiết bị cũ không biết TLS vẫn gửi được: khai địa chỉ của nó, bật cổng 5514. Mọi nơi nói rõ đây là danh tính yếu.

**Blocked by:** 41 (trang nguồn); 46 (LLD 10)

**Kiểm nhanh:** khai `127.0.0.1/32` cho một nguồn, `logger -T -n 127.0.0.1 -P 5514 thu`, tìm dòng đó

- [x] Tắt sẵn. Bật thì `api` và nhật ký nói rõ cổng này không mã hoá; T-21 ghi ngoại lệ
      (`GET /v1/sources` có `addresses[].encrypted: false`, trang nguồn ghi "không mã hoá", `ingest` log WARN)
- [x] Địa chỉ chưa khai: bỏ, đếm, hiện ở trang nguồn "đang gửi mà chưa được khai" (T-35); số địa chỉ lạ được nhớ có trần
- [x] Không khai được dải rộng hơn `/8` (IPv4), `/32` (IPv6); địa chỉ IPv4-mapped khớp dải IPv4 (migration `00040`, chung với ticket 58)
- [x] Dải hẹp nhất thắng; đổi bảng địa chỉ có hiệu lực qua bản chụp, không khởi động lại; PostgreSQL chết vẫn nhận (INV-15)
      (INV-15 thử bằng bản chụp cũ một giờ và vòng ghi đọc tệp; chưa dừng PostgreSQL thật vì lab dùng chung)
- [x] `TestSource_WeakIdentityShown`: nhãn "danh tính yếu" ở trang nguồn, trang sự kiện, trang cảnh báo
- [x] Kafka nghẽn thì ngừng đọc, không bỏ dòng; SIGTERM đóng êm
      (tắt êm thử bằng huỷ `context`, đường SIGTERM của tiến trình là đường đã có)
- [x] Khung dòng và khung đếm byte dùng lại bộ tách của syslog TLS; dòng quá dài theo đúng quy tắc cũ

## Kết quả (29/12/2026)

Kiểm nhanh đã chạy bằng một bản cài tạm của `internal/e2e`: gửi từ địa chỉ chưa khai thì bị đóng và hiện trong `siem.undeclared_senders`; khai `127.0.0.1/32` xong, `logger -T` cả khung dòng lẫn `--octet-count` vào kho với `source_auth = address`, không khởi động lại.

Còn lại: không có chặn khẩn cho địa chỉ khi PostgreSQL chết (TD-65); khai cổng `udp` chưa có tác dụng tới ticket 58.
