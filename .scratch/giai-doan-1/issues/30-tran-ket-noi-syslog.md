# 30: Trần số kết nối của cửa syslog (TD-29)

**Status:** done
**Loại:** fix
**Khu vực:** ingest
**Thiết kế:** mục 5 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/30-tran-ket-noi.md`, semaphore bằng kênh, bọc `net.Listener`

**What to build:** Cửa syslog TLS giữ tối đa 1.024 kết nối, bằng cùng bộ đếm với cửa HTTP. Trả TD-29.

**Blocked by:** không

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/...`

- [x] Kết nối thứ n+1 chờ, một kết nối đóng thì nó vào (test dùng trần nhỏ)
- [x] Bắt tay dở và tắt êm không giữ chỗ mãi
- [x] `siem_syslog_connections`; T-22 và sổ nợ cập nhật

## Comments

25/12/2026: "cùng bộ đếm với cửa HTTP" được làm thành cùng một kiểu `limitListener`, mỗi cửa một trần 1.024 riêng; chung một trần thì kết nối syslog chưa xác thực làm cửa HTTP hết chỗ. Metric `siem_ingest_connections` đổi tên thành `siem_syslog_connections` theo LLD 04 mục 7 (chưa bản phát hành nào mang tên cũ). Còn lại: một nguồn có chứng chỉ hợp lệ giữ được cả 1.024 chỗ, ghi là TD-33.
