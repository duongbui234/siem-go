# 30: Trần số kết nối của cửa syslog (TD-29)

**Status:** ready-for-agent
**Loại:** fix
**Khu vực:** ingest
**Thiết kế:** mục 5 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/30-tran-ket-noi.md`, semaphore bằng kênh, bọc `net.Listener`

**What to build:** Cửa syslog TLS giữ tối đa 1.024 kết nối, bằng cùng bộ đếm với cửa HTTP. Trả TD-29.

**Blocked by:** không

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/...`

- [ ] Kết nối thứ n+1 chờ, một kết nối đóng thì nó vào (test dùng trần nhỏ)
- [ ] Bắt tay dở và tắt êm không giữ chỗ mãi
- [ ] `siem_syslog_connections`; T-22 và sổ nợ cập nhật

## Comments
