# 20: Đọc được tệp và bản ghi của phiên bản sau

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** snapshot, normalize, sink, match, detect
**Thiết kế:** mục 3C.5 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0069](../../../docs/adr/0069-hai-phien-ban-chay-lan.md)
**Bài học:** `docs/bai-hoc/giai-doan-3c/20-truong-la.md`, protobuf giữ trường lạ còn JSON bỏ đi, và vì sao lùi phiên bản dựa vào điều đó

**What to build:** Lùi một phiên bản nghĩa là bản cũ đọc thứ bản mới đã ghi. Ticket này phải xong **trước** tag `v0.3.0-rc.1` (ticket 21): bản cũ của bài nâng rồi lùi chính là bản đó.

**Blocked by:** 16

**Kiểm nhanh:** `go test ./internal/snapshot/ ./internal/normalize/ -run Future`

- [ ] `TestSnapshot_FutureFileIgnored`: số phiên bản lạ thì bỏ tệp, đọc lại từ PostgreSQL. Hôm nay nó bị gộp vào "tệp hỏng" và đếm là lỗi đĩa: tách ra
- [ ] `TestNormalizer_FutureRecordAccepted`: trường lạ không làm dòng bị từ chối
- [ ] Cùng bài cho `event-sink`, `matcher` và `jobs` với `events.norm` và `alert`
- [ ] Giá trị lạ của một trường liệt kê không làm vòng đọc dừng
