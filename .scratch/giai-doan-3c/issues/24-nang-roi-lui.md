# 24: Nâng rồi lùi từng tiến trình khi đang có tải

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ops, e2e
**Thiết kế:** mục 3C.5, bài thoát 2 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0069](../../../docs/adr/0069-hai-phien-ban-chay-lan.md); F-17, NFR-26
**Bài học:** `docs/bai-hoc/giai-doan-3c/24-hai-ban-cung-chay.md`, chạy hai phiên bản của một chương trình cạnh nhau: thứ tự nâng, thứ tự lùi

**What to build:** `make drill-rolling FROM=v0.3.0-rc.1 TO=HEAD`: áp lược đồ mới, thay `event-sink`, `jobs`, `matcher`, rồi `normalizer`, rồi `ingest`, `api`; sau đó lùi theo thứ tự ngược lại. Không lùi lược đồ.

**Blocked by:** 14, 21, 22

**Kiểm nhanh:** `make drill-rolling FROM=v0.3.0-rc.1 TO=HEAD`

- [ ] 0 yêu cầu lỗi, **không** tính gửi lại; số dòng đã nhận 200 bằng số `event_id` trong kho; cảnh báo trùng 0
- [ ] `TestRolling_CatchesBreakingMigration_F17`: một migration cố ý xoá cột bản cũ còn dùng thì bài **phải đỏ**
- [ ] Bản mới không lên nổi `/readyz` 200: dừng ở đúng tiến trình đó và in lệnh lùi
- [ ] Bản cũ dựng từ tag ở một cây làm việc riêng, không đụng cây đang sửa
- [ ] Hai bản khác nhau ít, nên bài này chưa chứng minh bước nhảy lớn: ghi vào báo cáo (ADR-0069)
