# 37: Bật đợt B và đo kêu nhầm bảy ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 5; G3B-11 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày có luật tức thời và danh sách xấu.

**Blocked by:** 28, 34, 35, 36

**Kiểm nhanh:** `/etc/siem-go/siemctl smoke`

- [ ] `make single-upgrade` và `smoke` xanh
- [ ] `matcher` chạy, không khoảng hở sau một ngày
- [ ] **Cần ddevtk:** bật danh sách xấu, dùng bảy ngày; luật kêu nhầm quá một lần mỗi ngày thì về nháp kèm lý do
