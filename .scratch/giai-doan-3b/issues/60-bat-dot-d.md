# 60: Bật đợt D trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 5 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày có dò lùi, "lần đầu thấy", đủ parser và trang tự tạo.

**Blocked by:** 53, 55, 56, 57, 59

**Kiểm nhanh:** `siemctl doctor`

- [ ] `siemctl upgrade` và `smoke` xanh
- [ ] Một ngày: dò lùi và gom không làm luật trễ
- [ ] **Cần ddevtk:** dùng vài ngày, ghi chỗ vướng
