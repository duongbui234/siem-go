# 26: Nâng bản cài hằng ngày lên đợt 2

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 5, câu G3C-14 của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày có trần thời gian giao dịch, số đo lệch giờ, và `siemctl upgrade` biết từ chối nhảy cóc.

**Blocked by:** 18, 19, 22, 23

**Kiểm nhanh:** `siemctl doctor`

- [ ] Bản sao lưu gần nhất đạt trước khi nâng
- [ ] `siemctl upgrade` và `smoke` xanh; bản chưa mang bậc lên được bậc đầu
- [ ] Sau một ngày: không việc nền nào bị PostgreSQL cắt giao dịch, gồm sao lưu, nạp danh sách và gom "lần đầu thấy"
- [ ] **Cần ddevtk:** cho phép nâng bản đang giữ log thật
