# 24: Bật đợt A trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 5 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài đang dùng có parser khai báo, GeoIP, 12 luật, bốn trang.

**Blocked by:** 04, 07, 16, 18, 20, 23

**Kiểm nhanh:** `/etc/siem-go/siemctl smoke`

- [ ] `make single-upgrade` và `smoke` xanh
- [ ] Nguồn thật có nhiều dữ liệu hơn hay ít hơn trước: so số sự kiện một ngày
- [ ] Lượt khôi phục thử do timer chạy kế tiếp đạt
- [ ] **Cần ddevtk:** nối máy Windows, dùng vài ngày, ghi chỗ vướng vào `## Comments`. Không chặn đợt B
