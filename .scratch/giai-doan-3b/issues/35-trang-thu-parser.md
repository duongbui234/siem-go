# 35: Thử một parser trên web trước khi bật

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, normalize
**Thiết kế:** mục 3B.1 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/35-trang-thu.md`, trang thử dùng đúng mã của `normalizer`

**What to build:** Trang "Parser": danh sách kèm kết quả sáu cổng; dán dòng mẫu, xem sự kiện ra, rồi mới bật.

**Blocked by:** 09

**Kiểm nhanh:** dán một dòng nginx, thấy JSON OCSF và cổng nào đạt

- [ ] Quyền quản trị; có trong `TestRoutes_EveryRouteDenied`
- [ ] Chuỗi độc trong dòng mẫu không chạy được (T-04)
- [ ] Trần thời gian và kích cỡ như sáu cổng
