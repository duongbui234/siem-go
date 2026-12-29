# 36: Báo khi một nguồn đổi định dạng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** monitor, normalize, web
**Thiết kế:** mục 3B.1 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/36-so-voi-bay-ngay.md`, ngưỡng có trễ để không kêu qua lại

**What to build:** `jobs` mỗi 5 phút đếm theo nguồn dòng không hiểu, dòng khoá lạ, dòng thiếu `core`; so một giờ với bảy ngày.

**Blocked by:** 07, 09

**Kiểm nhanh:** đổi định dạng log của một nguồn lab: một sự cố mở, sửa lại thì đóng

- [ ] `TestFormatDrift_CoreGone`: `core` từ trên 90% xuống dưới 50% thì báo dù không có khoá lạ
- [ ] `TestFormatDrift_NoFlap`: báo đúng một lần vào, một lần ra
- [ ] Dưới 200 dòng ghi "chưa đủ mẫu"
- [ ] Sự cố kèm danh sách luật và trang đang dùng trường vừa mất
- [ ] (từ ticket 10) Giờ của nguồn lệch từ 30 phút so với giờ nhận thì báo (`TestDecl_NaiveTime`, ca nano 23)
