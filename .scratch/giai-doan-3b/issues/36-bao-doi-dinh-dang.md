# 36: Báo khi một nguồn đổi định dạng

**Status:** done
**Loại:** feat
**Khu vực:** monitor, normalize, web
**Thiết kế:** mục 3B.1 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/36-so-voi-bay-ngay.md`, ngưỡng có trễ để không kêu qua lại

**What to build:** `jobs` mỗi 5 phút đếm theo nguồn dòng không hiểu, dòng khoá lạ, dòng thiếu `core`; so một giờ với bảy ngày.

**Blocked by:** 07, 09

**Kiểm nhanh:** đổi định dạng log của một nguồn lab: một sự cố mở, sửa lại thì đóng

- [x] `TestFormatDrift_CoreGone`: `core` từ trên 90% xuống dưới 50% thì báo dù không có khoá lạ
- [x] `TestFormatDrift_NoFlap`: báo đúng một lần vào, một lần ra
- [x] Dưới 200 dòng ghi "chưa đủ mẫu"
- [x] Sự cố kèm danh sách luật và trang đang dùng trường vừa mất
- [x] (từ ticket 10) Giờ của nguồn lệch từ 30 phút so với giờ nhận thì báo (`TestDecl_NaiveTime`, ca nano 23)

## Đã làm (30/12/2026)

- Việc nền `format-check` ([LLD 11e](../../../docs/thiet-ke/11e-bao-doi-dinh-dang.md), migration 00053): sự cố `format-drift:<nguồn>` và `source-clock:<nguồn>`, cột "Định dạng" ở trang Nguồn và `siemctl source health`, lệnh `siemctl source accept-format`.
- "Kiểm nhanh" chạy bằng kịch bản diễn tập `doi-dinh-dang` trên lab. Mốc bảy ngày và khoá đã biết được ghi thẳng vào PostgreSQL; chưa thử trên một nguồn có lịch sử thật, chưa đo mức kêu nhầm.
- Yếu hơn điều có thể mong: nguồn mới chỉ được xét sau hơn một giờ và không đếm bù quá khứ (TD-98); nhiều nguồn cùng đổi là nhiều sự cố (TD-99); danh sách luật và trang tìm theo trường, không lọc theo lớp sự kiện của nguồn; người cố ý lách được (T-83). REST chưa trả trạng thái định dạng.
