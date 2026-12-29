# 46: Trang mạng, trang Windows và độ phủ ATT&CK

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** dashboard, content, web
**Thiết kế:** mục 3B.8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/46-to-mau-dung.md`, độ phủ tính từ luật đang chạy và trường đã thấy

**What to build:** Hai trang có sẵn còn lại; trang độ phủ chỉ tô khi có luật chạy **và** trường cần đã xuất hiện trong 24 giờ.

**Blocked by:** 23, 40, 44

**Kiểm nhanh:** tắt nguồn Windows: ô kỹ thuật hết màu, ghi "có luật, không có dữ liệu"

- [ ] `TestCoverage_SilentSource`
- [ ] Bảng ATT&CK rút gọn kèm dòng bản quyền
- [ ] `TestBuiltinDashboards` chạy đủ sáu trang
