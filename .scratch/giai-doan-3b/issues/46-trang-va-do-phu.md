# 46: Trang mạng, trang Windows và độ phủ ATT&CK

**Status:** done
**Loại:** feat
**Khu vực:** dashboard, content, web
**Thiết kế:** mục 3B.8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/46-to-mau-dung.md`, độ phủ tính từ luật đang chạy và trường đã thấy

**What to build:** Hai trang có sẵn còn lại; trang độ phủ chỉ tô khi có luật chạy **và** trường cần đã xuất hiện trong 24 giờ.

**Blocked by:** 23, 40, 44

**Kiểm nhanh:** tắt nguồn Windows: ô kỹ thuật hết màu, ghi "có luật, không có dữ liệu"

- [x] `TestCoverage_SilentSource`
- [x] Bảng ATT&CK rút gọn kèm dòng bản quyền
- [x] `TestBuiltinDashboards` chạy đủ sáu trang

## Comments

**30/12/2026, làm xong.**

- `/coverage` và `GET /v1/coverage`; việc nền `field-seen` của `jobs`; bảng `siem.field_seen`; bảng ATT&CK 20.2 ở `content/attack/` (`make attack-trim`); trang `mang`, `windows`; `viz: attack` cho tệp trang (chưa trang nào dùng).
- Khác ADR-0059: bảng có thêm cột kênh Windows và `GET /v1/coverage` trả thêm kênh. [ADR-0067](../../../docs/adr/0067-kenh-windows-trong-truong-da-thay.md) được chấp nhận ngày 30/12/2026 (ddevtk).
- "Kiểm nhanh" mới làm bằng `TestCoverage_SilentSource` trên lab (đẩy `last_seen` lùi 25 giờ), chưa tắt một nguồn Windows thật và chờ một ngày.
- `loggen` không sinh đăng nhập Windows: `TestBuiltinDashboards` lấy dòng 4624, 4625 từ tệp mẫu của parser.
- Chưa nhìn trang bằng trình duyệt; bài thử đọc HTML.
- Sau khi soát lại: thêm luật depguard cho `coverage`, kịch bản diễn tập `bang-truong-day` (đạt, máy nhận giả) và dòng `field-seen-full` trong bảng báo động; nợ TD-114 của nhánh đổi số thành TD-118 vì `main` đã dùng 114.
