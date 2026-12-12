# 04: Mô hình tenant và STRIDE biên ngoài

**Status:** done
**Loại:** docs
**Khu vực:** iam, ingest

**What to build:** Mọi LLD dùng chung một mô hình tenant (D4) và một danh sách mối đe doạ ở biên Internet → Ingest Gateway (D5 phần 1), mỗi mối có biện pháp và nơi kiểm.

**Blocked by:** 01

- [x] D4 định nghĩa đọc chéo tenant theo tập tenant được cấp; ma trận đọc chéo cho từng loại chủ thể (người dùng của đơn vị vận hành, người dùng của tenant, token API, tài khoản dịch vụ) với từng loại dữ liệu
- [x] D4 ghi giới hạn: mỗi cụm đúng một đơn vị vận hành, không có cấp trên tenant; muốn nhiều MSSP thì mỗi MSSP một cụm
- [x] D4 ghi người dùng của tenant có ở 1.0 (xem cảnh báo, vụ việc, báo cáo, bình luận); cổng tự phục vụ ngoài 1.0 (ĐH#11)
- [x] D4 có sơ đồ trạng thái tenant (Hoạt động, Tạm ngừng, Đã xoá) với hệ quả cho nhận log, luật, tra cứu, cảnh báo và vụ việc; tenant nền tảng được mô tả
- [x] Việc mở của 06-4 có mục đổi cột `suspended` sang `status`
- [x] D5 phần 1 nhận T-01..T-20 từ HLD, giữ mã, thêm cột nơi kiểm (test, analyzer, fitness check)
- [x] Câu "người dùng phụ" trong tổng quan được sửa cho rõ ranh giới
- [x] Dùng đúng thuật ngữ trong `GLOSSARY.md`; ddevtk duyệt bản viết

## Comments

- 12/12/2026: D4 ở `docs/04-mo-hinh-tenant.md`: thực thể, định nghĩa đọc chéo tenant, ma trận 7 loại chủ thể × 8 loại dữ liệu, tài khoản dịch vụ, sơ đồ vòng đời và bảng hệ quả. D5 ở `docs/05-mo-hinh-de-doa.md`: 6 biên tin cậy, T-01..T-20 từ HLD (giữ mã và biện pháp, thêm STRIDE, biên, nơi kiểm, phase), STRIDE biên B1 thêm T-21 (nghe lén trên đường truyền), T-22 (cạn tài nguyên trước xác thực), T-23 (thân HTTP lớn, bom giải nén), T-24 (chối bỏ). HLD mục 16 chỉ còn trỏ về D5.
- Sửa theo: 06-8 mục 2.1 (người dùng của tenant có ở 1.0, quyền mới `case:comment`), 06-4 việc mở 6–8, tong-quan mục 1 và danh sách vai trò.
- Quyết định tạm cần ddevtk xem: xoá tenant chỉ đi từ Tạm ngừng; quản trị nền tảng không tự có quyền đọc sự kiện của tenant.
- Chờ ddevtk duyệt D4 và D5 phần 1.
- 12/12/2026: ddevtk duyệt D4 và D5 phần 1, gồm hai quyết định tạm (xoá chỉ từ Tạm ngừng; quản trị nền tảng không tự đọc dữ liệu tenant).
