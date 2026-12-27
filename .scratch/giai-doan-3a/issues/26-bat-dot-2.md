# 26: Bật đợt 2 trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 1, 5 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 5, 8
**Bài học:** không, ticket này không có mã Go

**What to build:** Bạn tìm log thật của máy này trên `http://localhost:8087/search`, và từ một cảnh báo bấm ra đúng log gốc.

**Blocked by:** 11 (bật đợt 1); 17 (trang một sự kiện); 25 (gom cả ngày)

**Kiểm nhanh:** mở `/search` trên bản cài hằng ngày, tìm một lần đăng nhập SSH của chính bạn

- [ ] `make single-check` và `make recovery-test` xanh trên lược đồ mới, gồm nâng từ bản đợt 1 có dữ liệu
- [ ] `make single-upgrade`; vai trò tự tạo được thêm quyền tìm kiếm bằng `siemctl role update`
- [ ] Trần kiểu một máy đúng trên máy thật: hai câu nặng cùng lúc, luật và đường ghi không trễ
- [ ] Lượt khôi phục thử do timer chạy kế tiếp đạt
- [ ] **Cần ddevtk:** tạo khoá API cho script của mình, dùng thử, ghi chỗ vướng. Không chặn đợt 3
