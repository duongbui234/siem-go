# 15: Xoá tenant

**Status:** ready-for-agent
**Loại:** refactor!
**Khu vực:** api, loggen, ids, tenant
**Thiết kế:** mục 3.4 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/15-xoa-ma-an-toan.md`, Đồ thị import, `unused`, `reserved` trong protobuf

**What to build:** Chữ tenant biến khỏi mã. Người đọc mã không phải hiểu một khái niệm sản phẩm không còn dùng.

**Blocked by:** 12, 13, 14

**Kiểm nhanh:** `make check` và `make test-integration`; ticket này chạm nhiều gói nên chạy cả bộ

- [ ] Tìm chữ tenant trong mã, migration, script và lab chỉ còn các dòng giữ chỗ của protobuf
- [ ] Trường protobuf bỏ đi được giữ chỗ cả số lẫn tên
- [ ] Hàm định danh cũ và gói `tenant` không còn; bảng gói trong tài liệu kiến trúc khớp
- [ ] `loggen` không còn khái niệm tenant
- [ ] TD-02, TD-23 đổi thành đã trả

## Comments
