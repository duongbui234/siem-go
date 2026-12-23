# 15: Xoá tenant

**Status:** done
**Loại:** refactor!
**Khu vực:** api, loggen, ids, tenant
**Thiết kế:** mục 3.4 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/15-xoa-ma-an-toan.md`, Đồ thị import, `unused`, `reserved` trong protobuf

**What to build:** Chữ tenant biến khỏi mã. Người đọc mã không phải hiểu một khái niệm sản phẩm không còn dùng.

**Blocked by:** 12, 13, 14

**Kiểm nhanh:** `make check` và `make test-integration`; ticket này chạm nhiều gói nên chạy cả bộ

- [x] Tìm chữ tenant trong mã, migration, script và lab chỉ còn các dòng giữ chỗ của protobuf
- [x] Trường protobuf bỏ đi được giữ chỗ cả số lẫn tên
- [x] Hàm định danh cũ và gói `tenant` không còn; bảng gói trong tài liệu kiến trúc khớp
- [x] `loggen` không còn khái niệm tenant
- [x] TD-02, TD-23 đổi thành đã trả

## Comments

Làm ngày 24/12/2026.

- `loggen` còn một luồng duy nhất: bỏ cờ `-tenants`, `Config.Tenants` và trường `tenant` của tệp đáp án. Tên máy thành `web-01`, `bastion-02`, `WS-014`; tài khoản Windows thành `CORP\linh`. Muốn nhiều nguồn thì chạy nhiều `loggen`, mỗi cái một chứng chỉ.
- `envelope.Build` không còn trả lỗi, vì chỉ `ingest_attempt_id` mới làm nó lỗi được.
- Xoá thêm `internal/ids/hash_internal_test.go`: nó kiểm cách cắt băm của công thức cũ.
