# 07: Dòng đọc được mà chưa có lớp OCSF không còn bị gọi là hỏng

**Status:** ready-for-agent
**Loại:** feat!
**Khu vực:** normalize, sink, web
**Thiết kế:** mục 3B.1, TD-39; ADR của ticket 01 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/07-them-gia-tri-vao-hop-dong.md`, thêm một giá trị vào hợp đồng dữ liệu mà không phá người đọc cũ

**What to build:** Dòng `sshd` không phải đăng nhập mang giá trị riêng "đọc được, chưa có lớp" thay vì `parse_error = syntax`. Trang nguồn đếm hai thứ riêng.

**Blocked by:** 06

**Kiểm nhanh:** gửi một dòng `Connection closed`: trang sự kiện không ghi là lỗi cú pháp

- [ ] ADR đã được ddevtk chấp nhận trước khi viết mã
- [ ] Sự kiện cũ trong kho vẫn đọc và tìm được như trước
- [ ] Con số ở trang nguồn tách dòng hỏng và dòng chưa có lớp
- [ ] TD-39 đánh dấu đã trả
