# 07: Dòng đọc được mà chưa có lớp OCSF không còn bị gọi là hỏng

**Status:** done
**Loại:** feat!
**Khu vực:** normalize, sink, web
**Thiết kế:** mục 3B.1, TD-39; ADR của ticket 01 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/07-them-gia-tri-vao-hop-dong.md`, thêm một giá trị vào hợp đồng dữ liệu mà không phá người đọc cũ

**What to build:** Dòng `sshd` không phải đăng nhập mang giá trị riêng "đọc được, chưa có lớp" thay vì `parse_error = syntax`. Trang nguồn đếm hai thứ riêng.

**Blocked by:** 06

**Kiểm nhanh:** gửi một dòng `Connection closed`: trang sự kiện không ghi là lỗi cú pháp

- [x] ADR đã được ddevtk chấp nhận trước khi viết mã
- [x] Sự kiện cũ trong kho vẫn đọc và tìm được như trước
- [x] Con số ở trang nguồn tách dòng hỏng và dòng chưa có lớp
- [x] TD-39 đánh dấu đã trả

## Comments

30/12/2026 (Claude). Xong. ADR-0050 (chấp nhận ngày 30/12/2026); thiết kế ở [LLD 11](../../../docs/thiet-ke/11-noi-dung-va-cai-dat.md) mục 3.12.

- Không migration, không viết lại sự kiện cũ: dòng đã vào kho giữ `parse_error = syntax` và vẫn đếm là hỏng tới khi ra khỏi cửa 24 giờ.
- "Kiểm nhanh" đã chạy bằng cả chương trình trên một bản cài tạm ở lab: `Connection closed` vào kho với `class_uid` 0 và `parse_error` rỗng, `siemctl source health` đếm `HỎNG 1/3`, `CHƯA CÓ LỚP 1/3` cho ba dòng thử. **Chưa** mở trang sự kiện bằng trình duyệt.
- `sshd` 1.3.0 trên 15.430 dòng journal thật của máy phát triển: 0 `syntax`. Chưa gặp sự kiện Windows thật.
- **Cần ddevtk xem:** parser người dùng có `include: sshd` nhận luôn năm ca lớp 0 ở đúng chỗ `include`, nên ca riêng đứng sau khớp cùng dòng thì không còn được thử (LLD 11 mục 3.12, "cái mất").
