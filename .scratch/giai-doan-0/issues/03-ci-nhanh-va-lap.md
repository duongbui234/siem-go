# 03: CI nhanh hơn, và bấm một lần thì chạy 20 lần

**Status:** ready-for-agent
**Loại:** ops
**Khu vực:** ci
**Thiết kế:** mục 3.13 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** không có, vì ticket này chỉ có cấu hình

**What to build:** Bấm chạy CI bằng tay với số lần lặp thì cả 20 lần test tích hợp chạy song song trong một lượt. Lượt CI bình thường ngắn lại, và mỗi commit có kết quả riêng.

**Blocked by:** 01, 02

**Kiểm nhanh:** `make check`, rồi một lượt CI chạy tay

- [ ] CI chạy tay nhận số lần lặp từ 1 đến 20; một lần hỏng không huỷ các lần khác
- [ ] Chạy với 20: cả 20 xanh ở lần đầu. Đường dẫn lượt chạy ghi vào Comments
- [ ] Push liên tiếp hai commit thì cả hai đều có kết quả; hôm nay commit sau huỷ lượt của commit trước
- [ ] Commit chỉ sửa tài liệu thì không chạy test tích hợp; vẫn chạy đủ `make check`
- [ ] Job tích hợp chỉ dựng Kafka, ClickHouse, PostgreSQL; `make lab-up` trên máy dev vẫn dựng đủ
- [ ] Tạo và kiểm topic của lab chạy song song thay vì lần lượt
- [ ] `make check` chạy các bước độc lập song song, đầu ra không lẫn vào nhau, một bước hỏng thì cả lệnh hỏng
- [ ] Thời gian từng bước trước và sau ghi vào Comments. Trước: `check` 98 giây, `integration` 241 giây, trong đó dựng lab 128 giây
- [ ] Linter bỏ nhóm luật cho gói không còn trong thiết kế, thông điệp trỏ đúng ADR; comment "kho bỏ được bản trùng" trong `normalize` được sửa cho đúng

## Comments
