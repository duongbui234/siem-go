# LLD NN. <Tên giai đoạn hoặc phần>

<!--
Khuôn LLD (quy-trinh-ky-thuat.md mục 2.4). Chép thành docs/thiet-ke/NN-ten.md, commit riêng trước
commit mã đầu tiên. Xoá các comment hướng dẫn khi viết xong. Mẫu đã điền: docs/thiet-ke/01-lat-cat-dau.md.
-->

**Trạng thái:** Bản nháp. <!-- Bản nháp; Đã duyệt theo uỷ quyền 27/12/2026; Thay thế bởi (tài liệu mới). -->

**Thuộc giai đoạn:** <!-- docs/ke-hoach/giai-doan-N.md --> **Ticket:** <!-- .scratch/… -->

**Thay đổi dd/mm/yyyy:** bản đầu. <!-- Mỗi lần sửa thêm một dòng ở trên dòng cũ. -->

## Tiêu chí đủ thiết kế

Tích từng ô khi tài liệu đã trả lời, kèm mục trả lời. Chưa đủ 11 ô thì chưa viết mã.

- [ ] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan
- [ ] 2. Phương án đã loại, kèm lý do
- [ ] 3. Hợp đồng đã chạy thử: DDL và SQL trên phiên bản thật, ví dụ JSON
- [ ] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao
- [ ] 5. Danh tính lấy từ đâu; `T-xx` mới đã vào [mô hình đe doạ](../mo-hinh-de-doa.md)
- [ ] 6. Mọi trần có số và có hành vi khi chạm
- [ ] 7. Metric và log
- [ ] 8. Kế hoạch test, gồm ca hỏng
- [ ] 9. Chuyển đổi từ mã hiện có
- [ ] 10. Việc còn mở không chặn mã
- [ ] 11. Không còn chỗ nào phải hỏi riêng ddevtk: cần ADR, hay yếu hơn điều đã chốt lúc grill

## 1. Phạm vi

<!-- Mục tiêu; không làm ở đây. -->

## 2. Chạy thử khi xong

<!-- Các lệnh ddevtk gõ để thấy nó chạy. -->

## 3. Thiết kế

<!-- Mỗi phần một mục: hợp đồng, interface Go, thứ tự các bước, một ví dụ đầu vào cụ thể với kết quả trung gian. -->

## 4. Dữ liệu

<!-- DDL đã chạy. -->

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| | | |

## 6. Khi lỗi

| Tình huống | Người gọi thấy | Bên trong |
|---|---|---|
| | | |

## 7. Quan sát

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| | | |

## 9. Test

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| | | |

## 10. Phương án đã loại

## 11. Nợ và việc còn mở

## 12. Cần ddevtk xem

<!-- Những chỗ người viết tự chọn. -->
