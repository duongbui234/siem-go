# ADR-0049. Mã sự kiện của dòng kiểm toán gồm cả băm của dòng

- **Trạng thái:** Chấp nhận (ddevtk, 29/12/2026)
- **Ngày:** 29/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0036, đổi hàng "Dòng kiểm toán" ở mục 1

## Bối cảnh và vấn đề

ADR-0036 đặt `event_id` của bản sao một dòng kiểm toán là `siem-v2, audit, install_id, số thứ tự`. Công thức đúng khi một số thứ tự chỉ ứng với một nội dung. Hai việc phá điều đó:

```text
1. Khôi phục PostgreSQL từ bản sao lưu: bảng lùi về dòng 1.190, rồi ghi tiếp. Dòng 1.191 mới khác
   dòng 1.191 đã được chép ra ngoài trước đó.
2. Kẻ có quyền quản trị PostgreSQL viết lại đuôi bảng rồi cho việc xuất chép lại.
```

Đường tìm bỏ trùng theo `event_id`, cả ở danh sách lẫn ở câu gom. Vì vậy hai dòng khác nội dung cùng mã thì ô tìm kiếm **chỉ hiện một**, và bản mới che bản gốc. Ở việc số 2, đó là cách giấu một dòng khỏi người đang điều tra. `siemctl audit verify` đọc dòng thật trong kho nên vẫn thấy cả hai.

## Yếu tố quyết định

- T-07: sửa lén kiểm toán phải lộ, ở mọi chỗ người ta đọc nó.
- INV-11: một sự kiện tính một lần. Ghi lại **cùng một** dòng sau khi `jobs` chết vẫn phải ra cùng mã.
- Sửa lúc này không phải chuyển dữ liệu nào: chưa có mã xuất kiểm toán, nên chưa có sự kiện mang mã cũ.

## Phương án đã cân nhắc

1. Thêm băm của dòng vào công thức.
2. Giữ công thức, chấp nhận che, ghi thành nợ.
3. Sau khi khôi phục thì nhảy số thứ tự qua phần đã chép ra ngoài.

## Quyết định

Chọn **phương án 1**: `siem-v2, audit, install_id, số thứ tự, băm của dòng` (32 byte, chính cột `hash` của `siem.audit_log`), ghép theo độ dài như ADR-0024.

- Được: cùng một dòng chép lại vẫn một mã (băm không đổi), nên INV-11 giữ nguyên. Hai nội dung cùng số thứ tự là hai sự kiện, tìm kiếm hiện cả hai.
- **Cái mất:** ai muốn tính mã của một dòng phải có băm của nó chứ không chỉ số thứ tự. Một vector test ở `internal/ids` đổi.

## Ưu nhược của từng phương án

### Thêm băm vào công thức

- Ưu: đóng được đường che ở cả hai việc; một dòng mã.
- Nhược: đổi một hợp đồng đã chốt.

### Giữ công thức

- Ưu: không đổi gì.
- Nhược: sau khi khôi phục hay bị viết lại, ô tìm kiếm che dòng gốc. Người điều tra phải biết chạy `siemctl audit verify` mới thấy.

### Nhảy số thứ tự

- Ưu: công thức không đổi.
- Nhược: bảng có lỗ, phép kiểm "dòng liền từ 1" phải có ngoại lệ. Không giúp gì khi kẻ viết lại bảng không tự nhảy số.

## Thông tin thêm

[LLD 10](../thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.13. Công thức đang có: `ids.AuditEventID`.
