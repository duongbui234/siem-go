# 11: Bật trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 2, 6, 8 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bạn mở `http://localhost:8087` mỗi sáng và xử lý cảnh báo ở đó.

**Blocked by:** 01 tới 10

**Kiểm nhanh:** năm bài ở đầu [spec](../spec.md), trên bản cài hằng ngày; bài 4 và 5 ở lab

- [ ] `make single-check` và `make recovery-test` xanh trên lược đồ mới, gồm nâng từ một bản có dữ liệu cũ
- [ ] `make single-upgrade`; `siemctl install timezone Asia/Ho_Chi_Minh`
- [ ] **Cần ddevtk:** `siemctl user create`, tự gõ mật khẩu
- [ ] Để trống `SIEM_API_TOKEN` nếu bạn không còn dùng `curl` với nó
- [ ] Lượt khôi phục thử do timer chạy kế tiếp đạt trên lược đồ mới
- [ ] Tài liệu khôi phục có câu: xem lại `siemctl user list`, vì người bị khoá sau lúc sao lưu sẽ vào lại được
- [ ] **Cần ddevtk:** dùng một tuần, ghi chỗ vướng vào `## Comments`. Không chặn đợt 2
