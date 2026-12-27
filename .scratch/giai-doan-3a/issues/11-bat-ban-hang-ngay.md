# 11: Bật trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 2, 6, 8 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bạn mở `http://localhost:8087` mỗi sáng và xử lý cảnh báo ở đó.

**Blocked by:** 01 tới 10

**Kiểm nhanh:** năm bài ở đầu [spec](../spec.md), trên bản cài hằng ngày; bài 4 và 5 ở lab

- [x] `make single-check` và `make recovery-test` xanh trên lược đồ mới, gồm nâng từ một bản có dữ liệu cũ
- [ ] `make single-upgrade`; `siemctl install timezone Asia/Ho_Chi_Minh`
- [ ] **Cần ddevtk:** `siemctl user create`, tự gõ mật khẩu
- [ ] Để trống `SIEM_API_TOKEN` nếu bạn không còn dùng `curl` với nó
- [ ] Lượt khôi phục thử do timer chạy kế tiếp đạt trên lược đồ mới
- [x] Tài liệu khôi phục có câu: xem lại `siemctl user list`, vì người bị khoá sau lúc sao lưu sẽ vào lại được
- [ ] **Cần ddevtk:** dùng một tuần, ghi chỗ vướng vào `## Comments`. Không chặn đợt 2

## Comments

**28/12/2026, phần máy làm được (Claude).** Trên mã `b4fe2a9`: `make single-check`, `make recovery-test` và `make single-daily-check` đều đạt; bài cuối gồm nâng một bản có dữ liệu cũ, và một lần migrate hỏng thì bản cũ vẫn chạy. CI xanh. Bản cài hằng ngày chưa bị đụng tới: nó đang ở `v0.1.0-88-ge945c07`.

Còn lại là việc của ddevtk, theo thứ tự. Không còn dùng `curl` với token tĩnh thì **trước hết** để trống `SIEM_API_TOKEN=` trong `/etc/siem-go/secrets.env`: lên bản mới dựng lại container, nên token mất ngay ở lượt đó.

```sh
make single-upgrade                                                # đưa /etc/siem-go lên origin/main
/etc/siem-go/siemctl install timezone Asia/Ho_Chi_Minh             # bản cài cũ đang in giờ UTC
/etc/siem-go/siemctl user create <tên của bạn> -role admin         # gõ mật khẩu hai lần, ít nhất 15 ký tự
```

Rồi mở `http://localhost:8087`. Sau lượt khôi phục thử kế tiếp của timer, xem nó đạt trên lược đồ mới.
