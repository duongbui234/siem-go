# 09: Đổi mật khẩu, đóng phiên khác

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, auth
**Thiết kế:** mục 3.5, 3.7 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/09-giao-dich-va-phien.md`, sửa mật khẩu và đóng phiên trong một giao dịch, đổi token của phiên đang dùng

**What to build:** `/me` liệt kê phiên của tôi (từ đâu, trình duyệt gì, lần cuối), đổi mật khẩu, đóng các phiên khác.

**Blocked by:** 06 (chống đoán mật khẩu)

**Kiểm nhanh:** mở hai trình duyệt, đổi mật khẩu ở một bên, bên kia bị về trang đăng nhập

- [ ] Đổi mật khẩu phải gõ lại mật khẩu cũ, và lần gõ sai đó tính vào số lần sai
- [ ] Đổi xong thì mọi phiên khác đóng, phiên này nhận token mới
- [ ] `User-Agent` do trình duyệt gửi: cắt ở 256 byte, đi qua bộ lọc ký tự giấu mặt
- [ ] Mỗi việc một dòng kiểm toán, không có mật khẩu trong đó
