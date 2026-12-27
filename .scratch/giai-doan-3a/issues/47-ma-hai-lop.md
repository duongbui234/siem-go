# 47: Mã hai lớp cho quản trị

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** auth, web, siemctl
**Thiết kế:** mục 3A.2 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); G3A-2. Chi tiết nằm ở LLD 10, do ticket 46 viết
**Bài học:** `docs/bai-hoc/giai-doan-3a/47-totp.md`, TOTP bằng `crypto/hmac`; dùng một lần bằng một cột đếm; mã hoá bí mật bằng khoá bản cài

**What to build:** Quản trị đăng ký ứng dụng sinh mã trên điện thoại. Từ đó lộ mật khẩu chưa đủ để vào.

**Blocked by:** 46 (LLD 10)

**Kiểm nhanh:** đăng ký ở `/me`, đăng xuất, đăng nhập lại: hỏi mã sáu số

- [ ] `TestTOTP_RFC6238Vectors`; `TestTOTP_ReplayRejected`, gồm hai yêu cầu cùng mã tới cùng lúc
- [ ] Quản trị chưa đăng ký thì chỉ mở được trang đăng ký; khoá API của họ cũng chưa chạy
- [ ] Mười mã khôi phục, hiện một lần, chỉ giữ băm, mỗi mã dùng một lần
- [ ] Đoán mã cũng chậm dần như đoán mật khẩu (T-50)
- [ ] Giờ máy lệch quá 30 giây thì trang lỗi nói thẳng là lệch giờ
- [ ] Mất điện thoại: `siemctl` gỡ mã của một người, có dòng kiểm toán
- [ ] Tài liệu ghi rõ chỗ yếu đã chốt ở G3A-2: trang đăng nhập giả vẫn lừa được mã
