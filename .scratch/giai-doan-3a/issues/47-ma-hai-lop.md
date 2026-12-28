# 47: Mã hai lớp cho quản trị

**Status:** done
**Loại:** feat
**Khu vực:** auth, web, siemctl
**Thiết kế:** mục 3A.2 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); G3A-2. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.1
**Bài học:** `docs/bai-hoc/giai-doan-3a/47-totp.md`, TOTP bằng `crypto/hmac`; dùng một lần bằng một cột đếm; mã hoá bí mật bằng khoá bản cài

**What to build:** Quản trị đăng ký ứng dụng sinh mã trên điện thoại. Từ đó lộ mật khẩu chưa đủ để vào.

**Blocked by:** 46 (LLD 10)

**Kiểm nhanh:** đăng ký ở `/me`, đăng xuất, đăng nhập lại: hỏi mã sáu số

- [x] `TestTOTP_RFC6238Vectors`; `TestTOTP_ReplayRejected`, gồm hai yêu cầu cùng mã tới cùng lúc
- [x] Quản trị chưa đăng ký thì chỉ mở được trang đăng ký; khoá API của họ cũng chưa chạy
- [x] Mười mã khôi phục, hiện một lần, chỉ giữ băm, mỗi mã dùng một lần
- [x] Đoán mã cũng chậm dần như đoán mật khẩu (T-50)
- [x] Giờ máy lệch quá 30 giây thì trang lỗi nói thẳng là lệch giờ, chỉ khi mã khớp một bước đã qua (`TestTOTP_FutureCodeNotRevealed`); lần sai nào cũng in giờ máy chủ
- [x] `TestTOTP_PasswordDoesNotResetCount_T61`: mật khẩu đúng không đặt lại bộ đếm của người đã có mã
- [x] Đang chờ mã thì chưa có phiên: bảng `login_steps` riêng, tối đa 3 mỗi người, sống 5 phút (migration `00036`)
- [x] `/me` gỡ được mã bằng mật khẩu và một mã (đổi điện thoại)
- [x] Mất điện thoại: `siemctl` gỡ mã của một người, có dòng kiểm toán
- [x] Tài liệu ghi rõ chỗ yếu đã chốt ở G3A-2: trang đăng nhập giả vẫn lừa được mã

**Ghi chú 29/12/2026:** các ô trên được kiểm bằng test (mã sáu số tính lại bằng một bản RFC 6238 riêng trong test). **Chưa** quét mã QR bằng ứng dụng thật trên điện thoại: máy này không có bộ đọc QR. Đó là bước "Kiểm nhanh" còn lại cho người duyệt.
