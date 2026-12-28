# 52: Nối người đang có với tài khoản công ty

**Status:** done
**Loại:** feat
**Khu vực:** auth, siemctl, web
**Thiết kế:** mục 3A.2 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); G3A-3, G3A-12, G3A-21, T-53. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.6
**Bài học:** `docs/bai-hoc/giai-doan-3a/52-nhan-ra-nguoi-cu.md`, vì sao không tự nối theo tên hay email; `amr` nói gì và thiếu nó thì làm gì

**What to build:** Người đang dùng mật khẩu chuyển sang OIDC mà giữ nguyên tên, vai trò, lịch sử. Bật OIDC rồi thì chỉ tài khoản khẩn cấp còn dùng mật khẩu.

**Blocked by:** 51 (đăng nhập bằng OIDC)

**Kiểm nhanh:** `siemctl user link truc-1 -subject <mã>`, mã chép từ dòng kiểm toán của lần bị từ chối

- [x] `TestOIDC_SameLoginNotLinked_T53`: tên trùng thì từ chối, kiểm toán có mã; nối tay xong thì vào đúng người cũ
- [x] `role_map` trống thì vai trò đặt tay giữ nguyên qua mọi lần đăng nhập
- [x] Token có `amr` nói đã dùng hai lớp thì tin; không có thì quản trị phải gõ mã của siem-go
- [x] Bật OIDC: người thường gõ đúng mật khẩu cũ cũng không vào được, và câu trả lời không lộ lý do; tài khoản khẩn cấp vẫn vào được
- [x] `TestOIDC_ProviderDown_EmergencyWorks`: vào được, có tin, có dòng kiểm toán
- [x] Bật OIDC khi chưa có tài khoản khẩn cấp thì `api` nhắc ngay lúc khởi động và trên trang sức khoẻ

## Ghi chú khi làm (29/12/2026)

- Lệnh: `siemctl user link <tên> -subject <mã> -config <tệp cấu hình của api>`, `siemctl user unlink <tên>`; `user list` ghi `linked`.
- Sự cố gấp khi thiếu tài khoản khẩn cấp: khoá `emergency-missing`, có dòng trong `bao-dong.md` và kịch bản diễn tập `khan-cap-thieu` (mới chạy với máy nhận giả, **chưa có thư thật**).
- **Làm khác hay thêm so với LLD 10 mục 3.6** (đã ghi vào đó): đăng ký mã không mật khẩu đòi phiên tạo trong 10 phút; phiên mới giữ hạn cũ; mật khẩu đầu chưa đổi bị bỏ khi nối; `siem_api` đọc được `siem.emergency_accounts`.
- **Giới hạn:** phiên mật khẩu có từ trước khi bật OIDC sống tới 12 giờ; `jobs` chỉ biết OIDC bật khi cấu hình của chính nó có mục `oidc`; `amr` mới thử với nhà cung cấp giả (Dex không gửi).
- **Chưa thử:** trình duyệt thật; `make lab-check`; CI.
