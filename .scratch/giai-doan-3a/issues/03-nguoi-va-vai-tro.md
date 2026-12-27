# 03: Tạo người và vai trò bằng `siemctl`

**Status:** done
**Loại:** feat
**Khu vực:** auth, siemctl, contract
**Thiết kế:** mục 3.3, 3.5, 4 của [LLD 07](../../../docs/thiet-ke/07-nguoi-dung-va-web.md)
**Bài học:** `docs/bai-hoc/giai-doan-3a/03-zero-value-khong-quyen.md`, kiểu có giá trị zero an toàn và trường riêng, `golang.org/x/crypto/argon2`, `subtle.ConstantTimeCompare`, Unicode NFC và vì sao "ậ" có hai cách viết

**What to build:** `siemctl role create`, `siemctl user create`, `list`, `password`, `role`, `disable`, `enable`, `unlock`. Mật khẩu hỏi hai lần, không hiện chữ. Chưa đăng nhập được ở đâu.

**Blocked by:** 02 (kiểm toán)

**Kiểm nhanh:** `siemctl user create admin-1 -role admin && siemctl user list`

- [x] `TestUsers_LastAdmin_Nano17`: hai quản trị khoá nhau cùng lúc, còn đúng một người; hạ vai trò cũng vậy
- [x] `TestRoles_AppCannotWriteUsers_T05`: `siem_app` không tạo được người, phiên, token, kênh; không đọc được mật khẩu băm
- [x] Mật khẩu: 14 ký tự, chứa tên đăng nhập, dưới 5 ký tự khác nhau đều bị từ chối; không có cờ nào nhận mật khẩu ở dòng lệnh; `-password-stdin` cho script
- [x] `TestPassword_Normalised`, `TestPassword_HugeParams_T50`, `FuzzParseHash`
- [x] `-source` không có thật thì từ chối; vai trò dựng sẵn không sửa được
- [x] `TestScope_ZeroSeesNothing`; quyền của vai trò dựng sẵn lấy từ mã, quyền lạ trong bảng bị bỏ qua
- [x] Mỗi lệnh một dòng kiểm toán; F-11 không thấy mật khẩu hay băm ở log

## Comments

- 28/12/2026: xong. Phá thử ba chỗ (bỏ khoá dòng, bỏ NFC, cho đối tượng không nguồn lọt) đều làm test đỏ. Bảng phiên chưa có nên phần "`siem_app` không tạo được phiên" và việc `disable`, `password` xoá phiên làm ở ticket 05. Thêm so với LLD: `role update -all-sources`, `-password-stdin` bị từ chối ở terminal.
