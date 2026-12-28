# 43: Người, vai trò, khoá API và kiểm toán trên web

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, api, auth, audit
**Thiết kế:** mục 3A.1, 3A.6 (lát c) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0046](../../../docs/adr/0046-tai-khoan-rieng-cho-api.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.9, 3.10
**Bài học:** `docs/bai-hoc/giai-doan-3a/43-chong-tu-nang-quyen.md`, kiểm quyền theo thứ mình định cho, không chỉ theo đường mình được vào

**What to build:** Quản trị thêm người, đổi vai trò, khoá người, thu hồi khoá API và đọc kiểm toán trên `/admin`, không cần dòng lệnh.

**Blocked by:** 27 (LLD 09)

**Kiểm nhanh:** thêm một người ở `/admin`, khoá họ, xem hai dòng kiểm toán vừa sinh

- [ ] Không cấp được quyền hay phạm vi nguồn mà mình không có; chỉ `admin` gán được `admin` (T-51)
- [ ] `TestUsers_LastAdmin_Nano17` chạy lại qua web: khoá hay hạ quản trị viên cuối ra 409
- [ ] Mật khẩu đầu tiên của người mới theo cách LLD 09 chốt; người tạo không tiếp tục đăng nhập thay được
- [ ] Người thường tự tạo và thu hồi khoá API của mình ở `/me`; `/admin` thấy khoá của mọi người, không thấy khoá gốc
- [ ] Trang kiểm toán lọc theo người, việc, khoảng giờ; cần `audit.read`; chuỗi gãy thì có dải đỏ
- [ ] Quyền mới của `siem_api` ở bảng người và vai trò; `siem_app` vẫn không đọc được (T-05)
- [ ] `TestWeb_EvilStrings_T04`, chạy được khi tắt JavaScript
- [ ] Mật khẩu đầu tiên: 20 ký tự, hiện một lần, buộc đổi, hết hạn 72 giờ
- [ ] `TestRoles_UnrevokeRefused_T54`; viết lại `TestRoles_APICannotIssueKey_T54`, `TestRoles_AppCannotWriteUsers_T05`, `TestRoles_APIOnlyTriages_T05` theo quyền mới và sửa T-54
