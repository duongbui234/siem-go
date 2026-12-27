# 13: Khoá API thay token tĩnh

**Status:** ready-for-agent
**Loại:** feat!
**Khu vực:** auth, api, siemctl, platform, ops
**Thiết kế:** mục 3A.1 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0046](../../../docs/adr/0046-tai-khoan-rieng-cho-api.md). [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.1, 4
**Bài học:** `docs/bai-hoc/giai-doan-3a/13-khoa-api.md`, khoá dẫn xuất bằng `crypto/hkdf`, tiền tố để quét bí mật, quyền là phần giao của hai tập, quyền theo cột cộng `CHECK` để chặn một chuyển trạng thái

**What to build:** Mỗi script có một khoá `sgk_…` riêng, mang tên chủ, có hạn, thu hồi được. Khoá người chủ là khoá của họ ngừng ngay. Token tĩnh biến mất, và TD-04 trả xong.

**Blocked by:** 12 (LLD 08)

**Kiểm nhanh:** tạo khoá bằng `siemctl`, gọi `GET /v1/alerts`, `siemctl user disable` chủ của nó, gọi lại: 401

- [ ] `TestAPIKey_FollowsOwner_INV09`: khoá người, hạ vai trò, bớt nguồn thì yêu cầu kế tiếp của khoá đổi theo
- [ ] Hạn bắt buộc, tối đa một năm; xin quyền mà chủ không có thì từ chối; khoá hiện đúng một lần, kho chỉ giữ SHA-256; tạo và thu hồi có dòng kiểm toán
- [ ] `TestCursor_AcrossInstances`: khoá ký con trỏ dẫn xuất từ `SIEM_INSTALL_KEY`, hai tiến trình đọc được con trỏ của nhau. Mất khoá bản cài thì `api` không khởi động và nêu tên biến
- [ ] Bỏ `api.token`: token cũ nhận 401; bản cài còn khai nó vẫn lên được bản mới và có một dòng nhắc. `git grep api_token -- . ':!docs' ':!.scratch'` rỗng
- [ ] `siem_app` hết ghi được `verdict`, `note`, `closed_at`. Nó **giữ** `status`, `acknowledged_at`, vì ADR-0047 bắt `jobs` đưa cảnh báo về "mới" (ticket 33). Hai `CHECK` đang có làm nó không đóng và không mở lại được: đã thử trên PostgreSQL 18.7 ngày 27/12/2026
- [ ] `TestRoles_AppCannotCloseAlert_T05`: `siem_app` thử đóng, mở lại, sửa kết luận; cả ba bị từ chối, còn "đã nhận" về "mới" thì được
- [ ] TD-04 chuyển sang "Đã trả"; T-25 cập nhật
