# 53: Bị khoá ở công ty thì mất quyền ở đây

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** auth, app
**Thiết kế:** mục 3A.2 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); G3A-13, G3A-17, INV-09. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.7
**Bài học:** `docs/bai-hoc/giai-doan-3a/53-refresh-token.md`, refresh token xoay vòng, và hai tab cùng làm mới một lúc

**What to build:** Khoá một người ở nhà cung cấp thì trong 15 phút phiên của họ ở siem-go đóng. Khoá API của họ ngừng khi họ vắng 30 ngày.

**Blocked by:** 52 (nối người với OIDC)

**Kiểm nhanh:** khoá người ở Dex của lab, chờ tới lượt hỏi lại, bấm một trang

- [ ] `TestOIDC_RefreshRejectedClosesSession_INV09`; đổi nhóm thì vai trò đổi theo ở lần hỏi kế
- [ ] Nhà cung cấp chết khác với từ chối: chết thì phiên chạy tiếp tới hạn 12 giờ; không cấp refresh token thì phiên dài 1 giờ
- [ ] Refresh token giữ theo người, không theo phiên: đăng nhập thiết bị thứ hai không đá thiết bị thứ nhất (Dex huỷ token cũ)
- [ ] Tài liệu ghi: với Dex, gỡ người ở nhà cung cấp không đóng phiên trong 15 phút (TD-64)
- [ ] Refresh token mã hoá bằng khoá bản cài; hai yêu cầu cùng làm mới không tự đóng phiên của nhau
- [ ] `TestAPIKey_OwnerNotSeen30Days_INV09` với đồng hồ giả; còn 7 ngày thì có tin nhắc
- [ ] Tài liệu ghi: Entra, Google chưa thử
