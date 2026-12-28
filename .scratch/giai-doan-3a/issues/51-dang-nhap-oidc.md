# 51: Đăng nhập qua nhà cung cấp danh tính

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** auth, web, ops
**Thiết kế:** mục 3A.2 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); G3A-4, T-53. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.5
**Bài học:** `docs/bai-hoc/giai-doan-3a/51-oidc-tung-buoc.md`, luồng authorization code có PKCE; `httptest.Server` làm nhà cung cấp giả; vì sao định danh là (`iss`, `sub`)

**What to build:** Bấm "Đăng nhập bằng tài khoản công ty", quay về là đã vào, vai trò theo nhóm. Lab có Dex để thử.

**Blocked by:** 48 (tài khoản khẩn cấp); 49 (TLS cho web)

**Kiểm nhanh:** đăng nhập ở lab bằng một tài khoản của Dex

- [ ] `TestOIDC_RejectsBadToken`: sai `aud`, sai `iss`, hết hạn, sai `nonce`, `alg: none`, ký bằng khoá khác
- [ ] `state` và `nonce` dùng một lần, gắn với trình duyệt đã bắt đầu; `next` vẫn không trỏ ra ngoài (T-49)
- [ ] `TestOIDC_SameEmailOtherSubject`: hai `sub` cùng email là hai người
- [ ] `TestOIDC_MissingGroupsRefused`: có `role_map` mà token thiếu nhóm, hay không nhóm nào khớp, thì từ chối; trang chỉ nói "không có quyền vào", lý do ở kiểm toán
- [ ] `redirect_url` khai trong cấu hình; lượt đăng nhập ở bảng `oidc_flows` (migration `00039`), tối đa 20 mỗi địa chỉ trong 10 phút
- [ ] Nhà cung cấp chết lúc `api` khởi động thì `api` vẫn chạy
- [ ] Dex của lab và CI ghim `v2.45.1` theo digest (v2.46.1 treo ở lần refresh)
- [ ] Cấu hình chỉ nằm trong tệp, không sửa được qua web; `client_secret` không ra log (F-11)
- [ ] Không tải được khoá ký thì từ chối, không bỏ qua bước kiểm; `TestE2E_LoginThroughLabProvider` chạy với Dex thật trong CI
