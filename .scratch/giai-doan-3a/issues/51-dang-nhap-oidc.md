# 51: Đăng nhập qua nhà cung cấp danh tính

**Status:** done
**Loại:** feat
**Khu vực:** auth, web, ops
**Thiết kế:** mục 3A.2 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); G3A-4, T-53. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.5
**Bài học:** `docs/bai-hoc/giai-doan-3a/51-oidc-tung-buoc.md`, luồng authorization code có PKCE; `httptest.Server` làm nhà cung cấp giả; vì sao định danh là (`iss`, `sub`)

**What to build:** Bấm "Đăng nhập bằng tài khoản công ty", quay về là đã vào, vai trò theo nhóm. Lab có Dex để thử.

**Blocked by:** 48 (tài khoản khẩn cấp); 49 (TLS cho web)

**Kiểm nhanh:** đăng nhập ở lab bằng một tài khoản của Dex

- [x] `TestOIDC_RejectsBadToken`: sai `aud`, sai `iss`, hết hạn, sai `nonce`, `alg: none`, ký bằng khoá khác
- [x] `state` và `nonce` dùng một lần, gắn với trình duyệt đã bắt đầu; `next` vẫn không trỏ ra ngoài (T-49)
- [x] `TestOIDC_SameEmailOtherSubject`: hai `sub` cùng email là hai người
- [x] `TestOIDC_MissingGroupsRefused`: có `role_map` mà token thiếu nhóm, hay không nhóm nào khớp, thì từ chối; trang chỉ nói "không có quyền vào", lý do ở kiểm toán
- [x] `redirect_url` khai trong cấu hình; lượt đăng nhập ở bảng `oidc_flows` (migration `00040`), tối đa 20 mỗi địa chỉ trong 10 phút
- [x] Nhà cung cấp chết lúc `api` khởi động thì `api` vẫn chạy
- [x] Dex của lab và CI ghim `v2.45.1` theo digest (v2.46.1 treo ở lần refresh)
- [x] Cấu hình chỉ nằm trong tệp, không sửa được qua web; `client_secret` không ra log (F-11)
- [x] Không tải được khoá ký thì từ chối, không bỏ qua bước kiểm; `TestE2E_LoginThroughLabProvider` chạy với Dex thật (trên CI: chưa chạy, xem ghi chú)

## Ghi chú khi làm (29/12/2026)

- **Chưa thử:** CI (nhánh chưa push; `ci.yml` đã thêm `dex` vào `LAB_SERVICES` của cả hai job, `TestE2E_LoginThroughLabProvider` nằm trong `make test-integration`); `make lab-check` với dịch vụ `dex`; đăng nhập bằng trình duyệt thật (bài e2e đóng vai trình duyệt); nhà cung cấp nào khác Dex v2.45.1; kiểu một máy (TD-67).
- "Kiểm nhanh" chạy bằng bài e2e, chưa bằng tay.
- Khác thiết kế bản đầu (đã sửa LLD 10): `oidcclient` không đi qua `egress`; thêm ràng buộc tài khoản khẩn cấp không nối được, cột `login_steps.oidc` và khung nhìn `oidc_key_owners` vào `00040`; lab phải xin scope `groups`.
- Tạm thời tới ticket 52, 53: đăng nhập mật khẩu vẫn mở cho mọi người; chưa đọc `amr`; quản trị mới tạo từ nhà cung cấp bị giữ ở trang đăng ký mã vì không có mật khẩu; phiên OIDC sống 12 giờ và không hỏi lại.
