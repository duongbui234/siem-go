# 48: Tài khoản khẩn cấp

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** auth, siemctl, notify, monitor
**Thiết kế:** mục 3A.2 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); G3A-3. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.2
**Bài học:** `docs/bai-hoc/giai-doan-3a/48-duong-du-phong-phai-duoc-thu.md`, đường dự phòng không ai thử thì coi như không có; gắn báo động vào chính lần dùng

**What to build:** Một tài khoản để dành cho lúc nhà cung cấp danh tính chết. Dùng nó thì mọi người biết.

**Blocked by:** 47 (mã hai lớp)

**Kiểm nhanh:** `siemctl user create -emergency`, đăng nhập bằng nó, xem tin gửi ra

- [ ] Mật khẩu ngẫu nhiên, khoá TOTP và mười mã khôi phục in đúng một lần lúc tạo; lần vào nào cũng cần mã hai lớp
- [ ] Vai trò `admin` (ràng buộc ở database, migration `00037`); không đổi vai trò, không nối OIDC, không tạo khoá API
- [ ] Mỗi lần dùng: một tin qua các kênh và một dòng kiểm toán. Kênh hỏng thì vẫn vào được
- [ ] Không tính vào "quản trị viên cuối"
- [ ] 90 ngày chưa ai thử thì trang sức khoẻ nhắc; đồng hồ giả
