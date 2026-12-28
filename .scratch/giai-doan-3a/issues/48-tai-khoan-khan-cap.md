# 48: Tài khoản khẩn cấp

**Status:** done
**Loại:** feat
**Khu vực:** auth, siemctl, notify, monitor
**Thiết kế:** mục 3A.2 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); G3A-3. Chi tiết: [LLD 10](../../../docs/thiet-ke/10-dang-nhap-va-cua-nhan.md) mục 3.2
**Bài học:** `docs/bai-hoc/giai-doan-3a/48-duong-du-phong-phai-duoc-thu.md`, đường dự phòng không ai thử thì coi như không có; gắn báo động vào chính lần dùng

**What to build:** Một tài khoản để dành cho lúc nhà cung cấp danh tính chết. Dùng nó thì mọi người biết.

**Blocked by:** 47 (mã hai lớp)

**Kiểm nhanh:** `siemctl user create -emergency`, đăng nhập bằng nó, xem tin gửi ra

- [x] Mật khẩu ngẫu nhiên, khoá TOTP và mười mã khôi phục in đúng một lần lúc tạo; lần vào nào cũng cần mã hai lớp
- [x] Vai trò `admin` (ràng buộc ở database, migration `00037`); không đổi vai trò, không tạo khoá API
- [ ] Không nối OIDC (chưa có OIDC, để ticket 52)
- [x] Mỗi lần dùng: một tin qua các kênh và một dòng kiểm toán. Kênh hỏng thì vẫn vào được
- [x] Không tính vào "quản trị viên cuối"
- [x] 90 ngày chưa ai thử thì trang sức khoẻ nhắc; đồng hồ giả

**Ghi chú khi xong (29/12/2026):**

- "Không nối OIDC": chưa có OIDC nên chưa có gì để chặn. Ticket 52 phải chặn (LLD 10 mục 3.2, "Khi viết mã"); ô tương ứng để trống.
- Sự cố gấp khi bật OIDC mà không có tài khoản khẩn cấp đang bật: ticket 52.
- Trang sức khoẻ: lời nhắc là một sự cố không gấp, trang hiện như mọi sự cố. Đã thử trên `-target=jobs` thật tới `siemctl issues` và tới tin ở máy nhận giả (kịch bản diễn tập `khan-cap-chua-thu`); chưa nhìn trang thật trong trình duyệt, chưa gửi thư thật.
- Tin mới thử tới hộp thư chờ (`siem.outbox`); gửi đi là việc của `notify`, đã có bài riêng từ trước.
