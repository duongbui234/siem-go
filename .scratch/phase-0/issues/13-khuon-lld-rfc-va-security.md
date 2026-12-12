# 13: Khuôn LLD/RFC và SECURITY.md

**Status:** done
**Loại:** docs
**Khu vực:** ops

**What to build:** Người viết LLD hay RFC có khuôn sẵn chứa 11 tiêu chí "đủ thiết kế" (thay cho PR template), người báo lỗ hổng biết cách báo riêng tư, và quy trình kỹ thuật cùng quy tắc code được ddevtk duyệt.

**Blocked by:** None (can start immediately)

- [x] Khuôn LLD và khuôn RFC, mỗi khuôn mở đầu bằng danh sách 11 tiêu chí của quy trình kỹ thuật mục 2.5
- [x] `SECURITY.md` hướng tới tính năng báo lỗ hổng riêng tư của GitHub, không ghi email; tính năng đó được bật trên repo (chuyển thành quy trình kỹ thuật việc mở 7: GitHub chỉ cho bật trên repo public)
- [x] README của ADR và RFC trỏ tới khuôn
- [x] Không tạo CODEOWNERS hay PR template
- [x] ddevtk duyệt quy trình kỹ thuật và quy tắc code; hai tài liệu ghi trạng thái duyệt

## Comments

- 12/12/2026: khuôn ở `docs/mau/lld.md` và `docs/mau/rfc.md`, mỗi khuôn mở đầu bằng 11 tiêu chí của quy trình kỹ thuật mục 2.5 dạng ô tích kèm mục trả lời; khuôn LLD có sẵn bảng Sẵn sàng vận hành (mục 2.4). README của ADR, RFC, LLD và quy trình kỹ thuật mục 2.2 trỏ tới khuôn. Không có CODEOWNERS hay PR template.
- `SECURITY.md` hướng tới "Report a vulnerability" của GitHub, không ghi email; cam kết 2 ngày làm việc, 7 ngày, 24 giờ, 72 giờ theo quy trình kỹ thuật mục 7.5.
- **Chưa bật được** báo lỗ hổng riêng tư: repo đang private, GitHub chỉ cho bật tính năng này trên repo public (`GET /repos/.../private-vulnerability-reporting` trả 404). `SECURITY.md` ghi rõ cách báo trong thời gian repo còn private. Bật ngay khi repo chuyển public.
- Chờ ddevtk: duyệt quy trình kỹ thuật và quy tắc code.
- 12/12/2026: ddevtk duyệt quy trình kỹ thuật và quy tắc code (cả hai lên bản 1.0). Việc bật báo lỗ hổng riêng tư chuyển thành quy trình kỹ thuật việc mở 7. Ticket đóng.
