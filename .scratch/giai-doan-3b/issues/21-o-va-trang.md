# 21: Trang dashboard là tệp YAML, mỗi ô một câu tìm

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** dashboard, api, search
**Thiết kế:** mục 3B.8; G3B-12 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/21-gop-yeu-cau-trung.md`, gộp yêu cầu trùng bằng map các kênh chờ

**What to build:** `internal/dashboard` đọc tệp trang, chạy mỗi ô như một câu tìm thường ở làn nền, dùng chung kết quả theo trang, quyền và khoảng thời gian; biến vào câu ở dạng hằng đã phân tích.

**Blocked by:** 01

**Kiểm nhanh:** mở một trang thử hai lần cùng lúc: kho chỉ chạy một câu cho mỗi ô

- [ ] `TestDashboard_VarIsLiteral`: `a OR 1=1` không đổi nghĩa câu
- [ ] `TestDashboard_ViewerRights`: số tính theo quyền người xem
- [ ] Một ô lỗi không làm hỏng ô khác; kho chậm thì hiện số cũ kèm giờ
- [ ] Đường mới có mục trong `TestRoutes_EveryRouteDenied`
- [ ] Đo thời gian mở trang trên dữ liệu `loggen`, ghi số (G3B-12)
