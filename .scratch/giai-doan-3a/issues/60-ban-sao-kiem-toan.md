# 60: Bản sao kiểm toán rời khỏi máy

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** audit, app, siemctl, monitor
**Thiết kế:** mục 3A.3 (ra ngoài) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md); T-07, G3A-11, bài thoát 5. Chi tiết nằm ở LLD 10, do ticket 46 viết
**Bài học:** `docs/bai-hoc/giai-doan-3a/60-moc-va-chuoi.md`, đọc theo mốc trên một bảng chỉ thêm; so một chuỗi với bản sao của nó

**What to build:** Kẻ chiếm được PostgreSQL và tính lại cả chuỗi băm vẫn bị lộ, vì bản sao đã nằm ngoài máy. Người dò mật khẩu của chính siem-go cũng ra cảnh báo.

**Blocked by:** 29 (tín hiệu); 46 (LLD 10)

**Kiểm nhanh:** `siemctl audit verify`: "chuỗi liền; bản sao ngoài khớp tới dòng …, … dòng đang chờ xuất"

- [ ] `TestAudit_TamperedRow_T07` phần hai: superuser tính lại cả chuỗi, `verify` vẫn đỏ nhờ bản sao và in đúng `seq`. Cùng ticket 02 là bài thoát 5
- [ ] `TestAudit_ExportKilled_INV11`: giết `jobs` giữa lúc ghi Kafka và dời mốc; bản sao không có dòng nào đếm hai lần
- [ ] Khôi phục từ bản sao lưu rồi viết tiếp thì `verify` nói đúng là đã khôi phục, không nói là bị sửa
- [ ] Đăng nhập là lớp OCSF 3002, nên luật dò mật khẩu bắt được việc dò mật khẩu của siem-go; nguồn `audit` chỉ người có `audit.read` thấy
- [ ] Kafka chết: mốc đứng yên, trang sức khoẻ ghi "bản sao trễ". Chuỗi gãy: báo động, việc xuất dừng ở dòng gãy
- [ ] Trang sức khoẻ nói "bản sao đang ở cùng máy" khi kho đối tượng là chính máy này; tài liệu nói khoảng 2 giờ chưa rời máy
