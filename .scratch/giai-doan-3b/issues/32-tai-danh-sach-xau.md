# 32: Bật một danh sách IP xấu và tải nó an toàn

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** lookup, web, content
**Thiết kế:** mục 3B.5; T-36, T-37; G3B-9 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/32-chan-o-dialer.md`, `net.Dialer.Control` chặn địa chỉ sau khi phân giải tên

**What to build:** Danh sách khai sẵn, tắt sẵn (Spamhaus DROP, abuse.ch); bật thì đọc điều khoản; màn hình bật có ô "chuyển luật dùng danh sách này sang cảnh báo", chọn sẵn.

**Blocked by:** 31

**Kiểm nhanh:** bật danh sách thử có một IP, gửi một dòng có IP đó: cảnh báo ghi danh sách, bản, ngày thêm

- [ ] `TestFeed_Poisoned_T36`: rỗng, mất quá nửa, `0.0.0.0/0`, dải nội bộ: giữ bản cũ, có báo động
- [ ] `TestFeed_SSRF_T37`: năm kiểu địa chỉ trỏ vào trong, kể cả chuyển hướng và đổi IP giữa hai lần hỏi
- [ ] Khoá API của nguồn nằm trong kiểu `Secret`
- [ ] Trang sức khoẻ ghi "chưa có dữ liệu" khi luật cần mà danh sách trống

## Comments

30/12/2026: phần tải và kiểm đã có (`internal/lookup/feed.go`, LLD 12 mục 3.11.1), với `TestFeed_Poisoned_T36` và `TestFeed_SSRF_T37`. Phần còn lại (mục 3.11.2: ghép vào bảng, bật trên web và `siemctl`, cảnh báo chép dòng đã khớp, sức khoẻ, báo động) **chờ ddevtk duyệt ADR-0056**, nên chưa ô nào ở trên được đánh dấu xong: cả bốn cần đường chạy thật.

Khác với ticket: abuse.ch chưa khai được. Danh sách IP của họ đã ngừng hay đang trống; URLhaus và ThreatFox cần khoá mới xem được định dạng (ADR-0056).

30/12/2026 (Claude). ddevtk duyệt ADR-0054, 0055 và 0056: làm tiếp được phần còn lại.
