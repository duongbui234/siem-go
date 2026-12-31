# 53: Địa chỉ mới thêm vào danh sách được tìm trong 30 ngày đã qua

**Status:** done
**Loại:** feat
**Khu vực:** lookup, detect
**Thiết kế:** [LLD 14](../../../docs/thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.6; mục 3B.6 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/53-viec-nen-co-moc.md`, việc nền chia bước, mốc cùng giao dịch với kết quả

**What to build:** `jobs` tìm mục có ở bản mới, không có ở bản đã dò, mỗi câu một ngày; cảnh báo "phát hiện muộn".

**Blocked by:** 52

**Kiểm nhanh:** thêm một IP đã có trong log ba ngày trước: một cảnh báo muộn

- [x] `TestRetro_ThreeDaysAgo`
- [x] `TestRetro_Once_INV05`: giết giữa chừng, không cảnh báo thứ hai
- [x] `TestRetro_Lane`: luật theo lịch không trễ quá 60 giây
- [x] Một thực thể một cảnh báo, tối đa 100 sự kiện kèm tổng số

## Comments

- 31/12/2026: theo [ADR-0062](../../../docs/adr/0062-do-lui-khi-danh-sach-co-muc-moi.md) và LLD 14 mục 3.6. Cần một luật **tức thời** tra bảng danh sách thì dò lùi mới có việc, nên bộ đi kèm thêm `ket-noi-toi-ip-xau` (chế độ chỉ ghi nhận). Muốn ra **cảnh báo** muộn thì người vận hành bật `alert`.
- Đã thử trên PostgreSQL, ClickHouse của lab (`internal/app/retro_integration_test.go`), kể cả việc `retro-match` chạy xong một lượt trong dây nối thật `-target=all`.
- `TestRetro_Lane` kiểm quy tắc nhường: có luật theo lịch trễ quá 30 giây thì dò lùi không làm bước mới. Độ trễ của luật theo lịch khi máy tải thật **chưa đo**.
- Chưa thử: phần "Kiểm nhanh" trên một bản cài đang chạy với danh sách tải thật. Chưa có bài cho luật bị tắt hay hỏng giữa lượt, bản mới đến giữa lượt, trần 2.000 cảnh báo, trần 1.000.000 dòng. Tốc độ dò trên kho cỡ thật chưa đo (TD-134).
