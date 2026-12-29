# 20: 12 luật theo lịch đầu tiên cho Linux, web, Windows

**Status:** done
**Loại:** feat
**Khu vực:** content
**Thiết kế:** mục 3B.9; ADR-0032 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/20-viet-luat-it-keu-nham.md`, ngưỡng, thực thể và khi nào bỏ qua

**What to build:** 12 luật chạy ở chế độ chỉ ghi nhận, mỗi luật có kỹ thuật ATT&CK, trường cần, `ignore_when`, `suspicious_when`, mẫu.

**Blocked by:** 19

**Kiểm nhanh:** cài bản sạch, chạy `loggen`: trang luật có 12 luật và có tín hiệu

- [x] Đủ 12 luật qua `make rules-check`
- [x] Không luật nào ở chế độ "cảnh báo" khi vừa cài (ADR-0032)
- [x] Luật trên đường dẫn web không trùng với luật đã có

## Kết quả (30/12/2026)

- 12 luật mới đều `record`. Ba luật có từ trước (`do-mat-khau`, `do-mat-khau-siem-go`, `thu-duong-di`) vẫn `alert` như cũ, nên bản cài mới **không** phải là không có luật cảnh báo nào.
- "Trùng" hiểu là không luật nào của siem-go cùng bắt một thứ trên đường dẫn web: trước ticket này chưa có luật web nào, bốn luật web mới tách nhau theo mã trả lời và cách đếm.
- Trang cảnh báo hiện `ignore_when`, `suspicious_when` cho người có `rules.read`.
- "Kiểm nhanh" với `loggen` chưa chạy trên bản cài. Thử các dòng của nó qua parser và bộ lọc: kịch bản web làm `web-chen-ma` kêu, kịch bản SSH làm `dang-nhap-duoc-sau-nhieu-lan-hong` kêu khi nó đoán trúng (khoảng một phần ba số lần). Luật Windows không nhận gì từ `loggen`, vì `loggen` gửi Sysmon dạng JSON còn parser đi kèm đọc XML.
- Mẫu chỉ thử bộ lọc, không thử ngưỡng: TD-93. Chưa thử trên máy Windows thật: TD-79.
