# 20: 12 luật theo lịch đầu tiên cho Linux, web, Windows

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** content
**Thiết kế:** mục 3B.9; ADR-0032 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/20-viet-luat-it-keu-nham.md`, ngưỡng, thực thể và khi nào bỏ qua

**What to build:** 12 luật chạy ở chế độ chỉ ghi nhận, mỗi luật có kỹ thuật ATT&CK, trường cần, `ignore_when`, `suspicious_when`, mẫu.

**Blocked by:** 19

**Kiểm nhanh:** cài bản sạch, chạy `loggen`: trang luật có 12 luật và có tín hiệu

- [ ] Đủ 12 luật qua `make rules-check`
- [ ] Không luật nào ở chế độ "cảnh báo" khi vừa cài (ADR-0032)
- [ ] Luật trên đường dẫn web không trùng với luật đã có
