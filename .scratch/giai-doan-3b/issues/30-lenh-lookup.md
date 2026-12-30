# 30: Lệnh `lookup` và `inputlookup` trong ngôn ngữ truy vấn

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** query, lookup
**Thiết kế:** mục 3B.5; ADR-0033 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/30-them-mot-lenh.md`, thêm một lệnh: cú pháp, bộ tính, bộ kiểm

**What to build:** `| lookup <bảng> <trường> as <tên>` thêm `<tên>.<cột>`; không khớp thì thiếu. Bộ tính Go làm trước.

**Blocked by:** 29

**Kiểm nhanh:** `siemctl query 'class_uid=3002 | lookup ip_xau src_endpoint.ip as xau | where xau.nguon=*'`

- [ ] Dùng được trong luật tức thời
- [ ] Câu ghi lại số bản của bảng đã dùng
- [ ] Test cú pháp và fuzz của `query` phủ hai lệnh mới

## Comments

30/12/2026 (Claude). Gồm cả bản chụp bảng tra tới `matcher`, `jobs`, `api`, chuyển từ ticket 29.
