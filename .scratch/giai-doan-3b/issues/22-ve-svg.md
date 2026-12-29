# 22: Vẽ số, đường, cột, bảng, bản đồ bằng SVG

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** dashboard, web
**Thiết kế:** mục 3B.8; ADR-0019 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/22-svg-va-thoat-theo-ngu-canh.md`, `html/template` thoát theo ngữ cảnh trong SVG

**What to build:** SVG do Go dựng, không JavaScript bắt buộc; bấm vào một cột mở đúng câu đã lọc. Bản đồ dùng đường biên Natural Earth.

**Blocked by:** 21

**Kiểm nhanh:** trang thử hiện đủ năm kiểu vẽ

- [ ] `TestSVG_Escape_T04`: tên máy `<script>` ra chữ
- [ ] `TestPanel_SampleSize`: tỉ lệ nào cũng kèm cỡ mẫu, chưa đo ghi "chưa đo"
- [ ] Trang qua `TestWeb_CSPOnEveryRoute_T04`
