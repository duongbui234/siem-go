# 22: Vẽ số, đường, cột, bảng, bản đồ bằng SVG

**Status:** done
**Loại:** feat
**Khu vực:** dashboard, web
**Thiết kế:** mục 3B.8; ADR-0019 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/22-svg-va-thoat-theo-ngu-canh.md`, `html/template` thoát theo ngữ cảnh trong SVG

**What to build:** SVG do Go dựng, không JavaScript bắt buộc; bấm vào một cột mở đúng câu đã lọc. Bản đồ dùng đường biên Natural Earth.

**Blocked by:** 21

**Kiểm nhanh:** trang thử hiện đủ năm kiểu vẽ

- [x] `TestSVG_Escape_T04`: tên máy `<script>` ra chữ
- [x] `TestPanel_SampleSize`: tỉ lệ nào cũng kèm cỡ mẫu, chưa đo ghi "chưa đo"
- [x] Trang qua `TestWeb_CSPOnEveryRoute_T04`

**Kiểm nhanh đã làm (30/12/2026):** trang thử đủ năm kiểu vẽ chạy qua `dashboard` thật trong `TestDashboard_FiveViz`, và chụp bằng Chrome không giao diện ở bề rộng 1280 và 500, nền sáng và tối. Chưa thử trên bản cài thật, điện thoại thật và trình đọc màn hình.
