# 35: Thử một parser trên web trước khi bật

**Status:** done
**Loại:** feat
**Khu vực:** web, normalize
**Thiết kế:** mục 3B.1 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/35-trang-thu.md`, trang thử dùng đúng mã của `normalizer`

**What to build:** Trang "Parser": danh sách kèm kết quả sáu cổng; dán dòng mẫu, xem sự kiện ra, rồi mới bật.

**Blocked by:** 09

**Kiểm nhanh:** dán một dòng nginx, thấy JSON OCSF và cổng nào đạt

- [x] Quyền quản trị; có trong `TestRoutes_EveryRouteDenied`
- [x] Chuỗi độc trong dòng mẫu không chạy được (T-04)
- [x] Trần thời gian và kích cỡ như sáu cổng

## Đã làm (30/12/2026)

- `/parsers`, `/parsers/{id}`, `/new-parser`: xem, thử (sáu cổng và từng dòng qua đúng đường của `normalizer`), thêm và lưu bản mới, có dòng kiểm toán. Quyền `sources.write` và xem mọi nguồn.
- `siem_api` được ghi hai bảng parser (migration 00047). Đây là chỗ nới biên tin cậy, ghi ở mô hình đe doạ T-13.
- REST chưa có đường parser (TD-90).
- Chưa thử bằng trình duyệt thật.
