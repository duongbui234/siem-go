# 23: Bốn trang có sẵn: tổng quan, đăng nhập, máy chủ web, nguồn log

**Status:** done
**Loại:** feat
**Khu vực:** content, dashboard
**Thiết kế:** mục 3B.8 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/23-noi-dung-co-bai-thu.md`, bài thử cho nội dung đi kèm

**What to build:** Bốn tệp trang trong `content/dashboards/`.

**Blocked by:** 11, 15, 22

**Kiểm nhanh:** chạy `loggen`, mở bốn trang: ô nào cũng có số hoặc ghi rõ vì sao chưa có

- [x] `TestBuiltinDashboards`: bốn trang chạy được trên dữ liệu `loggen`
- [x] Trang hiện vị trí có liên kết DB-IP

## Kết quả (30/12/2026)

- Thiết kế: LLD 11b mục 4.
- "Kiểm nhanh" trên bản cài thật (chạy `loggen`, mở web) chưa làm; bài thử chạy trên dữ liệu `loggen` qua ClickHouse của lab.
- Bản đồ trống khi không có tệp GeoIP, và ô nói vậy.
- Để các trang web và đăng nhập có số, mỗi loại log phải là một nguồn với parser hợp nó. Sysmon và tường lửa của `loggen` chưa có parser đi kèm đọc được.
