# 23: Kho làm phần gom, và 10.000 câu ngẫu nhiên không lệch

**Status:** done
**Loại:** perf
**Khu vực:** storage, query, search, ci
**Thiết kế:** mục 3A.4 (đẩy xuống ClickHouse) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0036](../../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md) mục 3; bài thoát 3. [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.8
**Bài học:** `docs/bai-hoc/giai-doan-3a/23-test-sinh-cau.md`, sinh câu ngẫu nhiên từ chính bảng lệnh; hạt giống để chạy lại ca đỏ; so số thực có sai số

**What to build:** `stats`, `top`, `timechart` trên hàng triệu dòng chạy trong ClickHouse, và ra đúng con số mà Go sẽ ra.

**Blocked by:** 21 (lệnh gom); 22 (đẩy lọc và sắp xếp)

**Kiểm nhanh:** `siemctl query 'status_id=2 | timechart span=1h count by src_endpoint.ip'` ra bảng và ghi "đường tính: clickhouse"

- [x] `TestTwoPaths_AllCommands_INV08`: 10.000 câu trên 16 lệnh và mọi hàm, 0 lệch, chạy trong CI; ca đỏ in hạt giống. Đây là bài thoát 3
- [x] Quá số nhóm: chọn khoá trước rồi mới gom, nên số của nhóm giữ được là số đúng. Có ca chạy nhiều luồng, vì `group_by_overflow_mode=any` sai đúng ở đó
- [x] Số thực so với sai số tương đối 1e-9; đếm, `dc`, phân vị phải bằng hẳn
- [x] `TestTwoPaths_TimeZone_INV08`: `hour`, `weekday`, `span=1d` ra cùng nhóm ở hai đường, gồm ngày đổi giờ
- [x] Hàm nào chưa so được thì ở lại Go, và nằm trong danh sách ở trang tra cứu

**Ghi lúc làm (28/12/2026):** `eval` và các hàm vẫn do Go tính (TD-52), nên kế hoạch 3A.4 mới đạt một phần. `hour`, `weekday` vì vậy cũng chạy ở Go trên cả hai đường.
