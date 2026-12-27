# 21: Sáu lệnh gom và mọi phép gộp

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** query, search
**Thiết kế:** mục 3A.4 (ngôn ngữ), 6 của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0036](../../../docs/adr/0036-nam-cho-vo-truoc-khi-co-ma.md) mục 3. [LLD 08](../../../docs/thiet-ke/08-tim-kiem.md) mục 3.7
**Bài học:** `docs/bai-hoc/giai-doan-3a/21-gom-dung-khi-cham-tran.md`, vì sao phân vị đúng phải giữ mọi giá trị; map có trần; phân biệt "số sai" với "danh sách thiếu"

**What to build:** `stats` với đủ phép gộp (`dc`, `avg`, `p95`, `values`…), và `top`, `rare`, `bin`, `timechart`, `chart`. Tới đây đủ 16 lệnh.

**Blocked by:** 20 (lệnh trên từng dòng)

**Kiểm nhanh:** `siemctl query 'status_id=2 | timechart span=1h count by src_endpoint.ip'`

- [ ] `stats` xếp theo phép gộp đầu tiên, lớn trước. Khác LLD 01, nên golden sửa trong cùng commit; luật không đổi kết quả
- [ ] `dc`, `count(f)` không đếm giá trị thiếu; `dc` và phân vị tính đúng, không ước lượng
- [ ] `TestSearch_StatsOverLimit_INV10`: `rex` rồi `stats` trên 2 triệu dòng ra lỗi có tên trần, không ra số
- [ ] Quá 100.000 nhóm: số của mỗi nhóm trả ra vẫn đúng, kèm cờ; kết quả mang cờ đi tiếp vào lệnh tính số thành lỗi
- [ ] `span` từ một ngày trở lên cắt theo nửa đêm của múi giờ bản cài; có ca ngày 23 và 25 giờ
- [ ] `timechart … by` giữ 12 đường, còn lại gộp vào "khác"; tổng mọi đường bằng tổng không chia
