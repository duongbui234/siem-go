# 09: Spike ClickHouse 10 triệu dòng

**Status:** done
**Loại:** spike
**Khu vực:** store

**What to build:** ddevtk có số liệu đầu tiên về ClickHouse trên dữ liệu `loggen`, so DDL hiện tại của 06-1 với DDL cột `JSON` của RFC-0001. Spike tối đa 2 ngày.

**Blocked by:** 08

- [x] Nạp 10 triệu dòng `loggen` vào ClickHouse của lab, cùng dữ liệu cho cả hai bảng
- [x] Đo cho mỗi bảng: kích thước trên đĩa, tỉ lệ nén, thời gian nạp, 3 truy vấn mẫu của VM-1, một truy vấn lọc `firewall_rule.name`
- [x] Một dòng kết quả vào 06-1 và VM-1; bảng chi tiết và kết luận sơ bộ vào RFC-0001
- [x] Dọn dữ liệu spike sau khi đo

## Comments

- 12/12/2026: 10 triệu dòng `loggen` (seed 42, 5 tenant) qua một bộ chuyển dùng một lần (không vào repo) sang OCSF xấp xỉ, nạp vào hai bảng: DDL 06-1 (A) và DDL `JSON` của RFC-0001 (B), ClickHouse 26.8.62.8 của lab. Tổng thời gian spike khoảng nửa ngày.
- A: 1,16 GiB (124 B/dòng), nạp 59 s. B: 1,31 GiB (140 B/dòng, trong đó text index 348 MiB), nạp 211 s; chậm do cột `JSON`, không do text index (đo tách trên 2 triệu dòng).
- Truy vấn: Q1–Q3 ≤ 8 ms cả hai; Q4 lọc `firewall_rule.name` chưa trích: A 49 ms đọc 234 MiB, B 11 ms đọc 32 MiB.
- Phát hiện: `event_id` hex chiếm 26% bảng A (06-1 việc mở 5); dung lượng đo được cao hơn ước lượng HLD mục 13.2 (đã ghi chú, ước lại ở VM-1).
- Kết quả: một dòng ở 06-1 mục 6.2 và HLD VM-1; bảng chi tiết và kết luận sơ bộ ở RFC-0001 mục "Số đo spike 0.9". Đã DROP sáu database spike và xoá tệp sinh ra (khoảng 3 GB log).
