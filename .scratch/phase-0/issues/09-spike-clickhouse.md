# 09: Spike ClickHouse 10 triệu dòng

**Status:** ready-for-agent
**Loại:** spike
**Khu vực:** store

**What to build:** ddevtk có số liệu đầu tiên về ClickHouse trên dữ liệu `loggen`, so DDL hiện tại của 06-1 với DDL cột `JSON` của RFC-0001. Spike tối đa 2 ngày.

**Blocked by:** 08

- [ ] Nạp 10 triệu dòng `loggen` vào ClickHouse của lab, cùng dữ liệu cho cả hai bảng
- [ ] Đo cho mỗi bảng: kích thước trên đĩa, tỉ lệ nén, thời gian nạp, 3 truy vấn mẫu của VM-1, một truy vấn lọc `firewall_rule.name`
- [ ] Một dòng kết quả vào 06-1 và VM-1; bảng chi tiết và kết luận sơ bộ vào RFC-0001
- [ ] Dọn dữ liệu spike sau khi đo
