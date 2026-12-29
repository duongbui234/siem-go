# 15: Sự kiện mang nước, thành phố, toạ độ và nhà mạng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** enrich, normalize, sink, storage
**Thiết kế:** mục 3B.3; ADR-0036 mục 4 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/15-them-cot-khong-pha.md`, thêm cột vào ClickHouse và trường vào protobuf mà bản cũ vẫn đọc được

**What to build:** `normalizer` tra IP nguồn và đích, ghi `*_endpoint.location` và `autonomous_system`, cột mới của `siem.events`, `geo_version`.

**Blocked by:** 14

**Kiểm nhanh:** `siemctl query 'src_endpoint.ip=8.8.8.8 | head 1'` in US, AS15169

- [ ] Chỉ thêm cột; toạ độ thiếu là NULL, không phải 0
- [ ] `TestEnrich_PrivateSkipped`: nội bộ, loopback, link-local để trống
- [ ] Đo thời gian thêm mỗi sự kiện; trên 5% của `Process` thì nhớ đệm theo vị trí bản ghi
- [ ] `buf breaking` xanh
