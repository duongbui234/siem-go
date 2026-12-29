# 15: Sự kiện mang nước, thành phố, toạ độ và nhà mạng

**Status:** done
**Loại:** feat
**Khu vực:** enrich, normalize, sink, storage
**Thiết kế:** mục 3B.3; ADR-0036 mục 4 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/15-them-cot-khong-pha.md`, thêm cột vào ClickHouse và trường vào protobuf mà bản cũ vẫn đọc được

**What to build:** `normalizer` tra IP nguồn và đích, ghi `*_endpoint.location` và `autonomous_system`, cột mới của `siem.events`, `geo_version`.

**Blocked by:** 14

**Kiểm nhanh:** `siemctl query 'src_endpoint.ip=8.8.8.8 | head 1'` in US, AS15169

**Đã thử 30/12/2026** (cả đường ống, tệp DB-IP tháng 12): 8.8.8.8 ra US, Mountain View, AS15169 Google LLC; 10.0.0.5 để trống. Câu ở dòng trên **không** in ra US vì cột mặc định của câu tìm không đổi; phải thêm `| table src_endpoint.location.country, src_endpoint.autonomous_system.number`.

- [x] Chỉ thêm cột; toạ độ thiếu là NULL, không phải 0
- [x] `TestEnrich_PrivateSkipped`: nội bộ, loopback, link-local để trống
- [x] Đo thời gian thêm mỗi sự kiện; trên 5% của `Process` thì nhớ đệm theo vị trí bản ghi (đã nhớ đệm; vẫn thêm 8 tới 12% cho dòng có một địa chỉ công khai, phần lớn là ghi JSON, LLD 11d mục 4)
- [x] `buf breaking` xanh
