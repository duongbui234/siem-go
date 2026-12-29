# 49: `siemctl doctor` nói cái gì đang hỏng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** siemctl
**Thiết kế:** mục 3B.10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/49-hoi-thang-tung-he.md`, mỗi phép khám có hạn riêng

**What to build:** Xem đĩa trước, rồi hỏi thẳng từng hệ, chứng chỉ sắp hết hạn, phiên bản; không dựa vào Prometheus.

**Blocked by:** 48

**Kiểm nhanh:** dừng ClickHouse rồi chạy `siemctl doctor`

- [ ] Mỗi phép khám hỏng một cách có một test
- [ ] Một hệ treo không làm cả lệnh treo
- [ ] Không in bí mật
