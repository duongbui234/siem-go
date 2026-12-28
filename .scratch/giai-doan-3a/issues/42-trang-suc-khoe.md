# 42: Trang sức khoẻ

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** web, monitor, api, app
**Thiết kế:** mục 3A.6 (lát c) của [kế hoạch 3A](../../../docs/ke-hoach/giai-doan-3a.md), [ADR-0030](../../../docs/adr/0030-ba-mien-loi-hai-kieu-cai.md). Chi tiết: [LLD 09](../../../docs/thiet-ke/09-vong-doi-luat.md) mục 3.10
**Bài học:** `docs/bai-hoc/giai-doan-3a/42-trang-chi-doc-mot-he.md`, trang chẩn đoán không được phụ thuộc thứ nó đang chẩn đoán

**What to build:** `/health` trả lời "siem-go có đang mù chỗ nào không": sự cố đang mở, hàng đợi, đối soát, khoảng hở, đĩa, việc nền, hạn chứng chỉ.

**Blocked by:** 38 (sức khoẻ của luật)

**Kiểm nhanh:** dừng ClickHouse ở lab, mở `/health`: trang vẫn lên và nói kho đang chết

- [ ] Trang chỉ đọc PostgreSQL; ClickHouse và Kafka chết thì trang vẫn lên và nói số liệu cũ từ lúc nào
- [ ] Kiểu một máy hiện "bản cài này không chịu được mất máy" (ADR-0030)
- [ ] Mục chưa có số thì ghi "chưa có dữ liệu", không ghi "khoẻ" (INV-06)
- [ ] Người xem vài nguồn chỉ thấy số của nguồn mình; số chung thì không lộ tên nguồn khác
- [ ] Ô cho bản sao kiểm toán và cho chứng chỉ của web có sẵn, điền ở ticket 50 và 60
- [ ] Quyền `SELECT` của `siem_api` ở `health_issues`, `job_state`, `source_seen`, `source_gaps`, `reconcile_state`
