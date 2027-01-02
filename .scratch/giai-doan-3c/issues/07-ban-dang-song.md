# 07: Biết có bao nhiêu bản đang sống

**Status:** done
**Loại:** feat
**Khu vực:** source, app, kafkax, ingest
**Thiết kế:** mục 3C.2, bảng "N đổi thế nào" của [kế hoạch 3C](../../../docs/ke-hoach/giai-doan-3c.md); [ADR-0068](../../../docs/adr/0068-han-muc-va-dia-chi-udp.md); INV-15, TD-37
**Bài học:** `docs/bai-hoc/giai-doan-3c/07-dong-ho-cua-ai.md`, nhịp sống theo giờ PostgreSQL, hết hạn, và `testing/synctest` cho thứ chỉ xảy ra sau 15 giây

**What to build:** `ingest`, `normalizer` và `jobs` ghi nhịp vào `siem.instances` mỗi 5 giây, hết hạn sau 15. Gói `ingest` chỉ thấy một hàm trả số. Số đó thay cho số bên ghi cố định khi mất số đo hàng đợi, nên trả nốt TD-37.

**Blocked by:** 02

**Kiểm nhanh:** giết một `ingest` của lab nhiều bản: trong 20 giây, số đo số bản sống ở hai bản kia từ 3 còn 2

- [x] `TestLiveCount_PostgresOutageKeepsLast`: PostgreSQL nghỉ 60 giây, số giữ nguyên
- [x] `TestLiveCount_NoDropRightAfterRecovery`: PostgreSQL vừa sống lại, số không lúc nào xuống 1
- [x] Khởi động khi PostgreSQL chết: đọc số từ `state_dir`; chưa có thì là 1. `/readyz` không hạ vì chuyện này
- [x] Mất số đo hàng đợi, ba `ingest` cùng ghi: tổng không vượt 90%. `events.norm` nhân với số bản sống của cả `normalizer` và `jobs`
- [x] Một tiến trình `-target=all` đếm đúng là 1 cho từng target, nên kiểu `single` không đổi hành vi
- [x] `depguard` vẫn giữ F-20: `internal/ingest` không import `pgx`. Sổ nợ: TD-37 đã trả

## Comments

02/01/2027: ba tiến trình `ingest` thật trên kho lab, giết một bản thì hai bản kia đếm 2 sau 18,9 giây; tắt êm thì sau 3,9 giây (`internal/e2e/live_test.go`).
