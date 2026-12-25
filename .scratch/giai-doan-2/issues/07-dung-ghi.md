# 07: `ingest` và `normalizer` ngừng ghi ở 90%

**Status:** needs-triage
**Loại:** feat
**Khu vực:** ingest, normalize, app
**Thiết kế:** mục 3.7 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/07-cho-co-the-huy.md`, chờ một điều kiện mà vẫn nghe `ctx.Done()`: đóng kênh thay cho `sync.Cond`

**What to build:** ClickHouse chết tới khi hàng đợi gần đầy thì người gửi nhận 503 kèm giờ thử lại, không log nào đã nhận 200 bị xoá, và bật lại thì tự chạy tiếp.

**Blocked by:** 06

**Kiểm nhanh:** `go test -race -tags integration -run Queue ./internal/...`

- [ ] `TestQueue_StopsBothWriters_INV01`: không đoạn chưa đọc nào bị xoá ở cả hai topic (bài thoát 2)
- [ ] `TestQueue_ResumeBelow80`, `TestQueue_StopsOnLowDisk_INV10`
- [ ] `TestQueue_WaitingDoesNotBlockRebalance`
- [ ] 503 trả trước khi đọc thân; syslog ngừng đọc socket, kết nối cũ không đứt
- [ ] `/readyz` đỏ tới lần đo đầu tiên; sau đó hàng đợi đầy không làm nó đỏ, và thân của nó nói lý do
- [ ] PostgreSQL chết thì phép đo vẫn chạy (INV-15)
- [ ] README: bỏ đoạn "chỗ lời đó chưa đủ" về hàng đợi, theo đúng điều đã thử

## Comments
