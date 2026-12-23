# 23: `/readyz` không hạ vì hệ khác

**Status:** ready-for-agent
**Loại:** feat!
**Khu vực:** platform, app, ingest, normalize, sink, alertcase
**Thiết kế:** mục 3.11, 3.12, 7 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/23-trang-thai-dung-chung.md`, `atomic`, `sync.Mutex`, `encoding/json`

**What to build:** Kafka, ClickHouse hay PostgreSQL chết thì `/readyz` vẫn 200. Trạng thái của chúng nằm trong thân trả lời và trong một số đo.

**Blocked by:** 11, 21

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/... ./internal/app/... ./internal/sink/... ./internal/normalize/... ./internal/ingest/... ./internal/alertcase/...`

- [ ] `TestReadyz_StoreDown`, `TestReadyz_ShuttingDown503`: đúng bảng ở mục 3.12
- [ ] `TestReadyz_PostgresDownAtStart`: cửa nhận vẫn nhận log, `alertcase` tự chạy khi PostgreSQL sống lại
- [ ] `TestHealthz_NeverAsksDependencies`: cả ba hệ treo, trả lời dưới 50 ms
- [ ] Test cũ khẳng định điều ngược lại được đổi, không bị bỏ
- [ ] TD-19 đổi thành đã trả

## Comments
