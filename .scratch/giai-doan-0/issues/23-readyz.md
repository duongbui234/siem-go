# 23: `/readyz` không hạ vì hệ khác

**Status:** done
**Loại:** feat!
**Khu vực:** platform, app, ingest, normalize, sink, alertcase
**Thiết kế:** mục 3.11, 3.12, 7 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/23-trang-thai-dung-chung.md`, `atomic`, `sync.Mutex`, `encoding/json`

**What to build:** Kafka, ClickHouse hay PostgreSQL chết thì `/readyz` vẫn 200. Trạng thái của chúng nằm trong thân trả lời và trong một số đo.

**Blocked by:** 11, 21

**Kiểm nhanh:** `go test -race -tags integration ./internal/platform/... ./internal/app/... ./internal/sink/... ./internal/normalize/... ./internal/ingest/... ./internal/alertcase/...`

- [x] `TestReadyz_StoreDown`, `TestReadyz_ShuttingDown503`: đúng bảng ở mục 3.12
- [x] `TestReadyz_PostgresDownAtStart`: cửa nhận vẫn nhận log, `alertcase` tự chạy khi PostgreSQL sống lại
- [x] `TestHealthz_NeverAsksDependencies`: cả ba hệ treo, trả lời dưới 50 ms
- [x] Test cũ khẳng định điều ngược lại được đổi, không bị bỏ
- [x] TD-19 đổi thành đã trả

## Comments

Làm ngày 24/12/2026.

- Đỏ trên mã cũ (worktree ở commit `cf89297`, chép hai tệp test mới sang):

  ```text
  --- FAIL: TestApp_KafkaDownAtStart_F14
        startup_integration_test.go:210: /readyz = ready
  --- FAIL: TestReadyz_PostgresDownAtStart      (tiến trình không khởi động: alert-case ping PostgreSQL trong New)
  --- FAIL: TestHealthz_NeverAsksDependencies   (cùng lý do)
  ```

- Test cũ được đảo: ba bài của `sink`, ba bài của `alertcase/consume`, `TestService_PostgresOutage`, `TestService_StopDuringOutage`, `TestStartup_InstallID`, và `TestNew_FailsWithoutMigration` (đổi tên thành `TestRun_FailsWithoutMigration` vì việc kiểm kho dời từ `New` sang `Run`).
- Thân `/readyz` đổi từ chữ thường sang JSON. Người đọc mã trạng thái không phải đổi gì; người đọc thân phải đổi.
- `TestReadyz_StoreDown` và `TestReadyz_ShuttingDown503` nằm ở `internal/platform/health`; ca kho chết qua `INSERT` thật do `TestSink_StoreOutage` giữ.
