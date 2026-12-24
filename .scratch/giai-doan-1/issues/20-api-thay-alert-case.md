# 20: Target `api` thay `alert-case`: bảng cảnh báo mới và danh sách

**Status:** done
**Loại:** feature
**Khu vực:** alert, api, app, platform, ops
**Thiết kế:** mục 3.4, 3.5, 3.6, 4 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/20-giao-dich-va-upsert.md`, giao dịch `pgx`, `ON CONFLICT … DO UPDATE … WHERE`, refactor theo lỗi biên dịch

**What to build:** Bảng cảnh báo mới có hàm ghi lặp được, `GET /v1/alerts` đọc nó từ target `api`, và `alertcase` không còn. `bin/siem-go -list-targets` in `ingest normalizer event-sink jobs api`.

**Blocked by:** không

**Kiểm nhanh:** `go test -race -tags integration ./internal/alert/... ./internal/api/... ./internal/app/... && make docs-check`

- [x] Migration `00004` từ chối chạy khi bảng cũ có dòng; `Down` chạy được
- [x] `TestAlert_CountOnlyGrows_INV05` (12, 31, 31, 20 ra 31), `TestAlert_SourcesUnion`, `TestAlert_NulInEntity_Nano9_T26`, `TestAlert_LongEntity`
- [x] `siem_app` không `DELETE` được `alerts`, `rule_gaps`
- [x] Danh sách: `status`, `limit`, `cursor`; `TestAPI_CursorOtherFilter`; test cũ của `alertcase/api` chuyển sang và xanh
- [x] Khoá `api.*` thay `alertcase.*`, biến `SIEM_API_*`; tên cũ là lỗi khoá lạ
- [x] Xoá `internal/alertcase`; `grep -r alertcase internal` rỗng; `TestConsumerGroups_Frozen`; xoá nhóm `alert-case` trên lab
- [x] `kien-truc.md`, `.golangci.yml`, `Makefile`, `deploy/` khớp; PostgreSQL chết thì 503 còn `/readyz` 200

## Comments

Lab không có nhóm `alert-case` (cả bản có tiền tố `gd1.`), nên không có gì để xoá. Topic `alert` giữ lại.

`api.listen_addr` không phải loopback giờ là lỗi cấu hình: LLD 04 mục 3.5 và T-25 nói chỉ loopback mà mã trước đó chỉ kiểm dạng `host:port`.

`go test -race -tags integration ./internal/alert/... ./internal/api/... ./internal/app/...` xanh trên lab, gồm `TestService_PostgresOutage` và `TestReadyz_PostgresDownAtStart`.
