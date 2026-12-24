# 08: `POST /ingest` tách theo dòng, mọi mã lỗi, tắt êm; `make run`

**Status:** done
**Loại:** feat
**Khu vực:** ingest, contract, app, ops
**Thiết kế:** mục 3.8, 5, 6, 7 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/08-net-http.md`, `http.Handler`, middleware là hàm bọc hàm, `http.MaxBytesReader`, `ResponseController`, tắt êm

**What to build:** Dùng `curl` với một token gửi một lô, nhận 200 khi mọi dòng đã bền trong Kafka, và thấy đủ dòng trong kho.

**Blocked by:** 06, 07

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/e2e/...`

- [x] `TestIngest_200OnlyAfterAllAcks_INV01`: 11 trên 12 xác nhận thì vẫn 503
- [x] `TestIngest_ErrorsAreOurs_Nano4`: lỗi phía mình là 503 kèm `Retry-After`; không 500; chưa có bản chụp thì không 401
- [x] `TestIngest_Limits_T23` (mỗi trần một ca), `TestIngest_SlowBody_T22`, `TestIngest_OneNoisySource_T03`
- [x] `TestIngest_BodyClaimsOtherSource_INV03_T01`, `TestIngest_SameKeyOtherContent_T32`
- [x] `TestIngest_GracefulStop`: đang đọc dở thì 503 ngay, đang chờ Kafka thì chờ nốt
- [x] `FuzzSplitLines`; dòng trống bị bỏ qua nhưng vẫn chiếm một số
- [x] Dòng quá 256 KiB: `event_id` băm trên cả dòng, phản hồi có `truncated`
- [x] Không có token, thân hay nội dung log trong log của siem-go; mỗi lô một dòng INFO
- [x] `make run` chạy `-target=all` với lab; đã thử lệnh `curl` ở mục 2
- [x] Cập nhật T-22, T-23, T-24

## Comments

Xong ngày 24/12/2026.

- Khác thiết kế, đã sửa LLD 03 cùng commit: 401 dùng `unauthenticated`; thêm `unreadable-body`; tra token lần hai sau khi đọc xong thân; client đi khi đang chờ Kafka thì trên dây vẫn là 503 (trả về không ghi gì thì `net/http` gửi 200 rỗng).
- `make run` đã chạy và đã thử lệnh `curl` trên bản cài tạm (database `siem_try`), vì lab chính còn topic cũ 48 partition.
- Gửi lại cùng mã lô: kho có 4 dòng, 2 `event_id`. Đúng ADR-0024; phần truy vấn và luật (ticket 15 trở đi) phải đếm theo `event_id`.
