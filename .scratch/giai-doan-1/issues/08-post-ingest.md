# 08: `POST /ingest` tách theo dòng, mọi mã lỗi, tắt êm; `make run`

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** ingest, contract, app, ops
**Thiết kế:** mục 3.8, 5, 6, 7 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/08-net-http.md`, `http.Handler`, middleware là hàm bọc hàm, `http.MaxBytesReader`, `ResponseController`, tắt êm

**What to build:** Dùng `curl` với một token gửi một lô, nhận 200 khi mọi dòng đã bền trong Kafka, và thấy đủ dòng trong kho.

**Blocked by:** 06, 07

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/e2e/...`

- [ ] `TestIngest_200OnlyAfterAllAcks_INV01`: 11 trên 12 xác nhận thì vẫn 503
- [ ] `TestIngest_ErrorsAreOurs_Nano4`: lỗi phía mình là 503 kèm `Retry-After`; không 500; chưa có bản chụp thì không 401
- [ ] `TestIngest_Limits_T23` (mỗi trần một ca), `TestIngest_SlowBody_T22`, `TestIngest_OneNoisySource_T03`
- [ ] `TestIngest_BodyClaimsOtherSource_INV03_T01`, `TestIngest_SameKeyOtherContent_T32`
- [ ] `TestIngest_GracefulStop`: đang đọc dở thì 503 ngay, đang chờ Kafka thì chờ nốt
- [ ] `FuzzSplitLines`; dòng trống bị bỏ qua nhưng vẫn chiếm một số
- [ ] Dòng quá 256 KiB: `event_id` băm trên cả dòng, phản hồi có `truncated`
- [ ] Không có token, thân hay nội dung log trong log của siem-go; mỗi lô một dòng INFO
- [ ] `make run` chạy `-target=all` với lab; đã thử lệnh `curl` ở mục 2
- [ ] Cập nhật T-22, T-23, T-24

## Comments
