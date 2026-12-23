# 05: Bỏ `sink.watermark` và `signals`

**Status:** done
**Loại:** refactor
**Khu vực:** sink, api
**Thiết kế:** mục 3.4, 3.9 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/05-tat-em.md`, `context`, ai đợi ai lúc tắt

**What to build:** `event-sink` ghi kho mà không chờ ai công bố mốc. Hai topic không ai đọc biến mất.

**Blocked by:** 04

**Kiểm nhanh:** `go test -race -tags integration ./internal/sink/... ./internal/e2e/...` và `make proto`

- [x] Không còn mốc, cổng chờ trước INSERT, số đo và hợp đồng protobuf của nó; không còn topic `signals`
- [x] `TestSink_GracefulStop`: đang INSERT mà tắt thì ghi xong, commit rồi mới thoát
- [x] `buf` canh ở mức `WIRE_JSON`; xoá một trường mà quên giữ chỗ thì vẫn đỏ
- [x] Chỉ tám test về watermark bị bỏ, đúng danh sách trong spec

## Comments

Làm ngày 24/12/2026.

- Bỏ gói `internal/sink/watermark`, cổng chờ trong `writer.go`, lời chào lúc tắt, `InstanceID`, số đo `siem_sink_watermark_lag_seconds`, `api/proto/siem/sink`, `api/proto/siem/signal` và mã sinh của chúng; `lab-topics.sh` còn năm topic.
- `TestSink_GracefulStop` viết trước, chạy xanh trên mã cũ rồi mới bỏ watermark.
- Bỏ đúng tám test: bảy của gói `watermark` và `TestWrite_WaitsForWatermarkGate`. So danh sách hàm test với commit trước thì không thiếu bài nào khác. Ngoài ra bỏ một ca con `thiếu instance ID` của `TestNew_RejectsMissingConfig` vì trường đó không còn.
- `buf`: xoá `Alert.event_count` mà không giữ chỗ thì `buf breaking` đỏ (mất cả số 13 và tên); thêm `reserved` thì hết đỏ. Xoá nguyên tệp `.proto` thì `WIRE_JSON` cho qua.
- Test tích hợp `./internal/sink/... ./internal/e2e/...`: 88 bài xanh.
- Cụm lab đang chạy còn hai topic `signals` và `sink.watermark` cũ; `make lab-topics` không xoá, chúng mất khi `make lab-down`.
