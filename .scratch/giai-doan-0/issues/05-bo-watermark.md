# 05: Bỏ `sink.watermark` và `signals`

**Status:** ready-for-agent
**Loại:** refactor
**Khu vực:** sink, api
**Thiết kế:** mục 3.4, 3.9 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/05-tat-em.md`, `context`, ai đợi ai lúc tắt

**What to build:** `event-sink` ghi kho mà không chờ ai công bố mốc. Hai topic không ai đọc biến mất.

**Blocked by:** 04

**Kiểm nhanh:** `go test -race -tags integration ./internal/sink/... ./internal/e2e/...` và `make proto`

- [ ] Không còn mốc, cổng chờ trước INSERT, số đo và hợp đồng protobuf của nó; không còn topic `signals`
- [ ] `TestSink_GracefulStop`: đang INSERT mà tắt thì ghi xong, commit rồi mới thoát
- [ ] `buf` canh ở mức `WIRE_JSON`; xoá một trường mà quên giữ chỗ thì vẫn đỏ
- [ ] Chỉ tám test về watermark bị bỏ, đúng danh sách trong spec

## Comments
