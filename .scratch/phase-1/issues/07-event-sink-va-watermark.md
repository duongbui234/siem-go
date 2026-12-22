# 07: Event Sink và watermark

**Status:** done
**Loại:** feat
**Khu vực:** storage

**What to build:** Sự kiện trên `events.norm` vào ClickHouse đúng một lần trong kho dù sink sập và chạy lại, bản ghi hỏng không chặn lô, và Event Sink công bố watermark để phát hiện biết dữ liệu đã đủ tới đâu.

**Blocked by:** 05, 06

- [x] Gom lô theo partition (tới 50 nghìn dòng hoặc 2 giây); INSERT `events_raw_local` bằng `siem_sink`, token `events.norm|{partition}|{offset đầu}|{offset cuối}|{shard}`
- [x] Commit offset sau INSERT thành công; INSERT lại cùng lô sau sập không sinh trùng (test `integration`)
- [x] Lỗi dữ liệu → chia đôi tới bản hỏng → DLQ `events.norm.dlq` kèm toạ độ → commit sau khi cả hai xong; ca bắt buộc 06-5 mục 3.2 (KT-03): lô 2 hỏng giữa lô 1 và 3 → offset đúng, đúng 1 bản DLQ
- [x] Watermark lên `sink.watermark` sau mỗi lô và ít nhất mỗi 5 s; test `synctest`: watermark không vượt mốc bắt đầu của INSERT đang chạy
- [x] Benchmark mã hoá lô INSERT
- [x] Tắt êm: INSERT dở xong rồi mới commit và thoát

## Comments

- 22/12/2026: phần còn thiếu của LLD 06-5 mục 3 (3.4 khai báo lô, 3.5 vòng xử lý và cách tắt, 3.6 hợp đồng watermark, 3.7 metric, 3.8 seam) cùng phần thêm ở 06-1, 06-12, 06-13 viết trước mã. **Chờ ddevtk duyệt.** Trong lúc viết mã sửa thêm 3.4 (giới hạn khi sập giữa lúc chia đôi), 3.5 (commit bị từ chối thì mở consumer mới), 3.7 (lag dùng `kafkax.RegisterLag` của ticket 09).
- Khác bản LLD đã duyệt: thêm bước **khai báo dải offset vào metadata của commit trước INSERT**. Chỉ có token thì chưa đủ: dải của lô phụ thuộc thời gian, sập rồi gom lại sẽ ra dải khác, token khác, và sự kiện bị ghi hai lần. Bỏ bước này thì `TestSink_KilledAfterInsert` đỏ cả ba ca.
- Chạy target: `SIEM_KAFKA_BROKERS`, `SIEM_CLICKHOUSE_ADDR`, `SIEM_SINK_CLICKHOUSE_PASSWORD` bắt buộc; `SIEM_CLICKHOUSE_DATABASE` (mặc định `siem`), `SIEM_SINK_CLICKHOUSE_USER` (mặc định `siem_sink`). Cần `make migrate` và `make lab-topics` trước.
- Cho ticket 08: cách đọc `sink.watermark` ở LLD 06-5 mục 3.6 (bốn quy tắc của người đọc). Giá trị là `siem.sink.v1.Watermark`, khoá là `sink_instance_id`, thân rỗng là sink đã tắt sạch. Không còn sink nào sống thì watermark **không xác định** và luật chờ, không thay bằng giờ hiện tại.
- Cho ticket 11: EPS là `rate(siem_sink_rows_total)`; lag là `siem_kafka_consumer_lag_records{group="event-sink"}`; lỗi là `siem_sink_insert_errors_total{kind}`; watermark là `siem_sink_watermark_lag_seconds`; bản ghi hỏng là `siem_dlq_records_total{topic="events.norm.dlq",stage="sink"}`.
- Cho ticket 12: sau `kill -9`, nhóm chờ hết session timeout (45 s) mới giao lại partition, nên lag đứng yên chừng đó rồi mới giảm. Đếm sự kiện trùng bằng `count()` so với `uniqExact(event_id)` trên `events`.
- Bằng chứng (lab `mini-siem-p1`; database, topic, group tên ngẫu nhiên, tự xoá):
  - Gom lô, token: `TestBuffer_*`, `TestToken_Fixture` (so với `sha256sum`), `TestInsert_SameTokenWritesOnce`.
  - Sập sau INSERT trước commit: `TestSink_KilledAfterInsert`, tiến trình con SIGKILL chính nó ngay sau INSERT, ba ca (cả lô, giữa lúc chia đôi, sau khi ghi DLQ), có log mới tới trước khi chạy lại.
  - KT-03: `TestSink_BadBatchBetweenGoodOnes_KT03` (offset 30, đúng 1 bản DLQ ở offset 14, 29 dòng trong kho), `TestWrite_BisectsRejectedRow`.
  - Watermark: `TestWatermarkNeverPassesRunningInsert` và các test `synctest` khác của `internal/sink/watermark`; trên topic thật: `TestSink_GracefulStopAndWatermark`.
  - Tắt êm: cùng test trên (INSERT bị giữ, `Run` chưa trả về, rồi commit 40 và tombstone), `TestWrite_StopLetsRunningInsertFinish`, `TestWrite_StopGivesUpHungInsert` (INSERT treo bị bỏ sau 18 s).
  - Benchmark (i7-12700H, lô 50.000 dòng, 60 MB): `BenchmarkBatch` 94–114 ms (giải mã, kiểm, xoay cột), `BenchmarkInsert` 213–235 ms (trọn INSERT vào lab). `BenchmarkInsert` cấp phát 514 MB mỗi lô trong driver; xem lại khi đo Phase 3.
- Điểm hỏng đã thử thêm: hai sink chia partition rồi một sink rời đi; bị loại khỏi nhóm khi INSERT đang chạy; commit bị từ chối mà vẫn giữ partition; kho mất qua proxy TCP trong lúc log vẫn tới (`/readyz` 503, offset đứng, lag tăng, rồi ghi đủ).
- Đột biến đã thử, đều làm test đỏ: bỏ khai báo lô, commit trước INSERT, không giữ rebalance, dùng tiếp consumer cũ sau khi commit bị từ chối (mất 40 sự kiện), bỏ qua mốc INSERT khi tính watermark.
- **Chưa làm:** diễn tập binary thật với `kill -9` liên tiếp và ClickHouse bị kill khi log đang vào. Đã chuẩn bị nhưng lệnh chạy không được cho phép. Các test trên chạy `sink.Service` thật với Kafka và ClickHouse thật, còn binary mới được thử khởi động và tắt (`TestRun_RealTargetsStartAndStop`). Kịch bản này là việc của ticket 12.
- `make check`: từng bước mã 0. `gitleaks git` báo "0 commits scanned" trong worktree, mã 0 của nó **không tính là xanh**; cần chạy lại ở checkout gốc. `make test-integration`: mã 0, xanh mọi gói.
- Nợ: TD-13. TD-12 trả được từ khi ticket này vào `main` (`errclass.Of` nhận lỗi PostgreSQL theo SQLSTATE); chưa sửa vì nằm trong `internal/alertcase`.
- Câu hỏi cho ddevtk:
  1. Duyệt phần thêm của LLD 06-5 mục 3.4–3.8, và 06-1, 06-12, 06-13?
  2. `siem.sink.v1.Watermark` là message mới cho topic đã có trong HLD mục 9. Tôi coi là chi tiết hoá, không mở RFC. Đồng ý không?
  3. Token không chứa định danh topic: tạo lại Kafka mà giữ ClickHouse thì lô mới có thể trùng token cũ và **bị bỏ im lặng** (06-5 việc mở 10). Công thức token đã duyệt nên tôi giữ nguyên. Có thêm topic ID vào token không?
