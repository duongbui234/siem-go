# 04: Ingest Gateway syslog TLS

**Status:** done
**Loại:** feat
**Khu vực:** ingest

**What to build:** Nguồn log gửi syslog qua TLS có chứng chỉ client tới Ingest Gateway; bản ghi vào `ingest.raw` với tenant và nguồn lấy từ chứng chỉ đã xác minh, chỉ được đếm là đã nhận sau khi Kafka xác nhận.

**Blocked by:** 02, 03

- [x] Listener TLS + mTLS bằng CA ingest của lab; chứng chỉ lạ, hết hạn hoặc không có trong Registry bị từ chối (test điểm hỏng)
- [x] Registry YAML theo 06-4 mục 5.1 sau interface `Resolver`; ghi TD-01 vào sổ nợ
- [x] Framing octet-counting và LF; bản ghi quá 64 KiB bị cắt và gắn cờ; test thuần cho bộ tách khung, có benchmark
- [x] Envelope `RawRecord` có `received_at`, `ingest_attempt_id` (UUIDv7), `event_id` theo công thức kênh syslog; khoá `tenant_id|source_id`; tenant trong nội dung log bị bỏ qua (test T-01: nội dung ghi `globex`, chứng chỉ `acme` → bản ghi thuộc `acme`)
- [x] Publisher `acks=all`; bộ đếm đã nhận theo (tenant, giờ) chỉ tăng sau khi Kafka xác nhận
- [x] Kafka dừng thì gateway ngừng đọc socket, không đệm vô hạn, không bỏ bản ghi (test `integration`)
- [x] Test `integration`: `loggen` → gateway → đọc `ingest.raw` thấy đúng số bản ghi và đúng tenant
- [x] Topic Phase 1 (`ingest.raw`, `events.norm`, DLQ, `signals`, `alert`, `sink.watermark`) tạo bằng một bước của lab theo HLD mục 9

## Comments

- 13/12/2026, mã theo 06-4 phần Phase 1 đã duyệt; chỗ làm khác LLD ghi ở dòng "Thay đổi 13/12/2026" của 06-4 và "(6)" của 06-12, cùng commit với mã:
  - Registry YAML nằm ở `internal/ingest/identity` (`Static`), không ở `internal/registry/yamlsource`, vì F-01 cấm gateway import gói của container Registry.
  - Listener syslog TLS nằm ngay trong `internal/ingest`, vì Phase 1 chỉ có một kênh.
  - `Publisher` có thêm `PublishWait`, hàm chặn mà kết nối TCP/TLS dùng.
  - `tenant.FromPeerCertificate(cs, lookup)` chỉ nhận chuỗi chứng chỉ đã xác minh và tra Registry theo vân tay.
  - Bộ đếm Ack xuất thành `siem_ingest_acked_records_total{tenant,hour}`.
- Tiêu chí "`loggen` → gateway":
  - Test integration tự sinh bản ghi RFC 5424 đúng dạng `loggen` (tenant tự khai trong `[siem@32473 …]`, TD-02) và tự gửi qua TLS với CA tạm trong `t.TempDir()` (`testkit.NewPKI`). Lý do: lúc viết, `loggen` TLS (ticket 01) đang làm song song.
  - Sau khi rebase lên ticket 01, đã chạy `loggen` thật trên lab (`-addr`, chứng chỉ acme của `make lab-certs`, `-tenants acme,globex -rate 200 -duration 5s -seed 42 -sources sshd`) tới binary `mini-siem -target=ingest-gateway`. Kết quả: `loggen` báo `total=1000`; gateway có `siem_ingest_acked_records_total{tenant="acme"} 1000`, `siem_ingest_tenant_mismatch_total{tenant="acme"} 500` (nửa số bản ghi tự khai `globex`), `framing_errors 0`.
  - Trước đó đã chạy `openssl s_client` với chứng chỉ do openssl ký: 1 bản ghi.
  - Các bản ghi chạy tay này nằm trong topic `ingest.raw` thật của lab.
  - Chạy `loggen` → gateway tự động trong CI là việc của E2E ticket 10.
- Lệnh đã chạy, đều xanh: `make check`, `make test-integration` (lab đang chạy), `go test -fuzz FuzzReader -fuzztime 20s ./internal/ingest/framing/`, `make lab-topics` hai lần liên tiếp (chạy lại an toàn), `make lab-check` (thêm kiểm 7 topic).
- Test integration `internal/ingest/gateway_integration_test.go`:
  - `TestGateway_SyslogTLSToIngestRaw_T01`: 100 bản ghi trộn octet-counting và LF, có 1 bản tự khai `globex` và 1 bản 70 KiB. Kết quả: đúng 100 bản trong topic, tất cả là `acme|web01`, `event_id` tính lại khớp, bản 70 KiB cắt còn 64 KiB và có `truncated`, bộ đếm Ack của `acme` là 100 và của `globex` là 0.
  - `TestGateway_RejectsCertificates`: thử chứng chỉ hết hạn (có trong Registry), chứng chỉ do CA khác ký (có trong Registry), không có chứng chỉ, chứng chỉ hợp lệ nhưng không có trong Registry. Cả bốn kết nối bị đóng, `siem_ingest_rejected_total` tăng đúng `reason`, không bản ghi nào được đếm.
  - `TestGateway_KafkaDownStopsReading`: gateway nối Kafka qua proxy của test. Proxy chặn thì nguồn bị chặn ghi sau khoảng 1.000/10.000 bản ghi 4 KiB, hàng đợi ≤ 64 KiB, bộ đếm bằng 0. Proxy mở thì đủ 10.000 `record_index` vào topic.
  - Vì sao dùng proxy: lab Kafka dùng chung nên không dừng broker được. Cách đầu tiên là đặt `min.insync.replicas=4` trên topic RF 3, nhưng Kafka 4.4 vẫn nhận produce `acks=all` (test đỏ, bộ đếm ra 10.000), nên đổi sang proxy.
- Lỗi do test bắt được (mutation thử tay, đã hoàn lại):
  - Dùng `Publish` rồi bỏ bản ghi khi gặp `ErrBackpressure` (đệm hay bỏ thay vì ngừng đọc): `TestGateway_KafkaDownStopsReading` đỏ ("nguồn ghi hết 10000 bản ghi …").
  - Lấy tenant từ `tenant_hint`: `TestBuild_TenantFromConnection_T01` và `TestGateway_SyslogTLSToIngestRaw_T01` đỏ (bộ đếm của `acme` là 99).
- Test thuần:
  - `framing`: bảng 15 ca, mỗi ca chạy cả với `iotest.OneByteReader`, cộng `FuzzReader`.
  - `envelope`: T-01, fixture `event_id` 06-1 mục 3.1, `TenantHint` 10 ca.
  - `identity`: T-01 qua `FromTLS`, YAML sai 7 ca.
  - `publish`: chỉ đếm sau Ack (F-04), backpressure tách theo tenant, `PublishWait` chặn tới khi có Ack, `Stalled` (dùng synctest).
  - `tenant`: `TestFromPeerCertificate_T01`.
- Benchmark `BenchmarkReader` (máy dev, i7-12700H): octet-counting khoảng 2,8 GB/s, LF khoảng 3,4 GB/s, 4 lần cấp phát cho mỗi 1.000 bản ghi (bộ đệm `bufio` và bộ đệm khung dùng lại).
- Ticket 02 để lại việc kiểm trùng metric khi target thật đăng ký metric. `TestRun_RealTargetsStartAndStop` nay chạy `-target=all` với `ingest-gateway` và `normalizer` thật (sau khi rebase lên ticket 05): TLS từ `testkit.NewPKI`, Kafka trỏ cổng không ai nghe. Test này không còn chạy trong synctest, vì chờ trên socket thật không phải "chặn bền".
- Topic: `scripts/lab-topics.sh` (`make lab-topics`, `make lab-up` gọi trước `lab-check`) tạo 7 topic với số partition và thời gian lưu của HLD mục 9, đặt `min.insync.replicas=2` và `max.message.bytes` 1 MiB tường minh ở từng topic. `make lab-certs` cấp thêm chứng chỉ `globex/web01` và viết `deploy/lab/certs/registry.yaml` (gitignore).
- Mô hình đe doạ: T-01, T-23 (framing), T-24 ghi tên test ở cột "Nơi kiểm". T-22 có hạn bắt tay TLS 10 s, phần còn lại vẫn ở Phase 2.
- Còn mở, không chặn ticket:
  - Fuzz `framing` hằng đêm trong CI (06-4 mục 8): ghi ở 06-4 việc mở 9.
  - `errclass` dời sang ticket 07 (06-12 việc mở 1).
  - Ticket 05 (đã vào `main` trước khi rebase) đọc cùng tệp YAML bằng `internal/normalize/catalog` của riêng nó, cấu hình `SIEM_NORMALIZER_REGISTRY_FILE`, nên có hai bộ đọc cùng một tệp với luật kiểm hơi khác nhau. Cả hai bỏ đi khi trả TD-01 ở Phase 2.
