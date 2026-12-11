# Kế hoạch 30 ngày: Go backend cho pipeline log bảo mật

> **Lưu trữ 11/12/2026:** đây là bản của dự án học 30 ngày, giữ làm tư liệu tham khảo, không còn là kế hoạch hay kiến trúc của repo. Bản hiện hành: [`docs/plan.md`](../plan.md) và [`docs/tong-quan.md`](../tong-quan.md).

**Mục tiêu:** sau 30 ngày (25/11 – 24/12/2026), trả lời tự tin một vòng phỏng vấn hỏi đáp cho vị trí backend Go xây đường ống **thu thập → chuẩn hoá → lưu trữ → phân tích** log/sự kiện bảo mật, và làm được việc ngay khi vào.

**Trọng tâm do bên tuyển dụng gợi ý:** Elasticsearch, ClickHouse. Hàng đợi (Kafka) và collector học hết.

**Mốc an toàn:** hết **ngày 14** là đủ kiến thức để đi phỏng vấn. Tuần 3–4 đào sâu cho công việc thật.

---

## 1. Cách học mỗi ngày (12 giờ)

| Khung giờ | Việc | Ghi chú |
|---|---|---|
| ~3h | **Lý thuyết** trong `docs/days/day-XX.md` và các link đọc thêm | Đọc có ghi chép vào `notes/day-XX.md` |
| ~4h | **Đọc code** theo thứ tự trong bài, chạy thử, đặt breakpoint, sửa thử | Code do Claude viết; mỗi ngày một git tag `day-XX` |
| ~2h | **Thí nghiệm phá hỏng**: tắt broker, làm sập ES, gửi log rác... | Ghi lại quan sát: hệ thống phản ứng thế nào, vì sao |
| ~1,5h | **Bài tự làm** (30–90 phút) | Bạn tự code, Claude review. Commit vào nhánh `bai-tap/day-XX` |
| ~1,5h | **Tự trả lời câu hỏi phỏng vấn** của ngày, nói thành tiếng | Câu nào ấp úng thì ghi vào `notes/gaps.md` |

**Ngày ôn (7, 14, 21, 28):** không học mới. Ôn toàn bộ câu hỏi của tuần trong [`interview-qa.md`](interview-qa.md), rồi Claude đóng vai người phỏng vấn hỏi xoáy 60–90 phút. Lỗ hổng ghi vào `notes/gaps.md` để tuần sau bù.

**Cách nhờ Claude review:** mở phiên Claude Code trong `~/code/mini-siem`, gõ "review bài tập ngày X" hoặc "hỏi tôi như phỏng vấn về chủ đề Y".

## 2. Quy ước repo

```
cmd/<tên>/main.go      mỗi thư mục là một chương trình (binary)
internal/<package>/    logic, chỉ dùng trong module này
proto/                 schema Protobuf (từ ngày 4)
deploy/                docker-compose, cấu hình hạ tầng (từ ngày 3)
docs/plan.md           file này
docs/days/day-XX.md    bài học từng ngày
docs/interview-qa.md   bộ câu hỏi phỏng vấn, tích luỹ theo ngày
docs/go-cho-dev-ts.md  Go dành cho người viết TypeScript
notes/                 ghi chép CỦA BẠN
```

- Comment trong code bằng tiếng Việt, giải thích **vì sao**, so sánh với TS/Nest khi gặp khái niệm Go mới.
- Hạ tầng dùng cổng **lệch khỏi mặc định** để không đụng các container đang chạy trên máy (Elasticsearch của dự án khác đang giữ 9200). Bảng cổng ở mục 5.

## 3. Lịch chi tiết

### Tuần 1: Go qua dự án, collector, Kafka

| Ngày | Ngày tháng | Chủ đề | Code (tag) | Kiến thức trọng tâm |
|---|---|---|---|---|
| 1 | 25/11 | Domain SIEM, định dạng log, Go nền tảng | `loggen`: 4 nguồn, 4 kịch bản, 3 định dạng | log/event/alert/incident, EPS; syslog 3164/5424, CEF, combined, Sysmon; package, struct, interface, slice, map, error, goroutine, channel, select, context, test |
| 2 | 26/11 | Collector syslog | `collector`: UDP, TCP, TLS; LF và octet-counting framing; `loggen -target` | net.Listener, mỗi kết nối một goroutine, giới hạn kết nối, deadline, bufio.Scanner, TLS cơ bản, graceful shutdown |
| 3 | 27/11 | Kafka (1): kiến trúc và producer | `deploy/` Kafka KRaft 3 broker + Kafka UI; collector → topic `raw` bằng `franz-go` | topic, partition, offset, replication, ISR, `acks`, `min.insync.replicas`, idempotent producer, batching (`linger`), nén, chọn key |
| 4 | 28/11 | Kafka (2): consumer và schema | `normalizer` khung; `proto/` + `buf`; topic `events.normalized` | consumer group, commit offset, rebalance (eager và cooperative), at-least-once, xử lý trùng lặp, Protobuf, tương thích schema |
| 5 | 29/11 | Parse và chuẩn hoá | parser syslog/nginx/sshd/CEF/Sysmon → ECS; làm giàu GeoIP | ECS (và OCSF), grok so với parser viết tay, fuzz test, đoán năm/múi giờ cho RFC 3164, MaxMind GeoLite2 |
| 6 | 30/11 | Collector công nghiệp + độ tin cậy | Filebeat, Vector, Fluent Bit chạy song song; DLQ, retry, backoff | registry/checkpoint, xoay file, buffer bộ nhớ và đĩa, at-least-once đầu-cuối; so sánh 4 collector; OTel Collector |
| 7 | 01/12 | **Ôn tuần 1 + phỏng vấn thử** | | |

### Tuần 2: Elasticsearch và ClickHouse

| Ngày | Ngày tháng | Chủ đề | Code (tag) | Kiến thức trọng tâm |
|---|---|---|---|---|
| 8 | 02/12 | ES (1): bên trong | ES 8 có TLS + Kibana; index template và mapping ECS | Lucene, inverted index, doc values, shard/replica, segment, refresh, flush, translog, merge; `keyword` và `text`; mapping explosion |
| 9 | 03/12 | ES (2): ghi dữ liệu | `indexer-es`: bulk, xử lý lỗi từng item, 429 backoff; data stream, ILM | bulk sizing, `refresh_interval`, replica khi nạp, hot/warm/cold, rollover, chọn kích thước shard |
| 10 | 04/12 | ES (3): truy vấn | `query-api` phần ES; câu truy vấn SOC | Query DSL, filter context và query context, aggregation, `search_after` và PIT, profile API, cụm 3 node (profile) |
| 11 | 05/12 | ClickHouse (1) | ClickHouse + schema bảng log; `indexer-ch` insert theo lô | lưu theo cột, nén, MergeTree, primary key thưa, granule, `ORDER BY`, `PARTITION BY`, insert lô lớn, async insert |
| 12 | 06/12 | ClickHouse (2) | TTL, materialized view, skip index, Kafka engine; cụm 2 shard + Keeper; benchmark ES và ClickHouse | ReplacingMergeTree, AggregatingMergeTree, LowCardinality, bloom filter index, Distributed, ReplicatedMergeTree, "too many parts" |
| 13 | 07/12 | Đa tenant, bảo mật, giám sát; system design | mTLS collector, tenant từ chứng chỉ; Prometheus + Grafana | cô lập tenant (index/bảng, quota), mTLS, metrics pipeline (EPS, lag, lỗi); bài thiết kế SIEM 100k EPS |
| 14 | 08/12 | **Ôn tuần 2 + phỏng vấn thử toàn diện** | | 🎯 Đủ để phỏng vấn |

### Tuần 3: Phát hiện, Threat Intel, hiệu năng

| Ngày | Ngày tháng | Chủ đề | Code (tag) | Kiến thức trọng tâm |
|---|---|---|---|---|
| 15 | 09/12 | Detector (1) | `detector`: rule ngưỡng và cửa sổ trượt; topic `alerts`; đối chiếu ground truth | cửa sổ tumbling/sliding/session, trạng thái theo khoá, event time và processing time, watermark, dữ liệu đến trễ |
| 16 | 10/12 | Detector (2): Sigma và tương quan | biên dịch rule Sigma sang truy vấn ES/ClickHouse; tương quan nhiều bước | Sigma, MITRE ATT&CK, độ chính xác (precision) và độ phủ (recall) của rule, giảm báo động giả |
| 17 | 11/12 | Threat Intelligence | đọc feed IOC (STIX/TAXII, MISP); bloom filter | IOC, STIX 2.1, TAXII, bloom filter (xác suất dương tính giả), cập nhật nóng không khoá |
| 18 | 12/12 | Tracing phân tán | OpenTelemetry trace xuyên collector → indexer; Jaeger | trace/span, lan truyền context qua header Kafka, sampling; ba trụ cột log/metrics/trace |
| 19 | 13/12 | Load test và tối ưu | bơm 50–100k EPS; `pprof`; tối ưu điểm nóng | profiling CPU/heap/goroutine, escape analysis, `sync.Pool`, thư viện JSON nhanh, GC tuning (`GOGC`, `GOMEMLIMIT`) |
| 20 | 14/12 | Chaos test | kill broker/node ES/ClickHouse giữa tải; kiểm chứng không mất log | các ngữ nghĩa giao nhận đầu-cuối, idempotent sink, kiểm toán số lượng |
| 21 | 15/12 | **Ôn tuần 3** | | |

### Tuần 4: Vận hành và triển khai

| Ngày | Ngày tháng | Chủ đề | Code (tag) | Kiến thức trọng tâm |
|---|---|---|---|---|
| 22 | 16/12 | Đóng gói và CI | Dockerfile nhiều tầng, image distroless; GitHub Actions; `golangci-lint`; `testcontainers-go` | build tĩnh, image nhỏ, quét lỗ hổng image, test tích hợp trong CI |
| 23 | 17/12 | Kubernetes cơ bản | `kind`; Helm chart cho các service | Pod, Deployment, StatefulSet, Service, ConfigMap/Secret, probe, HPA, PodDisruptionBudget |
| 24 | 18/12 | Operator | Strimzi (Kafka), ECK (ES), Altinity (ClickHouse) | CRD, mô hình operator, nâng cấp cuộn (rolling upgrade) cho hệ có trạng thái |
| 25 | 19/12 | Collector chuyên sâu | Vector transform (VRL); OTel Collector làm gateway | kiến trúc agent/aggregator, định tuyến theo tenant, lấy mẫu log |
| 26 | 20/12 | Đọc mở rộng + eBPF | (tuỳ thời gian) agent eBPF đọc execve/connect bằng `cilium/ebpf` | OpenSearch so với ES; Flink, Kafka Streams so với tự viết; eBPF |
| 27 | 21/12 | Hoàn thiện | README, sơ đồ kiến trúc, ADR; đẩy lên GitHub | viết tài liệu kỹ thuật |
| 28 | 22/12 | **Ôn toàn khoá + phỏng vấn thử cuối kỳ** | | |
| 29–30 | 23–24/12 | Dự phòng | bù ngày trễ | |

**Nếu bị trễ:** cắt theo thứ tự ngày 26 → 25 → 24 → 18. **Không cắt** ngày 3–5, 8–12.

## 4. Thư viện chính

| Việc | Thư viện | Vì sao |
|---|---|---|
| Kafka | `github.com/twmb/franz-go` | thuần Go, nhanh, hỗ trợ đầy đủ giao thức, được dùng rộng rãi |
| Elasticsearch | `github.com/elastic/go-elasticsearch/v8` | client chính thức |
| ClickHouse | `github.com/ClickHouse/clickhouse-go/v2` | client chính thức, hỗ trợ giao thức native và batch |
| Log | `log/slog` (thư viện chuẩn) | chuẩn từ Go 1.21 |
| Cấu hình | `github.com/knadh/koanf/v2` | gọn, nhiều nguồn (file, env, flag) |
| Metrics | `github.com/prometheus/client_golang` | chuẩn thực tế |
| Protobuf | `buf` + `google.golang.org/protobuf` | lint và kiểm tra breaking change của schema |
| Test tích hợp | `github.com/testcontainers/testcontainers-go` | dựng Kafka/ES/ClickHouse thật trong test |

## 5. Bảng cổng (dự kiến)

| Dịch vụ | Cổng | Ghi chú |
|---|---|---|
| collector syslog UDP/TCP | 5514 | 514 cần quyền root |
| collector syslog TLS | 6514 | cổng chuẩn của syslog-TLS (RFC 5425) |
| Kafka broker 1–3 | 19092, 29092, 39092 | |
| Kafka UI | 8085 | |
| Elasticsearch | 9201 | 9200 đang bị dự án khác dùng |
| Kibana | 5602 | |
| ClickHouse HTTP/native | 8124 / 9001 | |
| Prometheus / Grafana | 9091 / 3001 | |
| Jaeger UI | 16687 | |
