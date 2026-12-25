# Giai đoạn 2: Khôi phục, đo, biết mình mù

**Trạng thái:** Vòng 1 của lần grill chốt ngày 25/12/2026 (ddevtk); vòng 2 đang chờ. Cùng ngày đã soát lại theo mã giai đoạn 1 và [đo trước](../nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md). Chưa có mã.

**Cần xong trước:** giai đoạn 0 và 1, một chỗ lưu ngoài máy (câu G2-1). **ADR:** [0021](../adr/0021-kafka-la-diem-ben.md), [0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0026](../adr/0026-tang-luu-tru-va-sao-luu.md), [0027](../adr/0027-luat-theo-lich-nhieu-ban.md), [0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md), [0042](../adr/0042-kafka-khong-xoa-theo-gio.md), [0043](../adr/0043-doi-soat-dem-lai-phan-da-kiem.md). **Tag khi xong:** `v0.2.0`.

Một SIEM im lặng có hai nghĩa: không có tấn công, hoặc nó đã hỏng. Giai đoạn này làm cho hai nghĩa đó phân biệt được.

## 1. Xong thì bạn làm được gì

- Hỏi "có mất gì không" và nhận một con số. Thiếu thì siem-go tự lấy lại từ Kafka.
- Nhận email hay tin Telegram khi có cảnh báo, khi một nguồn ngừng gửi, khi đĩa sắp đầy, khi một việc nền không chạy.
- Hỏng cả ổ đĩa thì dựng lại được từ bản lưu ở chỗ khác. Mỗi tuần máy tự khôi phục thử và ghi lại kết quả.
- Tắt hẳn siem-go thì một thứ **bên ngoài** báo cho bạn.

Kết quả dưới đây là dự kiến:

```text
$ siemctl smoke
1 nhận       POST /ingest                        đạt   200 sau 9 ms
2 chuẩn hoá  normalizer đọc qua sự kiện          đạt   0,4 s
3 ghi kho    event-sink đọc qua sự kiện          đạt   2,1 s
4 tìm thấy   kho có đúng event_id                đạt   2,3 s
5 luật       cảnh báo của luật thử               đạt   64 s
6 thông báo  kênh "mail" nhận tin thử            đạt   66 s
7 chuông     nhịp gần nhất cách đây 22 s         đạt

$ siemctl reconcile status
events.norm: 12 partition, đã kiểm tới 10:20:03, đang thiếu 0, mất hẳn 0

$ siemctl restore verify --last
27/12 03:12  đạt   604.800/604.800 sự kiện   mất 34 phút cuối   chạy 6 phút với 0,1 GB
```

## 2. Hôm nay có gì

| Có trong mã | Còn thiếu |
|---|---|
| `internal/platform/kafkax/lag.go`: số bản ghi tồn đọng theo nhóm, chỉ `event-sink` gọi | `normalizer` không gọi. Không đo byte, không ai dừng khi hàng đợi đầy |
| `internal/platform/kafkax/kafkax.go`: đọc theo nhóm, tự chốt offset | Không có cách đọc lại một dải offset cho trước |
| `internal/sink`: khai báo dải trước khi ghi, thử lại mãi khi lỗi tạm, chia đôi để tìm dòng hỏng, đẩy vào topic lỗi | Không ai kiểm lại kho sau khi ghi. Cột vị trí, chỉ mục `idx_offset` và số lần đọc bù trong token đã có từ giai đoạn 0 |
| `internal/detect/state.go`, `scheduler.go`: quyền chạy, gia hạn, thế hệ, luật nghi | Gắn chặt với luật; việc nền khác chưa dùng được |
| `kafkax.Topics`: `retention.ms` 7 ngày, `flush.messages=1` cho kiểu `single` | Bỏ hạn giờ ở hai topic chính (ADR-0042) |
| Số đo `siem_ingest_*`, `siem_normalize_*`, `siem_sink_*`, `siem_dlq_records_total` ở cổng 9464 | `deploy/lab/prometheus.yml` chỉ thu số của chính Prometheus; Grafana chưa có bảng nào; chưa có báo động nào |
| `siem_normalize_parse_errors_total{parser,kind}` | Không biết **nguồn** nào gửi log hỏng |
| Lab: Kafka ×3, ClickHouse, PostgreSQL, Prometheus, Grafana, Jaeger | Không có kho đối tượng, không sao lưu, không lưu nhật ký PostgreSQL; chưa mã nào gửi gì tới Jaeger; chưa có Compose cho kiểu `single` |

Outbox, email, webhook, Parquet, khôi phục: chưa có dòng mã nào.

## 3. Làm và không làm

**Làm:** mười khối 2.1 tới 2.10.

**Không làm:**

- Trang web cho sức khoẻ, nguồn và kênh gửi: 3A.6. Giai đoạn này chỉ có `siemctl`.
- Gửi Teams: 3A.6 (G2-7).
- Báo khi định dạng log của một nguồn đổi: 3B.1. Ở đây chỉ đếm log hỏng.
- `siemctl doctor`, cài bằng một lệnh: 3B.10.
- Tầng lạnh trên S3, giữ log theo yêu cầu 24 tháng, chặn xoá phần chưa xuất: 4.5. PostgreSQL ba bản: 4.4.
- Dựng lại thành một hệ **đang chạy** và bấm giờ cả quá trình: 5.4. Ở đây chỉ khôi phục rồi so số.
- Tìm bằng siem-go trong tệp Parquet: ADR-0026 có hứa, **chưa khối nào nhận**. Tới lúc có, log đã rời kho phải tải về và đọc bằng `clickhouse local` hay DuckDB.

## 4. Đi theo một ví dụ

Lô `b-7` của nguồn `bastion`: 100 dòng, vào kho lúc 10:02, ở partition 3, offset 18.390.000 đến 18.390.099. Lúc 10:12 một người chạy nhầm lệnh xoá đúng khối đó.

```text
10:15:00  jobs, việc "reconcile", giữ quyền chạy, thế hệ 4
  event-sink đã chốt tới                       → 18.450.000
  mốc đã kiểm (verified_to)                    → 18.420.000   khối bị xoá nằm TRƯỚC mốc
  đếm lại từ offset đầu Kafka còn giữ          → [14.100.000, 18.450.000) = 4.350.000 offset
  kho có                                       → 4.349.900    thiếu 100
  hỏi khoảng nào thiếu                         → [18.390.000, 18.390.100)
  tìm trong events.norm.dlq                    → không có     nhánh "thiếu có lý do" KHÔNG chạy
  Kafka còn giữ dải đó không                   → còn          nhánh "mất hẳn" KHÔNG chạy
  PostgreSQL: số lần đọc bù 0 → 1, commit      → trước khi ghi kho
  đọc riêng dải đó từ Kafka, ngoài mọi nhóm    → 100 bản ghi
  INSERT, token có số lần đọc bù 1             → 100 dòng, event_id như cũ, ingest_time 10:15:02
  đếm lại                                      → 4.350.000; verified_to = 18.450.000

10:16:00  luật "do-mat-khau" thấy dòng có ingest_time mới
  tính lại cửa sổ 10:00–10:05                  → vẫn 31 lần, cùng alert_id
  ghi cảnh báo                                 → không đổi dòng nào, không có thông báo thứ hai

10:30:00  jobs, việc "archive"
  dải đã kiểm, chưa xuất                       → [18.380.000, 18.450.000)
  số dòng ClickHouse trả                       → 70.000, đúng bằng độ dài dải → được xuất
  Parquet → băm → mã hoá → băm → gửi đi        → events/dt=2026-12-23/p=3/0b9d6c1e-18380000-18450000.parquet.age
  tải về, băm lại                              → khớp; ghi bản kê, rồi ghi archive_files

CN 03:00  máy tự khôi phục vào hai kho trống
  so số dòng, số event_id với bản kê           → khớp; ghi "đạt, mất 34 phút, chạy 6 phút"
```

Không có thông báo nào trong cả câu chuyện: thiếu và bù xong trong cùng một lượt thì chỉ tăng số đếm. Báo động chỉ mở khi không bù được, hoặc khi mốc chậm hơn 1 giờ.

## 5. Các lát, theo thứ tự làm

2.10 lên sớm vì nó thử chính câu "200 là đã bền" của kiểu một máy, và tạo ra bản cài chạy hằng ngày. Sao lưu làm trước báo động để đồng hồ bốn tuần (câu G2-10) chạy song song với phần còn lại. Đường gửi tin (2.8) đứng trước thứ cần gửi tin (2.6, 2.7).

| Khối | Lát | Cần trước | Số ticket dự kiến |
|---|---|---|---|
| 2.1 | Đối soát offset, đọc bù; tách `lease`, thêm `job_state` | 0.3, 0.4, 1.8 | 4 |
| 2.2 | Đo hàng đợi, dừng ghi ở 90%, dự báo | 0.5, 1.3 | 3 |
| 2.10 | Kiểu một máy, bản cài hằng ngày, cắt điện bằng máy ảo | 0.5, 1.10, 2.1 | 3 |
| 2.3 | Xuất Parquet ra ngoài máy, hạn giữ log | 2.1, G2-1, G2-12 | 4 |
| 2.4 | Sao lưu PostgreSQL liên tục | 2.3 (chỗ lưu) | 2 |
| 2.5 | Khôi phục tự động mỗi tuần | 2.3, 2.4, 2.10 | 2 |
| 2.8 | Outbox, email, webhook, bộ chặn mạng nội bộ | 1.7, 1.8 | 4 |
| 2.6 | Sự kiện thử, báo động, dự báo đĩa, `smoke` | 2.1, 2.2, 2.8 | 5 |
| 2.7 | Nguồn im lặng, đếm log hỏng | 2.6, 2.8 | 2 |
| 2.9 | Chuông canh ngoài | 2.8 | 1 |

Cộng 30 ticket. Báo động nhắc ở 2.1 tới 2.5 được nối vào đường gửi khi 2.8 và 2.6 xong; trước đó chúng chỉ hiện trong `siemctl … status`.

### 2.1 Đối soát offset và đọc bù

- **Việc:** mỗi 5 phút đếm lại mọi offset Kafka còn giữ, tới 6 ngày gần nhất, và so với kho; thiếu thì đọc lại đúng dải đó từ Kafka và ghi bù ([ADR-0043](../adr/0043-doi-soat-dem-lai-phan-da-kiem.md)). Trả luôn TD-32 (khi tách `lease`) và TD-35 (`kafkax` có tên riêng cho `kgo.Record`). Bộ đối soát sai thì tệ hơn không có, nên test phải cố tình làm mất dòng.
- **Chỗ chạm:** mới `internal/reconcile`, `internal/lease` (tách từ `detect`), `kafkax/range.go`; sửa `storage`, `siemctl`, `app`.
- **Hợp đồng:**

```sql
CREATE TABLE siem.job_state (
    job text PRIMARY KEY,                     -- 'reconcile', 'archive'…; ghi sẵn dòng lúc khởi động
    period interval NOT NULL, next_run_at timestamptz NOT NULL,   -- chu kỳ mong đợi, 2.6 dùng để biết "quá hạn"
    started_at timestamptz, last_ok_at timestamptz, last_error text,
    lease_owner text, lease_until timestamptz, lease_epoch bigint NOT NULL DEFAULT 0,
    detail jsonb NOT NULL DEFAULT '{}'        -- con số của lần chạy cuối, để siemctl in ra
);
CREATE TABLE siem.reconcile_state (
    topic_id uuid NOT NULL, partition integer NOT NULL,
    verified_to bigint NOT NULL,              -- mọi offset nhỏ hơn: có trong kho, hoặc thiếu có lý do
    verified_time timestamptz NOT NULL,       -- giờ Kafka của offset đó
    refills bigint NOT NULL DEFAULT 0,        -- số lần đọc bù, đi vào token, tăng TRƯỚC khi INSERT
    lost bigint NOT NULL DEFAULT 0,           -- Kafka đã xoá trước khi bù được
    PRIMARY KEY (topic_id, partition)
);
```

```go
// ReadRange đọc đúng [from, to) của một partition bằng client riêng, không vào nhóm nào.
func ReadRange(ctx context.Context, cfg Config, topic string, partition int32, from, to int64) iter.Seq2[*Record, error]

// Replica là một bản sao của kho. Giai đoạn này app đưa vào một; 4.2 đưa vào hai.
type Replica interface {
    // CountOffsets đếm offset khác nhau của mọi partition trong một câu, bằng groupBitmap.
    CountOffsets(ctx context.Context, topicID [16]byte, ranges map[int32]Range) (map[int32]uint64, error)
    MissingOffsets(ctx context.Context, r Range) ([]Range, error)
}
```

`siemctl reconcile status` in mốc, số đang thiếu, số mất hẳn; `reconcile run -partition 3 -from … -to …` kiểm lại một dải ngay, vẫn qua quyền chạy; `reconcile ack` đóng sự cố "mất hẳn".

Bốn điều phải đúng từ đầu:

- **Client riêng.** Nhóm đọc chỉ có một mốc, đọc lại bằng nhóm `event-sink` là kéo lùi mốc của nó. `franz-go` cho đọc thẳng bằng [`ConsumePartitions`](https://pkg.go.dev/github.com/twmb/franz-go@v1.22.4/pkg/kgo#ConsumePartitions), và ghi rõ nó không dùng chung với nhóm.
- **Một phép đếm.** Chỉ lọc theo `offset`, có `idx_offset` đỡ, không lọc theo giờ. Đo được: nhanh ngang lọc theo giờ, và không có kết quả "có lẽ thiếu" nào phải đếm lại.
- **Hết hạn không phải là mất.** Kho được xoá dòng quá hạn trong lúc Kafka còn giữ bản ghi. Vì vậy phần đếm lại dừng ở 6 ngày, và lúc đọc bù thì bản ghi quá `expires_at` là "thiếu có lý do".
- **Topic lỗi.** Chỉ đọc `events.norm.dlq` khi đang thấy thiếu, từ giờ của dải trở đi. So cả `topic_id` (0.3 đã cho vào bản ghi lỗi).

- **Khi hỏng:**

| Hỏng | Thì |
|---|---|
| ClickHouse, Kafka hoặc PostgreSQL chết | Giữ `verified_to`, lượt sau làm lại |
| Chết giữa lúc tăng số lần và lúc INSERT | Lượt sau dùng số kế tiếp. Tệ nhất là dòng trùng, `event_id` như cũ nên đếm không sai |
| Dòng đọc bù bị kho từ chối | Vào topic lỗi như đường thường, thành "thiếu có lý do" |
| Kafka đã xoá phần thiếu | Cộng vào `lost`, mở sự cố và giữ tới khi người gõ `ack`; mốc vẫn đi tiếp |
| Nhóm `event-sink` chưa chốt offset nào | Chờ, không coi là thiếu |
| Topic bị tạo lại | `topic_id` mới là dòng mới, bắt đầu từ offset đầu tiên Kafka còn giữ; dòng cũ thôi được canh |

- **Test:** `TestReconcile_DropPart_INV12` (F-13): xoá tay một khối, cả trước và sau mốc. `TestReconcile_ExpiredIsNotMissing`: lớp 7 ngày, Kafka giữ 20 ngày, không đọc bù mãi. `TestReconcile_KillEveryStep_INV12`. `TestReconcile_DLQIsReason`: 5 dòng trong topic lỗi, không đọc bù. `TestReconcile_KafkaAlreadyDeleted_INV06`. `TestReconcile_StaleOwner_INV14`. `TestReconcile_RefillTriggersRule_INV07`. `TestReconcile_BlindCounter`: kho giả luôn trả "đủ" thì `BlindCounter` phải đỏ, để biết bộ test không tự lừa mình.
- **Bài học Go:** `errgroup` có giới hạn để đọc bù vài partition cùng lúc. Giống `Promise.all` có giới hạn, thêm việc một nhánh lỗi thì huỷ các nhánh còn lại. `iter.Seq2`; `type Record = kgo.Record` là một tên khác, không phải kiểu mới.
- **Xong khi:** `go test -run INV12 ./internal/reconcile/...` xanh trên ClickHouse và Kafka thật.

### 2.2 Hàng đợi: đo, báo, dừng ở 90%, dự báo

- **Việc:** đo phần chưa đọc theo byte. 50% cảnh báo, 80% báo động, 90% thì **người ghi** topic đó tự dừng cho tới dưới 80%. Cả `ingest` lẫn `normalizer` đều phải dừng; thiếu một là Kafka xoá phần chưa vào kho.
- **Chỗ chạm:** mới `kafkax/fill.go`; sửa `internal/ingest`, `internal/normalize`, `app`.
- **Hợp đồng:** Kafka không cho biết byte tại một offset, nên phải suy ra:

```text
partition 3 của events.norm, retention.bytes = 108 MB
event-sink đã chốt tới offset                          → 200.000
mẫu mỗi phút (offset cuối, tổng byte đã ghi)           → (200.000, 540 MB) … (500.000, 600 MB)
chưa đọc = 600 − 540                                   → 60 MB
đầy      = 60 / 108                                    → 56% → cảnh báo
một giờ trước là 41%, tăng 15 điểm mỗi giờ             → chạm 90% sau 2 giờ 16 phút
```

- Con số của topic là của partition đầy nhất. Tổng byte đã ghi cộng dồn từ mức tăng cỡ giữa hai lần hỏi [`DescribeLogDirs`](https://github.com/apache/kafka/blob/4.3.2/clients/src/main/resources/common/message/DescribeLogDirsResponse.json).
- **Mới khởi động, chưa có mẫu tới offset đã chốt:** chia đều cỡ đang có theo số bản ghi, và dừng sớm ở 70%. Chia đều mà vẫn đợi tới 90% thì sai: bản ghi mới to hơn bản ghi cũ quá 2 lần là phần chưa đọc đã vượt `retention.bytes`, và [Kafka được phép xoá một đoạn khi phần còn lại vẫn đủ mức đó](https://github.com/apache/kafka/blob/4.3.2/storage/src/main/java/org/apache/kafka/storage/internals/log/UnifiedLog.java). **Cái mất:** khởi động lại đúng lúc hàng đợi đang dồn thì dừng sớm hơn 20 điểm.
- Số đo: `siem_queue_fill_ratio{topic}`, `siem_queue_stop_in_seconds{topic}` (không có giá trị khi hàng đợi đang giảm), `siem_queue_stopped{topic}`, `siem_queue_held_hours{topic}` (tuổi của bản ghi cũ nhất còn giữ). Trang sức khoẻ đặt số giờ thật này cạnh 72 giờ đã tính từ tải khai lúc cài; topic đã từng đầy mà số giờ thật thấp hơn thì tải hoặc độ dài log đã vượt mức khai (G0-13).
- `ingest` trả 503 kèm `Retry-After: 30`; syslog TLS thì ngừng đọc socket. `ingest` chỉ hỏi Kafka, giữ INV-15.
- Cùng câu trả lời đó có `UsableBytes`, chỗ còn trống của ổ đĩa. Dưới 5 GB thì `ingest` cũng dừng nhận, vì trên một máy cả ba kho dữ liệu chung ổ (câu G2-4).

- **Khi hỏng:** hỏi Kafka lỗi thì ghi tiếp theo ước tính xấu nhất: mức đo cuối cộng byte đã ghi từ đó, coi như không ai đọc; ước tính chạm 90% thì dừng ([ADR-0042](../adr/0042-kafka-khong-xoa-theo-gio.md)). Quá 5 phút thì mở sự cố. Vừa khởi động mà chưa đo được lần nào thì chưa nhận. Nhóm chưa có offset thì coi mọi thứ là chưa đọc. `matcher` chậm không làm ai dừng.
- **Test:** `TestFill_NewRecordsTenTimesBigger_INV01`, có và không có mẫu: offset đầu của Kafka không bao giờ vượt offset đã chốt; `TestQueue_StopsBothWriters_INV01`: `retention.bytes` 64 MB, tắt ClickHouse, `normalizer` dừng rồi `ingest` 503; `TestQueue_ResumeBelow80`; `TestFill_BlindEstimateStops_INV01`; `TestFill_BlindShortOutage`; `TestTopics_NoTimeRetention_INV01`; `TestQueue_StopsOnLowDisk_INV10`; `TestFill_ForecastText`: đang giảm thì không in số giờ.
- **Bài học Go:** `time.Ticker` và việc tick bị bỏ khi người nhận chậm; Prometheus collector tự viết: Prometheus gọi hàm của mình lúc nó hỏi, thay vì mình đẩy số vào.
- **Xong khi:** bài `StopsBothWriters` xanh, và `curl :9464/metrics` có đủ ba số trên.

### 2.10 Thử mất điện, kiểu một máy

- **Việc:** tạo `deploy/single/compose.yaml` (một Kafka với `flush.messages=1`, một ClickHouse, một PostgreSQL, siem-go `-target=all`), rồi chạy nó trong một máy ảo và cắt nguồn khi đang ghi. `kill -9` không bắt được lỗi quên fsync, vì hệ điều hành vẫn ghi nốt phần đang nằm trong bộ nhớ.
- **Bản cài hằng ngày (G2-15):** cùng tệp Compose đó chạy trên laptop này bằng một unit systemd, cạnh lab nên phải tránh cổng của lab và của `make run`. Vector đọc journald gửi vào nguồn `laptop`; `loggen` gửi 1 EPS vào nguồn `gia-lap`. Đây là lần đầu siem-go nhận log từ Vector thật.
- **Chỗ chạm:** mới `deploy/single/`, `test/powercut/`. 3B.10 dùng lại tệp Compose này.
- **Hợp đồng:** `make powercut ROUNDS=20 SEED=7`. `loggen` chạy **ngoài** máy ảo, ghi sổ mọi lô đã nhận 200. Giết tiến trình QEMU ở thời điểm lấy từ hạt giống, bật lại, chờ đối soát, so sổ với kho.

**Dùng máy ảo, không dùng LazyFS.** LazyFS đang có lỗi mở làm hỏng chính dữ liệu đã fsync khi bộ đệm đầy, với tệp mở kiểu ghi nối ([lỗi 26](https://github.com/dsrhaslab/lazyfs/issues/26)). Dùng nó thì bài đỏ không biết lỗi của ai. Máy đang dùng đã có KVM và QEMU.

**Máy ảo không bắt được gì:** QEMU mặc định báo ghi xong khi dữ liệu [vào bộ nhớ của máy chủ](https://www.qemu.org/docs/master/system/invocation.html), và bộ nhớ đó còn nguyên khi chỉ QEMU bị giết. Vậy bài này bắt được phần mềm quên fsync, không bắt được hệ tệp quên lệnh đẩy của ổ, cũng không thử được ổ nói dối. Cấm `cache=unsafe` và `-snapshot`, vì hai kiểu đó bỏ qua cả fsync.

- **Khi hỏng:** [phần giải thích `old_parts_lifetime` của ClickHouse](https://github.com/ClickHouse/ClickHouse/blob/26.8/src/Storages/MergeTree/MergeTreeSettings.cpp) nói khối mới không được fsync và có thể mất khi mất điện. Giai đoạn 0 đã bật fsync cho mỗi lần ghi ([ADR-0037](../adr/0037-mot-engine-va-fsync.md)), kể cả cho mảnh vừa gộp (`min_rows_to_fsync_after_merge = 1`); bài này kiểm xem các cấu hình đó có đủ không. Còn sót chỗ nào thì Kafka vẫn giữ, và lượt đối soát sau khi bật lại bù được.
- **Test:** `TestPowerCut_SingleNode_INV01`: 20 lần cắt, 0 mất, mỗi cảnh báo đúng một lần. **Phép đối chứng:** cùng bài với `flush.messages` bỏ trống phải mất dữ liệu ở ít nhất một vòng; không mất thì bài thử chưa đủ sức và chưa được tính.
- **Bài học Go:** `os/exec` với nhóm tiến trình, `context` có hạn cho từng vòng, sổ ghi có `Sync`.
- **Xong khi:** hai lượt trên có kết quả đúng như mong đợi, số ghi vào spec.

### 2.3 Xuất Parquet ra ngoài máy, và hạn giữ log

- **Việc:** mỗi 30 phút xuất phần đã đối soát ra Parquet, kèm bản kê có băm, gửi ra ngoài máy. Chạy lại không thiếu, không thừa. Thêm lệnh xem và đổi hạn giữ log.
- **Chỗ chạm:** mới `internal/archive`, `internal/platform/s3x` (nơi duy nhất import thư viện S3); sửa `storage/chquery`, `siemctl`; lab thêm SeaweedFS ở cổng 8334 làm S3 để thử.
- **Hợp đồng:**

```sql
CREATE TABLE siem.archive_files (
    topic_id uuid NOT NULL, partition integer NOT NULL,
    from_offset bigint NOT NULL, to_offset bigint NOT NULL,
    key text NOT NULL UNIQUE, rows bigint NOT NULL, bytes bigint NOT NULL,
    sha256_plain bytea NOT NULL, sha256_stored bytea NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (topic_id, partition, from_offset)
);
-- siem.storage_classes có từ 1.1; ở đây thêm lệnh đổi số ngày
```

```json
{"version":1,"install_id":"6f1c…","topic_id":"0b9d6c1e-…","partition":3,"from":18380000,"to":18450000,
 "rows":70000,"event_ids":70000,"excused":[],"min_time":"…","max_time":"…","max_ingest_time":"…",
 "schema":1,"sha256_plain":"…","sha256_stored":"…"}
```

- **Một offset một dòng**, xếp theo offset. Dải thiếu dòng mà không có lý do thì **không xuất**, trả lại cho 2.1.
- **Thứ tự:** tệp → tải về và băm lại → bản kê → `archive_files`. Có bản kê nghĩa là tệp đã trọn.
- **Chạy lại:** đã có bản kê thì đọc, kiểm băm, ghi nhận vào PostgreSQL, **không** ghi lại tệp. Nhờ vậy khôi phục PostgreSQL về hôm qua không làm hỏng các tệp hôm nay. Có tệp mà chưa có bản kê là dở dang, ghi đè được.
- **Tên tệp** có 8 ký tự đầu của `topic_id`. ADR-0026 không có phần này, nên topic tạo lại trong cùng ngày sẽ trùng tên với tệp cũ (câu G2-3).
- `dt=` là ngày nhận của dòng đầu dải. Bản kê giữ `min_time` và `max_time` thật.
- **Khoá S3 của `jobs`** không có quyền xoá. Quyền ghi của S3 cho **ghi đè** tệp cũ, nên "chỉ được thêm" (T-34) chỉ đúng khi bucket bật phiên bản và khoá chống xoá. Bucket tạo kèm khoá ngay từ đầu, kiểu governance, 12 tháng: người giữ tài khoản gỡ được, khoá của `jobs` thì không.
- `siemctl archive status | verify <tên> | retention show | retention set <lớp> <ngày>`. Rút ngắn phải gõ lại số ngày để xác nhận. Hạn đi tới `normalizer` cùng bản chụp nguồn (1.2) và chỉ áp cho log mới (G0-9). Mặc định 90 ngày.

- **Khi hỏng:** chỗ lưu ngoài chết thì dải dồn lại, xuất bù theo thứ tự; trễ 2 giờ thì cảnh báo, 24 giờ thì báo động. ClickHouse hỏng giữa câu: hỏi với [`wait_end_of_query=1`](https://clickhouse.com/docs/interfaces/http) để lỗi hiện ở mã HTTP, và vẫn so số dòng. **Cái còn hở tới 4.5:** hết hạn thì ClickHouse tự xoá, kể cả phần chưa xuất. Hạn tối thiểu 7 ngày và báo động 24 giờ là hai thứ chặn.
- **Test:** `TestArchive_KillEveryStep_INV12`: giết ở từng bước, hợp các dải không thiếu không chồng. `TestArchive_FlipOneByte_T34`. `TestArchive_AppendOnlyKey_T34`: khoá của `jobs` xoá tệp thì bị từ chối, ghi đè thì bản cũ còn. `TestArchive_PostgresRestoredToYesterday`. `TestArchive_TopicRecreatedSameDay`. **Ca nano số 6:** `TestRetention_ShortenNeedsConfirm_Nano6`; `TestRetention_DailyDrift_Nano6`: mỗi ngày so hạn đã khai với hạn thật trên dòng mới nhất và với `TTL` của bảng, sửa tay một bên thì mở sự cố.
- **Bài học Go:** nối ống `io.Reader`: thân HTTP → `io.TeeReader` băm → mã hoá → `io.TeeReader` băm → tệp tạm → S3, không giữ cả tệp trong bộ nhớ. `hash.Hash` là một `io.Writer`. Giống `stream.pipeline` của Node, nhưng người đọc kéo chứ người ghi không đẩy.
- **Xong khi:** `siemctl archive verify` xanh cho mọi tệp của một ngày chạy thật.

### 2.4 Sao lưu PostgreSQL liên tục

- **Việc:** sao lưu đầy đủ mỗi ngày, đẩy nhật ký ghi trước (WAL) ra ngoài mỗi 60 giây, quay về được một thời điểm bất kỳ.
- **Chỗ chạm:** mới `deploy/postgres/Dockerfile` (image PostgreSQL thêm pgBackRest), `deploy/postgres/pgbackrest.conf`; sửa hai tệp Compose, `siemctl`.
- **Hợp đồng:** `archive_mode=on`, `archive_timeout=60`; chỗ lưu của G2-1, **bucket riêng và khoá riêng**; mã hoá trước khi rời máy bằng [`repo-cipher-type=aes-256-cbc`](https://pgbackrest.org/configuration.html); giữ 14 bản đầy đủ. `siemctl backup run | status | kit`.

`siemctl backup kit` in ra **phiếu khôi phục**: `install_id`, địa chỉ hai bucket, hai khoá giải mã, khoá bản cài. In ra giấy hoặc cất vào trình quản lý mật khẩu, không để trên máy này. Mất phiếu cùng lúc mất máy là bản lưu thành rác. Khối 5.4 thay phiếu này bằng gói khôi phục.

pgBackRest phải tự xoá bản quá hạn nên khoá của nó có quyền xoá. Bucket này vì vậy giữ mọi phiên bản cũ 30 ngày: kẻ cầm khoá đó xoá được bản hiện tại, không xoá được phiên bản trước (T-34).

- **Khi hỏng:** đẩy WAL lỗi thì PostgreSQL giữ lại trên đĩa và thử mãi. `jobs` đọc [`pg_stat_archiver`](https://www.postgresql.org/docs/18/monitoring-stats.html): trễ 10 phút thì cảnh báo, 1 giờ thì báo động. Không đặt `archive-push-queue-max`: nó tránh đầy đĩa bằng cách bỏ WAL, tức là lặng lẽ mất khả năng quay về.
- **Test:** `TestBackup_PointInTime`: ghi A, ghi B, `DROP TABLE siem.alerts`, quay về giữa B và lệnh xoá, có đủ A và B. `TestBackup_StoreDown`: chỗ lưu chết 15 phút rồi sống lại, chuỗi WAL liền. `TestBackup_KitIsEnough`: khôi phục trên máy trống chỉ với phiếu.
- **Bài học Go:** gọi chương trình ngoài bằng `exec.CommandContext`, đọc mã thoát, không đưa khoá lên dòng lệnh.
- **Xong khi:** `siemctl backup status` in bản đầy đủ gần nhất và tuổi của WAL cuối, dưới 2 phút.

### 2.5 Khôi phục tự động mỗi tuần

- **Việc:** mỗi Chủ nhật tự dựng ClickHouse và PostgreSQL trống, khôi phục từ chỗ lưu ngoài, so với bản kê, ghi thời gian và phần mất (F-18). Chạy được không cần người.
- **Chỗ chạm:** mới `deploy/single/verify.compose.yaml`, một cặp tệp systemd; sửa `siemctl`.
- **Hợp đồng:** `siemctl restore verify` chạy trên máy chủ bằng systemd timer, không nằm trong `jobs`: muốn dựng container thì phải cầm quyền điều khiển Docker, tức là quyền root trên máy, và `jobs` không nên có. [`Persistent=true`](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html) để máy tắt đúng giờ đó thì bật lên chạy bù.

```text
1. PostgreSQL về bản ghi cuối đã đẩy ra        → install_id đúng, ghi tuổi của bản ghi đó
2. chọn tệp: 7 ngày gần nhất và một ngày cũ lấy ngẫu nhiên, tối đa 3 GB
3. băm tệp, giải mã, băm lại, nạp Parquet      → băm khớp bản kê
4. đếm dòng và event_id khác nhau từng tệp     → khớp bản kê
5. các dải offset nối nhau                     → không hở, trừ phần "có lý do"
                                               → phần mất = giờ hiện tại − max_ingest_time của dải cuối
6. ghi kết quả vào job_state của hệ thật, xoá hai kho tạm
```

- **Khi hỏng:** bất kỳ bước nào sai là "không đạt", kèm bước và tên tệp. Thiếu đĩa (dưới 8 GB trống) thì không chạy và ghi "không chạy", không ghi "đạt". Quá 8 ngày chưa có lần đạt thì mở sự cố.
- **Test:** `TestRestoreVerify_OK_F18`; `TestRestoreVerify_MissingFile_F18`, `_FlippedByte_`, `_GapInRange_`: ba kiểu hỏng cài sẵn đều phải đỏ; `TestRestoreVerify_NeverTouchesLive`: tài khoản của kho tạm không vào được kho thật.
- **Bài học Go:** dọn dẹp chắc chắn với `defer` và `context.WithoutCancel`, vì `context` của lần chạy đã huỷ thì lệnh dọn cũng bị huỷ theo.
- **Xong khi:** một lượt chạy bằng timer, không ai gõ lệnh, ghi được "đạt".

### 2.8 Gửi thông báo

- **Việc:** cảnh báo mới và sự cố của chính siem-go đi ra email và webhook qua outbox (bảng "thư chờ gửi", ghi trong cùng giao dịch với cảnh báo). Có thể gửi trùng, không được không gửi.
- **Chỗ chạm:** mới `internal/notify`, `internal/platform/egress` (HTTP đi ra ngoài), `internal/platform/secretbox` (mã hoá bằng khoá bản cài, `install.key_file`); sửa giao dịch của `detect`, `siemctl`.
- **Hợp đồng:**

```sql
CREATE TABLE siem.notify_channels (
    id uuid PRIMARY KEY, name text NOT NULL UNIQUE,
    kind text NOT NULL CHECK (kind IN ('email', 'webhook', 'slack', 'telegram')),
    target text NOT NULL,                     -- địa chỉ thư, tên máy đích, hoặc mã cuộc trò chuyện Telegram; không chứa bí mật
    secret_sealed bytea,                      -- câu G2-14
    min_severity smallint NOT NULL DEFAULT 3, enabled boolean NOT NULL DEFAULT true,
    last_ok_at timestamptz, last_error text
);
CREATE TABLE siem.outbox (
    id uuid PRIMARY KEY,                      -- mã gửi, bên nhận dùng để bỏ trùng
    channel_id uuid NOT NULL REFERENCES siem.notify_channels,
    kind text NOT NULL CHECK (kind IN ('alert', 'issue', 'test')),
    ref_id text NOT NULL,                     -- mã cảnh báo; hoặc mã sự cố và lần nhắc
    payload jsonb NOT NULL,
    attempts integer NOT NULL DEFAULT 0, next_attempt_at timestamptz NOT NULL DEFAULT now(),
    sent_at timestamptz, dropped_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (channel_id, kind, ref_id)
);
```

- `siemctl notify add | test | list | retry | drop`. `test` gửi thật một tin.
- **Không tự bỏ.** Lùi dần 10 giây tới 15 phút, thử mãi tới khi được hoặc người gõ `drop`. Hỏng 3 lần liền thì kênh đỏ và mở sự cố, báo qua kênh **khác**. Trên 20 tin chờ trong một kênh thì gom thành một tin: tổng số và 20 mã đầu.
- **Email:** `net/smtp`, bắt buộc TLS. Gói này [đã đóng băng](https://pkg.go.dev/net/smtp) nhưng đủ dùng; `SendMail` của nó không có hạn thời gian, nên tự nối bằng `net.Dialer` có hạn. `Message-ID` lấy từ mã gửi.
- **Slack:** thân JSON có `text`; [địa chỉ webhook tự nó là bí mật](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks). Chỉ thử với máy chủ giả.
- **Telegram:** gọi [`sendMessage`](https://core.telegram.org/bots/api#sendmessage) của Bot API, gửi chữ thuần, không đặt `parse_mode`, tắt xem trước liên kết. Token của bot nằm ngay trong URL, nên URL là bí mật như của Slack. Bị trả 429 thì chờ đúng `retry_after`. Từ laptop này gọi thẳng được (25/12/2026); đổi nhà mạng mà bị chặn thì kênh đỏ và báo qua email, vì 2.8 không dùng proxy.
- **Webhook chung:** JSON có phiên bản, đầu mục `Siem-Go-Delivery` và chữ ký HMAC-SHA256.
- **Chặn mạng nội bộ (T-37):** kiểm địa chỉ IP trong [`net.Dialer.Control`](https://pkg.go.dev/net#Dialer), chạy sau khi phân giải tên và trước khi nối, nên đổi DNS giữa chừng cũng không lọt. Chặn loopback, mạng riêng, link-local, 100.64.0.0/10, 0.0.0.0/8, multicast, và các dải đó viết dưới dạng IPv6. Không theo chuyển hướng, không dùng proxy từ biến môi trường. Ngoại lệ chỉ khai trong tệp cấu hình máy: `egress.allow: [192.168.1.20/32]`.

- **Khi hỏng:** chết giữa lúc gửi và lúc đánh dấu thì gửi lại, cùng mã. PostgreSQL chết thì không gửi; chuông canh lo phần này. Mã 4xx vẫn thử lại nhưng kênh đỏ ngay.
- **Test:** `TestOutbox_KillBetweenSendAndMark`: hai tin cùng mã, không bao giờ không tin nào. `TestOutbox_SameTxAsAlert_INV05`. `TestEgress_BlocksInternal_T37`: bảng 20 địa chỉ, cả tên miền đổi IP sau lần hỏi đầu, cả chuyển hướng về `169.254.169.254`. `TestNotify_EvilStrings_T04`: xuống dòng trong tiêu đề thư, `<!channel>` của Slack, cú pháp Markdown và HTML trong tin Telegram. **Ca nano số 18:** `TestChannel_NewTargetNeedsSecret_Nano18`. `TestNotify_ErrorsHideURL_T11`: lỗi HTTP của Go in cả URL, mà URL của Slack và Telegram là bí mật.
- **Bài học Go:** giao dịch và outbox; `net/smtp`; HTTP client có thử lại: đọc hết rồi đóng thân trả lời, lùi dần có ngẫu nhiên, khác `axios-retry` ở chỗ phải tự quyết lỗi nào thử lại.
- **Xong khi:** `siemctl notify test mail` ra một thư thật, và bảng `_T37` xanh.

### 2.6 Sự kiện thử, báo động, dự báo, `smoke`

- **Việc:** cứ 10 giây gửi một sự kiện thật qua cửa thật rồi đi tìm nó trong kho. Từ đó tính NFR-03, NFR-19 và báo động theo **tốc độ tiêu ngân sách lỗi**: đích 99,9% thì ngân sách là 0,1% yêu cầu được phép hỏng. Báo động ít mà đúng.
- **Chỗ chạm:** mới `internal/monitor`, `deploy/lab/grafana/dashboards/`; sửa `app`, `siemctl`, `deploy/lab/prometheus.yml`. Bỏ Jaeger khỏi `deploy/lab/compose.yaml`, `grafana/datasources.yaml`, `scripts/lab-check.sh`, và bảng cổng ở `docs/plan.md` mục 7 (G2-11).
- **Hợp đồng:** tên nguồn dành riêng thứ ba: `smoke`. `siemctl smoke setup` tạo nguồn và tệp token.

```sql
CREATE TABLE siem.health_issues (                 -- câu G2-13
    id uuid PRIMARY KEY, issue_key text NOT NULL,  -- 'source_silent:bastion'
    severity smallint NOT NULL, summary text NOT NULL,
    opened_at timestamptz NOT NULL DEFAULT now(), notified_at timestamptz, closed_at timestamptz
);
CREATE UNIQUE INDEX ON siem.health_issues (issue_key) WHERE closed_at IS NULL;
```

Mở sự cố và ghi outbox trong một giao dịch, nên một sự cố đúng một tin. Đóng thì không gửi tin; còn mở sau 24 giờ thì nhắc một lần nữa. Mỗi lượt cũng ghi số hiện tại vào `job_state.detail`, để `siemctl` và trang sức khoẻ của 3A.6 chỉ cần đọc PostgreSQL.

| Báo động | Điều kiện | Mã |
|---|---|---|
| Nhận log hỏng; tìm thấy trễ quá 60 giây | Tiêu ngân sách nhanh gấp 14,4 lần ở cả cửa sổ 1 giờ và 5 phút, hoặc gấp 6 ở 6 giờ và 30 phút ([cách của Google](https://sre.google/workbook/alerting-on-slos/)) | NFR-19, NFR-03 |
| Bản ghi chưa vào kho quá già | Giờ Kafka của bản ghi chưa đọc cũ nhất quá 5 phút. Đo từ Kafka, nên ClickHouse chết vẫn báo (**ca nano số 8**) | INV-06 |
| Việc nền không chạy | Quá 3 lần chu kỳ (việc hằng tuần: 8 ngày) chưa đạt, kể cả việc chưa chạy lần nào (**ca nano số 7**) | INV-06 |
| Hàng đợi | 50%, 80%, 90%, hoặc dự báo chạm 90% trong 6 giờ | INV-10 |
| Đối soát | Mốc chậm hơn 1 giờ, hoặc có phần mất hẳn | INV-12 |
| Luật trễ | Mốc của luật chậm hơn chu kỳ cộng 60 giây quá 1% số lần; có khoảng hở mới | NFR-04, NFR-20 |
| Đĩa | Dự báo đầy trong 7 ngày, hoặc còn dưới 15 GB | INV-10 |
| Xuất, sao lưu, hạn giữ log lệch, kênh gửi hỏng, nguồn im lặng | Như 2.3, 2.4, 2.8, 2.7 | |

**Máy tắt không phải là sự cố.** Mọi điều kiện kiểu "quá lâu chưa…" trừ đi khoảng siem-go không chạy; vòng báo động ghi giờ chạy cuối vào PostgreSQL nên biết mình đã nghỉ bao lâu. Trừ ra chứ không đếm lại từ 0: đếm lại thì một `jobs` cứ 5 phút sập một lần sẽ không bao giờ báo gì. Không có quy tắc này thì sáng nào cũng có thư "mọi nguồn im 8 giờ".

Hai con số nhìn về phía trước. Thiếu mẫu thì in "chưa đo", không in 0:

```text
kho 9 GB, giữ 90 ngày, mới chạy 20 ngày, mỗi ngày thêm 0,45 GB, đĩa trống 30 GB
cỡ lúc đủ hạn = 0,45 × 90 = 40,5 GB → còn lớn thêm 31,5 GB > 30 GB → đầy sau 30 / 0,45 ≈ 66 ngày
nếu mỗi ngày 0,3 GB (kho 6 GB): đủ hạn 27 GB, còn lớn thêm 21 GB < 30 GB → "đủ chỗ"
```

`siemctl smoke` (ý 5 của [báo cáo AiSOC](../nghien-cuu/2026-12-23-aisoc-tai-lieu.md)) đi bảy chặng ở mục 1. Chặng nào hỏng thì in chặng đó, cách xem tiếp, và thoát mã 1. Nó dùng một luật thử đi kèm, chỉ nhận nguồn `smoke`, và tự đóng cảnh báo nó tạo ra.

- **Khi hỏng:** `jobs` chết thì không ai tính báo động; chuông canh (2.9) là lưới cho đúng trường hợp này. Dưới 30 mẫu hoặc dưới 5 lần hỏng thì không tính tốc độ. Máy tắt thì không có mẫu, nên số NFR-19 tự đo **không** gồm lúc máy tắt; bảng số liệu ghi rõ điều đó.
- **Test:** `TestAlarms_MachineOff8Hours`: tắt 8 giờ rồi bật, không sự cố nào mở; `TestAlarms_CrashLoopStillFires`: `jobs` sập mỗi 5 phút, nguồn im vẫn bị báo. `TestBurnRate_OneMinuteOutage` với đồng hồ giả: 6 lần hỏng liền thì mở, một lần lẻ thì không. `TestJobs_NeverRan_Nano7`. `TestAge_ClickHouseDown_Nano8`. `TestDiskForecast` ba hàng. `TestSmoke_EachStageCanFail`: phá từng chặng, lệnh chỉ đúng chặng đó. **Ý 6 của AiSOC, bắt đồ chết:** `TestAlarms_EveryOneCanFire` (mỗi báo động có một ca làm nó kêu); `TestDashboards_MetricsExist` (tên số đo trong Grafana và Prometheus phải có trong mã); `TestConfig_EveryKeyIsRead`.
- **Bài học Go:** `testing/synctest` cho sáu giờ chạy trong một mili giây; vòng đệm cố định; `go/ast` để đọc chính mã của mình trong test.
- **Xong khi:** `siemctl smoke` đạt đủ bảy chặng, và mỗi báo động trong bảng đã kêu thật một lần trong lab.

### 2.7 Nguồn im lặng, đếm log hỏng

- **Việc:** nguồn ngừng gửi thì báo trong 10 phút (NFR-27). Đếm log hỏng theo nguồn và lý do. "Im lặng" của máy in khác của tường lửa, nên ngưỡng chỉnh theo nguồn.
- **Chỗ chạm:** `monitor`, `normalize` (thêm nhãn nguồn), `siemctl source`.
- **Hợp đồng:** cột mới `sources.silent_after interval DEFAULT '8 minutes'`, rỗng là không canh. Mặc định 8 phút chứ không phải 10: cộng nhịp kiểm 1 phút và lúc gửi tin thì vẫn dưới 10. `siem_normalize_records_total{source,result}`, `siem_normalize_parse_errors_total{source,parser,kind}`.

```text
$ siemctl source health
nguồn     lần cuối   im dài nhất 7 ngày   ngưỡng    hỏng 24 giờ
bastion   3 s        41 s                 8 phút    0/86.400
may-in    2 giờ      19 giờ               8 phút    3/12 (25%, không đọc được giờ)   gợi ý: đặt ngưỡng 38 giờ
```

**Kho trễ không phải nguồn im.** Lần cuối so với giờ mà kho đã đủ tới (giờ Kafka của bản ghi chưa đọc cũ nhất), không so với bây giờ. Nếu không, ClickHouse chết 8 phút là mọi nguồn cùng bị báo im. Khoảng siem-go không chạy cũng được trừ ra (2.6).

- **Khi hỏng:** ClickHouse chết thì ngừng xét, không mở không đóng. Từ 4 nguồn im trong cùng một lượt thì gom một tin. Nguồn chưa gửi lần nào, hoặc đã thu hồi hết token, thì không canh.
- **Test:** `TestSilence_OneNotice_NFR27`: tắt nguồn, đúng một tin trong 10 phút, bật lại tự đóng. `TestSilence_StoreDownIsNotSilence`. `TestSilence_RestartKeepsState`: khởi động lại `jobs` không gửi tin lần hai. `TestParseErrors_LabelsAreBounded_T17`.
- **Bài học Go:** con trỏ và giá trị rỗng: `*time.Duration` để phân biệt "không canh" với "0 phút", chỗ TypeScript viết `number | null`.
- **Xong khi:** dừng `loggen` thì có một thư trong 10 phút.

### 2.9 Chuông canh ngoài

- **Việc:** `jobs` gửi một nhịp mỗi 60 giây ra **ngoài** máy. Hết nhịp thì bên đó báo. Nó phải sống khi siem-go chết hẳn.
- **Chỗ chạm:** `notify`, `siemctl`, cấu hình `notify.heartbeat_url_file`; một unit systemd trong `deploy/single/`.
- **Hợp đồng:** `POST` thân **rỗng**; bên ngoài chỉ biết địa chỉ IP và "còn sống". Chỉ gửi khi PostgreSQL ghi được, vòng báo động vừa chạy trong 2 phút, và không phải mọi kênh gửi đều kẹt quá 15 phút. Vậy chuông kêu cả khi siem-go sống mà không báo được cho ai. Nơi nhận là Healthchecks.io (G2-9).
- **Tắt máy êm:** unit systemd gọi [lệnh tạm dừng](https://healthchecks.io/docs/api/) lúc hệ điều hành tắt hoặc ngủ; nhịp đầu tiên sau khi bật [tự mở lại](https://healthchecks.io/docs/configuring_checks/). Chỉ gắn vào việc tắt **máy**: `docker compose down` hay siem-go sập vẫn làm chuông kêu. Khoá API đọc-ghi nằm trên máy chỉ có hiệu lực trong dự án của chuông này; kẻ chiếm máy tạm dừng được chuông, nhưng cũng giả nhịp được, nên không mất thêm gì.
- **Khi hỏng:** mất mạng Internet cũng làm chuông kêu. Mất mạng đúng lúc tắt máy thì không tạm dừng được, và có một thư thừa.
- **Test:** `TestHeartbeat_StopsWhenBlind`: mọi kênh kẹt thì ngừng nhịp. Bài thật: tắt laptop êm thì không có thư, bật lại thì chuông tự chạy tiếp. `TestHeartbeat_BodyIsEmpty_T11`. Bài thật: tắt máy, bấm giờ.
- **Bài học Go:** `http.Client` có hạn; vì sao `http.DefaultClient` không có hạn là bẫy.
- **Xong khi:** `docker compose down` thì có thư trong 5 phút.

## 6. Trần

| Trần | Giá trị | Chạm thì sao | Số từ đâu |
|---|---|---|---|
| Hàng đợi | 90% `retention.bytes` ở partition đầy nhất | Người ghi dừng tới dưới 80% | ADR-0021; 70% lúc chưa đủ mẫu là tính |
| Đĩa trống | Dưới 15 GB báo động, dưới 5 GB dừng nhận | 503 (G2-4) | Đoán: đủ cho gộp khối của ClickHouse và một lượt 2.5 |
| Một lượt đối soát | 300 triệu offset, 6 ngày gần nhất | Kiểm phần mới nhất trước, phần còn lại quay vòng | 259 triệu đo được 5 giây (ADR-0043) |
| Quét topic lỗi mỗi lượt | 100.000 bản ghi | Giữ mốc, báo động | Đoán |
| Hạn chót đọc bù | Tới khi Kafka xoá bản ghi | Tính là mất hẳn, báo động | ADR-0042, 0043 |
| Một tệp Parquet | 500.000 offset, cỡ 80 MB | Cắt thành tệp kế | Tính từ 162 byte mỗi sự kiện của giai đoạn 4 |
| Số tệp | 12 partition × 48 lượt = 576 mỗi ngày | Không chặn; bản cài ít log có nhiều tệp nhỏ | Tính |
| Mất tối đa khi hỏng cả máy | 30 phút xuất + 5 phút đối soát + thời gian gửi | Trên 1 giờ là vi phạm NFR-23 | Tính, đo ở 2.5 |
| Khôi phục thử | 3 GB Parquet, cần 8 GB đĩa trống | Lấy mẫu; thiếu đĩa thì "không chạy" | Đoán |
| Tin chờ trong một kênh | 20 | Gom thành một tin | Đoán; Telegram [khuyên không quá một tin mỗi giây](https://core.telegram.org/bots/faq#my-bot-is-hitting-limits-how-do-i-avoid-this) cho một cuộc trò chuyện |
| Thân một tin | 20 KB; Telegram 4.000 ký tự | Cắt, có dòng "đã cắt" | [`sendMessage` nhận tối đa 4.096 ký tự](https://core.telegram.org/bots/api#sendmessage) |
| Máy ảo cắt điện | 6 GB RAM, 10 GB đĩa | Không chạy cùng lab đủ bản sao | Đoán, chờ đo |

## 7. Bài thử để thoát giai đoạn

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | Xoá tay một khối trong kho | `DROP PART` trên bản cài đang nhận log, khối ghi trong vòng 1 giờ | 15 phút sau tự có lại, số thiếu về 0 | INV-12, F-13 |
| 2 | ClickHouse chết tới khi hàng đợi 90% | `retention.bytes` nhỏ, `loggen` chạy liên tục | `normalizer` dừng, `ingest` trả 503; không đoạn chưa đọc nào bị xoá ở cả hai topic; bật lại thì về 0 | INV-01, INV-10 |
| 3 | Khôi phục tự động | Timer hằng tuần trên bản cài hằng ngày, không ai đụng vào; máy tắt đúng giờ thì chạy bù lúc bật | Đạt bốn tuần liền, mỗi lần có thời gian và phần mất | F-18, NFR-23 |
| 4 | Tắt một nguồn rồi bật lại | Dừng `loggen` của một nguồn | Đúng một thông báo trong 10 phút; bật lại tự đóng | NFR-27 |
| 5 | Tắt hẳn siem-go | `docker compose down`; rồi riêng một lần tắt laptop êm | Lần đầu: chuông canh báo trong 5 phút. Lần sau: không có thư, bật lại thì chuông tự chạy tiếp | INV-06 |
| 6 | Cắt điện kiểu một máy khi đang ghi | `make powercut ROUNDS=20` | 0 mất; phép đối chứng phải mất | INV-01 |
| 7 | Mọi báo động đều kêu được | Phá từng thứ trong lab | Mỗi dòng của bảng ở 2.6 có một thư thật | INV-06 |
| 8 | Xoá bằng khoá của `jobs` | `aws s3api delete-object` với khoá đó | Bị từ chối | T-34 |

Kết quả ghi vào spec, kể cả lần thất bại.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

| # | Câu hỏi | Cách thử | Kết quả nào thì đổi thiết kế |
|---|---|---|---|
| 1 | Đếm lại mọi offset tốn bao nhiêu trên `siem.events` thật? Bảng 9 cột: [259 triệu offset trong 5 giây](../nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md#2-đếm-offset) | Đủ cột, đang có người ghi, kho giữ 90 ngày | Trên 30 giây ở 1.000 EPS: hạ trần mỗi lượt, hoặc thêm projection theo (topic_id, partition, offset) |
| 2 | Không có `flush.messages=1` thì cắt điện có mất thật không? | 20 vòng của 2.10 | Không mất vòng nào: tăng tải và cắt sớm hơn, tới khi phép đối chứng đỏ |
| 3 | Khối ClickHouse ghi hơn 1 giờ trước lúc cắt điện có mất được không? | Cắt điện, đếm lại đủ 72 giờ | Có: fsync đã bật cả lúc ghi lẫn lúc gộp từ giai đoạn 0, nên phải tìm chỗ sót trước khi đi tiếp |
| 4 | `flush.messages=1` trên ổ này thêm bao nhiêu độ trễ? | 100 EPS và 1.000 EPS, p99 | Trên 200 ms: tăng thời gian gom của producer |
| 5 | Câu Parquet bị giết giữa chừng với `wait_end_of_query=1` có trả lỗi không? | `KILL QUERY` lúc đang trả | Trả 200 với tệp cụt: đếm dòng của tệp trước khi ghi bản kê |
| 6 | Khoá chống xoá của SeaweedFS có thật không? [Tài liệu nói có](https://github.com/seaweedfs/seaweedfs/wiki/S3-Object-Lock-and-Retention), phải bật lúc tạo bucket | Ghi, xoá, ghi đè bằng khoá của `jobs` | Không: lab chỉ thử được phần băm, bài số 8 chạy trên chỗ lưu thật |
| 7 | Trên Backblaze, khoá ghi, đọc, liệt kê mà không có `deleteFiles` làm được gì? [Tài liệu tự mâu thuẫn](../nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md#3-chỗ-lưu-ngoài-backblaze-b2) | Tạo bucket thật có khoá chống xoá; ghi, ghi đè, xoá không nêu phiên bản, xoá đúng phiên bản | Bản gốc không tải lại được sau bất kỳ lệnh nào: chọn nhà khác |
| 8 | pgBackRest gửi tới SeaweedFS, và tới bucket có khoá chống xoá, được không? Nó cần TLS; [tài liệu của chính nó](https://github.com/pgbackrest/pgbackrest/blob/main/doc/xml/user-guide.xml) dựng thử với SeaweedFS | Sao lưu và khôi phục trong lab với CA tự ký | Không: thử thẳng với chỗ lưu thật |

Rủi ro khác:

- **pgBackRest phụ thuộc ít người.** Dự án [từng bị tác giả ngừng tháng 4/2026 rồi chạy lại nhờ tài trợ](https://blog.vonng.com/en/pg/pgbackrest-resume/); [bản mới nhất ra ngày 21/12/2026](https://pgbackrest.org/release.html). Ngừng lần nữa thì thay bằng `pg_basebackup` và `pg_receivewal` có sẵn của PostgreSQL; bản sao lưu cũ vẫn đọc được bằng binary cũ.
- **Đĩa.** Còn trống 98 GB (25/12/2026), dùng chung với dự án khác. Vì vậy mọi ngưỡng đĩa tính bằng GB, không bằng phần trăm.
- **Sự kiện thử nằm trong kho thật.** Nó dùng tên nguồn riêng để dashboard ở 3B.8 lọc ra được.
- **Hỏng ổ vẫn là mất phần chưa xuất**, tối đa khoảng 35–45 phút. Kiểu một máy không có cách nào khác.

## 9. Câu cần chốt khi grill

Câu nào ghi "khác ADR" mà được chọn thì gom vào một ADR mới trước khi viết LLD.

### Vòng 1: đã chốt (ddevtk, 25/12/2026)

| Câu | Chốt | Đã loại | Cái mất |
|---|---|---|---|
| **G2-1.** Bản lưu ngoài máy | Kho đối tượng thuê, dự kiến Backblaze B2; mã chỉ dùng phần S3 chung | Máy khác trong nhà: cháy, trộm là mất cả hai. Ổ USB: root trên máy xoá được | Phụ thuộc một nhà cung cấp; log nằm ở nhà người khác (G2-12) |
| **G2-2.** Kafka xoá theo giờ | Bỏ giới hạn giờ ở hai topic chính, chỉ còn dung lượng: [ADR-0042](../adr/0042-kafka-khong-xoa-theo-gio.md) | 7 ngày, 30 ngày: vẫn là lời hứa có điều kiện | Ít tải thì log gốc nằm trong Kafka vài tuần thay vì 3 ngày |
| **G2-3.** Đếm lại phần đã kiểm | Mỗi lượt đếm lại hết, tới 6 ngày gần nhất: [ADR-0043](../adr/0043-doi-soat-dem-lai-phan-da-kiem.md). Đề nghị cũ (1 giờ cộng lát quay vòng) bị đảo vì [đo thấy rẻ](../nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md#2-đếm-offset) | Chỉ phần mới: khối mất sau khi kiểm thì không ai biết | Khoảng 5 giây của 8 luồng mỗi 5 phút ở 1.000 EPS |
| **G2-4.** Đĩa gần đầy | Báo khi còn 15 GB, còn 5 GB thì trả 503 | Tự xoá ngày cũ nhất: kẻ phun rác đẩy được bằng chứng ra khỏi kho. Chỉ báo: đầy ổ là cả ba kho cùng hỏng | Dự án khác trên máy làm đầy đĩa thì siem-go cũng ngừng nhận |
| **G2-5.** Ai tính báo động | `jobs`, gửi qua cùng outbox; kèm một tệp luật Prometheus mẫu | Bắt buộc Prometheus và Alertmanager: thêm hai dịch vụ, vẫn cần chuông canh | `jobs` chết thì chỉ còn chuông canh; thêm điều kiện phải sửa mã |
| **G2-6.** Nguồn im lặng | Mặc định 8 phút, chỉnh từng nguồn, có gợi ý. **Đồng hồ của mọi báo động chỉ chạy khi siem-go chạy** | Tự học ngưỡng: khó giải thích. Bắt khai lúc tạo: hỏi lúc chưa biết trả lời | Vài thư thừa với nguồn thưa; bật máy xong phải chờ đủ ngưỡng |
| **G2-7.** Kênh thử thật | Email qua hộp thư sẵn có, và **Telegram**. Slack vẫn làm nhưng chỉ thử với máy chủ giả; Teams dời sang 3A.6 | Chỉ email: kênh hỏng thì không có kênh khác để báo | Tài liệu ghi Slack là "chưa thử với dịch vụ thật"; giai đoạn này không có Teams |
| **G2-8.** Thông báo chứa gì | Tên luật, mức, thực thể, số sự kiện, giờ, nguồn, mã. Không bao giờ có dòng log gốc | Chỉ mức và mã: thư nào cũng giống nhau, không ai đọc | IP và tên tài khoản nằm trên máy chủ của bên thứ ba |
| **G2-9.** Chuông canh | Healthchecks.io, nhịp 60 giây, trễ 3 phút; hệ điều hành tắt êm thì tự tạm dừng, nhịp đầu tiên sau khi bật tự mở lại | Không tạm dừng: đêm nào cũng có một thư, rồi thư thật cũng bị bỏ qua. Tự dựng trong nhà: mất điện là mất cả hai | Tắt êm rồi quên bật thì không ai nhắc; bên đó biết IP và giờ bật tắt |
| **G2-10.** Bốn tuần khôi phục có chặn giai đoạn 3 | Không. Làm 3A ngay; tag `v0.2.0` và câu "khôi phục được" chờ đủ bốn tuần | Chặn: bốn tuần ngồi không. Bốn ngày liền: không thử được thứ hỏng theo thời gian | 3A đổi lược đồ có thể làm hỏng một lượt, và hỏng là đếm lại từ đầu |
| **G2-11.** Jaeger trong lab | Bỏ | Giữ và gửi trace: một khối việc riêng chưa ai cần | Lúc đo tải ở 5.3 chỉ có `pprof` và số đo |
| **G2-15** (mới). Bản cài hằng ngày ở đâu | Chính laptop này, chấp nhận tắt đêm; nhận journald thật qua Vector, cộng `loggen` 1 EPS | Máy luôn bật: trái điều chốt ngày 23/12 là làm trên một máy. Chỉ lab: không có gì để khôi phục thật | Số liệu sẵn sàng chỉ tính lúc máy bật; log thật, kể cả lệnh `sudo`, ra ngoài khi chưa có phần che bí mật (T-39) |
| **G2-16** (mới). Không đo được hàng đợi | Ghi tiếp theo ước tính xấu nhất, chạm 90% thì dừng: [ADR-0042](../adr/0042-kafka-khong-xoa-theo-gio.md) | Ghi tiếp không giới hạn: mất log đã nhận 200 mà không biết. Dừng ngay: hỏi lỗi một lần là 503 | Mất số đo rất lâu thì ngừng nhận dù hàng đợi có thể đang trống |

Vì sao có G2-15: kế hoạch cũ ngầm coi máy luôn bật, trong khi [máy này là laptop, tắt gần như mỗi đêm](../nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md#1-tóm-tắt).

### Vòng 2: đang hỏi

**G2-12. Mã hoá trước khi rời máy, và ai giữ khoá?** Khác ADR-0026 bước 2 ("ClickHouse ghi thẳng ra S3"), cần ADR mới.

- **A.** `jobs` lấy Parquet từ ClickHouse, mã hoá bằng [`age`](https://pkg.go.dev/filippo.io/age), rồi gửi. `jobs` chỉ có khoá công khai; khoá đọc nằm trong phiếu khôi phục và ở tài khoản chạy `restore verify`. Được: nhà cho thuê không đọc được; ai chiếm `jobs` cũng không đọc được log cũ. Mất: mất khoá đọc là mất sạch bản lưu; ClickHouse không hỏi thẳng tệp trên S3 được.
- **B.** ClickHouse ghi thẳng, dựa vào mã hoá của nhà cung cấp. Được: đúng ADR, ít mã, hỏi thẳng được bằng `s3()`. Mất: nhà cung cấp giữ khoá, đọc được mọi dòng log.

➡️ **Đề nghị: A.** Tìm trong log đã rời kho thì đi qua một lệnh tải về, giải mã, nạp vào bảng tạm; làm ở 4.5, dùng lại phần nạp của 2.5. **Cái mất:** ai chiếm được quyền root trên máy vẫn đọc được tất cả, vì bài khôi phục hằng tuần và pgBackRest cần khoá đọc nằm trên máy; tìm trong log quá hạn chậm hơn ADR-0026 đã hứa.

**G2-13. Sự cố của chính siem-go để ở đâu?**

- **A.** Bảng riêng `health_issues`. Được: INV-02 giữ nguyên; số liệu cảnh báo không lẫn "đĩa sắp đầy". Mất: người trực có hai danh sách; 3A.6 phải làm thêm một trang.
- **B.** Dùng chung bảng `alerts`, thêm loại `system`. Được: một danh sách. Mất: sửa INV-02; mọi phép đếm phải nhớ trừ ra; cột bắt buộc như câu truy vấn, cửa sổ, thực thể phải điền giả.

➡️ **Đề nghị: A**, vì hai thứ có vòng đời khác nhau: cảnh báo do người đóng, sự cố tự đóng. **Cái mất:** thêm một bảng và một trang.

**G2-14. Bí mật của kênh gửi để ở đâu?** Gồm token bot Telegram, địa chỉ Slack, khoá ký webhook. Mật khẩu hộp thư luôn nằm ở tệp máy (`notify.smtp.password_file`).

- **A.** Trong PostgreSQL, mã hoá AES-256-GCM bằng **khoá bản cài**, một tệp ngoài database (`install.key_file`), gắn với mã kênh và địa chỉ đích. Được: 3A.6 thêm kênh trên web được; bản sao lưu lộ cũng không lộ bí mật; đổi địa chỉ thì giải mã hỏng, nên ca nano số 18 được giữ bằng toán chứ không bằng một câu `if`. Mất: tệp khoá phải vào phiếu khôi phục, mất nó thì nhập lại mọi bí mật.
- **B.** Mỗi kênh một tệp trên máy. Được: không cần mã mật mã nào. Mất: không thêm kênh từ web được; chạy nhiều bản `jobs` ở 3C thì phải chép tệp.

➡️ **Đề nghị: A.** Chỉ gọi `crypto/cipher` của Go, không tự viết mật mã. **Cái mất:** thêm một tệp khoá phải giữ.

**G2-17 (mới). Làm sao biết phiếu khôi phục dùng được?** Bài khôi phục hằng tuần dùng khoá nằm trên máy, nên nó xanh suốt bốn tuần cả khi phiếu chưa từng được cất, hoặc chép sai. Tới lúc mất máy mới biết.

- **A.** `siemctl backup kit check` đòi gõ khoá từ phiếu, rồi giải mã thật một tệp mới nhất trên chỗ lưu. Chưa kiểm lần nào thì có một sự cố mở mãi; 90 ngày nhắc kiểm lại. Vẫn xuất và sao lưu bình thường trong lúc đó.
- **B.** Như A, nhưng chưa kiểm thì không xuất gì.
- **C.** Chỉ in phiếu và nhắc một câu.

➡️ **Đề nghị: A**, và thêm bài thoát số 9: khôi phục cả hai kho trên một máy ảo trống, chỉ với phiếu. B làm mất bản lưu của những ngày đầu mà không đổi lại được gì. **Cái mất:** mỗi 90 ngày phải gõ khoá một lần.

**G2-18 (mới). Kênh nào nhận tin gì?**

- **A.** Email nhận mọi tin. Telegram chỉ nhận cảnh báo từ mức `high` và sự cố mức gấp. Kênh hỏng thì kênh kia nhận thay mọi tin.
- **B.** Cả hai nhận mọi tin.

➡️ **Đề nghị: A**, vì điện thoại kêu quá nhiều thì người ta tắt tiếng. Ngưỡng nằm ở cột `min_severity`, đổi được từng kênh. **Cái mất:** sự cố nhẹ, ví dụ hàng đợi đầy 50%, chỉ nằm trong hộp thư.

**G2-19 (mới). Khoá chống xoá kiểu nào, và T-34 hứa gì?** Trên Backblaze, khoá chỉ có quyền ghi có thể vẫn gọi được lệnh xoá, nhưng [lệnh đó chỉ ẩn tệp](../nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md#3-chỗ-lưu-ngoài-backblaze-b2). Vậy "khoá của `jobs` xoá thì bị từ chối" (bài thoát số 8) có thể đỏ dù không mất gì.

- **A.** Khoá kiểu governance, 12 tháng. Lời hứa thành: *với khoá của `jobs`, xoá hay ghi đè xong thì bản gốc vẫn tải về được, băm vẫn khớp; xoá đúng phiên bản thì bị từ chối; `archive verify` thấy tệp bị ẩn và mở sự cố.* Chủ tài khoản vẫn gỡ khoá được.
- **B.** Khoá kiểu compliance, 12 tháng. Không ai xoá được, kể cả chủ tài khoản.

➡️ **Đề nghị: A**, vì phần che bí mật (T-39) tới 3B mới có: lỡ có mật khẩu trong log thì chủ tài khoản còn gỡ được. **Cái mất:** kẻ chiếm được **tài khoản** Backblaze thì xoá được hết, nên tài khoản đó phải bật xác thực hai bước.

**G2-20 (mới). Ba từ đang bị dùng lẫn.** ADR-0021 viết "50% thì cảnh báo, 80% thì báo động", trong khi GLOSSARY dành "cảnh báo" cho kết quả của luật. Đề nghị:

| Từ | Nghĩa |
|---|---|
| **Cảnh báo** | Chỉ về an ninh, do luật sinh ra. Giữ nguyên |
| **Báo động** | Điều kiện siem-go tự canh về chính nó, ví dụ "đĩa còn dưới 15 GB" |
| **Sự cố** | Một lần báo động đúng, có lúc mở và lúc tự đóng. Hai mức: **nhẹ** và **gấp** |
| **Thông báo** | Một tin gửi ra một kênh, về một cảnh báo hoặc một sự cố |
| **Bản lưu**, **bản sao lưu** | Tệp Parquet của sự kiện; bản chép của PostgreSQL |

Hàng đợi 50% thành "sự cố nhẹ", 80% thành "sự cố gấp". "Nguồn im lặng" trong GLOSSARY là sự cố, không phải "cảnh báo vận hành". Tín hiệu gửi cho chuông canh gọi là **nhịp chuông**, vì "nhịp" đang là một lần bộ lập lịch thức dậy.

**G2-21 (mới). Duyệt văn bản [ADR-0042](../adr/0042-kafka-khong-xoa-theo-gio.md) và [ADR-0043](../adr/0043-doi-soat-dem-lai-phan-da-kiem.md).** ADR-0043 có một điều chưa nói lúc hỏi G2-3: phần đếm lại dừng ở **6 ngày gần nhất**. Từ ADR-0042, bản cài ít tải giữ log trong Kafka lâu hơn hạn ngắn nhất của kho (7 ngày); không có trần thì đối soát cứ đọc bù những dòng đã hết hạn, mãi mãi. **Cái mất:** khối cũ hơn 6 ngày bị xoá nhầm thì không tự bù, phải lấy từ bản lưu.

## 10. Được phép nói

Sau giai đoạn này, thêm vào câu của giai đoạn 1:

> Khôi phục được từ bản lưu ngoài cụm, thử lại hằng tuần: mất tối đa X phút, chạy lại trong Y giờ với Z GB.

X, Y, Z điền từ bốn lượt thật của bài thử số 3. Chưa đủ bốn lượt thì chưa dùng câu này ([ADR-0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md)).

Chưa được nói: "HA", "không bao giờ mất log", "sẵn sàng 99,9%". Con số 99,9% của NFR-19 bắt đầu **đo** từ đây và công bố ở giai đoạn 7.
