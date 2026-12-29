# LLD 02. Chốt hợp đồng dữ liệu

**Trạng thái:** Chấp nhận (ddevtk, 23/12/2026), gồm cả bảy chỗ có cái mất ở mục 12.

**Thuộc giai đoạn:** [giai đoạn 0](../ke-hoach/giai-doan-0.md). **Spec:** [.scratch/giai-doan-0/spec.md](../../.scratch/giai-doan-0/spec.md). **Ticket:** [.scratch/giai-doan-0/issues/](../../.scratch/giai-doan-0/issues/), 24 ticket; ddevtk nhận cách chia ngày 23/12/2026.

**Thay đổi 25/12/2026 (giai đoạn 2, ticket 08):** hai topic chính có `retention.ms=-1`, và phép so "lớn hơn" hiểu `-1` ở cả hai phía ([LLD 05 mục 3.5](05-doi-soat-va-ban-luu.md)).

**Thay đổi 23/12/2026:** bản đầu. Số đo trong tài liệu lấy từ [báo cáo trước khi grill](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md) và [báo cáo khi viết LLD này](../nghien-cuu/2026-12-23-do-khi-viet-lld-02.md).

Đọc [kế hoạch giai đoạn 0](../ke-hoach/giai-doan-0.md) trước. Tài liệu này không nhắc lại **vì sao**; nó nói **làm thế nào**: chữ ký hàm, thứ tự bước, DDL đã chạy, và từng chỗ hỏng thì chuyện gì xảy ra. Bảng giá trị mẫu của định danh và bảng dung lượng Kafka nằm ở kế hoạch, khối 0.2 và 0.5; ở đây chỉ trỏ tới.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại, kèm lý do (mục 10)
- [x] 3. Hợp đồng đã chạy thử: DDL ở mục 4 chạy trên ClickHouse 26.8.62.8 và PostgreSQL 18.7; hành vi Kafka ở mục 3 đo trên 4.3.2
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao (mục 3.5, 3.6, 6)
- [x] 5. Danh tính lấy từ đâu; không có `T-xx` mới, T-01, T-12, T-27, T-32 có test (mục 3.7, 9)
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. ddevtk đã duyệt

## 1. Phạm vi

**Mục tiêu.** Sửa mọi chỗ mà sửa sau khi có dữ liệu thì phải viết lại dữ liệu: công thức mã, mã bản cài thay tenant, một bảng sự kiện, vị trí Kafka trong từng dòng, token khối ghi, topic đúng cấu hình. Kèm hai thứ để tin được kết quả: CI không chập chờn, `/readyz` nói đúng.

**Liên quan.** INV-01, 03, 05, 07, 10, 11, 15; NFR-05; F-14; trả nợ TD-02, TD-17 đến TD-23, TD-25.

**Không làm ở đây.** Cửa HTTP và token nguồn (1.1 đến 1.3), truy vấn và luật (1.4 đến 1.6), gỡ `alertcase` (1.9), đối soát và đọc bù (2.1), dừng ghi khi Kafka đầy 90% (2.2), hai bản sao ClickHouse (4.2).

**Chỗ LLD này thêm hoặc khác kế hoạch.** Lộ ra khi đọc mã và chạy thử; mục 12 nói cái mất của từng chỗ.

| Chỗ | Vì sao |
|---|---|
| Bảng nhân bản phải ghi rõ đường dẫn Keeper, và `DROP` phải có `SYNC` | Không ghi thì ClickHouse từ chối tạo; không `SYNC` thì tạo lại bảng báo lỗi 253 |
| Thêm fsync cho lúc gộp mảnh | Đã đo: cắt điện sau khi gộp xong và mảnh cũ đã dọn thì mất **toàn bộ** phần đó |
| siem-go tự hỏi lại mã topic mỗi 10 giây | Topic bị xoá một lúc rồi mới tạo lại thì `franz-go` đứng im, không báo lỗi nào |
| Cờ `siemctl migrate up -new-store` | Không có nó thì chính lệnh cài sẽ đóng dấu cho một ổ trống gắn nhầm |
| `siemctl` không bao giờ tự giảm thời gian giữ của topic | Giảm là Kafka xoá log ngay |
| `alert-case` chờ PostgreSQL lúc khởi động thay vì thoát | Hôm nay PostgreSQL chết thì `-target=all` không khởi động được, kéo theo cả cửa nhận |
| Tuỳ chọn `app.WithKafkaDial`, chỉ test dùng | Broker trả địa chỉ thật của nó, nên proxy TCP không chen vào giữa được |
| 24 ticket thay vì 20 | Thêm bài thử đi hết đường **trước** khi sửa; tách ba ticket quá to |

## 2. Chạy thử khi xong

```sh
make lab-down && make lab-up && make migrate
make run                       # cửa sổ khác: siem-go -target=all
make test-integration          # mọi bài ở mục 9
curl -s localhost:9464/readyz   # dự kiến:
# {"status":"ready","profile":"lab","dependencies":{"clickhouse":"up","kafka":"up","postgres":"up"}}
```

Hai bài thoát chạy tay (topic một bản sao, Kafka nghẽn 60 giây) nằm ở [mục 1 của kế hoạch](../ke-hoach/giai-doan-0.md#1-xong-thì-bạn-làm-được-gì).

## 3. Thiết kế

### 3.1 Định danh

Gói `internal/ids`. Chữ ký, công thức và 12 giá trị mẫu ở [khối 0.2](../ke-hoach/giai-doan-0.md#02-công-thức-định-danh). Mọi hàm dựa trên một hàm riêng:

```go
// appendPart nối một phần vào b: 4 byte độ dài (big-endian) rồi chính nó.
func appendPart[P string | []byte](b []byte, part P) []byte
```

Ví dụ với `SyslogEventID`, mã bản cài `6f1c2a9e-…`, nguồn `web-01`, kết nối `019ae0c4-…`, bản ghi 41:

```text
00000007 "siem-v2"
00000006 "syslog"
00000010 6f1c2a9e0d4b4c7a9b1e2f5a8c3d7e10          → UUID là 16 byte thô
00000006 "web-01"
00000024 "019ae0c4-7b1e-7c55-9f3e-5d1a2b3c4d5e"    → mã kết nối là chữ, 36 byte
00000008 0000000000000029                          → số 41, 8 byte
tổng 103 byte → SHA-256 → 16 byte đầu = 6aa7d8d9e6c78289694051300d93f900
```

Vì sao kẻ tấn công không chọn được dữ liệu để hai thứ khác nhau ra cùng chuỗi byte:

```text
("a|b", "c")  → 00000003 61 7c 62  00000001 63
("a", "b|c")  → 00000001 61        00000003 62 7c 63     khác nhau ngay byte thứ tư
```

Hàm mới đứng cạnh hàm cũ tới ticket 15. Hàm cũ nằm trong `legacy.go`; hai hàm cũ trùng tên được đổi thành `LegacySyslogEventID` và `LegacyAlertID`. `NewAlertID` và `ScheduledSignalID` chép danh sách thực thể ra trước khi xếp, để không đảo thứ tự slice của người gọi; hai trường trùng tên thì xếp tiếp theo giá trị.

### 3.2 Cấu hình

`siem-go` và `siemctl` cùng gọi `config.Load`. `siemctl migrate up|down [-config đường_dẫn] [-new-store]`; tài khoản quản trị vẫn chỉ đọc từ biến môi trường của riêng nó. Lab có tệp mẫu `deploy/lab/siem.yaml`, `make migrate` dùng tệp này.

| Khoá | Biến môi trường | Kiểm | Mặc định |
|---|---|---|---|
| `install.id` | `SIEM_INSTALL_ID` | UUID khác 0. `siem-go` đòi có; `siemctl` cho trống để sinh | Không |
| `install.profile` | `SIEM_INSTALL_PROFILE` | `single`, `lab`, `cluster` | Không |
| `install.design_eps` | `SIEM_INSTALL_DESIGN_EPS` | Số nguyên từ 1 | Không |
| `install.design_log_bytes` | `SIEM_INSTALL_DESIGN_LOG_BYTES` | Số nguyên từ 1 | Không |
| `install.accept_ids` | `SIEM_INSTALL_ACCEPT_IDS`, ngăn bởi dấu phẩy | Mỗi phần là UUID | Rỗng |
| `kafka.topic_prefix` | `SIEM_KAFKA_TOPIC_PREFIX` | Tối đa 64 ký tự `[A-Za-z0-9._-]` | Rỗng |

Bỏ các khoá `ingest.topic`, `alertcase.api_tenant`. Đổi mặc định `sink.clickhouse_user` thành `siem_writer`.

**Tên topic và nhóm đọc** ghép một lần ở `app` rồi truyền xuống; target không tự ghép và không có tên mặc định, thiếu tên thì `New` báo lỗi. Kiểu nằm ở `kafkax` để `siemctl` dùng được mà không import `app`:

```go
// Names là tên thật của năm topic sau khi ghép tiền tố.
type Names struct{ IngestRaw, EventsNorm, Alert, IngestRawDLQ, EventsNormDLQ string }

func NewNames(prefix string) Names                  // "t7-" → IngestRaw = "t7-ingest.raw"
func Group(prefix, name string) string              // "t7-", "normalizer" → "t7-normalizer"
```

### 3.3 Mã bản cài

**Lúc cài.** `siemctl migrate up` đọc mã ở ba chỗ rồi mới quyết. Phần quyết là hàm thuần `resolveInstall`, test bằng đúng bảng này. "Kho" là bảng `siem.install` trong ClickHouse; database hoặc bảng chưa có thì tính là trống.

| Cấu hình | PostgreSQL | Kho | Kết quả |
|---|---|---|---|
| A | trống | trống | Ghi A vào kho, rồi vào PostgreSQL |
| trống | trống | trống | Sinh mã, ghi như trên, in dòng phải chép vào cấu hình |
| A | A | A | Không ghi gì |
| A hoặc trống | trống | A | Lần cài trước chết giữa chừng: ghi nốt PostgreSQL |
| trống | A | A | Dùng A, in dòng phải chép |
| A hoặc trống | A | trống | **Lỗi:** kho trống trong khi bản cài đã có, có thể gắn nhầm ổ. Đúng là kho mới thì chạy lại với `-new-store` |
| A | B | bất kỳ | **Lỗi**, nêu hai mã |
| A | bất kỳ | B | **Lỗi**, nêu hai mã |
| trống | A | B | **Lỗi**, nêu hai mã |

Thứ tự ghi **kho trước, PostgreSQL sau** là có chủ ý. Nhờ vậy "PostgreSQL có mã mà kho trống" không bao giờ là một lần cài dở, chỉ có thể là gắn nhầm ổ hoặc kho mới.

Kiểu cài chỉ ghi lần đầu. Lần sau cấu hình khác bảng thì `siemctl` báo lỗi, không sửa.

Từ lúc đọc ba chỗ tới lúc ghi xong, `migrate up` giữ một khoá advisory của PostgreSQL. Không có nó, hai lệnh chạy cùng lúc trên bản cài mới sinh hai mã và ghi cả hai vào kho. Quyết định lỗi thì chưa tệp migration nào được áp.

**Lúc chạy:**

| Ai | Kiểm gì | Sai thì |
|---|---|---|
| Mọi target | `install.*` đủ và đúng dạng | Không khởi động, mã thoát 2 |
| `alert-case` | Mã và kiểu cài khớp `siem.install` của PostgreSQL | Thoát, mã 1, lỗi nêu hai giá trị; bảng chưa có dòng nào thì lỗi nhắc `siemctl migrate up` |
| `event-sink` | Mã khớp `siem.install` của kho; bảng sự kiện là Replicated và có đủ ba cấu hình fsync | Như trên; chưa có bảng sự kiện cũng là lỗi |
| `normalizer`, `event-sink`, `alert-case` | Mã trong **từng bản ghi** | Như dưới |

**Bản ghi mang mã lạ.** Ba bên đọc dùng chung một hàm, ở gói mới `internal/platform/install` (gói này cũng giữ kiểu `Profile`, để `config` và `kafkax` cùng dùng mà không gọi chéo nhau):

```go
// Check so mã của một bản ghi với mã của bản cài. nil khi trùng hoặc nằm trong accept_ids;
// *MismatchError (nhóm Bug) khi lạ. Mã không đủ 16 byte là bản ghi hỏng: ErrMalformed.
func (g *Gate) Check(id []byte) error
```

- Trùng: đi tiếp. Nằm trong `accept_ids`: đi tiếp, cộng `siem_install_id_accepted_total`.
- Lạ: tiến trình thoát với lỗi `record carries install_id B, this installation is A (topic, partition, offset)`. Không ghi topic lỗi, không commit. Bên đọc kiểm **cả lô trước khi ghi bản ghi nào**: ghi nửa lô rồi mới thoát thì mỗi lần bộ quản lý tiến trình khởi động lại là thêm một loạt dòng trùng.
- Không đủ 16 byte: dữ liệu hỏng, vào topic lỗi như bản ghi không giải mã được.
- `normalizer` **chép** `install_id` và `source_auth` của bản ghi gốc vào sự kiện, không thay bằng mã của mình, để sự kiện còn nói nó đến từ đâu. Hệ quả: `accept_ids` phải khai cho mọi target đọc chuỗi đó (`normalizer` và `event-sink`), và chỉ gỡ khi `events.norm` đã hết lag.
- Thư ở topic lỗi mang mã của bản cài **ghi thư**, vì bản gốc có thể không có mã.
- `source_auth` chưa đặt hoặc là số lạ: bản ghi hỏng, vào topic lỗi.
- `Gate` tạo bằng `NewGate(id, accept, counter)`; `ID()` trả mã để ghi vào thư lỗi.

### 3.4 Bản ghi trên Kafka

Thêm trước, xoá sau (ticket 9 và 15). Trường xoá thì `reserved` cả số lẫn tên. `envelope_version` và `schema_version` giữ 1, vì chưa có bản ghi nào phải giữ.

| Message | Thêm | Giữ chỗ ở ticket 15 |
|---|---|---|
| `RawRecord` | `bytes install_id = 20`, `SourceAuth source_auth = 21` | 3 `tenant_id`, 7 `ingest_attempt_id`, 15 `tenant_hint` |
| `NormalizedEvent` | `bytes install_id = 28`, `SourceAuth source_auth = 29` | 3 `tenant_id`, 5 `ingest_attempt_id`, 18 `cold_at`, 25 `ioc_labels` |
| `DeadLetter` | `bytes install_id = 10`, `bytes source_topic_id = 11` | 9 `tenant_id` |
| `Alert` | `bytes install_id = 24` | 3 `tenant_id` |
| `SourceHeartbeat` | | 1 `tenant_id` |

```protobuf
enum SourceAuth {
  SOURCE_AUTH_UNSPECIFIED = 0;  // chỉ có khi mã sai: bên đọc coi là bản ghi hỏng
  SOURCE_AUTH_TOKEN = 1;
  SOURCE_AUTH_MTLS = 2;
  SOURCE_AUTH_ADDRESS = 3;
}
```

`event-sink` đổi enum thành chữ `token`, `mtls`, `address` khi ghi kho. `siem/signal` và `siem/sink` bị xoá cả tệp ở ticket 5; mức canh của `buf` đổi `FILE` → `WIRE_JSON` ở chính ticket đó, vì mức cũ cấm xoá tệp.

### 3.5 Khởi động: kiểm topic trước khi đụng dữ liệu

Danh sách topic là dữ liệu trong Go, `siemctl` và `siem-go` cùng gọi:

```go
// TopicSpec là cấu hình một topic phải có. Số tính từ kiểu cài và tải thiết kế, không ai gõ tay.
type TopicSpec struct {
    Name           string
    Partitions     int32
    Replicas       int16 // single: 1, còn lại: 3
    MinInSync      int   // single: 1, còn lại: 2
    RetentionBytes int64 // mỗi partition
    Retention      time.Duration // Forever: không xoá theo giờ, hai topic chính (ADR-0042)
    SegmentBytes   int64 // RetentionBytes/8, kẹp trong [1 MiB, 1 GiB]
    FlushEach      bool  // single: flush.messages=1
}

func Topics(n Names, p install.Profile, load Load) []TopicSpec // Load{EPS, LogBytes int}
```

Hai topic chính tính theo [bảng ở khối 0.5](../ke-hoach/giai-doan-0.md#05-topic-và-kiểu-cài). Ba topic nhỏ theo `design_eps`: `alert` là `eps × 1 MiB`, từ 8 MiB tới 1 GiB; hai topic lỗi là `eps × 2 MiB`, từ 16 MiB tới 2 GiB. Cận dưới của `segment.bytes` là 1 MiB vì Kafka 4.3.2 từ chối số nhỏ hơn 1.048.576. `max.message.bytes` là 1 MiB ở mọi topic.

**`siemctl migrate up`** với từng topic: chưa có thì tạo kèm cấu hình; có rồi thì so và chỉnh. Ngoài các mục trong `TopicSpec`, nó đặt `cleanup.policy=delete` và `unclean.leader.election.enable=false`. Mọi topic được đọc và so **trước khi** sửa bất cứ thứ gì. Những việc nó không tự làm:

- Số partition lệch: lỗi, nêu số đang có và số cần. Không tự thêm, không tự xoá.
- Số bản sao ít hơn mức cần: lỗi. Kafka không đổi được bằng cấu hình; phải chuyển partition bằng công cụ của nó.
- `retention.bytes` hoặc `retention.ms` đang **lớn hơn** mức tính ra (kể cả `-1`, không giới hạn): giữ nguyên và in cả hai số. Người vận hành muốn giảm thì tự chạy lệnh của Kafka.
- `min.insync.replicas` đang cao hơn mức cần mà vẫn không quá số bản sao: giữ nguyên và in cả hai số.

**`siem-go`:**

```mermaid
sequenceDiagram
    participant A as app
    participant T as Các target
    participant G as Guard
    participant K as Kafka
    A->>T: New rồi Run
    T->>T: mở cổng, báo đã khởi động
    Note over T: /readyz đã 200. Chưa đọc socket,<br/>chưa đọc hay ghi Kafka
    A->>G: Run
    loop tới khi hỏi được
        G->>K: metadata, cấu hình topic
        alt Kafka không trả lời
            G->>G: chờ 1 s, 2 s … 10 s rồi hỏi lại
        else thiếu topic liên tục 30 giây, hoặc sai cấu hình
            G-->>A: lỗi nêu topic, giá trị đang có, giá trị cần
            A-->>A: tắt mọi target, thoát mã 1
        else mọi topic đạt
            G->>G: nhớ mã từng topic, đóng kênh Ready
        end
    end
    G-->>T: Ready
    T->>K: bắt đầu đọc và ghi
    loop mỗi 10 giây
        G->>K: metadata
        alt cùng tên, khác mã
            G-->>A: ErrTopicRecreated
        end
    end
```

```go
// Guard canh các topic mà tiến trình dùng. Một Guard cho cả tiến trình.
func NewGuard(cfg Config, want []TopicSpec, log *slog.Logger) (*Guard, error)
func (g *Guard) Ready() <-chan struct{}     // đóng khi mọi topic đạt; mọi target chờ nó
func (g *Guard) Run(ctx context.Context) error // nil khi ctx huỷ

// kafkax.Config mang cổng tới mọi client tạo từ nó; nil là không chặn (siemctl, test).
type Config struct { /* … */ Ready <-chan struct{} }
func Await(ctx context.Context, ready <-chan struct{}) error // cho ingest, chờ trước khi đọc socket
```

`app` dựng `Guard` **trước** target và đặt `Ready` vào cấu hình Kafka của mọi target, nên target mới không cần nhớ tự chờ. `Guard` chỉ kiểm topic của các target đang chạy.

| Lời gọi trước khi `Ready` đóng | Làm gì |
|---|---|
| `Consumer.Poll`, `Producer.ProduceSync` | Chờ, tới khi `ctx` huỷ |
| `Consumer.PollHeld` | Chờ, hết hạn thì trả rỗng như chưa có bản ghi mới |
| `Producer.Produce` | Từ chối ngay, `ErrNotVerified`. Người gọi đưa `ctx` không huỷ được, nên chờ ở đây treo cả lúc tắt |

`franz-go` có thể đã kéo sẵn bản ghi vào bộ đệm của consumer ở nền. Chúng chưa tới tay target và chưa offset nào được commit.

Bước kiểm chấp nhận mọi giá trị không yếu hơn `TopicSpec`, và nêu mọi chỗ yếu của mọi topic trong một lần:

| Mục | Đạt khi |
|---|---|
| Số partition | Bằng |
| Số bản sao | Bằng hoặc nhiều hơn |
| `min.insync.replicas` | Bằng hoặc nhiều hơn, không quá số bản sao |
| `retention.bytes`, `retention.ms` | Bằng, lớn hơn, hoặc `-1`; cần `-1` thì chỉ `-1` đạt |
| `max.message.bytes` | Bằng hoặc lớn hơn |
| `cleanup.policy`, `unclean.leader.election.enable`, `flush.messages` (chỉ `single`) | Đúng giá trị |
| `segment.bytes` | Không xét: nó chỉ đổi mức partition phình quá trần giữ |

Cấu hình chỉ kiểm lúc khởi động. Đang chạy mà ai hạ thời gian giữ thì lần khởi động sau mới thấy; nhịp 10 giây chỉ so mã topic.

- "Thiếu topic" phải kéo dài 30 giây mới là lỗi: ngay sau khi tạo, có broker chưa biết topic mới. Đó chính là gốc của TD-22.
- Broker trả mã topic toàn số 0 thì cũng là lỗi: mã 0 làm token của mọi topic giống nhau.
- `ingest` nhận kết nối nhưng chưa đọc byte nào trước `Ready`. Log chờ ở phía người gửi, không nằm trong bộ nhớ của ta. Kế hoạch định để chúng chờ trong hàng đợi; không đọc thì đơn giản hơn và mất ít hơn nếu tiến trình bị giết.

### 3.6 Topic bị xoá, bị tạo lại

Đo trên Kafka 4.3.2 với `franz-go` v1.22.4:

| Ai | Topic bị xoá, chưa tạo lại | Tạo lại ngay | Tạo lại sau hơn 20 giây |
|---|---|---|---|
| Đang đọc | Im lặng | Khoảng 12 giây sau báo `UNKNOWN_TOPIC_ID` | **Im lặng mãi**, đọc được 0 bản ghi |
| Đang ghi | Bản ghi nằm chờ | Trong 5 giây, mọi bản ghi đang chờ lỗi `UNKNOWN_TOPIC_ID` | Như trên, khi topic có lại |
| Commit offset | Từ chối, `UNKNOWN_TOPIC_ID` | Từ chối | Từ chối |

Không ca nào trộn dữ liệu cũ với mới: client đọc và ghi theo **mã**, không theo tên. Vấn đề chỉ là nó đứng im. Nên có hai lớp, cùng ra một lỗi:

```go
// ErrTopicRecreated: topic mà tiến trình đang dùng không còn; thường là đã có topic khác cùng tên.
// Thuộc nhóm Bug của errclass, nên mọi vòng thử lại dừng ngay và tiến trình thoát.
var ErrTopicRecreated = errors.New("kafka topic was deleted or recreated")
```

1. `kafkax` đổi `UNKNOWN_TOPIC_ID` từ đọc, ghi, commit thành lỗi này. Cần cho bên ghi: chờ Guard thì suốt 10 giây `ingest` vẫn đọc socket và mọi bản ghi đều mất. `ingest` không có vòng nào trả lỗi ra ngoài, nên callback của lần ghi huỷ `ctx` của cả cửa nhận với nguyên nhân là lỗi đó.
2. `Guard` ở mục 3.5 bắt ca im lặng, trong tối đa 10 giây cộng thời gian hỏi.

Topic chỉ bị xoá mà chưa tạo lại thì tuỳ việc đang làm. `ingest` chờ: bộ đệm đầy rồi ngừng đọc socket, không bỏ bản ghi nào. Bên đang có lô dở thì commit bị từ chối nên thoát; khởi động lại thì Guard báo thiếu topic, cho tới khi có người chạy `siemctl migrate up`. Bên đang đọc cũng có thể thoát: `franz-go` chỉ nổi `UNKNOWN_TOPIC_ID` sau hơn 5 lần fetch hỏng, và đo ngày 24/12/2026 thì consumer trần im suốt 30 giây còn `normalizer` báo sau khoảng 4 giây (mỗi ca 3 lần, giống nhau). Đừng dựa vào cả hai.

**Khởi động lại sau đó đọc từ đâu?** Từ đầu topic mới. Kafka xoá offset của nhóm cùng lúc với topic, và từ chối mọi commit tới muộn. Đã thử 8 độ trễ từ 0 tới 10 giây, và ca `event-sink` đang tắt lúc topic bị xoá: lần nào cũng đọc lại đủ từ offset 0. Vì vậy **không** cần ghi mã topic vào metadata của commit.

### 3.7 `ingest`

```text
TLS bắt tay → vân tay chứng chỉ → nguồn web-01, SourceAuth = MTLS       (T-01: không đọc từ log)
chờ Guard.Ready
đọc bản ghi 41 của kết nối
  event_id = SyslogEventID(install, "web-01", connID, 41)
  giữ chỗ trong hàng đợi: nguồn web-01 còn chỗ? cả tiến trình còn chỗ?
     không → ngừng đọc socket này tới khi có chỗ
  Produce vào ingest.raw, KHÔNG khoá
     xong     → trả chỗ
     quá 1 MiB → trả chỗ, cộng siem_ingest_publish_errors_total, log có vị trí nhưng không có nội dung
     ErrTopicRecreated → target trả lỗi, tiến trình thoát
```

- Hai trần của hàng đợi: 8 MiB mỗi nguồn (`ingest.queue_bytes`), 64 MiB cả tiến trình (`ingest.total_queue_bytes`, phải ít nhất gấp đôi trần nguồn, nếu không thì cấu hình bị từ chối). Đếm theo số byte của bản ghi Kafka đã mã hoá. Một trần đang rỗng thì nhận bản ghi dù nó lớn hơn trần. Người chờ ngủ trên `sync.Cond` của đúng trần đang chặn mình; `context.AfterFunc` đánh thức khi tắt. Đủ nhiều nguồn cùng ồn (tám nguồn ở mặc định) thì trần chung đầy và mọi nguồn phải chờ.
- Bộ đệm của `franz-go` đặt bằng trần chung (không dưới 2 MiB, vì bản ghi lớn hơn bộ đệm bị nó bỏ) **và** nâng `MaxBufferedRecords` lên 1.048.576; để mặc định 50.000 bản ghi thì bản ghi nhỏ chạm trần số trước trần byte. `linger` 20 ms. Hai tuỳ chọn này đi qua `kafkax.Linger` và `kafkax.BufferLimit`.
- `normalizer` và `event-sink` thôi đọc khoá Kafka: nguồn lấy từ `source_id` trong bản ghi, do cửa nhận đặt từ danh tính kết nối. `events.norm` và topic lỗi cũng không khoá cho tới khi `KeepPartition` (mục 3.8) có. Vì vậy tenant rời đường xử lý ngay ở ticket 14; ticket 15 chỉ còn xoá trường proto, gói `tenant` và công thức mã cũ.
- Không khoá thì cách rải là mặc định của `franz-go`: dồn vào một partition tới 64 KiB rồi đổi, ưu tiên broker nhanh. Đo với 12 partition và 240.000 bản ghi: mỗi partition nhận 18.906 đến 22.194. Khi chỉ có 360 bản ghi thì lệch hẳn (0 đến 274), nhưng qua 72 giờ vẫn đều.
- Tệp nguồn bỏ tầng `tenants`, `hot_days` và `eps_limit`; lớp thời hạn khai ở nguồn, bắt buộc. `retention_days` từ 1 tới 10.000: cột `expires_at` hết ở năm 2105, số lớn hơn nữa đẩy mọi sự kiện của nguồn vào topic lỗi, nên `normalizer` từ chối tệp. Khoá lạ trong tệp là lỗi khởi động ở cả `ingest` lẫn `normalizer`, nên tệp kiểu cũ bị từ chối ngay. Hai bên đọc bằng hai bộ đọc riêng (F-01); `TestRegistry_BothReaders` ở `internal/app` canh chúng nhận cùng một tệp.
- `normalizer` thôi đặt `cold_at`, vì tệp không còn `hot_days`; trường proto bị `reserved` ở ticket 15.

```yaml
storage_classes:
  - {storage_class: 0, name: thuong, retention_days: 30}
  - {storage_class: 1, name: on-ao, retention_days: 7}
sources:
  - source_id: web-01
    kind: linux-syslog
    allowed_channels: [syslog_tls]
    parser: sshd
    timezone: Asia/Ho_Chi_Minh
    storage_class: 0
    cert_fingerprint_sha256: "…"
```

### 3.8 `normalizer`

```go
// KeepPartition: bản ghi của topic này vào đúng số ở Record.Partition. Topic khác như thường:
// có khoá thì băm khoá, không khoá thì rải.
func KeepPartition(topic string) ProducerOption

// ProduceEach ghi recs và trả lỗi của từng bản ghi, cùng thứ tự; nil là đã bền.
func (p *Producer) ProduceEach(ctx context.Context, recs ...*kgo.Record) []error

// ErrTooLarge: bản ghi lớn hơn trần 1 MiB, gửi lại bao nhiêu lần cũng hỏng.
var ErrTooLarge = errors.New("record is larger than the kafka record limit")
```

Một lô đi như sau. Ví dụ: ba bản ghi của partition 11, bản thứ hai hỏng, bản thứ ba chuẩn hoá xong thì quá 1 MiB.

```text
đọc 3 bản ghi, partition 11
1 → parse được → events.norm, partition 11                 ← đúng số của bản ghi vào
2 → không giải mã được → ingest.raw.dlq, một trong 3 partition của nó (không bao giờ là 11)
3 → parse được → events.norm, partition 11 → lỗi MESSAGE_TOO_LARGE
      → đổi thành thư lỗi KHÔNG kèm nội dung, chỉ lý do và vị trí → ingest.raw.dlq
vòng sau chỉ gửi lại bản ghi 3; bản 1 và 2 đã bền, không gửi lần nữa
mọi bản ghi đã bền → commit offset 3 bản
```

Lỗi khác của từng bản ghi thì chờ rồi gửi lại, không hạn; `ErrTopicRecreated` thì thoát. Trước ticket 22, cả lô bị gửi lại mãi khi có một bản quá to.

`event-sink` làm giống vậy với thư lỗi của nó. Thư lỗi quá to (của cả hai bên) được gửi lại không khoá, không giá trị, giữ nguyên lý do cũ và nối thêm `(content omitted: too_large)`. Sự kiện quá to thì lý do là `too_large`.

`franz-go` ghi `ctx` của lần gửi đầu vào `Record.Context` và không bao giờ thay, nên gửi lại đúng `Record` sau khi `ctx` kia đã huỷ thì hỏng ngay, mãi mãi. `kafkax` xoá trường đó trước mỗi lần gửi.

`ctx` không chặn được một bản ghi đã gửi mà broker chưa trả lời: producer idempotent không biết nó đã được ghi chưa, nên `franz-go` chờ (đo: hạn 3 giây, trả về sau 8 và 12 giây, lúc đường mạng thông lại). Kafka treo lúc tắt thì `normalizer` và `event-sink` quá `shutdown_timeout`, thoát mã 1, lô chưa commit được đọc lại (TD-27).

`ocsf_json` thôi chứa `raw_data` và `unmapped`; hai phần đó chỉ nằm ở trường riêng.

### 3.9 `event-sink`

```text
1. chờ Guard.Ready
2. hỏi kho: install_id và engine_full của bảng sự kiện
     kho không trả lời  → chờ rồi hỏi lại; /readyz vẫn 200, dependency clickhouse = down
     kho trống, mã khác, bảng không Replicated, thiếu fsync
       → thoát, nêu thứ đang có và thứ cần
3. đọc events.norm; topic_id lấy từ chính câu trả lời fetch đó
4. gom khối tới 50.000 dòng, 64 MiB hoặc 2 giây
5. khai dải [120..219] vào metadata của offset           ← như hôm nay
6. token = BlockToken(topic_id, partition 7, 120, 219, shard 0, đọc bù 0)
   INSERT, thử lại cùng token khi lỗi tạm thời
7. commit 220
```

```go
// TopicID trả mã của topic đang đọc; ok = false khi chưa đọc được bản ghi nào của nó.
// Mã không đổi trong đời consumer.
func (c *Consumer) TopicID(topic string) (id [16]byte, ok bool)

// Poll trả hai lỗi này, không kèm bản ghi nào:
var ErrNoTopicID = errors.New("kafka fetch carries no topic id, brokers 3.1 or newer are required")
var ErrTopicRecreated = errors.New("kafka topic was deleted or recreated")

// Unusable báo lỗi mà đọc tiếp là sai: người gọi dừng, không commit.
func Unusable(err error) bool
```

- Mã lấy từ từng câu trả lời fetch, không từ metadata hỏi riêng: hỏi riêng thì giữa hai lần hỏi topic có thể đã bị tạo lại. Cũng không dùng `Fetches.EachTopic`, vì nó gộp các câu trả lời rồi giữ một mã bất kỳ.
- `event-sink`, `normalizer` và `alert-case` đều thoát khi `Unusable(err)`. Lỗi fetch khác thì như cũ: `franz-go` tự thử lại.
- `row.Decode` nhận `row.Position{TopicID, Partition, Offset}`. Partition ngoài 0 đến 65535 hay offset âm thì dòng đó vào topic lỗi, vì driver cuộn vòng im lặng số quá cột.

- **Khối vắt hai ngày nhận:** một INSERT tạo mỗi ngày một mảnh. Đã giết ClickHouse bằng `kill -9` giữa INSERT 90 phân vùng, lúc mới xong 4, rồi gửi lại cùng token: đủ 90 phân vùng, 9.000 dòng, không trùng. Không cần cắt khối theo ngày.
- **Câu hỏi lúc khởi động** nằm ở `sink.(*Service).checkStore`: `chquery.(*Inserter).Inspect` đọc `engine_full` và `siem.install`, rồi hàm thuần `verifyStore` quyết. Kho không trả lời thì hỏi lại sau 1, 2, 4 giây, tối đa 30 giây một lần.
- **Dòng bị kho từ chối:** chia đôi dải như hôm nay, mỗi nửa một token.
- **Lỗi nào là tạm thời:** bảng `serverClass` trong `chquery`. `UNKNOWN_TABLE` nằm trong đó vì `SYSTEM RESTART REPLICA` gỡ bảng một lúc rồi gắn lại; trước đó `event-sink` thoát khi người vận hành chạy [runbook](../van-hanh/keeper-mat-du-lieu.md). Bảng thiếu thật thì bước 2 đã chặn lúc khởi động. Bị xoá lúc đang chạy thì `event-sink` chờ chứ không thoát: `/readyz` báo lỗi, offset đứng yên.
- **Token theo mã topic:** `ids.BlockToken` (công thức `block-v2`, ADR-0024); số lần đọc bù là 0 cho tới việc 2.1. Khối đã INSERT theo công thức cũ (tên topic) mà chưa commit đúng lúc nâng cấp thì ghi lại thành dòng trùng một lần.
- **Bỏ** cổng chờ watermark trước INSERT, `InstanceID`, lời chào lúc tắt.

### 3.10 `storage`: ghép lại khi đọc

```go
// JoinOCSF trả lại sự kiện OCSF đầy đủ: thêm raw_data và unmapped vào ocsfJSON.
func JoinOCSF(ocsfJSON, rawData, unmappedJSON []byte) ([]byte, error)

// IPText đổi cột IPv6 thành chữ: "::" → "", "::ffff:203.0.113.9" → "203.0.113.9".
func IPText(ip netip.Addr) string
```

Hai hàm ở `internal/storage/chquery`; khoá của kết quả `JoinOCSF` xếp theo bảng chữ cái. `raw_data` có thể chứa byte không phải UTF-8; JSON không chở được nên `JoinOCSF` thay các byte đó bằng U+FFFD. Bản đúng từng byte luôn nằm ở cột `raw_data`. Cột chuỗi trích từ log (`user_name`, `device_hostname`) cũng thay như vậy, vì protobuf từ chối byte hỏng (T-40). `chquery.Query` bỏ tham số tenant và phần đặt `SQL_siem_tenants`.

### 3.11 `alertcase`

Sống tới 1.9, nên chỉ sửa phần tối thiểu: hai bảng sang schema `siem`, khoá chính bỏ `tenant_id`, khoá của topic `alert` là mã cảnh báo dạng hex, API bỏ `api_tenant` và trường `tenant_id`. Lúc khởi động nó chờ PostgreSQL như `event-sink` chờ kho: cổng REST mở ngay và trả 503 tới khi kho được kiểm (đúng bản cài, đủ bảng); kiểm không đạt thì thoát.

### 3.12 `/readyz`

```go
func (p *Probe) SetReady(ready bool)                   // target đã khởi động, cổng của nó còn mở
func (p *Probe) SetDependency(name string, up bool)    // vào thân /readyz và siem_dependency_up
func (c *Checker) SetInstall(profile, note string)     // kiểu cài và câu cảnh báo trong thân
```

| Tình huống | Mã | Thân |
|---|---|---|
| Chạy bình thường | 200 | `{"status":"ready","profile":"lab","dependencies":{"kafka":"up"}}` |
| Kafka nghẽn, kho chết | 200 | Như trên, `"kafka":"down"` |
| Target chưa khởi động xong | 503 | `{"status":"not_ready","waiting":["event-sink"],…}` |
| Đang tắt | 503 | `{"status":"stopping",…}` |
| Kiểu `single` | 200 | Thêm `"note":"this installation does not survive losing its machine"` |

- Cổng quản trị phục vụ trước khi target chạy. Chưa target nào đăng ký cũng là chưa khởi động xong, nên 503: trước đó khe này trả 200 khi cửa syslog chưa mở.
- Phụ thuộc chỉ có trong thân **sau** lần dùng đầu tiên. Nhiều target cùng dùng một hệ thì "down" thắng.
- Trạng thái đến từ việc thật: INSERT, commit, ghi Kafka. Cổng quản trị không tự hỏi hệ nào, nên hệ treo không làm nó treo theo. **Cái mất:** target rảnh không biết hệ của nó chết: `ingest` không có log đi qua, bên đọc Kafka không có bản ghi mới (`Poll` chờ, không báo lỗi). Thân khi đó vẫn ghi trạng thái của lần dùng cuối.
- Trước khi topic được kiểm thì chưa target nào đọc hay ghi, nên Guard báo `kafka` cho mọi target dùng nó.
- Một lần ghi Kafka chưa trả lời sau 30 giây bị coi là `down` (`ingest`, `normalizer`): bản đã gửi không huỷ được (TD-27), chờ lỗi trả về thì có thể không bao giờ có.

### 3.13 Nền thử

**Bộ thử Kafka** (`internal/platform/testkit`):

```go
func Topic(t testing.TB, partitions int32) string  // trả về khi TỪNG broker thấy đủ partition, bản chính, bản sao, và leader trả lời được
func CreateTopic(t testing.TB, name string, partitions int32) // như Topic, cho bài cần tự chọn tên
func Producer(t testing.TB, opts ...kgo.Opt) *kgo.Client      // zstd
func Consumer(t testing.TB, topic string, opts ...kgo.Opt) *kgo.Client
func Admin(t testing.TB) *kadm.Client
func NewProxy(t testing.TB, target string) *Proxy   // Cut, Stall, Restore; thay ba bản đang có
func NewDialer(t testing.TB) *Dialer                // cùng công tắc, cho client tự quay số (Kafka)
```

`Proxy` và `Dialer` chèn một kết nối TCP thật ở giữa thay vì bọc `net.Conn`, nên hạn đọc ghi và `Close` của client chạy như khi mạng thật nghẽn.

Metadata thôi chưa đủ: broker công bố mình là leader trước khi dựng xong partition, nên `Topic`, `CreateTopic` và `WaitTopic` còn hỏi offset cuối tới khi mọi leader trả lời. Thiếu bước này, một job trong lượt CI 20 lần của ticket 24 đỏ với `NOT_LEADER_FOR_PARTITION`.

`forbidigo` cấm `kgo.NewClient` ngoài mã sản phẩm của `kafkax` và `testkit`, kể cả trong test của `kafkax`. `scripts/lint-proof.sh` chạy linter trên một tệp cố ý vi phạm để luật không chết lặng lẽ.

Producer của `kafkax` đặt `kgo.UnknownTopicRetries(-1)`: broker chưa biết topic thì bản ghi chờ tới khi người gọi huỷ `ctx` hoặc đóng client (`franz-go` chỉ canh `ctx` của bản ghi đầu tiên đang chờ topic đó). Mặc định của `franz-go` bỏ bản ghi sau khoảng 1 giây (đo trên lab).

**Bài thử đi hết đường** (`internal/e2e`, chỉ có tệp test, tag `integration`): mỗi bản cài một tiền tố topic, một database ClickHouse, một database PostgreSQL. Nó gọi `siemctl.Run` rồi `app.Run` ngay trong tiến trình test, gửi log qua cửa syslog TLS thật, đếm trong kho bằng đường tìm kiếm của sản phẩm. Trước khi đếm, nó chờ `normalizer` và `event-sink` commit hết topic của bản cài. Hai bài: `TestE2E_SyslogToStore` chạy hai bản cài cùng lúc, `TestE2E_KafkaStall` làm nghẽn Kafka giữa chừng. Viết ở ticket 4, **trên mã cũ**, để canh cả đợt sửa phía sau. Ticket 24 đổi bài thứ hai thành `TestE2E_KafkaStalled_INV01`: nghẽn đủ 60 giây trong lúc log vẫn tới.

**Kafka nghẽn.** Proxy TCP không dùng được: client hỏi metadata xong là nối thẳng tới địa chỉ broker quảng bá. Nên chèn ở chỗ quay số, cùng kiểu với `app.WithListen` đang có:

```go
// WithKafkaDial thay cách nối tới broker. Chỉ test dùng, để làm nghẽn kết nối giữa chừng.
func WithKafkaDial(f func(ctx context.Context, network, addr string) (net.Conn, error)) Option
```

`app` đưa hàm đó vào `kafkax.Config.Dial` của mọi client, kể cả client đọc lag.

**CI chạy lặp:** `workflow_dispatch` nhận `repeat` (1 đến 20). Job `plan` (`scripts/ci-plan.sh`) đổi số đó thành danh sách, job `integration` chạy theo ma trận với `fail-fast: false`, nên cả 20 lần nằm trong một lượt. Workflow không đặt `concurrency`, để mỗi commit lên `main` có kết quả riêng. Push chỉ đổi tài liệu thì bỏ job `integration`, `make check` vẫn chạy. Job `integration` dựng ba broker Kafka, ClickHouse, PostgreSQL và SeaweedFS bằng `make lab-up LAB_SERVICES=…`.

**Lab:** `apache/kafka:4.3.2@sha256:852a0d49fc4e656b022e7f23785411802c9a088c78a7c5e39f33969de9c227a7`, `KAFKA_LOG_DIRS=/var/lib/kafka/data`.

## 4. Dữ liệu

Mọi DDL dưới đây đã chạy **hai lần liền** trên phiên bản của lab, ngày 23/12/2026. `${db}` là database đích. Phá sạch: sửa thẳng migration cũ, không có đường chuyển dữ liệu (G0-7).

### 4.1 ClickHouse

Cấu hình máy chủ, thay phần `cold`, `siem_tiered`, `remote_servers` và tiền tố `SQL_`:

```xml
<clickhouse>
  <keeper_server>
    <tcp_port>9181</tcp_port><server_id>1</server_id>
    <log_storage_path>/var/lib/clickhouse/coordination/log</log_storage_path>
    <snapshot_storage_path>/var/lib/clickhouse/coordination/snapshots</snapshot_storage_path>
    <raft_configuration><server><id>1</id><hostname>localhost</hostname><port>9234</port></server></raft_configuration>
  </keeper_server>
  <zookeeper><node><host>localhost</host><port>9181</port></node></zookeeper>
  <macros><shard>01</shard><replica>r1</replica></macros>
  <storage_configuration>
    <disks><hot><path>/var/lib/clickhouse/hot/</path></hot></disks>
    <policies><siem_hot><volumes><hot><disk>hot</disk></hot></volumes></siem_hot></policies>
  </storage_configuration>
</clickhouse>
```

**Log của hai kho về chính chúng đều có hạn** (thêm ngày 29/12/2026). Để mặc định thì đĩa đầy dần mà không ai nhắc: sau bốn ngày, bản cài hằng ngày có 1,9 GB bảng `system.*_log` của ClickHouse cho 185 MB sự kiện thật.

| Thứ | Cấu hình | Giữ |
|---|---|---|
| ClickHouse `query_log`, `part_log` | `siem.xml` | 7 ngày |
| ClickHouse `crash_log` | `siem.xml` | 30 ngày |
| Mọi bảng log khác của ClickHouse | `siem.xml`, `remove="1"` | tắt |
| Tệp log của ClickHouse | mức `information` | 3 tệp 100 MB cho mỗi loại |
| Kafka | [`deploy/kafka/log4j2.yaml`](../../deploy/kafka/log4j2.yaml): chỉ stdout | theo Docker |
| Stdout của container | `logging: local` trong tệp Compose | bản cài 5 tệp 20 MB, lab 3 tệp |

Cái mất: không còn xem lại được số đo nội bộ (`metric_log`), vết CPU (`trace_log`) và từng dòng log (`text_log`) của ClickHouse bằng SQL. `TestClickHouse_SystemLogsExpire` đỏ khi một bảng log không có hạn, kể cả bảng mà bản ClickHouse sau thêm vào.

Đổi cấu hình không xoá bảng đã có: ClickHouse để nguyên chúng (đổi tên thành `query_log_0` nếu bảng đó vẫn bật). `deploy/single/up.sh` xoá mọi bảng log ngoài ba bảng trên (và ba bảng đó nếu thiếu hạn) sau khi ClickHouse lên, nên nâng bản cài cũ là dọn luôn.

```sql
CREATE TABLE IF NOT EXISTS ${db}.events
(
    event_id         FixedString(16),
    source_id        LowCardinality(String),
    source_auth      LowCardinality(String),                 -- token | mtls | address
    time             DateTime64(3, 'UTC'),
    received_at      DateTime64(3, 'UTC'),
    ingest_time      DateTime64(3, 'UTC') DEFAULT now64(3, 'UTC'),
    class_uid        UInt32,
    category_uid     UInt16,
    activity_id      UInt16,
    type_uid         UInt64,
    severity_id      UInt8,
    status_id        UInt8,
    ocsf_version     LowCardinality(String),
    parser           LowCardinality(String),
    parser_version   LowCardinality(String),
    storage_class    UInt8,                                  -- lớp thời hạn, 0 đến 7
    expires_at       DateTime('UTC'),
    user_name        String,
    src_ip           IPv6,
    src_port         UInt16,
    dst_ip           IPv6,
    dst_port         UInt16,
    device_hostname  String,
    process_name     String,
    process_cmd_line String CODEC(ZSTD(3)),
    http_url         String CODEC(ZSTD(3)),
    http_status      UInt16,
    dns_query        String,
    src_country      LowCardinality(String),
    time_suspect     UInt8,
    parse_error      LowCardinality(String),
    raw_data         String CODEC(ZSTD(3)),
    ocsf_json        String CODEC(ZSTD(3)),                  -- không có raw_data và unmapped
    unmapped_json    String CODEC(ZSTD(3)),
    truncated        UInt8,                                  -- hai cột này do migration 0005 thêm
    original_size    UInt32,                                 -- (LLD 03 mục 3.9); 0 = dòng ghi trước đó
    `topic_id`       UUID,                                   -- ba cột này do migration 0004 thêm
    `partition`      UInt16,
    `offset`         UInt64 CODEC(Delta, ZSTD(1)),

    INDEX idx_ingest_time ingest_time TYPE minmax GRANULARITY 1,
    INDEX idx_offset `offset` TYPE minmax GRANULARITY 1,
    INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dst_ip dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user user_name TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_host device_hostname TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_raw lower(raw_data) TYPE text(tokenizer = 'splitByNonAlpha')
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/${db}/events', '{replica}')
PARTITION BY (storage_class, toDate(received_at))
ORDER BY (toStartOfHour(time), class_uid, source_id, time)
TTL expires_at DELETE
SETTINGS storage_policy = 'siem_hot', ttl_only_drop_parts = 1,
         fsync_after_insert = 1, fsync_part_directory = 1, min_rows_to_fsync_after_merge = 1,
         replicated_deduplication_window = 50000, replicated_deduplication_window_seconds = 14400;

CREATE TABLE IF NOT EXISTS ${db}.install (install_id UUID)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/${db}/install', '{replica}')
ORDER BY install_id
SETTINGS storage_policy = 'siem_hot', fsync_after_insert = 1, fsync_part_directory = 1, min_rows_to_fsync_after_merge = 1;
```

- Bảng `install` có từ ticket 08 (migration `0003_install`, còn là `MergeTree` cùng ba cấu hình fsync); ticket 10 đổi nó sang DDL trên.
- Bảng `schema_migrations` đổi sang `ReplicatedReplacingMergeTree` cùng ba cấu hình fsync, vì ADR-0037 nói **mọi** bảng.
- Down và phần dọn của test dùng `DROP … SYNC`. Đã thử `DROP DATABASE … SYNC` rồi tạo lại ngay: chạy.
- `siemctl` ghi mã vào `install` với `deduplicate_insert = 'disable'`: bảng nhân bản bỏ khối giống khối đã ghi, nên bảng bị làm trống rồi ghi lại cùng mã sẽ im lặng trống.
- Profile không dùng `OR REPLACE`: nó thay đối tượng, tài khoản đang trỏ vào profile cũ mất profile trong chốc lát.
- Ba cột vị trí thêm bằng `ALTER TABLE` ở migration `0004_event_position`, không sửa `0001`: bản cài đã chạy `0001` phải nâng lên được. Dòng ghi trước đó mang `topic_id` toàn số 0.
- **Ba cột tốn bao nhiêu đĩa** (đo ngày 24/12/2026 trên lab: 119.995 dòng do `loggen` sinh, đi qua `ingest`, `normalizer`, `event-sink`, 48 partition, một mảnh sau `OPTIMIZE FINAL`):

| Cột | Byte sau nén | Byte mỗi dòng |
|---|---|---|
| `offset` | 39.361 | 0,328 |
| `partition` | 21.760 | 0,181 |
| `topic_id` | 8.294 | 0,069 |
| Cộng ba cột | 69.415 | 0,58 |

  Cả dòng tốn khoảng 130,9 byte, nên ba cột chiếm khoảng 0,44%. Chỉ mục `idx_offset` thêm khoảng 0,001 byte mỗi dòng.

Tài khoản. Năm tài khoản cũ còn hai:

```sql
CREATE SETTINGS PROFILE IF NOT EXISTS siem_writer;
ALTER SETTINGS PROFILE siem_writer SETTINGS
    async_insert = 0 CONST, deduplicate_insert = 'enable' CONST, max_execution_time = 30 CONST;
CREATE SETTINGS PROFILE IF NOT EXISTS siem_reader;
ALTER SETTINGS PROFILE siem_reader SETTINGS
    readonly = 2 CONST, max_execution_time = 30 MIN 1 MAX 60;  -- cùng các trần đọc bên dưới

CREATE USER IF NOT EXISTS siem_writer IDENTIFIED WITH sha256_hash BY '${siem_writer_sha256}' SETTINGS PROFILE siem_writer;
ALTER USER siem_writer IDENTIFIED WITH sha256_hash BY '${siem_writer_sha256}' SETTINGS PROFILE siem_writer;
CREATE USER IF NOT EXISTS siem_reader IDENTIFIED WITH sha256_hash BY '${siem_reader_sha256}' SETTINGS PROFILE siem_reader;
ALTER USER siem_reader IDENTIFIED WITH sha256_hash BY '${siem_reader_sha256}' SETTINGS PROFILE siem_reader;

GRANT INSERT ON ${db}.events TO siem_writer;
GRANT SELECT ON ${db}.install TO siem_writer;
GRANT SELECT ON ${db}.* TO siem_reader;
```

`siem_reader` giữ thêm các trần đang có trong `accounts.sql` (số dòng đọc, bộ nhớ, số dòng trả). Đã thử quyền:

| Tài khoản | Làm được | Bị từ chối |
|---|---|---|
| `siem_writer` | INSERT `events`; đọc `install`; thấy `engine_full` của bảng để kiểm fsync | Đọc `events`, tạo bảng, `TRUNCATE` |
| `siem_reader` | Đọc | Ghi, đổi `readonly`, đặt trần thời gian bằng 0 hoặc quá 60 giây, `url()`, `file()` |

### 4.2 PostgreSQL

`bootstrap.sql` tạo role `siem_migrate` (không đăng nhập), `siem_app` và schema `siem`. Migration chạy dưới role `siem_migrate`:

```sql
GRANT USAGE ON SCHEMA siem TO siem_app;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO siem_app;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO siem_app;

CREATE TABLE IF NOT EXISTS siem.install (
    only_row   boolean PRIMARY KEY DEFAULT true CHECK (only_row),   -- đúng một dòng
    install_id uuid NOT NULL,
    profile    text NOT NULL CHECK (profile IN ('single', 'lab', 'cluster')),
    created_at timestamptz NOT NULL DEFAULT now()
);
REVOKE INSERT, UPDATE, DELETE ON siem.install FROM siem_app;        -- chỉ siemctl ghi
```

`siem.alerts` và `siem.alert_signals` giữ mọi cột hiện có trừ `tenant_id`; khoá chính thành `(alert_id)` và `(alert_id, signal_id)`. Khoá ngoại vẫn hoãn tới lúc commit. Đã thử: `siem_app` đọc được `install`, không sửa được kiểu cài, không tạo được bảng; dòng `install` thứ hai bị khoá chính chặn.

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Hàng đợi một nguồn trong `ingest` | 8 MiB | Ngừng đọc socket của nguồn đó |
| Hàng đợi cả tiến trình `ingest` | 64 MiB | Ngừng đọc mọi socket. Từ 8 nguồn cùng đầy trở lên, mà lúc đó Kafka đã nghẽn |
| Bộ đệm producer | 64 MiB, 1.048.576 bản ghi | `Produce` chặn người gọi |
| Gom của producer | 20 ms | Gửi đi |
| Một bản ghi Kafka | 1 MiB, đặt ở cả client lẫn topic | `ingest`: mất, có đếm. `normalizer`, `event-sink`: thư lỗi không kèm nội dung |
| Khối ghi | 50.000 dòng, 64 MiB, 2 giây | Ghi đi |
| Một INSERT | 30 giây | Thử lại cùng token |
| Cửa sổ nhớ token | 50.000 khối và 4 giờ | Khối gửi lại thành dòng trùng; `event_id` vẫn giữ phép đếm đúng |
| Phân vùng mỗi INSERT | 100, mặc định của ClickHouse | Lỗi 252. Nhiều nhất 8 ngày × 8 lớp = 64 |
| Một câu đọc | 30 giây, xin được tới 60 | ClickHouse huỷ câu |
| Hỏi lại mã topic | Mỗi 10 giây, hạn 5 giây | Quá hạn thì bỏ lần đó, lần sau hỏi lại |
| Thiếu topic lúc khởi động | 30 giây | Thoát, nêu tên topic |
| Chờ giữa hai lần thử lại | 1 giây, gấp đôi tới 30 giây; Guard tới 10 giây | |

Dung lượng Kafka ở [mục 6 của kế hoạch](../ke-hoach/giai-doan-0.md#6-trần).

## 6. Khi lỗi

| Tình huống | Bên ngoài thấy | Bên trong |
|---|---|---|
| Kafka chết lúc khởi động | `/readyz` 200, `"kafka":"down"`. Người gửi nối được, chưa ai đọc | Guard hỏi lại mãi; chưa ghi bản ghi nào |
| Kafka nghẽn khi đang chạy | `/readyz` 200. Người gửi thấy socket đứng | Hàng đợi đầy rồi `ingest` ngừng đọc |
| ClickHouse chết | 200, `"clickhouse":"down"` | `event-sink` giữ khối, thử lại cùng token; Kafka đệm |
| ClickHouse mất điện sau khi trả lời INSERT | Không gì | Ba cấu hình fsync giữ dữ liệu; đã cắt điện 4 lần sau lúc gộp, mất 0 dòng |
| Keeper nhúng mất dữ liệu | Tìm kiếm vẫn chạy, ghi dừng | Bảng chỉ đọc; người vận hành chạy `SYSTEM RESTORE REPLICA` theo [runbook](../van-hanh/keeper-mat-du-lieu.md). Trí nhớ token mất theo Keeper, nên khối ghi dở có thể thành dòng trùng |
| PostgreSQL chết | 200, `"postgres":"down"` | Chỉ `alert-case` chờ |
| Bảng thiếu fsync, nhầm kho, ổ trống | `event-sink` thoát mã 1 | Chưa đọc bản ghi nào |
| Topic thiếu, một bản sao, sai partition, giữ thiếu | Thoát mã 1, nêu tên, số đang có, số cần | Chưa đọc hay ghi bản ghi nào |
| Topic bị xoá rồi tạo lại | Tiến trình nào dùng nó cũng thoát mã 1 | Bản ghi còn trong bộ nhớ `ingest` mất, như khi bị `kill -9` |
| Broker trả bản ghi không kèm mã topic (Kafka cũ hơn 3.1) | Thoát mã 1 | Chưa ghi, chưa commit gì |
| Bản ghi mang mã bản cài lạ | Thoát mã 1, nêu hai mã, vị trí | Offset đứng yên; `accept_ids` là lối ra |
| Bản ghi hỏng hoặc quá to | Không gì; số đếm topic lỗi tăng | Vào topic lỗi, partition đi tiếp |
| `normalizer` chết giữa ghi và commit | Không gì | Dòng trùng ở offset khác, cùng `event_id` |

Câu lỗi in ra bằng tiếng Anh như phần còn lại của chương trình, ví dụ: `topic events.norm: replication factor is 1, need at least 3 (install.profile=cluster)`.

## 7. Quan sát

| Số đo | Thay đổi |
|---|---|
| `siem_dependency_up{target,dependency}` | Mới: 1 hoặc 0, có từ lần dùng đầu tiên |
| `siem_install_id_accepted_total{target}` | Mới |
| `siem_ingest_*` | Nhãn `tenant` thành `source`. Thêm `siem_ingest_queue_total_bytes` |
| `siem_dlq_records_total` | Nhãn `stage` thêm giá trị `too_large`: sự kiện quá to cho một bản ghi Kafka |
| `siem_ingest_tenant_mismatch_total`, `siem_sink_watermark_lag_seconds` | Bỏ |

Log khởi động có một dòng `installation` gồm mã bản cài, kiểu cài, tải thiết kế, tiền tố topic; kiểu `single` ghi dòng đó ở mức WARN kèm `note`: `this install cannot survive the loss of a machine` (không chịu được mất máy; tiếng Anh như mọi câu khác của chương trình). Không dòng log nào có nội dung bản ghi (T-17).

## 8. Chuyển đổi

Mỗi ticket là một commit xanh. Số thứ tự cũng là thứ tự làm.

| # | Ticket | Bị chặn bởi | Khối | Trả nợ |
|---|---|---|---|---|
| 01 | Lab và CI chạy Kafka 4.3.2, broker giữ dữ liệu khi dựng lại container | | 0.7 | TD-25 |
| 02 | Bộ thử Kafka không còn chập chờn | | 0.7 | TD-22 |
| 03 | Bấm một lần, CI chạy 20 lần | 01, 02 | 0.7 | |
| 04 | Bài thử đi hết đường, viết trên mã cũ; tiền tố topic | 02 | 0.1 | |
| 05 | Bỏ `sink.watermark` và `signals` | 04 | 0.5 | |
| 06 | Mã sự kiện theo công thức mới | | 0.2 | |
| 07 | Mã tín hiệu, mã cảnh báo, token khối ghi | 06 | 0.2 | |
| 08 | Mỗi bản cài một mã: cấu hình, schema `siem`, `siemctl` | 04 | 0.1 | |
| 09 | Bản ghi mang mã bản cài; gặp mã lạ thì dừng | 08 | 0.1 | |
| 10 | Một bảng `siem.events`, hai tài khoản, Keeper nhúng | 05, 09 | 0.1 | |
| 11 | `event-sink` không chạy khi nhầm kho hay thiếu fsync; runbook Keeper | 10 | 0.1 | |
| 12 | Dòng gốc lưu một lần, đọc lại nguyên vẹn | 10 | 0.1 | |
| 13 | `alertcase` bỏ tenant | 07, 09 | 0.1 | |
| 14 | Cửa nhận chia theo nguồn, `ingest.raw` không khoá | 06, 10 | 0.1 | |
| 15 | Xoá tenant | 12, 13, 14 | 0.1 | TD-02, TD-23 |
| 16 | Mỗi dòng mang vị trí Kafka | 10 | 0.3 | TD-20 |
| 17 | Giết `normalizer` giữa chừng, phép đếm vẫn đúng | 16 | 0.3 | |
| 18 | Token khối ghi có mã topic | 07, 16 | 0.4 | TD-17 |
| 19 | Topic bị tạo lại thì tiến trình thoát | 18 | 0.4 | |
| 20 | `siemctl migrate up` tạo topic theo tải đã khai | 05, 08 | 0.5 | TD-18, TD-21 |
| 21 | Kiểm topic trước khi đọc và ghi | 19, 20 | 0.5 | |
| 22 | Giữ đúng partition; bản ghi quá to không làm kẹt | 14, 20 | 0.5 | |
| 23 | `/readyz` không hạ vì hệ khác | 11, 21 | 0.6 | TD-19 |
| 24 | Kafka nghẽn 60 giây không mất log; đóng giai đoạn | 03, 15, 17, 22, 23 | 0.6 | |

- **Ticket 05 đi trước**, dù kế hoạch xếp nó ở khối 0.5: phần watermark nằm đúng trong hai tệp mà ticket 10 và 18 phải sửa. Xoá trước thì sửa ít hơn.
- **`event_id` cũ và mới không sống cùng nhau trong kho nào:** ticket 14 đổi công thức, và mỗi lần đổi hợp đồng thì lab dựng lại từ đầu.
- Ticket 24 chạy lại bảy bài thoát và sửa `docs/kien-truc.md`, `docs/no-ky-thuat.md`, `docs/plan.md` cho khớp.

## 9. Test

Tên có đuôi là mã nó bảo vệ. "Đỏ trước" nghĩa là phải chạy trên mã cũ và thấy đỏ rồi mới sửa.

| Kiểm | Tên | Ticket |
|---|---|---|
| Topic vừa tạo thấy được ở từng broker, 200 lần | `TestTopic_VisibleOnEveryBroker` | 02 |
| Leader phục vụ được ngay khi bộ thử trả topic. **Đỏ trước** | `TestTopic_ServingAfterCreate` | 24 |
| Ghi trước khi topic có, rồi tạo topic | `TestProducer_UnknownTopicThenCreated` | 02 |
| Log vào cửa TLS, ra đúng số dòng trong kho | `TestE2E_SyslogToStore` | 04 |
| Đang INSERT mà tắt thì ghi xong mới thoát | `TestSink_GracefulStop` | 05 |
| Giá trị mẫu | `TestIDs_Golden_INV11_T27` | 06, 07 |
| Hai dãy khác nhau không ra cùng byte | `FuzzParts_Unambiguous_T27` | 06 |
| Cùng mã lô khác nội dung; gửi lại ba lần | `TestHTTPEventID_SameBatchOtherContent_T32`, `TestEventID_RetrySameBatch_INV11` | 06 |
| Đảo hai trường thực thể | `TestEntityOrder_SameKey_INV05` | 07 |
| Bảng ở mục 3.3 | `TestResolveInstall`, `TestStartup_InstallID` | 08 |
| `siem_app` không tạo được bảng, không sửa được kiểu cài | `TestAppRole_CannotChangeSchema_T12` | 08 |
| Mã lạ thì dừng; khai `accept_ids` thì vào kho đủ | `TestNormalize_InstallMismatchStops_INV01` | 09 |
| Khối gửi lại qua nửa đêm | `TestEvents_RetryAcrossMidnight_INV11` | 10 |
| Quyền của hai tài khoản | `TestStoreAccounts_T12` | 10 |
| Nhầm kho, ổ trống, thiếu fsync | `TestStartup_WrongClickHouseVolume`, `TestStartup_TableWithoutFsync_INV01` | 11 |
| Keeper mất rồi khôi phục theo runbook | `TestSink_KeeperLostThenRestored_INV11` | 11 |
| Dòng gốc có NUL và byte không phải UTF-8 đọc lại đúng; IP trống và IPv4 | `TestStorage_RawRoundTrip`, `TestStorage_IPMissingVsMapped` | 12 |
| Nguồn ồn không chặn nguồn khác | `TestIngest_NoisySourceDoesNotBlockOthers_INV10` | 14 |
| Log tự khai nguồn khác | `TestIngest_SourceFromConnectionNotLog_T01` | 14 |
| Một kết nối, khoảng 4 MB log: ít nhất 10 trong 12 partition có bản ghi | `TestIngest_OneConnectionSpreads` | 14 |
| Dòng mang đúng vị trí; thư lỗi có mã topic nguồn | `TestSink_RowCarriesKafkaPosition` | 16 |
| Broker không trả mã topic, hay trả mã khác | `TestSplit_TopicID` | 16 |
| Giết `normalizer` giữa ghi và commit | `TestNormalizer_KilledBetweenProduceAndCommit_INV11` | 17 |
| Tạo lại topic, cùng offset, đủ 200 dòng. **Đỏ trước** | `TestSink_TopicRecreated_INV11` | 18 |
| Cùng khối, số đọc bù 1, kho nhận | `TestSink_RefillTokenAccepted` | 18 |
| Topic tạo lại lúc `event-sink` đang tắt | `TestSink_TopicRecreatedWhileStopped_INV11` | 19 |
| Xoá, chờ 25 giây, tạo lại: vẫn thoát | `TestGuard_RecreatedAfterSilence` | 19 |
| Bên ghi thoát, lỗi nêu tên topic | `TestIngest_TopicRecreated`, `TestNormalizer_OutputTopicRecreated` | 19 |
| Bốn hàng của bảng dung lượng; thiếu số thì lỗi | `TestRetentionBytes` | 20 |
| Không tự giảm thời gian giữ, không tự đổi partition | `TestMigrate_NeverShrinksTopic_INV01` | 20 |
| Topic yếu bị từ chối. Bảng ca | `TestTopicCheck_RejectsWeakTopic_F14` | 21 |
| Kafka chết lúc khởi động, sống lại với topic một bản sao | `TestApp_KafkaDownAtStart_F14` | 21 |
| Giữ partition; bản ghi hỏng ở partition 11. **Đỏ trước** | `TestNormalizer_KeepsPartition`, `TestNormalizer_BadRecordFromLastPartition` | 22 |
| Bản ghi quá to không kẹt. **Đỏ trước** | `TestNormalizer_RecordTooLarge` | 22 |
| Bộ đệm có trần | `TestProducer_BufferIsBounded_INV10` | 22 |
| Kho chết, PostgreSQL chết, đang tắt | `TestReadyz_StoreDown`, `TestReadyz_PostgresDownAtStart`, `TestReadyz_ShuttingDown503` | 23 |
| Cả ba hệ treo, `/healthz` dưới 50 ms | `TestHealthz_NeverAsksDependencies` | 23 |
| Nghẽn 60 giây, đồng hồ giả | `TestReadyz_KafkaStalled60s` | 24 |
| Nghẽn 60 giây thật, đếm đủ. **Đỏ trước** | `TestE2E_KafkaStalled_INV01` | 24 |

Test cũ bị bỏ hoặc đổi: bảng trong [spec](../../.scratch/giai-doan-0/spec.md#quyết-định-về-test).

## 10. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| Ghi mã topic vào metadata của commit, so lúc khởi động | Chống một chuyện không xảy ra: Kafka xoá offset cùng topic và từ chối commit muộn, đã thử 8 độ trễ |
| Bắt `franz-go` báo mọi lỗi (`KeepRetryableFetchErrors`) để thấy topic bị tạo lại | Báo cả khi topic chỉ bị xoá hay Kafka chập chờn, nên vẫn phải hỏi metadata để phân biệt. Hỏi thẳng theo chu kỳ thì một chỗ lo cho cả đọc lẫn ghi |
| Tự dựng lại client khi topic đổi, không thoát | Mọi trạng thái đang giữ (dải đã khai, lô dở, mã topic trong token) thuộc về topic cũ. Khởi động lại là cách chắc nhất để không sót cái nào |
| Cắt khối theo ngày nhận trước khi INSERT | Đã thử giết giữa chừng: gửi lại cùng token vẫn đủ và không trùng |
| Để bảng tự chọn đường dẫn Keeper | ClickHouse từ chối ngoài database kiểu `Replicated` |
| Rải `ingest.raw` lần lượt từng bản ghi | Đều tuyệt đối nhưng mỗi lô chỉ một bản ghi, nén kém, mà 72 giờ tính theo byte đã nén |
| `source_auth` là chuỗi trong protobuf | Thêm byte vào mọi bản ghi, và gõ sai chữ không ai bắt |
| Bản ghi thiếu mã bản cài cũng dừng như mã lạ | Đó là dữ liệu hỏng chứ không phải cấu hình sai; một bản ghi rác không được phép chặn cả đường |

## 11. Việc còn mở, không chặn mã

- Giá của fsync lúc gộp đo ở mảnh 79 MB. Mảnh nhiều GB đo ở 5.4 bằng log thật.
- `siem_reader` cắt kết quả quá 100.000 dòng mà không báo. Chưa ai đọc qua đường này; 1.6 thêm cờ theo INV-10.
- Khôi phục sao lưu vào database khác sẽ đụng đường dẫn Keeper cũ nếu cùng tên. Việc của 2.5.
- Kafka dưới 4.1 commit theo tên topic chứ không theo mã, nên lập luận ở mục 3.6 không áp dụng. ADR-0038 đã ghim 4.3.2.

## 12. Cần ddevtk xem

Chưa có trong các ADR và kế hoạch đã duyệt, hoặc làm yếu đi một chỗ:

| Chỗ | Được | Cái mất |
|---|---|---|
| fsync khi gộp mảnh | Mất điện sau khi gộp không mất gì; không có nó thì mất cả phần đã gộp | Gộp 600.000 dòng chậm thêm khoảng 1 giây (3 lần đo: 3,9 → 4,9; 4,3 → 5,5; 5,1 → 5,8 giây). Chạy nền, không chặn ghi |
| Hỏi mã topic mỗi 10 giây | Không còn đứng im mãi | Trong tối đa khoảng 15 giây sau khi topic bị tạo lại, bên đọc chưa biết. Không ghi sai gì trong lúc đó |
| Topic bị tạo lại thì thoát ngay | Lỗi rõ, không mất thêm | Tới 64 MiB log syslog đang trong bộ nhớ `ingest` mất, như khi bị giết |
| Cờ `-new-store` | Không ai đóng dấu nhầm cho ổ trống | Thay ổ ClickHouse mới thì phải gõ thêm một cờ |
| `siemctl` không tự giảm thời gian giữ | Không lệnh cài nào xoá log | Hạ tải thiết kế thì đĩa không tự nhả |
| `alert-case` chờ PostgreSQL | PostgreSQL chết không kéo cửa nhận xuống | Sai mật khẩu PostgreSQL thì vẫn là thoát; sai địa chỉ thì chỉ thấy `"postgres":"down"` |
| `app.WithKafkaDial` | Thử được Kafka nghẽn thật khi chạy cả chương trình | Thêm một tuỳ chọn trong mã sản phẩm mà chỉ test dùng |
