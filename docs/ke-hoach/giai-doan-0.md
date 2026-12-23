# Giai đoạn 0: Chốt hợp đồng dữ liệu

**Trạng thái:** Grill xong hai vòng, mọi câu đã chốt (ddevtk, 23/12/2026); [số đo](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md). ADR-0036, 0037, 0038 đã duyệt cùng ngày. [Spec](../../.scratch/giai-doan-0/spec.md) và [LLD 02](../thiet-ke/02-chot-hop-dong-du-lieu.md) đã viết, LLD chờ duyệt. Chưa có mã. Chỗ nào LLD khác tệp này thì theo LLD.

**Cần xong trước:** không. **ADR:** [0016](../adr/0016-mot-schema-postgresql.md), [0021](../adr/0021-kafka-la-diem-ben.md), [0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0025](../adr/0025-clickhouse-hai-ban-sao.md), [0026](../adr/0026-tang-luu-tru-va-sao-luu.md), [0029](../adr/0029-can-bang-tai-va-san-sang.md), [0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md), [0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md), [0037](../adr/0037-mot-engine-va-fsync.md), [0038](../adr/0038-kafka-4-3-2.md). **Tag khi xong:** không có.

Đường ống Kafka hiện có chạy được, nhưng có những chỗ mà sửa sau khi đã có dữ liệu là phải viết lại dữ liệu hoặc phá lời hứa. Giai đoạn này sửa hết những chỗ đó trước khi thêm tính năng. Nó trả chín món nợ: TD-02, TD-17 đến TD-23, và TD-25.

## 1. Xong thì bạn làm được gì

Người dùng chưa thấy gì mới. Nhưng từ đây về sau, mỗi dòng log có một mã cố định, mỗi dòng trong kho chỉ ngược được về đúng chỗ của nó trong Kafka, và CI đỏ nghĩa là mã hỏng thật.

Bạn sẽ gõ được các lệnh dưới. Kết quả ở đây và trong cả tệp là **dự kiến**. EPS là số sự kiện mỗi giây.

```sh
make lab-down && make lab-up && make migrate
# install_id 6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10 (mới sinh, đã ghi vào siem.install)
# topic ingest.raw   12 partition, 53 MB mỗi partition: 72 giờ ở 5 EPS, dòng log 310 byte
# topic events.norm  12 partition, 80 MB mỗi partition: 72 giờ ở 5 EPS, dòng log 310 byte

# Tạo lại events.norm với 1 bản sao, rồi khởi động theo kiểu ba máy
kt() { docker compose -f deploy/lab/compose.yaml exec kafka-1 kafka-topics.sh --bootstrap-server kafka-1:9092 "$@"; }
kt --delete --topic events.norm && kt --create --topic events.norm --partitions 12 --replication-factor 1
SIEM_INSTALL_PROFILE=cluster go run ./cmd/siem-go -target=event-sink; echo "mã thoát $?"
# topic events.norm: replication factor = 1, cần 3 (install.profile=cluster)
# mã thoát 1

# siem-go và loggen đang chạy ở hai cửa sổ khác. Làm nghẽn Kafka 60 giây trong lúc log vẫn vào
docker compose -f deploy/lab/compose.yaml pause kafka-1 kafka-2 && sleep 60
curl -s -o /dev/null -w '%{http_code}\n' localhost:9464/readyz
# 200
docker compose -f deploy/lab/compose.yaml unpause kafka-1 kafka-2
# loggen dừng, đếm trong kho: số event_id khác nhau = số loggen đã gửi
```

## 2. Hôm nay có gì

| Có trong mã | Còn thiếu hoặc sai |
|---|---|
| `internal/ids/ids.go`: `SyslogEventID`, `NewSignalID`, `NewAlertID`, ghép bằng dấu gạch đứng, tiền tố `siem-v1` | Giá trị có dấu gạch đứng thì trả lỗi `ErrComponent` và cảnh báo mất (T-27). Có `tenant_id` và phiên bản luật trong khoá. Chưa có hàm cho HTTP và connector |
| `internal/sink/batch/range.go`: `Range.Token(topic, partition, shard)` | Dùng **tên** topic, không có số lần đọc bù (TD-17) |
| `migrations/clickhouse/0001_events.up.sql`: bảng `events_raw_local` (engine Null, không lưu gì) → view `mv_events` → `events_local` → bảng `events` kiểu Distributed | Bốn đối tượng cho một việc. `tenant_id` đứng đầu khoá sắp xếp. Không có `source_auth`, `topic_id`, `partition`, `offset` (TD-20) |
| `migrations/clickhouse/0002_access.up.sql`, `accounts.sql`: 5 tài khoản, lọc dòng theo tenant | ADR-0016 chỉ cần hai: ghi và đọc |
| `migrations/postgres/`: schema `detection` và `alertcase`, hai role dịch vụ | Chưa có schema `siem`, role `siem_app`, bảng `install` |
| `api/proto`: `tenant_id` trong 5 tệp hợp đồng; `buf.yaml` canh ở mức `FILE` | Mức `FILE` cấm xoá trường kể cả khi đã giữ chỗ số |
| `scripts/lab-topics.sh`: 7 topic; hai topic chính 48 partition, giữ 72 và 24 giờ | Còn `signals`, `sink.watermark`; chưa có `retention.bytes` (TD-18, TD-21) |
| `internal/sink/watermark`: công bố mốc lên `sink.watermark` | Không ai đọc topic này. Mà nó không ghi được thì `event-sink` cũng ngừng INSERT |
| `internal/platform/kafkax`: `acks=all`, zstd, gom 5 ms, commit tay, giữ partition khi đang xử lý lô | Bộ đệm producer chưa có trần byte. Không kiểm cấu hình topic lúc khởi động |
| `internal/ingest/publish`: mỗi tenant một hàng đợi 8 MiB | Bỏ tenant thì phải chia lại, không thì một nguồn ồn chặn mọi nguồn |
| `internal/ingest/gateway.go`: Kafka không xác nhận quá 30 giây thì `SetReady(false)` | TD-19. `normalizer`, `event-sink`, `alert-case` cũng hạ `/readyz` khi hệ khác chết. `/healthz` thì đã đúng: không hỏi ai |
| `internal/tenant` và chữ `tenant` ở 96 tệp, trong đó khoảng 48 tệp mã không phải test | Xoá ở giai đoạn này (TD-23) |
| `internal/normalize/ocsf`: `ocsf_json` có cả `raw_data` | Dòng gốc nằm hai lần trong `events.norm` và trong kho |
| CI hai job; 54 test tích hợp | Hai lần đỏ ngẫu nhiên (TD-22, TD-25). Đã thấy nguyên nhân trong log, một chỗ còn chờ tái hiện; xem khối 0.7 |

## 3. Làm và không làm

**Làm:**

- Bỏ tenant ở mọi chỗ, thay bằng một `install_id` cho cả bản cài.
- Chốt mọi công thức định danh, kèm giá trị mẫu.
- Một bảng `siem.events`, một schema PostgreSQL `siem`.
- Topic đúng số partition, đúng thời gian giữ, và tiến trình tự kiểm lúc khởi động.
- CI đáng tin.

**Không làm:**

- Cửa HTTP, token, bản chụp nguồn: 1.1 đến 1.3.
- Ngôn ngữ truy vấn và luật. Chưa có chỗ nào trong mã đếm sự kiện, nên giai đoạn này chỉ chốt quy tắc "đếm theo `event_id` khác nhau" và viết bài thử; phép đếm thật ở 1.5 và 1.6.
- Bỏ `alertcase`, đổi tên target: 1.9. Ở đây nó chỉ mất cột tenant và đổi schema.
- Việc đối soát và đọc bù: 2.1. Ở đây chỉ có ba cột và con số "lần đọc bù" trong token.
- Dừng ghi khi topic đầy 90%: 2.2. Bốn cột toạ độ GeoIP: 3B.3. Connector: 6.3, công thức thì có từ bây giờ.
- Hai bản sao ClickHouse: 4.2. Lab vẫn một bản.

## 4. Đi theo một ví dụ

Một dòng `sshd` tới cửa syslog TLS. `normalizer` bị giết đúng lúc xấu nhất. Sau đó có người xoá rồi tạo lại topic. Nhắc lại: topic chia thành nhiều partition, và offset là số thứ tự của bản ghi trong một partition.

```text
1. Nguồn web-01 gửi bản ghi thứ 41 của kết nối 019ae0c4-…
   "Failed password for root from 203.0.113.9 port 51122 ssh2"

2. ingest: nguồn lấy từ chứng chỉ của kết nối            → source_id=web-01, source_auth=mtls
   event_id = 16 byte đầu của SHA-256(siem-v2, syslog, install_id, web-01, mã kết nối, 41)
                                                          → 6aa7d8d9e6c78289694051300d93f900
   ghi ingest.raw, không khoá, rải đều                    → lần này là partition 7

3. normalizer đọc partition 7, chuẩn hoá, ghi events.norm vào ĐÚNG partition 7
                                                          → offset 120
   bị kill -9 trước khi commit offset của ingest.raw
   bản khác đọc lại cùng bản ghi, ghi lần nữa             → offset 121, vẫn event_id 6aa7…

4. event-sink gom offset 120 đến 219 thành một khối
   token = SHA-256(block-v2, topic_id, 7, 120, 219, shard 0, đọc bù 0)
                                                          → b1279aba…a75b42
   khai dải [120..219] vào metadata của offset TRƯỚC khi ghi. Ranh giới khối do thời gian gom
   quyết định, nên chết rồi chạy lại mà không có lời khai này thì ra khối khác, token khác
   INSERT 100 dòng vào siem.events, rồi commit 220

5. Đếm trong kho
   count()              where event_id = 6aa7…            → 2 dòng (offset 120 và 121)
   uniqExact(event_id)  where event_id = 6aa7…            → 1 sự kiện. ĐÚNG

6. Có người xoá và tạo lại topic events.norm. Offset đếm lại từ 0
   event-sink thấy topic_id đã đổi                        → thoát, lỗi nêu tên topic
   khởi động lại, tới một lúc lại có khối offset 120 đến 219
   token tính với topic_id mới                            → 06c97096…b73cbe, khác bước 4
                                                          → ClickHouse nhận, đủ 100 dòng
```

- Nhánh chạy: xử lý lại (bước 3) và topic mới (bước 6).
- Nhánh không chạy: topic lỗi, vì mọi bản ghi đều đọc được; ClickHouse bỏ khối trùng, vì không khối nào bị gửi lại y hệt.
- Với mã hôm nay, bước 6 cho token **trùng** với bước 4. ClickHouse trả "thành công" và bỏ im lặng 100 dòng mới.

## 5. Các lát, theo thứ tự làm

Bắt đầu từ 0.7, vì mọi khối sau dựa vào CI để biết mình có làm hỏng gì không. Mã khối giữ nguyên theo kế hoạch.

| Khối | Lát | Vì sao phải là bây giờ | Cần trước | Trả nợ | Số ticket dự kiến |
|---|---|---|---|---|---|
| 0.7 | CI đáng tin | CI đỏ ngẫu nhiên thì không ai còn tin CI | G0-14 | TD-22, TD-25 | 3 |
| 0.2 | Công thức định danh | Đổi công thức là mọi `event_id` cũ mất nghĩa | G0-1, G0-5, G0-6 | | 2 |
| 0.1 | Bỏ tenant, thêm `install_id`, một bảng, một schema | `tenant_id` đứng đầu khoá sắp xếp; đổi khoá là chép lại cả bảng | 0.2, 0.7, G0-7 đến G0-11 | TD-02, TD-23 | 5 |
| 0.3 | Vị trí Kafka trong từng dòng | Dòng cũ không có vị trí thì không đối soát được | 0.1 | TD-20 | 2 |
| 0.4 | Token khối ghi | Tạo lại topic là dữ liệu mới bị ClickHouse bỏ im lặng | 0.2, 0.3 | TD-17 | 2 |
| 0.5 | Topic và kiểu cài | Giảm partition là phải tạo topic mới; `events.norm` đang giữ 24 giờ, kho chết lâu hơn là mất | 0.1, 0.4, G0-12, G0-13 | TD-18, TD-21 | 4 |
| 0.6 | `/readyz` | Có ba bản `ingest` thì Kafka nghẽn làm cả ba cùng bị loại | 0.5 | TD-19 | 2 |

LLD 02 tách thành 24 ticket, thứ tự và lý do ở [mục 8 của nó](../thiet-ke/02-chot-hop-dong-du-lieu.md#8-chuyển-đổi).

### 0.7 CI đáng tin

**Việc:** Sửa gốc hai lần CI đỏ ngẫu nhiên, sửa thông điệp `depguard` còn trỏ ADR cũ, sửa comment sai trong `internal/normalize/service.go`. Đã đọc log của cả hai lần đỏ:

| Nợ | Đoán trước đây | Log cho thấy |
|---|---|---|
| TD-22, `TestService_StopDuringOutage` | Chưa rõ | Đỏ sau 3,3 giây, ở bước **chuẩn bị**: `ProduceSync` trả `UNKNOWN_TOPIC_OR_PARTITION`. `testkit.Topic` trả về ngay khi controller tạo xong topic, còn broker được hỏi kế tiếp chưa biết nó. `franz-go` bỏ cuộc sau bốn lần thử lại. Không liên quan tới việc tắt hay mất kết nối |
| TD-25, ba test ở hai gói | Lab báo sẵn sàng quá sớm | **Không phải.** Cả ba broker đã khoẻ. 20 giây sau khi test chạy, tiến trình Java của `kafka-1` chết với `__gnu_cxx::recursive_init_error`; `restart: "no"` nên nó nằm im, các test sau đỏ theo |

Dấu hiệu của TD-25 khớp [lỗi 618 của snappy-java](https://github.com/xerial/snappy-java/issues/618): trên Alpine, hai luồng cùng nạp thư viện nén lần đầu thì tiến trình chết. [Bản vá](https://github.com/xerial/snappy-java/pull/632) có từ 1.1.10.8. Kafka 4.4.0 [đóng kèm 1.1.10.7](https://github.com/apache/kafka/blob/4.4.0/gradle/dependencies.gradle); Kafka 4.3.2 [đóng kèm 1.1.10.11](https://github.com/apache/kafka/blob/4.3.2/gradle/dependencies.gradle). Phía gửi snappy chỉ có thể là test: hai chỗ tạo client bằng `kgo.NewClient` trần, mà mặc định của `franz-go` là snappy. Mã sản phẩm dùng zstd.

Đã tái hiện ngày 23/12/2026 bằng thư viện nằm trong image: bản kèm Kafka 4.4.0 chết 25 trên 520 lần, bản kèm 4.3.2 chết 0 trên 520 ([số đo](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md#2-kafka-và-snappy-td-25)).

**Chỗ chạm:** `internal/platform/testkit/testkit.go`, `internal/platform/kafkax/kafkax.go`, bốn tệp test tích hợp có client trần (`ingest/gateway`, `normalize`, `sink`, `alertcase`), `deploy/lab/compose.yaml`, `.github/workflows/ci.yml`, `.golangci.yml`, `internal/normalize/service.go`.

**Hợp đồng:**

- `testkit.Topic` chỉ trả về khi **mọi** broker đều thấy topic có bản chính và đủ bản sao.
- `testkit.Producer(t)`, `testkit.Consumer(t)`, `testkit.Admin(t)` là cách duy nhất để test chạm Kafka; `forbidigo` cấm `kgo.NewClient` ngoài `kafkax` và `testkit`.
- `kafkax.NewProducer` đặt `UnknownTopicRetries(-1)`: broker chưa biết topic thì thử lại mãi, không bỏ bản ghi. Hôm nay một bản ghi syslog gặp lỗi đó là mất, chỉ còn một số đếm.
- CI chạy tay nhận `repeat`: một lần bấm chạy job tích hợp N lần song song. Phải nằm trong một lần chạy, vì `concurrency` hiện tại huỷ lần chạy cũ khi có lần mới.
- Lab và CI dùng `apache/kafka:4.3.2`, ghim bằng mã băm ([ADR-0038](../adr/0038-kafka-4-3-2.md)). Chương trình tái hiện lỗi snappy vào repo, chạy tay trước mỗi lần đổi phiên bản Kafka.
- Khi hỏng, CI in thêm `docker compose ps -a` để thấy container nào chết với mã nào.
- `KAFKA_LOG_DIRS=/var/lib/kafka/data`. Log của CI cho thấy broker đang ghi vào `/tmp/kafka-logs`, ngoài volume: tạo lại container là mất sạch topic.
- `.golangci.yml`: sửa ADR-0004 thành ADR-0021, bỏ các nhóm luật cho gói không còn trong thiết kế (Registry, Fleet Manager, Platform Monitor…).
- Comment trong `normalize/service.go` nói "kho bỏ được bản trùng" là sai: hai lần ghi nằm ở hai offset nên thành hai khối khác nhau. Sửa thành "kho có dòng trùng, phép đếm theo `event_id` vẫn đúng".

**Khi hỏng:** `testkit.Topic` hỏi từng broker, nên broker chết giữa chừng thì test dừng ngay với câu "broker kafka-1 không trả lời", thay vì ba test khác lần lượt hết hạn chờ.

**Test:** `TestTopic_VisibleOnEveryBroker`: tạo topic rồi hỏi riêng từng broker, lặp 200 lần. `TestProducer_UnknownTopicThenCreated`: ghi trước khi topic có, tạo topic, bản ghi vẫn tới.

**Bài học Go:** đọc log để tìm gốc trước khi thêm `sleep`. `testing/synctest` (đồng hồ giả, như `jest.useFakeTimers` nhưng cho cả goroutine) trị test chập chờn **vì thời gian**; hai lỗi này không thuộc loại đó nên nó không giúp. Nó sẽ dùng ở 0.6.

**Xong khi:** chạy tay với `repeat=20` thì cả 20 job xanh ở lần đầu.

### 0.2 Công thức định danh

**Việc:** Viết lại `internal/ids` theo [ADR-0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md) và [ADR-0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md) mục 1, 5 và 6. Hàm mới đứng cạnh hàm cũ; hàm cũ bị xoá khi 0.1 và 0.4 đã chuyển hết người gọi.

**Chỗ chạm:** `internal/ids/ids.go`, `ids_test.go`, `testdata/ids.json` (mới).

**Hợp đồng:** Mỗi phần được ghi là 4 byte độ dài (big-endian) rồi tới chính nó. Chữ là UTF-8 nguyên văn, số và thời điểm là 8 byte big-endian, thời điểm tính bằng mili giây epoch, UUID và băm là byte thô.

```go
type (
    EventID  [16]byte
    SignalID [16]byte
    AlertID  [32]byte // String() ra 64 ký tự hex
)

// EntityField là một trường thực thể của luật; luật khai một hoặc hai trường (ADR-0034).
// Các hàm dưới tự xếp theo Name, nên thứ tự khai trong tệp luật không đổi được khoá.
type EntityField struct{ Name, Value string }

func HTTPEventID(install uuid.UUID, sourceID, batchID string, line uint64, content []byte) EventID
func SyslogEventID(install uuid.UUID, sourceID, connID string, record uint64) EventID
func ConnectorEventID(install uuid.UUID, sourceID, recordID string, content []byte) EventID
func SplitEventID(parent EventID, index uint64) EventID // parser tách một dòng thành nhiều sự kiện, 3B.2
func AuditEventID(install uuid.UUID, seq uint64) EventID // dòng kiểm toán; sự kiện của tín hiệu dùng chính signal_id

func InstantSignalID(install uuid.UUID, ruleID string, event EventID) SignalID
func ScheduledSignalID(install uuid.UUID, ruleID string, entity []EntityField, windowStart time.Time) SignalID
func NewAlertID(install uuid.UUID, ruleID string, entity []EntityField, start time.Time) AlertID // start: đầu cửa sổ, hoặc đầu khoảng gộp

func BlockToken(topicID [16]byte, partition int32, first, last int64, shard, refill uint32) string // 64 ký tự hex
```

Không hàm nào trả lỗi: mọi giá trị đều băm được. Luật tức thời gặp thực thể rỗng thì truyền một trường tên `event_id`, giá trị là mã sự kiện dạng hex. HEC và OTLP dùng `HTTPEventID`. Giá trị mẫu, tính độc lập bằng Python, với `install_id` ở mục 1, nguồn `web-01`, dòng log ở mục 4:

| Hàm | Đầu vào còn lại | Kết quả |
|---|---|---|
| `SyslogEventID` | kết nối `019ae0c4-7b1e-7c55-9f3e-5d1a2b3c4d5e`, bản ghi 41 | `6aa7d8d9e6c78289694051300d93f900` |
| `HTTPEventID` | lô `lo-1`, dòng 0 | `47e681b49c21a7e8e2e840e22fb4b0f3` |
| `HTTPEventID` | như trên, nội dung là `x` | `b9d1b35d20ba1e92dde7d54b0937cc6a` |
| `ConnectorEventID` | nguồn `aws-trail`, bản ghi `evt-7` | `4c895325de0bcf7f9e6da20770a08e91` |
| `SplitEventID` | cha là `event_id` ở hàng đầu, phần tử 1 | `32adac2233a64e1e9cde8f134c19c49e` |
| `InstantSignalID` | luật `ssh-brute-force`, `event_id` ở hàng đầu | `593f485e40bd9805778ebfe49974033e` |
| `ScheduledSignalID` | luật trên, `src_endpoint.ip` = `203.0.113.9`, cửa sổ `2026-12-23T01:00:00Z` | `5ca97bc4ecb635590378105f88b53fc3` |
| `NewAlertID` | như hàng trên | `132311e678e47418eb01ebd1003e6f30d597641cdd382771240597249a90a915` |
| `NewAlertID` | như trên, thêm trường `user.name` = `root`; đưa vào theo thứ tự nào cũng ra kết quả này | `3524ad7f030a966a02ad8d67a64a590ad102176303579883f3d05b8ce8df6067` |
| `NewAlertID` | thực thể rỗng của luật tức thời: trường `event_id`, giá trị là mã ở hàng đầu, cùng giờ | `b39a355c5797d411b04b048b23df0597d3c8d3f734c417b5a9e9468682941d8d` |
| `AuditEventID` | số thứ tự 42 | `cce0ca9fc1f70b0db85028a24bb7579d` |
| `BlockToken` | topic `0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516`, partition 7, 120 đến 219, shard 0, đọc bù 0 | `b1279abaf6bcca19aa21ff7acbecc62c0304c8151078eeedacb6f427d6a75b42` |

**Khi hỏng:** hàm thuần, không phụ thuộc gì. Rủi ro duy nhất là ai đó đổi công thức mà không biết; test mẫu chặn việc đó.

**Test:**

- `TestIDs_Golden_INV11_T27`: mọi hàng của bảng trên.
- `TestHTTPEventID_SameBatchOtherContent_T32`: cùng mã lô, khác nội dung thì khác mã.
- `FuzzParts_Unambiguous_T27`: hai dãy phần khác nhau không bao giờ ra cùng chuỗi byte; mẫu gốc có `("a|b","c")` và `("a","b|c")`.
- `TestEntityOrder_SameKey_INV05`: đảo hai trường thực thể thì khoá không đổi.
- `TestEventID_RetrySameBatch_INV11`: gửi lại lô ba lần, mã không đổi. Connector đọc lại một trang ba lần cũng vậy.

**Bài học Go:** kiểu riêng để trình biên dịch bắt lỗi (`EventID` không truyền nhầm vào chỗ `SignalID` được, dù cùng là 16 byte; TypeScript coi hai kiểu cùng hình là một). Gói `encoding/binary` (`binary.BigEndian.AppendUint32`) và cách `append` dùng lại bộ nhớ. `hash.Hash` là một `io.Writer`. Golden test: so kết quả với giá trị mẫu cố định, như snapshot của Jest nhưng không tự cập nhật.

**Xong khi:** `go test ./internal/ids/ -run 'Golden|T27|T32'` xanh.

### 0.1 Bỏ tenant, thêm `install_id`

**Việc:** Bỏ tenant ở protobuf, kiểu Go, hai lược đồ và `loggen`; mã bản cài thay chỗ nó. Đồng thời gộp bốn đối tượng ClickHouse thành một bảng, vì khoá sắp xếp đằng nào cũng phải đổi. Năm ticket, **mỗi commit đều xanh**, theo nguyên tắc thêm cái mới, chuyển từng người dùng, xoá cuối cùng:

1. `install.id`, `install.profile`, schema `siem`, role `siem_app`, bảng `siem.install`. `alertcase` chuyển sang schema mới, chưa đụng tenant.
2. Bảng `siem.events` theo khoá sắp xếp đã đo trước LLD (mục 8), và hai tài khoản. `event-sink` ghi bảng mới; `chquery.Query` bỏ tham số tenant.
3. `alertcase` bỏ cột tenant, dùng `NewAlertID` mới; khoá topic `alert` thành khoá cảnh báo. Gói này **ở lại tới 1.9**, vì phần thay nó chưa có.
4. Protobuf thêm `install_id`, `source_auth`. `ingest`, `normalizer`, `event-sink` thôi dùng tenant. Bỏ khoá của `ingest.raw` ở đây chứ không đợi 0.5, vì khoá cũ có tenant bên trong.
5. Xoá trường cũ khỏi protobuf (giữ chỗ số và tên), xoá phần khai tenant trong `loggen`, xoá `internal/tenant`, sửa bảng gói trong [kien-truc.md](../kien-truc.md) mục 3.2.

**Chỗ chạm:** `internal/platform/config`, `internal/platform/pgdb/pgmigrate`, `internal/siemctl`, `migrations/`, `internal/storage/chquery`, `internal/sink/{row,writer}`, `internal/alertcase`, `internal/ingest/{envelope,identity,publish}`, `internal/normalize` (gồm `catalog`), `internal/loggen`, `api/proto`, `gen/`, `buf.yaml`.

**Hợp đồng:**

```sql
-- ClickHouse. Rút gọn; cột trích OCSF (user_name, src_ip, process_name…) giữ nguyên như hôm nay.
CREATE TABLE siem.events (
    event_id       FixedString(16),
    source_id      LowCardinality(String),
    source_auth    LowCardinality(String),                -- token | mtls | address
    time           DateTime64(3, 'UTC'),
    received_at    DateTime64(3, 'UTC'),
    ingest_time    DateTime64(3, 'UTC') DEFAULT now64(3, 'UTC'),
    storage_class  UInt8,                                 -- lớp thời hạn, G0-9
    expires_at     DateTime('UTC'),
    parser LowCardinality(String), parser_version LowCardinality(String),
    parse_error LowCardinality(String), time_suspect UInt8,
    src_ip IPv6, dst_ip IPv6,                             -- và các cột trích khác
    raw_data String CODEC(ZSTD(3)), ocsf_json String CODEC(ZSTD(3)), unmapped_json String CODEC(ZSTD(3)),
    INDEX idx_ingest_time ingest_time TYPE minmax GRANULARITY 1,
    INDEX idx_raw lower(raw_data) TYPE text(tokenizer = 'splitByNonAlpha')
    -- topic_id, partition, offset thêm ở 0.3
) ENGINE = ReplicatedMergeTree                          -- một bản sao, Keeper nhúng: ADR-0037
PARTITION BY (storage_class, toDate(received_at))
ORDER BY (toStartOfHour(time), class_uid, source_id, time)   -- G0-8
TTL expires_at DELETE
SETTINGS storage_policy = 'siem_hot', ttl_only_drop_parts = 1,
         fsync_after_insert = 1, fsync_part_directory = 1,   -- không có thì mất điện là mất khối: ADR-0037
         replicated_deduplication_window = 50000,
         replicated_deduplication_window_seconds = 14400;    -- mặc định 3600 sẽ cắt ngắn trần 50.000 khối

CREATE TABLE siem.install (install_id UUID) ENGINE = ReplicatedMergeTree ORDER BY install_id
SETTINGS fsync_after_insert = 1, fsync_part_directory = 1;

-- PostgreSQL
CREATE TABLE siem.install (
    only_row   boolean PRIMARY KEY DEFAULT true CHECK (only_row),   -- đúng một dòng
    install_id uuid NOT NULL,
    profile    text NOT NULL CHECK (profile IN ('single', 'lab', 'cluster')),
    created_at timestamptz NOT NULL DEFAULT now()
);
```

Quyết định nhỏ, không hỏi:

- **Phân vùng theo ngày nhận, không theo giờ sự kiện.** LLD 01 đã thử: một INSERT trải 365 ngày bị ClickHouse từ chối mãi (lỗi 252). Giờ sự kiện do nguồn khai nên trải được 365 ngày; ngày nhận thì tối đa vài ngày khi đang đuổi kịp phần tồn.
- **IP giữ kiểu `IPv6`.** 16 byte, tìm theo dải mạng là so khoảng, giá trị hỏng không vào được. Gói `storage` đổi `::` thành rỗng và `::ffff:1.2.3.4` thành `1.2.3.4` khi đọc. **Cái mất:** địa chỉ `::` thật không phân biệt được với "không có".
- **Một chỉ mục toàn văn**, trên `raw_data`. Loại `text` [đã chính thức từ ClickHouse 26.2](https://clickhouse.com/docs/engines/table-engines/mergetree-family/textindexes). [RFC-0001](../rfc/0001-kho-su-kien-cot-json.md) đã đo: hai chỉ mục tốn 348 MiB cho 10 triệu dòng.
- **Bỏ bốn cột:** `tenant_id`; `cold_at` (tầng lạnh thêm ở 4.5); `ioc_labels`, vì ADR-0032 không ghi nhãn IP xấu vào sự kiện; `ingest_attempt_id`, vì 16 byte ngẫu nhiên không nén được và không ai đọc. `received_at` khác nhau đã đủ phân biệt "gửi lại" với "xử lý lại".
- **Bỏ tầng `cold` khỏi bảng.** Hôm nay nó chỉ là một thư mục **trên cùng ổ đĩa**, nên không tiết kiệm được gì. Mà ClickHouse bắt chính sách lưu mới phải chứa mọi đĩa của chính sách cũ: giữ nó thì tới 4.5 không đổi sang S3 được, chỉ thêm được tầng thứ ba. Mất: không tập được việc chuyển tầng cho tới 4.5, và số ngày ở ổ nóng khác nhau theo lớp cũng chờ tới đó.
- **`expires_at` và TTL có thể chỉ là tạm.** Câu G4-6 đề nghị để `jobs` bỏ cả phân vùng thay cho TTL. Cột phân vùng ở đây hợp với cả hai cách.
- **Lớp thời hạn khai ở từng nguồn** (`storage_class` trong tệp nguồn, thành cột của `siem.sources` ở 1.1). Hôm nay nó gắn với tenant.
- **Hàng đợi của `ingest` chia theo nguồn**, 8 MiB mỗi nguồn, cộng một trần tổng 64 MiB. Một nguồn ồn chỉ làm nghẽn chính nó.
- **`install_id` có ba ca.** Cấu hình có mã, bảng trống: ghi mã của cấu hình. Cả hai trống: `siemctl migrate up` sinh mã và in ra dòng cần chép. Cả hai có mà lệch: lỗi. Tệp cấu hình mẫu của lab và CI ghi sẵn một mã, nên dựng lại lab không đổi `event_id`.
- `install_id` không phải cột trong kho sự kiện, vì mọi dòng cùng một giá trị. Nó nằm ở một bảng một dòng trong ClickHouse, để `event-sink` nhận ra mình đang nối nhầm kho hoặc gắn nhầm ổ trống (ca nano số 5).
- `install.profile` trong cấu hình khác với bảng thì target có nối PostgreSQL từ chối chạy, để không ai hạ kiểu cài bằng một dòng cấu hình.

**Khi hỏng:**

- `install.id` trống thì tiến trình không khởi động. Khác `siem.install` thì mọi target **có** nối PostgreSQL từ chối chạy.
- `ingest` không được nối PostgreSQL (INV-15), `normalizer` và `event-sink` cũng chưa cần. Lệch giữa hai bên thì bên đọc thấy ngay, vì mỗi bản ghi mang `install_id`: nó **dừng, giữ offset**, lỗi nêu hai mã đang lệch. Không đẩy vào topic lỗi, vì đây là cấu hình sai chứ không phải dữ liệu hỏng: một `normalizer` cấu hình sai sẽ đổ hết log tốt vào đó, và topic lỗi chỉ giữ 14 ngày. Lối ra: khai mã lạ vào `install.accept_ids` thì các bản ghi đó được xử lý bình thường, có số đếm (ADR-0036 mục 8). **Cái mất:** một `ingest` cấu hình sai làm cả đường đứng lại chờ người, và Kafka chỉ đệm được trong thời gian giữ của nó. Từ 1.2, bản chụp nguồn mang theo `install_id` nên `ingest` tự từ chối trước khi ghi.
- Bảng thiếu cấu hình fsync thì `event-sink` không khởi động (ADR-0037).
- Keeper nhúng mất dữ liệu: bảng thành chỉ đọc, tìm kiếm vẫn chạy, Kafka đệm phần ghi. Runbook là `SYSTEM RESTORE REPLICA`; đã thử, không mất dòng nào.
- INSERT vắt qua nửa đêm tạo hai mảnh, chết ở giữa rồi ghi lại cùng token: mảnh đã có bị bỏ, mảnh thiếu được thêm. Có test.

**Test:** `TestStartup_InstallID` (ba ca ở trên); `TestStartup_WrongClickHouseVolume`; `TestStartup_TableWithoutFsync_INV01`; `TestSink_KeeperLostThenRestored_INV11`; `TestNormalize_InstallMismatchStops` (dừng, không mất bản ghi nào; khai `accept_ids` rồi chạy lại thì vào kho đủ); `TestIngest_NoisySourceDoesNotBlockOthers`; `TestEvents_RetryAcrossMidnight_INV11`; `TestIngest_SourceFromConnectionNotLog_T01` (dòng log tự khai nguồn khác, không có hiệu lực); `TestStorage_IPMissingVsMapped`; mọi test tích hợp cũ.

**Bài học Go:** refactor lớn theo lỗi biên dịch: đổi chữ ký ở gói dưới cùng, rồi đi theo danh sách lỗi của `go build` tới khi hết. Giống `tsc --noEmit` sau khi đổi một interface, nhưng Go còn bắt cả import thừa.

**Xong khi:** `grep -rni tenant internal cmd api migrations deploy scripts Makefile` chỉ còn các dòng `reserved` trong protobuf, và `make check` xanh.

### 0.3 Vị trí Kafka trong từng dòng

**Việc:** Mỗi dòng trong kho mang `topic_id`, `partition`, `offset` của bản ghi trong `events.norm`. Chốt quy tắc: luật và truy vấn đếm theo `event_id` khác nhau, không theo số dòng.

**Chỗ chạm:** `migrations/clickhouse/0001_events.up.sql`, `internal/sink/row`, `internal/sink/writer`, `internal/platform/kafkax`.

**Hợp đồng:**

```sql
`topic_id`  UUID,
`partition` UInt16,
`offset`    UInt64 CODEC(Delta, ZSTD(1)),   -- hai tên này trùng từ khoá SQL: luôn viết trong dấu backtick
INDEX idx_offset `offset` TYPE minmax GRANULARITY 1
```

- `franz-go` cho mã topic ở `kgo.FetchTopic.TopicID` (mỗi lần đọc) và `kadm.TopicDetail.ID` (khi hỏi thông tin). `kgo.Record` thì không có, mà `kafkax.Poll` đang trả `[]*kgo.Record`. Thêm `func (c *Consumer) TopicID(topic string) (id [16]byte, ok bool)`.
- Một mã cho mỗi topic là đủ trong cả đời client: theo [tài liệu franz-go](https://github.com/twmb/franz-go/blob/v1.22.4/README.md#topic-recreation), client chỉ đọc bản **đầu tiên** của topic mà nó thấy.
- `DeadLetter` đã có tên topic, partition, offset; thêm `source_topic_id`, để đối soát biết "thiếu có lý do".

**Khi hỏng:** broker không trả mã topic (toàn số 0) thì tiến trình không khởi động, vì mã 0 làm token của mọi topic giống nhau.

**Test:** `TestSink_RowCarriesKafkaPosition`. `TestNormalizer_KilledBetweenProduceAndCommit_INV11`: giết ở đúng chỗ đó, kho có dòng trùng, số `event_id` khác nhau vẫn đúng. Cách giết giống `TestSink_KilledAfterInsert` đang có: test tự chạy lại chính nó thành một tiến trình con rồi `kill -9`.

**Bài học Go:** mảng `[16]byte` là giá trị, so bằng `==` và làm khoá map được; slice thì không.

**Xong khi:** test `_INV11` trên xanh, và số byte thật mỗi dòng của ba cột đã ghi vào LLD 02 (đo thử: 2,2 byte).

### 0.4 Token khối ghi

**Việc:** `event-sink` dùng `ids.BlockToken`. Topic bị xoá rồi tạo lại thì **mọi** tiến trình đang đọc hoặc ghi nó thoát thay vì đứng im.

**Chỗ chạm:** `internal/sink/batch/range.go` (bỏ `Range.Token`), `internal/sink/writer`, `internal/sink/service.go`, `internal/ingest/publish`, `internal/normalize/service.go`, `internal/platform/{kafkax,errclass}`.

**Hợp đồng:** token của đường thường có số lần đọc bù bằng 0. Lần bù thứ n của 2.1 dùng số n, tăng dần, không bao giờ dùng lại. Lỗi `UNKNOWN_TOPIC_ID` thành `kafkax.ErrTopicRecreated`, cho cả lúc đọc lẫn lúc ghi, nhóm lỗi `Bug`: dừng tiến trình.

**Khi hỏng:**

- `franz-go` không đọc hay ghi nhầm sang topic mới, nhưng cũng không phải lúc nào cũng báo: topic bị xoá hơn 20 giây rồi mới tạo lại thì bên đọc im lặng mãi (đã đo). Nên siem-go tự hỏi lại mã topic mỗi 10 giây, thấy đổi thì thoát với lỗi nêu tên topic và để bên quản lý tiến trình khởi động lại.
- Phía ghi cũng vậy. Không xử lý thì `ingest` vẫn đọc socket mà mọi bản ghi syslog sau đó mất, chỉ còn một số đếm; còn `normalizer` thử lại mãi.
- Topic bị xoá mà chưa ai tạo lại: `UnknownTopicRetries(-1)` của 0.7 khiến bên ghi chờ, bộ đệm đầy rồi `ingest` ngừng đọc socket. Không bỏ bản ghi nào.
- Offset đã commit: Kafka xoá chúng khi topic bị xoá và từ chối commit tới muộn (đã đo), nên lần chạy sau đọc từ đầu topic mới.
- **Cái mất:** bản ghi chưa đọc của topic cũ mất cùng topic. Không token nào cứu được; đó là lệnh xoá dữ liệu.

**Test:** `TestSink_TopicRecreated`: ghi 100 dòng, xoá và tạo lại topic cùng tên, ghi 100 dòng khác ở cùng offset, kho có đủ 200. `TestIngest_TopicRecreated` và `TestNormalizer_OutputTopicRecreated`: tiến trình thoát, lỗi nêu tên topic. `TestSink_RefillTokenAccepted`: cùng khối, số lần đọc bù 1, ClickHouse nhận. `TestSink_KilledAfterInsert` (đang có) vẫn xanh: cùng khối, cùng token, bị bỏ.

**Bài học Go:** lỗi canh gác (`errors.Is`) để tầng trên quyết "thử lại" hay "thoát" mà không phải đọc chuỗi lỗi.

**Xong khi:** `TestSink_TopicRecreated` xanh.

### 0.5 Topic và kiểu cài

**Việc:** Năm topic đúng [ADR-0021](../adr/0021-kafka-la-diem-ben.md): 12 partition, hai topic chính giữ 72 giờ **theo dung lượng**. Tiến trình từ chối topic sai cấu hình (F-14). Bỏ `signals` và `sink.watermark`.

**Chỗ chạm:** `internal/platform/kafkax/topics.go` (mới), `internal/siemctl`, `internal/app`, `internal/sink`, `internal/normalize/service.go`, `scripts/lab-topics.sh` (xoá), `scripts/lab-check.sh` (phần kiểm topic dời sang sau `migrate`), `Makefile`, `.github/workflows/ci.yml`, `api/proto/siem/{sink,signal}` (xoá).

**Hợp đồng:** danh sách topic nằm **một chỗ**, trong Go. `siemctl migrate up` tạo và áp cấu hình từ đó; bước kiểm lúc khởi động so với cùng danh sách. Không bao giờ tự thêm partition.

```yaml
install:
  id: 6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10
  profile: lab        # single | lab | cluster
  design_eps: 5       # tải thiết kế, và
  design_log_bytes: 310   # độ dài trung bình một dòng log: hai số để tính retention.bytes
  accept_ids: []      # mã bản cài lạ mà người vận hành cho qua, ADR-0036 mục 8
kafka:
  topic_prefix: ""    # ghép trước mọi tên topic và nhóm đọc; để nhiều bản cài hay nhiều bài thử dùng chung một Kafka
```

| Topic | Partition | Khoá | Giữ |
|---|---|---|---|
| `ingest.raw` | 12 | Không có, với cả HTTP và syslog; producer rải đều theo từng lô | 72 giờ theo byte, tối đa 7 ngày |
| `events.norm` | 12 | Như bản ghi vào; `normalizer` chỉ định **đúng số partition** của bản ghi vào | Như trên |
| `alert` | 6 | Khoá cảnh báo | 7 ngày, tối đa 8 MB mỗi partition ở lab, 1 GB ở 1.000 EPS |
| `ingest.raw.dlq`, `events.norm.dlq` | 3 | Như bản ghi vào: không có thì rải | 14 ngày, tối đa 16 MB mỗi partition ở lab, 2 GB ở 1.000 EPS |

Topic lỗi có trần byte vì parser hỏng là **mọi** bản ghi chảy vào đó. **Cái mất:** đầy thì bản ghi lỗi cũ nhất bị xoá trước 14 ngày; số đếm vẫn còn, và đối soát (2.1) báo thành khoảng hở.

`normalizer` dùng chung một producer cho `events.norm` và topic lỗi, nên cách chọn partition phải khai **theo topic**: chỉ định đúng số cho `events.norm`, cách thường cho topic lỗi. Dùng chung một cách thì bản ghi hỏng ở partition 11 trỏ vào partition không có của topic lỗi và kẹt cả lô.

`retention.bytes = design_eps × 259.200 giây × byte trên đĩa mỗi sự kiện ÷ 12`. Byte trên đĩa lấy từ [số đo](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md#3-byte-trên-đĩa-kafka), với `L` là `design_log_bytes`:

| `design_eps` | `ingest.raw` | `events.norm` |
|---|---|---|
| Dưới 100 | (160 + L) ÷ 0,95 | (650 + L) ÷ 1,3 |
| Từ 100 | (160 + L) ÷ 1,5 | (650 + L) ÷ 2,1 |
| Từ 1.000 | (160 + L) ÷ 3,2 | (650 + L) ÷ 4,6 |

Mỗi bậc dùng hệ số đo ở chỗ nén kém nhất của bậc, nên sai thì sai về phía giữ dư. Bậc đầu đo ở 8 EPS, khi gần như mỗi lô chỉ có một bản ghi. 160 và 650 là phần vỏ mà siem-go thêm vào mỗi bản ghi.

| Tải, độ dài dòng | `ingest.raw` mỗi partition | `events.norm` mỗi partition | Cả hai, mỗi broker |
|---|---|---|---|
| 5 EPS, 310 byte (lab) | 53 MB | 80 MB | 1,6 GB |
| 5 EPS, 1.000 byte | 132 MB | 137 MB | 3,2 GB |
| 1.000 EPS, 310 byte | 3,2 GB | 4,5 GB | 92 GB |
| 1.000 EPS, 1.000 byte | 7,8 GB | 7,7 GB | 187 GB |

Hai số này **không có mặc định**: thiếu thì `siemctl migrate up` báo lỗi. Một mặc định im lặng sẽ thành lời hứa 72 giờ sai mà không ai biết. Tệp cấu hình mẫu của lab ghi sẵn 5 và 310.

Hai điều làm 72 giờ co lại, và cả hai phải in ra cùng con số:

- **Tải vượt mức thiết kế.** Đoạn cũ bị xoá kể cả khi chưa ai đọc, cho tới khi 2.2 thêm mức dừng ghi 90%. Tải không rải đều cũng vậy, vì mỗi partition có trần riêng; bỏ khoá syslog (G0-12) đã gỡ nguyên nhân lớn nhất.
- **Dòng log dài hơn mức khai.** Lab khai 310 byte; log Windows thường dài hơn nhiều lần, và 72 giờ ngắn lại đúng theo tỉ lệ đó. Từ 2.2, trang sức khoẻ hiện số giờ **thật** đang giữ được.

`segment.bytes` bằng 1/8 của `retention.bytes`, từ 1 MB tới 1 GB, vì [Kafka xoá nguyên từng tệp](https://kafka.apache.org/43/configuration/topic-configs/): để mặc định 1 GB thì một partition đặt 53 MB vẫn phình tới 1 GB.

| Kiểm lúc khởi động | `single` | `lab`, `cluster` |
|---|---|---|
| Số bản sao, `min.insync.replicas` | 1, 1 | Ít nhất 3, ít nhất 2 |
| `unclean.leader.election.enable` | `false` | `false` |
| `flush.messages` | 1 | Không kiểm; 4.1 đo rồi quyết |
| Số partition; hai topic chính bằng nhau; `retention.bytes` không nhỏ hơn mức tính ra | Có | Có |

Bỏ `sink.watermark` gồm: gói `internal/sink/watermark`, cổng chờ trước INSERT trong `writer.go`, lời chào lúc tắt và `InstanceID` trong `service.go`, số đo `siem_sink_watermark_lag_seconds`, `api/proto/siem/sink`, và tám test của nó: bảy test của gói đó cùng `TestWrite_WaitsForWatermarkGate`. `TestSink_GracefulStopAndWatermark` **không** bỏ mà tách: nửa canh tắt êm (đang INSERT thì ghi xong, commit rồi mới thoát) thành `TestSink_GracefulStop`. Không ai đọc topic đó. Việc nó định bảo vệ (luật không đọc trước một INSERT đang dở) nay do khoảng lùi 2 phút của [ADR-0027](../adr/0027-luat-theo-lich-nhieu-ban.md) lo, còn một INSERT bị giới hạn 30 giây.

**Khi hỏng:**

- Kafka chết lúc khởi động: chưa kiểm được thì thử lại, không thoát, và `/readyz` vẫn 200. `ingest` mở cổng, nhận kết nối nhưng **chưa đọc** cho tới khi bước kiểm đạt; log chờ ở phía người gửi. Không làm vậy thì Kafka vừa sống lại là log được ghi vào một topic một bản sao trước khi ai kịp kiểm.
- Bản ghi quá 1 MiB ở `normalizer`: là lỗi dữ liệu, vào topic lỗi (chỉ lý do và vị trí, vì topic lỗi cùng trần). Hôm nay nó bị thử lại mãi và kẹt cả partition. Trần của client đặt bằng trần của broker.
- Kafka chậm: bộ đệm producer có trần byte. Đầy thì syslog ngừng đọc socket, người gửi tự chờ.
- Kiểu cài `single`: dòng log khởi động và `/readyz` ghi "bản cài này không chịu được mất máy".

**Test:** `TestTopicCheck_RejectsWeakTopic_F14` (bảng: 1 bản sao, `min.insync.replicas=1`, sai số partition, giữ thiếu; mỗi hàng lỗi nêu tên topic, giá trị đang có, giá trị cần); `TestNormalizer_KeepsPartition` và `TestNormalizer_BadRecordFromLastPartition` (bản ghi hỏng ở partition 11 vẫn vào topic lỗi, offset đi tiếp); `TestNormalizer_RecordTooLarge`; `TestIngest_OneConnectionSpreads` (một kết nối syslog gửi khoảng 4 MB, ít nhất 10 trong 12 partition có bản ghi); `TestRetentionBytes` (bốn hàng của bảng trên, và thiếu một trong hai số thì lỗi); `TestProducer_BufferIsBounded_INV10`; `TestApp_KafkaDownAtStart` (bật lại với topic một bản sao: không bản ghi nào được ghi, tiến trình thoát).

**Bài học Go:** struct và slice làm bảng cấu hình thay cho script shell; phép tính có kiểu bắt được nhầm đơn vị.

**Xong khi:** đặt `events.norm` còn 1 bản sao, chạy với `profile=cluster`, tiến trình thoát khác 0 và lỗi có chữ `events.norm`.

### 0.6 `/readyz` không hạ vì hệ khác

**Việc:** `/readyz` chỉ trả lời "tiến trình này nhận việc được không". Kafka, ClickHouse hay PostgreSQL chết thì vẫn 200.

Hôm nay bốn chỗ hạ nó: `watchKafka` ở `ingest/gateway.go`, `sink/dependencies.go`, `normalize/service.go`, `alertcase/consume/consume.go`. Sửa **cả bốn**, không riêng cửa nhận: `/readyz` là của cả tiến trình, nên với `-target=all` thì ClickHouse chết cũng làm cửa nhận bị loại.

**Chỗ chạm:** bốn tệp trên, `internal/platform/health`.

**Hợp đồng:** 503 chỉ khi đang tắt, target chưa khởi động xong, hoặc cổng của **chính nó** hỏng. Chờ Kafka để kiểm topic không tính là "chưa khởi động xong". Từ 1.2 thêm "chưa có bản chụp nguồn nào" và "đĩa của máy này không ghi được" (ADR-0029). Trạng thái của hệ khác nằm trong thân trả lời và trong số đo, không nằm trong mã trả lời:

```json
{"status": "ready", "profile": "lab", "dependencies": {"kafka": "down", "clickhouse": "up"}}
```

Số đo `siem_dependency_up{target, dependency}` nhận 0 hoặc 1. **Cái mất:** ai đang nhìn `/readyz` để biết kho chết thì phải chuyển sang số đo này.

**Khi hỏng:** Kafka nghẽn thì cửa syslog vẫn nhận kết nối, đệm đầy rồi ngừng đọc; dữ liệu chờ ở phía người gửi. Cửa HTTP trả 503 kèm `Retry-After` từ 1.3.

**Test:** `TestReadyz_KafkaStalled60s` (đồng hồ giả) và bài 5 ở mục 7 trên Kafka thật; `TestReadyz_StoreDown` với `-target=all`; `TestHealthz_NeverAsksDependencies` (**ca nano số 22**: cả ba hệ treo, `/healthz` trả lời dưới 50 ms); `TestReadyz_ShuttingDown503`. Sửa các test cũ đang khẳng định điều ngược lại, như `TestSink_StoreOutage`.

**Bài học Go:** `testing/synctest`: 60 giây trôi trong vài mili giây, và `synctest.Wait` chờ mọi goroutine đứng yên nên không cần `sleep`.

**Xong khi:** Kafka nghẽn 60 giây, `curl /readyz` vẫn 200.

## 6. Trần

| Trần | Giá trị | Chạm thì sao | Số từ đâu |
|---|---|---|---|
| Kafka trên đĩa, lab | Khoảng 2 GB mỗi broker: 1,6 cho hai topic chính, 0,2 cho đoạn đang ghi dở, 0,15 cho ba topic còn lại | Đoạn cũ bị xoá dù chưa đọc; dừng ghi trước lúc đó là việc của 2.2 | ADR-0030 |
| Thời gian giữ của lab, dòng log 310 byte | 72 giờ ở 5 EPS, 45 giờ ở 8 EPS, khoảng 70 phút ở 1.000 EPS | Như trên | Tính từ số đo |
| Một bản ghi Kafka | 1 MiB | `ingest`: mất, có số đếm. `normalizer`: vào topic lỗi | Đang có trong `lab-topics.sh` |
| Hàng đợi của một nguồn trong `ingest` | 8 MiB | Ngừng đọc socket của nguồn đó | Đang có, hôm nay tính theo tenant |
| Bộ đệm producer | 64 MiB mỗi tiến trình | Chặn người ghi: `ingest` ngừng đọc socket, `normalizer` ngừng đọc Kafka | Đoán, chờ đo |
| Gom của producer | 20 ms | Gửi đi | ADR-0021 |
| Cửa sổ nhớ token | 50.000 khối: 2,3 giờ nếu 12 partition xả mỗi 2 giây | Khối gửi lại thành dòng trùng; `event_id` vẫn giữ phép đếm đúng | ADR-0025; ClickHouse còn một trần theo thời gian, đặt 4 giờ |
| Một INSERT | 30 giây | Thử lại cùng token | Đang có trong `writer.go` |
| Phân vùng mỗi INSERT | 100, mặc định của ClickHouse | Lỗi 252; nhiều nhất là 8 ngày nhận × 8 lớp = 64 | Tính |
| Lớp thời hạn | 8 | Tệp nguồn khai lớp thứ 9 bị từ chối | Đang có trong `normalize/catalog` |

## 7. Bài thử để thoát giai đoạn

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | Mọi test Kafka cũ xanh sau khi đổi hợp đồng | `make lab-up && make migrate && make test-integration` | Không bài thử hành vi Kafka nào bị bỏ, trừ tám bài về watermark nêu ở 0.5 | |
| 2 | CI xanh 20 lần liền | Chạy tay với `repeat=20` | 20 job xanh ở lần đầu, không bấm chạy lại | |
| 3 | Giết `normalizer` giữa lúc ghi `events.norm` và commit | `TestNormalizer_KilledBetweenProduceAndCommit_INV11` | Kho có dòng trùng; số `event_id` khác nhau bằng số đã gửi | INV-11 |
| 4 | Xoá rồi tạo lại topic cùng tên | `TestSink_TopicRecreated` | Tiến trình thoát rồi chạy lại; dữ liệu mới vào kho đủ | INV-11 |
| 5 | Kafka nghẽn 60 giây trong lúc `loggen` vẫn gửi | Lệnh ở mục 1. Chạy trên mã cũ trước và phải thấy **đỏ**, để biết bài này đo đúng thứ cần đo | `/readyz` và `/healthz` 200 suốt; sau đó số `event_id` khác nhau trong kho bằng số `loggen` đã gửi | Ca nano 22 |
| 6 | Topic có 1 bản sao ở kiểu cài ba máy | Lệnh ở mục 1 | Mã thoát khác 0, lỗi nêu tên topic | F-14 |
| 7 | Mọi công thức có giá trị mẫu cố định | `go test ./internal/ids/` | Khớp bảng ở 0.2 | INV-11, T-27, T-32 |

Bài 2 không chứng minh hết chập chờn: một lỗi xảy ra 1 trên 10 lần vẫn lọt qua 20 lần với xác suất 12%. Cái đáng tin là đã tìm ra gốc; 20 lần chỉ để bắt lỗi thứ ba.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

**Rủi ro:**

- **0.1 chạm khoảng 48 tệp mã, 96 tệp nếu kể cả test, migration và script, với gần 750 chỗ nhắc tenant.** Giảm bằng năm ticket ở trên, mỗi ticket xanh riêng.
- **Số byte mỗi sự kiện mới đo bằng `loggen`, dòng log trung bình 310 byte.** Log Windows thật dài hơn nhiều, nên "72 giờ" sẽ ngắn lại theo. Số thật đo ở 5.4; tới 2.2 thì có số đo phần đã đầy.
- **Bản ghi syslog bị Kafka từ chối hẳn (ví dụ quá 1 MiB) vẫn là mất**, chỉ còn số đếm và dòng log. Syslog không có chỗ trả lời người gửi. Giai đoạn này chỉ bịt nhánh "topic chưa thấy".

**Đã thử ngày 23/12/2026**, cách đo và giới hạn ở [báo cáo](../nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md):

| Câu hỏi | Kết quả | Dẫn tới |
|---|---|---|
| Broker 4.4.0 chết vì snappy có tái hiện được không? | Có: 25 trên 520 lần; 4.3.2: 0 trên 520. Gửi qua mạng thì chưa trúng lần nào | ADR-0038 |
| Kafka 4.3.2 có nhận mọi cấu hình bền của ADR-0021 không? | Có, giống 4.4.0, kể cả ELR (cơ chế nhớ bản sao đủ dữ liệu) | Như trên |
| Hệ số nén thật ở 8 và 1.000 EPS? | 0,95 và 1,3 ở 8 EPS; 3,2 và 4,6 ở 1.000 EPS | Bỏ hệ số 4, tính theo bảng ở 0.5 |
| ClickHouse với Keeper nhúng có chịu được mất điện như `MergeTree` không? | Hai engine như nhau: không fsync thì đều mất gần hết khối vừa ghi, có fsync thì đều không mất. Không lần nào thành chỉ đọc | ADR-0037 |
| Keeper nhúng mất dữ liệu thì sao? | Bảng chỉ đọc; `SYSTEM RESTORE REPLICA` cứu được, không mất dòng nào; token cũ bị quên | Runbook ở 0.1 |
| Khoá sắp xếp nào? | Khoá A chậm hơn quá 2 lần ở một câu trong chín | Giữ khoá A |
| Ba cột vị trí tốn bao nhiêu, chỉ mục trên `offset` có ích không? | 2,2 byte mỗi dòng; bỏ được 97% số dòng | Giữ thiết kế 0.3 |
| `buf` mức `WIRE_JSON` cho xoá trường đã giữ chỗ? | Có; quên giữ chỗ thì báo lỗi | Giữ thiết kế 0.1 |

**Đã thử khi viết LLD 02**, cùng ngày, [báo cáo riêng](../nghien-cuu/2026-12-23-do-khi-viet-lld-02.md):

| Câu hỏi | Kết quả | Dẫn tới |
|---|---|---|
| Khối gửi lại sau khi đã ghi được một phần phân vùng | Đủ, không trùng, kể cả khi `kill -9` giữa INSERT | Giữ thiết kế |
| Xoá topic lúc `event-sink` đang tắt | Kafka xoá luôn offset; bật lại thì đọc đủ từ đầu | Giữ thiết kế |
| Mất điện khi mảnh cũ đã bị dọn sau lúc gộp | Mất toàn bộ phần đã gộp; bật fsync cho lúc gộp thì mất 0 | Thêm `min_rows_to_fsync_after_merge = 1` |

## 9. Câu cần chốt khi grill

### Vòng 1: đã chốt (ddevtk, 23/12/2026)

| Câu | Chốt | Đã loại | Cái mất |
|---|---|---|---|
| **G0-1.** Mã sự kiện cho connector, HEC, OTLP, dòng bị tách | Connector băm mã bản ghi của hãng cùng nội dung; HEC và OTLP dùng công thức HTTP; mã con băm từ mã cha và số thứ tự | | Bên gửi HEC, OTLP không có mã lô thì gửi lại thành hai sự kiện; trang nguồn đếm và báo |
| **G0-2.** Thực thể rỗng | Không áp thời gian nguội. Ở luật tức thời, lấy `event_id` làm thực thể | | Luật theo lịch: tới 288 cảnh báo mỗi ngày. Luật tức thời quá rộng: một cảnh báo mỗi sự kiện, tới trần mỗi phút |
| **G0-3.** Số bị thiếu | Chưa đọc hết: lỗi. Đọc hết nhưng quá số nhóm: trả nhóm giữ được kèm cờ; luật vẫn cảnh báo cho các nhóm đó và ghi khoảng hở. Danh sách bị cắt: cờ | Quá số nhóm cũng là lỗi: kẻ tấn công đẻ thêm tên giả là làm mù được luật | Câu `stats` quá rộng không có số tạm; chạm trần nhóm thì phải đọc hai lần |
| **G0-4.** Toạ độ GeoIP | Thêm bốn cột ở 3B.3 | | Bốn cột số thực; toạ độ chỉ đúng cỡ thành phố |
| **G0-5.** Đường đi của tín hiệu | Xét ngoại lệ, ghi tín hiệu vào `events.norm`, rồi mở giao dịch cảnh báo. Một tín hiệu có thể có nhiều dòng, đọc dòng mới nhất | | `jobs` thành người ghi thứ hai của `events.norm`; Kafka chết thì luật theo lịch dừng theo |
| **G0-6.** Cỡ `alert_id` | 32 byte, cả token khối ghi | 16 byte: phải sửa ràng buộc, API, hợp đồng | Mã cảnh báo dài gấp đôi |
| **G0-7.** Phá sạch hay chuyển dần | Phá sạch: sửa thẳng migration cũ, giữ chỗ số và tên trường protobuf, `buf` từ `FILE` sang `WIRE_JSON` | Chuyển dần: đằng nào cũng phải chép cả bảng, `tenant_id` nằm mãi trong hợp đồng | Mọi log trong lab; `buf` thôi báo khi xoá cả một message |
| **G0-9.** Thời hạn giữ theo nguồn | Phân vùng theo (lớp thời hạn, ngày nhận), tối đa 8 lớp | Một thời hạn chung: sau này muốn theo nguồn thì phải chép cả bảng | Đổi thời hạn chỉ áp cho log mới, nên rút ngắn không giải phóng đĩa ngay |
| **G0-10.** Dòng gốc lưu mấy lần | Một lần; `storage` ghép lại khi đọc | Hai lần: tốn đĩa mãi mãi | `ocsf_json` đứng một mình thì thiếu dòng gốc và `unmapped` |
| **G0-12.** Khoá Kafka của syslog | Bỏ khoá, rải đều 12 partition | Khoá theo kết nối: 72 giờ co còn 6 giờ với một tường lửa lớn | `normalizer` không ghép được nhiều dòng thành một sự kiện, ví dụ auditd |
| **G0-15.** Bản ghi mang `install_id` khác (câu mới) | Dừng, giữ offset; lối ra là `install.accept_ids` | Đẩy vào topic lỗi: cấu hình sai là đổ hết log tốt vào đó | Cả đường xử lý đứng chờ người |

Câu mới thứ hai, về khoá tín hiệu và cảnh báo: thêm `install_id`, xếp trường thực thể theo tên. Các chỗ này ghi ở [ADR-0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md), trừ G0-7, G0-9, G0-10 không đổi ADR nào.

**Điều chỉnh sau khi đo, ở G0-3:** chế độ cắt nhóm có sẵn của ClickHouse cho số **sai** khi chạy nhiều luồng. Muốn số của từng nhóm đúng thì phải chọn khoá trước rồi mới gom, tức đọc hai lần khi chạm trần.

### Vòng 2: đã chốt (ddevtk, 23/12/2026)

| Câu | Chốt | Đã loại | Cái mất |
|---|---|---|---|
| **G0-8.** Khoá sắp xếp của `siem.events` | `(giờ, loại sự kiện, nguồn, time)`, vì luật và đối soát chạy liên tục và luôn hỏi theo khoảng thời gian | Nguồn trước, hoặc loại sự kiện trước: luật cửa sổ 5 phút đọc nhiều gấp 4 | Xem lịch sử 14 ngày của một nguồn đọc nhiều gấp 13, chậm hơn khoảng 3 lần |
| **G0-11.** Engine và fsync | `ReplicatedMergeTree` ở mọi kiểu cài, một bản sao, Keeper nhúng, bật fsync: [ADR-0037](../adr/0037-mot-engine-va-fsync.md) | `MergeTree` ở bản một máy: hai câu tạo bảng, hai cách khử trùng, mà mất điện vẫn cần fsync | Mỗi lần ghi chậm thêm khoảng 30 ms; bản một máy có thêm Keeper, hỏng thì phải chạy lệnh sửa |
| **G0-13.** Kafka giữ bao nhiêu | Khai `design_eps` và `design_log_bytes`, siem-go tính ra byte từ số đo. Lab đặt 5 EPS, 310 byte | Khai dung lượng đĩa: 72 giờ thôi là cam kết, trái ADR-0021 | Log nhiều hơn hoặc dài hơn mức khai thì giữ ít hơn 72 giờ |
| **G0-14.** Phiên bản Kafka | Lùi về 4.3.2: [ADR-0038](../adr/0038-kafka-4-3-2.md) | Ở lại 4.4.0 và cấm snappy phía mình: ai ghi được vào Kafka vẫn làm sập broker được | Lùi một phiên bản, sau này thêm một lần nâng cấp phải thử |

Không còn câu nào mở cho giai đoạn 0.

### Chỗ yếu đã chấp nhận (ddevtk, 23/12/2026)

| Chỗ yếu | Cái mất | Hết khi |
|---|---|---|
| Chưa có mức dừng ghi khi Kafka đầy 90% | Kho chết lâu hơn thời gian Kafka giữ được thì log đã nhận bị xoá | 2.2 |
| Topic lỗi có trần dung lượng | Parser hỏng hàng loạt thì bản ghi lỗi cũ nhất bị xoá trước 14 ngày; số đếm vẫn còn | Không đổi |
| Bỏ tầng lạnh giả trên cùng ổ đĩa | Mọi log nằm ở ổ nóng | 4.5 |
| Dòng syslog bị Kafka từ chối hẳn, ví dụ quá 1 MiB | Mất, chỉ còn số đếm; syslog không có đường báo lại người gửi | Không đổi |
| Xoá một topic Kafka | Mất phần chưa đọc của nó; tiến trình dừng và báo lỗi | Không đổi |

## 10. Được phép nói

Chưa nói gì. Giai đoạn này chưa có tag và chưa thêm câu nào vào README.
