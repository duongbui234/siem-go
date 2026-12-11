# Tổng quan dự án mini-siem

> **Lưu trữ 11/12/2026:** đây là bản của dự án học 30 ngày, giữ làm tư liệu tham khảo, không còn là kế hoạch hay kiến trúc của repo. Bản hiện hành: [`docs/plan.md`](../plan.md) và [`docs/tong-quan.md`](../tong-quan.md).

Đọc file này trước khi bắt đầu ngày 1 để có bức tranh toàn cảnh: hệ thống làm gì, gồm những khâu nào, dùng công nghệ gì, và các khái niệm cốt lõi sẽ gặp trong 30 ngày. Lịch chi tiết ở [ke-hoach-30-ngay.md](ke-hoach-30-ngay.md).

## 1. Bài toán: SIEM là gì?

**SIEM** (Security Information and Event Management) là hệ thống gom log từ mọi máy chủ, thiết bị mạng và ứng dụng trong công ty về một chỗ, rồi làm ba việc:

1. **Lưu lại** để tra cứu sau này, vừa phục vụ điều tra sự cố vừa đáp ứng yêu cầu tuân thủ (thường phải giữ log 90 ngày đến 1 năm).
2. **Tìm kiếm** nhanh, ví dụ: "IP 1.2.3.4 đã làm gì trong 7 ngày qua?"
3. **Phát hiện tấn công** theo thời gian thực, ví dụ: "một IP đăng nhập SSH sai 50 lần trong 1 phút".

Ví dụ trong thực tế: Splunk, Elastic Security, Microsoft Sentinel, Wazuh. Vị trí backend Go mà dự án này chuẩn bị cho phụ trách phần "ống nước" của một hệ thống như vậy.

### Bốn khái niệm nền tảng cần phân biệt

| Khái niệm | Là gì | Ví dụ |
|---|---|---|
| **Log** | Một dòng văn bản thô do hệ thống ghi ra | `Failed password for root from 1.2.3.4 port 22 ssh2` |
| **Event** | Log đã được parse thành các trường có cấu trúc | `{source.ip: "1.2.3.4", user.name: "root", event.outcome: "failure"}` |
| **Alert** | Một hoặc nhiều event khớp với một rule phát hiện | "Brute force SSH từ 1.2.3.4" |
| **Incident** | Một hoặc nhiều alert được con người xác nhận là sự cố thật cần xử lý | "Máy web-01 bị chiếm quyền" |

**EPS** (events per second) là đơn vị đo tải. Một công ty vừa có khoảng 5–50k EPS. Tuần 3 sẽ bơm thử 50–100k EPS.

---

## 2. Kiến trúc tổng thể

Mọi SIEM đều đi theo chuỗi **thu thập → vận chuyển → chuẩn hoá → lưu trữ → phân tích**:

```
 [Nguồn log]          [Thu thập]       [Vận chuyển]     [Chuẩn hoá]         [Lưu trữ]            [Phân tích]
 sshd, nginx,   ──►   collector   ──►  Kafka       ──►  normalizer   ──►   Elasticsearch  ──►   query-api
 firewall,            (syslog          topic "raw"      parse + ECS        ClickHouse           detector ─► alerts
 Sysmon               UDP/TCP/TLS)                      + GeoIP
 (loggen giả lập)                                       topic "events.normalized"
```

Hệ thống được chia thành nhiều chương trình nhỏ thay vì gộp làm một, vì mỗi khâu có đặc tính tải khác nhau:

- **Collector** phải nhận log liên tục, không được chặn và không được làm mất log.
- **Normalizer** tốn CPU vì phải parse chuỗi.
- **Indexer** bị giới hạn bởi tốc độ ghi của database.
- **Detector** phải giữ trạng thái, ví dụ đếm số lần sai mật khẩu theo từng IP.

Khi tách riêng, mỗi khâu có thể scale độc lập, và một khâu chậm hoặc sập sẽ không kéo các khâu khác sập theo. Kafka ở giữa đóng vai trò **bộ đệm** để cách ly các khâu với nhau.

---

## 3. Từng thành phần: công nghệ và khái niệm

### 3.1. Nguồn log và định dạng (ngày 1: `loggen`)

Log ngoài đời không có một chuẩn chung. Đây là bốn định dạng sẽ gặp:

- **Syslog** là giao thức lâu đời nhất của Unix, có hai phiên bản:
  - **RFC 3164** (bản cũ): `<34>Nov 25 10:00:00 web01 sshd[123]: ...`. Bản này thiếu năm và múi giờ, nên parser phải tự đoán. Đây là một câu phỏng vấn kinh điển.
  - **RFC 5424** (bản mới): có timestamp ISO 8601 đầy đủ và có structured data.
  - Con số `<34>` là **PRI**, bằng `facility × 8 + severity`.
- **Nginx combined**: định dạng access log của web server, gồm IP, thời gian, request, status, user-agent.
- **CEF** (Common Event Format) do ArcSight đặt ra và được các thiết bị bảo mật (firewall, IDS) dùng: `CEF:0|Vendor|Product|1.0|100|Blocked|5|src=1.2.3.4 dst=...`
- **Sysmon**: log của Windows ghi tiến trình được tạo, kết nối mạng... Đây là nguồn chính để phát hiện mã độc trên máy trạm.

`loggen` sinh ra log của cả bốn nguồn, rồi **trộn vào đó các kịch bản tấn công** như brute force SSH, quét web, di chuyển ngang... Chương trình cũng ghi lại "đáp án" (ground truth), để sau này kiểm chứng xem detector có bắt đúng hay không.

### 3.2. Collector (ngày 2, 6)

Collector là cổng nhận log từ các máy gửi về. Collector syslog tự viết nhận qua ba kênh:

- **UDP**: nhanh, nhưng mất gói là mất luôn và không có cơ chế báo lại.
- **TCP**: đáng tin cậy hơn. Vì TCP là một luồng byte liên tục nên phải giải quyết bài toán **framing**, tức tách các log riêng rẽ ra khỏi luồng đó. Có hai cách: cắt theo ký tự xuống dòng (LF), hoặc dùng **octet-counting** (mỗi log có tiền tố độ dài, ví dụ `57 <34>...`).
- **TLS**: mã hoá đường truyền. Sang ngày 13 sẽ nâng lên **mTLS**, khi đó server xác thực ngược lại client và xác định tenant dựa vào chứng chỉ của client.

Các khái niệm trọng tâm:

- **Backpressure**: hệ thống làm gì khi phía sau chậm hơn phía trước.
- **Giới hạn số kết nối** và **deadline**, để chống client treo kết nối mãi.
- **Graceful shutdown**: khi tắt, phải xử lý nốt các log đang dở chứ không vứt bỏ.

Ở ngày 6 sẽ chạy song song các collector công nghiệp để so sánh với bản tự viết:

- **Filebeat** (của Elastic) đọc file log.
- **Vector** (viết bằng Rust) rất nhanh và có ngôn ngữ biến đổi riêng là VRL.
- **Fluent Bit** (viết bằng C) rất nhẹ, phổ biến trên Kubernetes.
- **OpenTelemetry Collector** là chuẩn mở đang dần thống nhất cả log, metrics và trace.

Khái niệm quan trọng ở đây là **registry/checkpoint**: collector ghi nhớ đã đọc file đến byte thứ bao nhiêu, để khi khởi động lại không đọc lại từ đầu mà cũng không bỏ sót.

### 3.3. Kafka: xương sống vận chuyển (ngày 3, 4)

**Kafka cần thiết vì đâu?** Nếu collector ghi thẳng vào Elasticsearch, thì khi ES chậm hoặc bảo trì, collector buộc phải hoặc chặn lại hoặc vứt log. Kafka là một **log phân tán lưu trên đĩa**, nên nó giữ được dữ liệu trong nhiều ngày. Nhờ đó phía sau có thể chậm, sập hay đọc lại thoải mái.

Các khái niệm chính (rất hay bị hỏi khi phỏng vấn):

| Khái niệm | Giải thích ngắn |
|---|---|
| **Topic** | Một "kênh" dữ liệu, ví dụ `raw`, `events.normalized`, `alerts` |
| **Partition** | Topic được chia nhỏ thành nhiều partition để chạy song song. **Thứ tự chỉ được đảm bảo bên trong một partition** |
| **Key** | Quyết định message vào partition nào. Ví dụ chọn key là IP nguồn thì mọi log của một IP vào cùng partition, nên giữ được thứ tự |
| **Offset** | Vị trí của message trong partition. Consumer tự ghi nhớ mình đã đọc tới đâu |
| **Replication, ISR** | Mỗi partition được sao chép sang nhiều broker. ISR là tập các bản sao đang theo kịp leader |
| **`acks=all` + `min.insync.replicas`** | Quyết định khi nào producer coi là ghi thành công. Đây là sự đánh đổi giữa độ bền và độ trễ |
| **Consumer group** | Nhiều consumer chia nhau các partition. **Rebalance** xảy ra khi có consumer vào hoặc ra khỏi nhóm |
| **Idempotent producer** | Gửi lại một message cũng không bị ghi trùng trong Kafka |
| **KRaft** | Chế độ chạy Kafka không cần ZooKeeper (chuẩn hiện nay) |

**Ba ngữ nghĩa giao nhận (delivery semantics)** là khái niệm xuyên suốt cả khoá học:

- **At-most-once**: có thể mất log, nhưng không bao giờ trùng.
- **At-least-once**: không mất log, nhưng có thể trùng. Pipeline log thường chọn mức này, rồi xử lý trùng ở phía lưu trữ.
- **Exactly-once**: không mất và không trùng. Rất khó đạt được trọn vẹn từ đầu đến cuối.

Thư viện dùng là `franz-go`, một client Kafka viết thuần bằng Go.

**Protobuf** (ngày 4) được dùng làm schema cho message giữa các service. So với JSON, Protobuf gọn hơn, nhanh hơn, có kiểu chặt chẽ, và có quy tắc **tương thích schema**: thêm trường mới không làm hỏng consumer cũ. Công cụ `buf` kiểm tra breaking change.

### 3.4. Normalizer: parse và chuẩn hoá (ngày 5)

Normalizer đọc log thô từ topic `raw`, parse từng định dạng, rồi đưa tất cả về **một schema chung**, cụ thể là **ECS** (Elastic Common Schema):

```
sshd:    "Failed password for root from 1.2.3.4"           ┐
nginx:   "1.2.3.4 - - [...] GET /admin 403"                 ├─►  source.ip = 1.2.3.4
CEF:     "src=1.2.3.4 ..."                                  ┘     (cùng một tên trường)
```

Chuẩn hoá quan trọng vì nhờ nó, một câu truy vấn hay một rule chỉ cần viết **một lần** là áp dụng được cho mọi nguồn log. **OCSF** là một chuẩn tương tự do AWS và Splunk khởi xướng.

Ở bước này log còn được **làm giàu** (enrichment): tra IP trong cơ sở dữ liệu GeoIP (MaxMind) để biết IP đến từ quốc gia nào, thuộc ASN nào.

Các khái niệm học thêm ở bước này:

- **Grok** (parse bằng regex có đặt tên) so với **parser viết tay**: viết tay nhanh hơn nhiều nhưng tốn công hơn.
- **Fuzz test**: ném dữ liệu rác ngẫu nhiên vào parser để tìm ra trường hợp làm nó panic.

### 3.5. Elasticsearch: tìm kiếm (ngày 8–10, trọng tâm)

ES là một **search engine** xây trên thư viện Lucene, rất mạnh khi cần tìm kiếm văn bản và lọc linh hoạt.

**Cơ chế bên trong:**

- **Inverted index** (chỉ mục đảo) ánh xạ từ "từ → danh sách document chứa từ đó", giống mục lục ở cuối sách. Nhờ vậy tìm kiếm full-text rất nhanh.
- **Doc values** là dữ liệu lưu theo cột, dùng cho sort và aggregation.
- **`text` và `keyword`**: trường `text` được tách thành từng từ để tìm kiếm; trường `keyword` được giữ nguyên để lọc chính xác và group by. Chọn sai kiểu là một lỗi kinh điển.
- **Shard/replica**: một index được chia thành nhiều shard nằm rải trên các node, và mỗi shard có bản sao.
- **Segment, refresh, flush, translog, merge**: đây là vòng đời của dữ liệu khi ghi vào ES. Nắm được nó thì giải thích được vì sao ES gần thời gian thực (near real-time, khoảng 1 giây) chứ không phải tức thì.
- **Mapping explosion**: số lượng trường tăng vô hạn sẽ làm sập cluster. Rất hay gặp khi đẩy JSON tuỳ ý vào ES.

**Ghi dữ liệu:**

- Dùng **Bulk API** để ghi theo lô. Phải xử lý lỗi **từng item**, vì một lô có thể thành công một phần.
- Khi gặp lỗi **429** (ES quá tải) thì phải **backoff**, tức lùi lại chờ rồi mới thử lại.

**Quản lý vòng đời dữ liệu:**

- Dùng **data stream** kết hợp **ILM** (Index Lifecycle Management).
- Dữ liệu đi qua các tầng **hot → warm → cold → delete**: log mới nằm trên ổ SSD nhanh, log cũ chuyển sang ổ rẻ hơn, rồi cuối cùng bị xoá.

**Truy vấn:**

- **Query DSL** là ngôn ngữ truy vấn của ES, viết bằng JSON.
- Cần phân biệt **filter context** (không tính điểm, có cache) với **query context** (có tính điểm liên quan).
- **Aggregation** dùng để thống kê, ví dụ "top 10 IP bị chặn".
- **`search_after` + PIT** dùng để phân trang sâu. Không dùng `from/size` cho trang sâu vì rất tốn tài nguyên.

### 3.6. ClickHouse: phân tích (ngày 11–12, trọng tâm)

ClickHouse là một **database phân tích lưu theo cột** (OLAP).

**Vì sao lưu theo cột lại nhanh?** Một câu như "đếm số log theo quốc gia trong 30 ngày" chỉ cần đọc hai cột là `timestamp` và `country`, không phải đọc cả dòng. Dữ liệu cùng một cột lại giống nhau nên nén rất tốt, thường gấp 10–20 lần.

**Các khái niệm chính:**

- **MergeTree**: dữ liệu được ghi thành từng "part", rồi các part được gộp dần ở chế độ nền (khá giống Lucene). Insert từng dòng nhỏ lẻ sẽ sinh ra lỗi **"too many parts"**, vì vậy phải **insert theo lô lớn** hoặc dùng async insert.
- **`ORDER BY`**: quyết định cách sắp xếp dữ liệu trên đĩa và tạo ra **primary key thưa** (sparse index), mỗi **granule** khoảng 8192 dòng. Chọn sai `ORDER BY` thì truy vấn chậm hàng chục lần.
- **`PARTITION BY`**: thường chia theo ngày, để xoá dữ liệu cũ nhanh.
- **TTL**: tự động xoá dữ liệu sau một khoảng thời gian.
- **Materialized view**: tự tính trước các tổng hợp ngay khi insert.
- **Skip index** (ví dụ bloom filter), **LowCardinality**, **ReplacingMergeTree** (khử trùng dữ liệu, rất hợp với at-least-once).
- Khi chạy thành cụm: **Distributed table**, **ReplicatedMergeTree**, **ClickHouse Keeper**.

**So sánh ES với ClickHouse** (câu hỏi phỏng vấn chắc chắn gặp; ngày 12 sẽ tự đo benchmark):

| | Elasticsearch | ClickHouse |
|---|---|---|
| Mạnh về | Tìm kiếm full-text, truy vấn linh hoạt, schema mềm | Thống kê và tổng hợp trên khối dữ liệu khổng lồ |
| Chi phí lưu trữ | Cao (index nhiều thứ) | Thấp (nén theo cột) |
| Điểm yếu | Tốn RAM và đĩa; scale đắt | Tìm kiếm văn bản kém hơn; schema cứng hơn |
| Trong SIEM | Điều tra, tìm kiếm | Lưu trữ dài hạn, dashboard, hunting trên dữ liệu lớn |

Nhiều hệ thống dùng **cả hai**, và đó cũng là lý do dự án có cả `indexer-es` lẫn `indexer-ch` cùng đọc một topic Kafka.

### 3.7. Detector: phát hiện tấn công (ngày 15–17)

**Rule dạng ngưỡng theo cửa sổ thời gian**, ví dụ: "hơn 20 lần đăng nhập SSH thất bại từ cùng một IP trong 1 phút".

Các khái niệm của **xử lý luồng (stream processing)**:

- **Các loại cửa sổ**: tumbling (cố định, không chồng nhau), sliding (trượt, chồng nhau), session (theo phiên hoạt động).
- **Event time và processing time**: thời điểm sự kiện thực sự xảy ra khác với thời điểm hệ thống nhận được nó. Log có thể đến trễ vài phút.
- **Watermark**: cách hệ thống quyết định "đã đủ dữ liệu để đóng cửa sổ".

**Sigma** là định dạng rule phát hiện viết bằng YAML, độc lập với nền tảng. Dự án sẽ viết bộ biên dịch Sigma sang truy vấn ES/ClickHouse.

**MITRE ATT&CK** là bộ từ điển các kỹ thuật tấn công (ví dụ T1110 là Brute Force). Rule thường được gắn mã ATT&CK tương ứng.

**Tương quan (correlation)** là phát hiện chuỗi nhiều bước, ví dụ "brute force thành công, sau đó tạo tiến trình lạ, sau đó kết nối ra ngoài".

**Threat Intelligence:**

- **IOC** (Indicator of Compromise) là danh sách IP, domain hay hash đã biết là độc hại. Chúng được lấy từ các feed theo chuẩn **STIX/TAXII** hoặc từ **MISP**.
- Để kiểm tra nhanh xem một IP có nằm trong danh sách hàng triệu IOC hay không, dùng **bloom filter**. Đây là cấu trúc dữ liệu xác suất: có thể báo nhầm là "có", nhưng không bao giờ báo nhầm là "không".

### 3.8. Quan sát hệ thống (observability, ngày 13, 18–20)

Ba trụ cột của observability:

- **Metrics** với **Prometheus + Grafana**: đo EPS, **consumer lag** (consumer đang bị Kafka bỏ xa bao nhiêu message), tỉ lệ lỗi.
- **Tracing** với **OpenTelemetry + Jaeger**: theo dõi một log đi qua từng service mất bao lâu. Trace context được truyền đi qua header của message Kafka.
- **Log** của chính hệ thống, ghi bằng `log/slog`.

Các bài kiểm tra hiệu năng và độ bền:

- **pprof** để tìm điểm nóng về CPU và bộ nhớ.
- Tối ưu bằng `sync.Pool` và tinh chỉnh GC (`GOGC`, `GOMEMLIMIT`).
- **Chaos test**: kill broker hoặc node database giữa lúc đang chịu tải, sau đó **kiểm toán số lượng** để chứng minh không mất log nào.

**Đa tenant (multi-tenant)**: một SIEM phục vụ nhiều khách hàng thì phải cô lập dữ liệu giữa họ (tách theo index hoặc theo bảng) và đặt quota cho từng khách.

### 3.9. Triển khai (tuần 4)

- **Docker**: build nhiều tầng (multi-stage), dùng image distroless. Go biên dịch ra một file nhị phân tĩnh nên image chỉ còn khoảng 10–20MB.
- **CI** với GitHub Actions, kết hợp `golangci-lint` và `testcontainers-go` (dựng Kafka/ES/ClickHouse thật ngay trong test).
- **Kubernetes**: Deployment, StatefulSet, probe, HPA.
- **Operator** (Strimzi, ECK, Altinity) để chạy các hệ có trạng thái trên Kubernetes.

---

## 4. Go: sẽ học những gì, so với TypeScript

Chi tiết hơn ở [go-cho-dev-ts.md](go-cho-dev-ts.md).

| Go | Tương đương TS/Nest | Dùng ở đâu trong dự án |
|---|---|---|
| `struct` + method | `class` (nhưng không có kế thừa) | Mọi nơi |
| `interface` ngầm định | `interface`, nhưng không cần `implements` | `Source`, `Encoder`, `Parser`... |
| `error` là giá trị trả về | `throw/try-catch` | Mọi nơi: `if err != nil` |
| **goroutine** | `async` function, nhưng chạy song song thật trên nhiều lõi CPU | Mỗi kết nối TCP một goroutine |
| **channel** | Gần giống một async queue hoặc RxJS Subject | Truyền log giữa các khâu, tạo backpressure |
| `select` | `Promise.race` | Chờ dữ liệu hoặc chờ tín hiệu tắt |
| `context.Context` | `AbortController` + request scope | Huỷ, timeout, graceful shutdown |
| `slice`, `map` | `Array`, `Map` | |
| Test table-driven, `-race` | Jest `test.each` | Bắt lỗi data race, thứ mà JS đơn luồng không có |

**Vì sao người ta dùng Go cho pipeline log?** Go có concurrency rẻ (hàng trăm nghìn goroutine), biên dịch ra một file nhị phân duy nhất, độ trễ do GC thấp, và có hệ sinh thái hạ tầng rất mạnh: Kubernetes, Prometheus, Beats, OTel Collector đều viết bằng Go.

---

## 5. Theo chân một dòng log qua cả hệ thống

Lấy ví dụ một dòng log báo đăng nhập SSH sai mật khẩu:

1. `loggen` sinh ra dòng `<38>Nov 25 10:00:01 web01 sshd[812]: Failed password for root from 45.9.1.2 port 51234 ssh2` và gửi qua TCP.
2. `collector` tách đúng dòng này ra khỏi luồng TCP, gắn thêm thời điểm nhận và IP của máy gửi, rồi produce vào topic `raw` với key là `web01`.
3. Kafka ghi dòng log xuống đĩa và sao chép sang 3 broker. Lúc này log đã an toàn dù phía sau có sập.
4. `normalizer` consume dòng log, parse thành ECS (`source.ip=45.9.1.2`, `event.outcome=failure`, `user.name=root`), làm giàu thêm `source.geo.country=NL`, rồi produce sang `events.normalized` dưới dạng Protobuf.
5. `indexer-es` gom 5000 event thành một bulk request rồi ghi vào ES để phục vụ tìm kiếm. `indexer-ch` gom 100k event rồi insert một lần vào ClickHouse để lưu dài hạn và thống kê.
6. `detector` đếm số lần thất bại theo `source.ip`. Khi vượt 20 lần trong 1 phút, nó produce một alert "SSH Brute Force (T1110)" vào topic `alerts`.
7. Nhà phân tích SOC dùng `query-api` để hỏi: "45.9.1.2 còn làm gì khác không?"
8. Prometheus thấy EPS tăng vọt, còn Jaeger cho biết log này mất 230ms để đi từ collector đến ES.

---

## 6. Các chủ đề xuyên suốt

Nếu chỉ nhớ một điều, hãy nhớ rằng cả khoá học xoay quanh mấy câu hỏi sau, lặp lại ở mọi khâu:

- **Mất hay trùng?** Đó là bài toán delivery semantics và idempotency.
- **Phía sau chậm thì sao?** Đó là backpressure, buffer và retry/backoff.
- **Ghi từng cái hay ghi theo lô?** Đó là đánh đổi giữa batching và độ trễ (ở Kafka `linger`, ở ES bulk, ở ClickHouse insert lô).
- **Thứ tự có được giữ không?** Đó là chuyện partition và key.
- **Scale ra sao?** Đó là partition, shard và consumer group.
- **Biết hệ thống đang khoẻ hay ốm bằng cách nào?** Đó là metrics, lag và trace.

Bước tiếp theo: [days/day-01.md](days/day-01.md).
