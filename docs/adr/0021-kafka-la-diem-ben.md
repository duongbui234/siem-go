# ADR-0021. Kafka là điểm bền: trả 200 khi bản ghi đã nằm ở ít nhất hai broker

- **Trạng thái:** Đề xuất. Việc giữ Kafka ddevtk chốt ngày 22/12/2026; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0013

**Đã chốt:** giữ Kafka. **Người viết chọn, cần xem:** các con số cấu hình; giới hạn hàng đợi theo dung lượng thay vì theo giờ; `flush.messages=1` cho bản cài một máy.

## Bối cảnh và vấn đề

Lời hứa quan trọng nhất của siem-go là "200 nghĩa là không mất". ADR-0013 giữ lời đó bằng cách chờ một ClickHouse ghi xong và fsync. Cách đó đúng khi tiến trình chết, và sai khi **mất cả cái máy**. Nó còn gắn việc nhận log với việc kho đang khoẻ: ClickHouse nâng cấp hay hết bộ nhớ là ngừng nhận, mà tường lửa gửi syslog thì không giữ log lại để gửi sau.

Cần một chỗ ghi nằm trên nhiều máy, đủ đơn giản để hiếm khi chết, giữ được dữ liệu vài ngày cho phía sau đọc lại, và cho nhiều bên đọc độc lập (ghi kho, luật tức thời, đối soát).

## Yếu tố quyết định

- INV-01: 200 nghĩa là đã bền. INV-15: đường nhận không phụ thuộc kho hay PostgreSQL.
- Mất một máy bất kỳ: không mất, không ngừng nhận.
- Ít nhất ba bên cần đọc cùng một luồng.
- Mã cho Kafka đã viết, đã test: `kafkax`, `ingest`, `normalize`, `sink`.

## Phương án đã cân nhắc

1. Apache Kafka, ba bản sao.
2. Ghi thẳng ClickHouse ba bản sao, `insert_quorum=2`.
3. Redpanda.
4. NATS JetStream.
5. WAL tự viết có nhân bản (Raft).
6. Ghi thẳng kho đối tượng rồi mới trả 200.

## Quyết định

Chọn **Apache Kafka 4.4, KRaft, client `franz-go`**.

### Nghĩa của 200

`ingest` trả 200 khi và chỉ khi Kafka đã xác nhận **mọi** bản ghi của lô với `acks=all` và ít nhất hai bản sao đang đồng bộ. Hết hạn chờ thì trả 503: người gửi hiểu là "không biết", và gửi lại với cùng mã lô (ADR-0024).

PostgreSQL vẫn giữ mọi trạng thái cần giao dịch: nguồn, token, luật, mốc, cảnh báo, người dùng, kiểm toán. Kafka không thay việc đó.

### Topic

| Topic | Ai ghi | Ai đọc | Partition | Khoá |
|---|---|---|---|---|
| `ingest.raw` | `ingest` | `normalizer` | 12 | Không khoá với HTTP; mã kết nối với syslog, để giữ thứ tự trong một kết nối |
| `events.norm` | `normalizer` | `event-sink`, `matcher`, việc đối soát | 12 | Cùng số partition với bản ghi vào |
| `alert` | `matcher` | `jobs` | 6 | Khoá cảnh báo |
| `ingest.raw.dlq`, `events.norm.dlq` | `normalizer`, `event-sink` | Người vận hành, việc đối soát | 3 | Giữ khoá cũ |

12 partition đủ cho 1.000 đến 10.000 EPS và chia đều được cho 2, 3, 4, 6 tiến trình. Bản hiện tại để 48, làm mỗi giây có quá nhiều khối nhỏ vào ClickHouse và rút ngắn thời gian khử trùng (ADR-0024). Topic `signals` và `sink.watermark` của kiến trúc cũ bỏ đi.

### Cấu hình bắt buộc

| Chỗ | Giá trị | Vì sao |
|---|---|---|
| Topic | 3 bản sao, `min.insync.replicas=2` đặt tường minh **ở từng topic** | Mặc định của Kafka là 1: im lặng ghi một bản |
| Cụm | `min.insync.replicas=2` ở cấp cụm, `unclean.leader.election.enable=false`, `auto.create.topics.enable=false`, mỗi máy một `broker.rack` | Lưới đỡ cho topic quên khai, gồm cả `__consumer_offsets` nơi sink ghi dải đã khai báo |
| Producer | `acks=all`, idempotent, nén zstd, gom tối đa 20 ms, bộ đệm có trần **theo byte** | Mặc định của `franz-go` không giới hạn byte: Kafka chậm thì tiến trình hết bộ nhớ |
| Consumer | Không tự commit; chặn chia lại partition trong lúc xử lý lô; `auto.offset.reset=earliest` | Commit trước khi xử lý xong là mất |

Đã thử trên Kafka 4.4.0 ngày 22/12/2026: cụm mới bật sẵn cơ chế ELR (Kafka nhớ thêm bản sao nào đủ dữ liệu để làm bản chính). Biến `KAFKA_MIN_INSYNC_REPLICAS` trong Compose vẫn có hiệu lực vì lúc khởi tạo nó được chép lên cấp cụm. Nhưng sau đó đổi ở **từng broker** thì bị từ chối: `Broker-level min.insync.replicas cannot be altered while ELR is enabled`. Vì vậy chỉ đổi ở cấp cụm hoặc topic.

### Hàng đợi có trần, và không bao giờ xoá phần chưa vào kho

Kafka xoá đoạn cũ khi quá giờ hoặc quá dung lượng, **không quan tâm đã ai đọc chưa**. Để mặc nó thì sự kiện đã nhận 200 có thể bị xoá lúc kho chết lâu, và lời hứa hỏng mà không ai thấy.

- Giới hạn chính là dung lượng: `retention.bytes` cho mỗi partition, tính sao cho giữ được **72 giờ** ở tải thiết kế. `retention.ms` để 7 ngày. `ingest.raw` và `events.norm` có **cùng** hạn; bản hiện tại để 72 và 24 giờ, nên ClickHouse chết quá một ngày là mất phần đã chuẩn hoá.
- Vì giới hạn theo dung lượng, chỉ dữ liệu **mới** đẩy dữ liệu cũ ra. Từ chối dữ liệu mới là giữ được dữ liệu cũ.
- **Ai ghi topic nào thì người đó tự dừng khi topic ấy sắp đầy.** Mức đầy là phần chưa được nhóm kế tiếp đọc xong, tính ở partition đầy nhất: 50% thì cảnh báo, 80% thì báo động, 90% thì dừng ghi cho tới khi xuống dưới 80%.
  - `ingest` nhìn `ingest.raw`: dừng nghĩa là trả **503**.
  - `normalizer` nhìn `events.norm`: dừng nghĩa là thôi đọc `ingest.raw`. Khi đó `ingest.raw` đầy dần và tới lượt `ingest` trả 503.
  - Chỉ `ingest` từ chối thì chưa đủ: phần tồn trong `ingest.raw` vẫn được đổ tiếp sang `events.norm` và đẩy mất những bản ghi chưa vào kho.
- `matcher` đọc chậm thì không làm ai dừng: chặn cả hệ thống vì một luật chậm là sai thứ tự ưu tiên. Phần nó chưa kịp đọc mà đã bị xoá thành khoảng hở có báo động (INV-06), và luật đó chạy lại được trên kho.

### Ba broker, ba controller, ba máy

Controller giữ thông tin cụm và chạy tiến trình riêng, tách khỏi broker, từ giai đoạn 4. Lab hằng ngày vẫn gộp hai vai để nhẹ máy.

Kafka xác nhận khi dữ liệu nằm trong **bộ nhớ** của các broker, chưa ép xuống đĩa. Độ bền đến từ việc ba máy không mất điện cùng lúc, nên "ba nguồn điện riêng" là yêu cầu cài đặt (ADR-0030), không phải lời khuyên.

Có một cách bịt nốt lỗ đó: `flush.messages=1` bắt mỗi broker fsync trước khi xác nhận. Tài liệu Kafka không khuyên vì chậm, nhưng ở 1.000–3.000 EPS gom theo lô thì cái giá có thể chấp nhận được. Quyết như sau:

- **Bản cài một máy:** bắt buộc bật. Ở đó không có bản sao thứ hai để dựa vào.
- **Bản cài ba máy:** tắt lúc đầu; giai đoạn 4 đo ở 3.000 EPS. Độ trễ thêm p99 dưới 50 ms thì bật luôn, và lời hứa mạnh thêm một bậc.

### Kiểm lúc khởi động

Mỗi target đọc cấu hình **đang hiệu lực** của topic nó dùng. Kiểu cài ba máy mà topic có dưới 3 bản sao, `min.insync.replicas` dưới 2, hoặc cho bầu bản chính thiếu dữ liệu, thì tiến trình từ chối chạy và nói rõ dòng nào sai.

### Hệ quả

- Tốt: ClickHouse và PostgreSQL chết thì vẫn nhận log và vẫn trả 200 thật.
- Tốt: sửa parser hay thêm luật xong thì đọc lại được 72 giờ gần nhất.
- Tốt: thêm một bên đọc mới không làm chậm các bên khác.
- Xấu: thêm sáu tiến trình JVM ở bản HA. Lab đủ bản sao ước tính 17–24 GB RAM.
- Xấu: sự kiện vào kho trễ vài giây. NFR-03 cũ ("200 xong là tìm thấy ngay") không giữ được; thay bằng 99% trong 60 giây.
- Xấu: `ingest` phụ thuộc cứng vào Kafka. Mất hai trên ba broker thì trả 503.
- Xấu: Kafka giữ log gốc của tổ chức trong 72 giờ, nên đĩa broker cần mã hoá và quyền chặt như kho (T-29).

### Xác nhận

- `_INV01`: giết `ingest`, giết từng broker, giết `event-sink` ở điểm ngẫu nhiên có hạt giống; mọi bản ghi đã 200 đều có trong kho (F-15).
- F-14: topic sai cấu hình thì tiến trình thoát với lỗi nêu tên topic.
- Test: dừng ClickHouse khi `ingest.raw` cũng đang tồn đọng, để hai topic lần lượt qua 90%; `normalizer` dừng, rồi `ingest` trả 503, và không bản ghi chưa đọc nào bị xoá ở cả hai topic.
- `depguard`: chỉ `internal/platform/kafkax` import `franz-go`; cấm `sarama`, `confluent-kafka-go`.

## Ưu nhược của từng phương án

### Apache Kafka

- Ưu: Apache 2.0; đúng hình dạng cần có (ghi bền, giữ lại, nhiều bên đọc); mã đã có. CrowdStrike LogScale, Grafana Mimir 3 và Datadog đặt nó ở cùng vị trí.
- Nhược: vận hành nặng nhất trong danh sách. Splunk, Elastic Serverless và nền tảng log của chính ClickHouse không dùng nó, nên nó không phải con đường duy nhất.

### ClickHouse ba bản sao với quorum

- Ưu: bớt một hệ.
- Nhược: vẫn cần ba máy. Lời hứa đặt lên đúng đoạn mã vừa có hai lỗi mất dòng, vá ở bản 26.12 ([PR 135321](https://github.com/ClickHouse/ClickHouse/pull/135321), [PR 135343](https://github.com/ClickHouse/ClickHouse/pull/135343)) và chưa thấy ở nhánh 26.8 LTS đang dùng. Kho bận là ngừng nhận. Không có chỗ cho luật tức thời đọc.

### Redpanda

- Ưu: fsync ở đa số bản sao trước khi xác nhận, mạnh hơn mặc định của Kafka; không cần JVM.
- Nhược: bản cộng đồng giới hạn 50 nhân cho cả tổ chức từ 26.3.1; giấy phép cần người có chuyên môn đọc.

### NATS JetStream

- Ưu: nhẹ, một binary Go.
- Nhược: Jepsen (12/2025) làm mất 131.418 trong 930.005 bản ghi đã xác nhận với cấu hình mặc định; hai lỗi mất dữ liệu còn mở.

### WAL tự viết có nhân bản

- Ưu: học được nhiều nhất.
- Nhược: bầu bản chính, đổi thành viên, sửa bản sao hỏng là việc nhiều năm. Bản một máy thì có giá trị học và được giữ ở nhánh học (ADR-0031).

### Kho đối tượng

- Ưu: gọn nếu nơi cài đã có kho đối tượng chịu lỗi.
- Nhược: bản tự cài thì chính kho đó lại là một cụm phải dựng; độ trễ xác nhận hàng trăm ms.

## Thông tin thêm

- Jepsen chưa có phân tích nào về Apache Kafka. Câu "Kafka không mất dữ liệu" dựa trên thiết kế công bố và kinh nghiệm chung của ngành. Bộ thử của siem-go (F-15, F-16) là chỗ tự kiểm.
- **Xét lại khi:** nơi cài có sẵn kho đối tượng chịu lỗi; hoặc sau giai đoạn 7, số sự cố do Kafka gây ra nhiều hơn số lần nó cứu; hoặc KIP-1163 (Kafka không cần đĩa riêng) thành bản chính thức.
