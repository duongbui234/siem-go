# 3. Thu nhận log, pipeline, parser và nano/etch

Nguồn: tài liệu công khai của nano (tới v2.7.1). Cột "Nguồn" ghi tên tệp trong `pages/`, bỏ `.md`; `int__` = `integrations__`, `pipe__` = `pipelines__`, `rel` = `releases__`. "BC cũ" = báo cáo 22/12/2026.

**Đọc trước.** nano có hai đường nhận, hành vi khác nhau, và các trang `integrations*`, `pipelines*` gần như chỉ mô tả đường A:

- **A: Vector + ClickHouse** (bản cũ, còn hỗ trợ).
- **B: nano/spool** (từ v2.6; Rust, tự nhận, tự parse, WAL). Chỉ `concepts__nano-spool`, `rel__spool-cutover`, `rel__v2-6-0` nói về cửa nhận của B, và nói ngắn.

## 1. Bảng tính năng

### 1.1 Cửa đẩy (push)

| Tính năng | Chi tiết | Bản | Nguồn |
|---|---|---|---|
| Token gắn nguồn | Mỗi token gắn đúng **một** nguồn lúc tạo, không đổi được: muốn chuyển nguồn thì thu token, cấp token mới. Token quyết định nguồn; `X-Source-Type`, HEC `sourcetype`, `.source_type` người gửi khai đều bị bỏ qua khi định tuyến. Hiện giá trị một lần lúc tạo hoặc xoay. Nguồn bị xoá thì token thành "unbound", bị từ chối tới khi quản trị gắn lại. Dùng chung cho HTTP, HEC, OTLP. Đường A nạp lại danh sách băm mỗi 2 giây; `/otlp` kiểm từng yêu cầu, không cache. Sức khoẻ nguồn đếm "Ignored claims" (yêu cầu khai nguồn khác token) và "Fallbacks 24h" (sự kiện rơi về Base Event) | Open + Self-run | `integrations`, `int__{routing-model,otlp}`, `rel__v2-0-12` |
| HTTP JSON | `POST /ingest`, `Authorization: Bearer`. Nhận object, mảng JSON, NDJSON. Văn bản thô thì dùng HEC raw | Open + Self-run | `integrations`, `getting-started__first-feed` |
| HEC | `/services/collector/event`, `/raw`, `/ack`, `/health` (có cả biến thể `/1.0`); `Authorization: Splunk <token>`. Nhiều sự kiện một yêu cầu bằng cách nối các envelope JSON, không bọc mảng. `event` bắt buộc (chuỗi hoặc object); `time` là epoch, thiếu thì lấy giờ nhận; `host`, `source`, `index`, `fields` chỉ nhận cho tương thích | Open + Self-run | `int__hec` |
| HEC ack | Header `X-Splunk-Request-Channel` hoặc `?channel=` (UUID) → trả `ackId`; hỏi lại bằng `POST /ack` với JSON `{"acks":[...]}`. Ack nằm trong RAM một tiến trình: cân bằng tải phải ghim channel, khởi động lại thì trả `false` và người gửi gửi lại | A | `int__hec` |
| HEC giữ nguyên bản ghi | Parser khai một dòng chú thích `nano:input=json` thì nhận trọn object người gửi; khai `text` thì nhận dòng log trong `message`, khoá khác vào `unmapped`. Không khai thì nano đoán theo mã parser | A | `rel__v2-0-19`, `rel__v2-0-36` |
| OTLP/HTTP (A) | `/otlp/v1/{logs,traces,metrics}`, Bearer. Chỉ protobuf, cho gzip. Log → nguồn của token (thường `otlp_log`, lớp 6003). Trace và metric vào hai bảng riêng, không thành OCSF, không vào luật | Open + Self-run | `int__otlp` |
| OTLP/HTTP (B) | Giải mã sẵn trong Rust, không cần parser: protobuf **và JSON**, plain/gzip/zstd, ra lớp 6002; giữ `trace_id`, `span_id`, `service.name`, mức độ, thân, thuộc tính | Open (một nút) + Self-run | `concepts__nano-spool` |
| OTLP thô | gRPC 4317, HTTP 4318, **không token**, mặc định chỉ nghe loopback | Open; Self-run chỉ trong cụm | `int__otlp`, `reference__supported-sources` |
| Vector native | Cổng 6000, bắt buộc mTLS (từ v2.0.30), mỗi người gửi một chứng chỉ thu riêng được. Chứng chỉ **không** chọn nguồn: mọi sự kiện vào `vector_native`, trừ khi bật cờ tin nguồn tự khai. Đường B không nhận | Open + Self-run | `int__vector-aggregator` |
| Syslog | Đường A: tắt mặc định, khuyên dùng máy gom rồi chuyển qua HEC. Đường B: có listener RFC 3164 và 5424, danh sách CIDR tuỳ chọn (`NANO_OCSF_SYSLOG_ALLOW_CIDRS`). **Không nói**: cổng, TCP hay UDP hay TLS, cách một cổng syslog tách nhiều nguồn, có bền hay không | Open + Self-run | `integrations`, `concepts__nano-spool` |
| OCSF dựng sẵn | (a) Qua cửa thường, cần một parser mỏng; (b) ghi thẳng ClickHouse bằng tài khoản chỉ INSERT, bỏ qua parser. Luật hình dạng: `class_uid` và `time` (mili giây) bắt buộc, `type_uid = class_uid×100 + activity_id`, bản gốc trong `raw_data`, phần thừa vào `unmapped` | (a) mọi bản | `int__direct-ocsf` |
| Không có | Cổng Fluent Forward (24224). Fluentd, Fluent Bit, Filebeat gửi qua HTTP, HEC hoặc OTLP | | `integrations` |
| `nano-connect` | Script Bash sinh cấu hình máy gom Vector: syslog, Linux (journald + tệp), Windows (6 kênh Event Log). Tự cấp token từng nguồn, nhập parser, gửi sự kiện thử và chờ tới khi tìm thấy; `verify` đếm số sự kiện tới và số có lớp OCSF | mọi bản | `getting-started__nano-connect` |

### 1.2 Mã trả lời

| Mã | Khi nào | Nguồn |
|---|---|---|
| 200 | Đường A: Vector đã ghi vào disk buffer và fsync, **chưa** vào ClickHouse. Đường B: đã nối vào WAL. HEC trả `code 0`, kèm `ackId` nếu có channel | `integrations`, `rel__v2-0-15`, `concepts__nano-spool` |
| 400 | HTTP: JSON hỏng. HEC: thiếu channel (`code 10`) | `getting-started__first-feed`, `int__hec` |
| 401 | Token sai, bị thu, chưa gắn nguồn, sai tiền tố (`Bearer`/`Splunk`), hoặc vừa tạo vài giây. HEC `code 3` | `int__hec`, `int__cribl` |
| 403 | Sai gắn nguồn, hoặc IP ngoài danh sách cho phép của nguồn (không thấy tả thêm ở trang nào) | `getting-started__first-feed` |
| 404 | Gửi vào host giao diện; HEC gửi `/services/collector` trần ở cổng 8088 | `int__hec` |
| 413 | Thân quá trần | `rel__v2-0-29` |
| 415 | OTLP JSON (đường A); hỏi ack mà thiếu `Content-Type: application/json` | `int__otlp`, `int__hec` |
| 429 | Vượt trần tốc độ, hoặc RAM/WAL chạm trần. Không gì trong yêu cầu được lưu | `int__hec`, `concepts__scale-architecture` |
| 503 + `Retry-After` | Tạm dừng nhận, đĩa đầy, đang nâng cấp, tầng xác thực không hỏi được API | `rel__v2-0-12`, `-27`, `-29`, `-36` |

Chống trùng khi đẩy: tài liệu **không nói** về khoá idempotency. Chỉ có "ít nhất một lần"; ack bị quên thì gửi lại có thể nhân đôi.

### 1.3 Kéo từ đám mây và SaaS

| Tính năng | Chi tiết | Bản | Nguồn |
|---|---|---|---|
| Cloud pull | S3+SQS, SQS trực tiếp, CrowdStrike FDR, Pub/Sub, Event Hubs, Kafka. Một cấu hình = một binding (hàng đợi, subscription, topic). Trạng thái: pending, active, paused; Deploy tạo thế hệ cấu hình mới, bị từ chối thì tự lùi về bản tốt gần nhất | Open + Self-run | `int__cloud-pull` |
| Bí mật | AES-256-GCM, không trả lại sau khi lưu, không xoá được khi còn nguồn dùng. Có thể dùng danh tính sẵn của máy đám mây | như trên | `int__cloud-pull` |
| Bắt đầu từ hiện tại | Không kéo lịch sử: mốc cắt = lúc tạo nguồn trừ 5 phút cho lệch giờ; thông điệp cũ hơn được ack rồi bỏ. Mốc cố định, tắt rồi bật lại không dời. Sự kiện không đọc được giờ thì cho qua. `include_backlog: true` để lấy cả tồn. Lý do: tồn 14 ngày ập vào làm đói nguồn khác và trễ luật. Ngoại lệ: FDR mặc định đọc cả hàng đợi (~7 ngày); Kafka `latest` cho nhóm mới, nhóm cũ theo offset | như trên | `int__cloud-pull` |
| Định tuyến trong một binding | Hai chế độ: **một nguồn** (gắn nhãn vô điều kiện) hoặc **nhiều nguồn** (bảng luật: trường, kiểu khớp `exact`/`prefix`/`default`, giá trị, nguồn đích; khớp luật đầu). Trường: thuộc tính Pub/Sub, header hoặc topic Kafka, khoá đối tượng S3, hoặc một đường dẫn trong thân. Đường dẫn chỉ gồm chữ, số, dấu chấm để chặn chèn mã | như trên | `int__routing-model` |
| S3+SQS | Tự nhận gzip/zstd, tự tách mảng `Records` của CloudTrail; không đọc Parquet. Xoá thông điệp sau khi xử lý | như trên | `int__aws-s3-sqs` |
| FDR | Một thông điệp = một manifest liệt kê tệp gzip. Chỉ xoá khi mọi sự kiện của mọi tệp đã vào bộ đệm ghi; gia hạn visibility mỗi nửa chu kỳ. Hỏng thì thả cả lô. Bỏ ảnh chụp kiểm kê `fdrv2-*` | như trên | `int__crowdstrike-fdr` |
| Event Hubs | Bắt buộc kho checkpoint Blob, ghi mỗi 5 giây, chỉ cho sự kiện đã giao. Tự tách envelope `records` | như trên | `int__azure-event-hubs` |
| Pull feed SaaS | Tiến trình `connector-runner` chạy đặc tả khai báo đóng gói sẵn, ghim SHA-256. Kéo → đẩy vào HEC nội bộ → **chỉ tiến mốc sau khi được ack**. Feed không chạy nếu nguồn đích chưa có parser. Xem và dời được mốc từng luồng. Nâng đặc tả connector thì mốc bị đặt lại | Open + Self-run | `int__collectors` |
| Marketplace collector | TypeScript trong sandbox WebAssembly: chỉ https, bí mật chỉ nằm trong header, chỉ tới host khai trong manifest hoặc hậu tố tên miền (sai thì từ chối ngay lúc lưu). Một lease mỗi instance | Self-run | `int__collectors` |
| Feed danh tính | Người dùng Okta, thư mục Entra: đồng bộ người và nhóm, không sinh log; xoá feed thì đánh dấu xoá người đã đồng bộ | Open + Self-run | `int__collectors` |

Nhịp từng connector: Okta 2 phút (cửa sổ 1 giờ, chậm lại 30 giây, chồng 2 phút, khoá trùng `uuid`); Google Workspace 5 phút (cửa sổ 1 giờ, chậm 60 giây, chồng 10 phút, khoá trùng = ứng dụng + khách + định danh + giờ); Slack mỗi giờ (bản ghi là dạng gộp, bị sửa về sau; mốc theo `date_last`); Netskope 5 phút; Entra directory mỗi giờ.

### 1.4 Pipeline (xử lý trước khi lưu)

Pipeline = parser của nguồn, viết thành danh sách bước có thứ tự. Mỗi bước có tên, công tắc, điều kiện chạy; ra 0, 1 hoặc nhiều sự kiện. Mọi bản đều có, trừ gợi ý của pivt (AI). Nguồn: `pipelines`, `pipe__{step-reference,getting-started,live-capture}`, `user-guide__parser-extensions`.

| Bước | Làm gì | Trần |
|---|---|---|
| Parse | JSON object → trộn vào gốc, đè trường trùng tên. Chỉ hỗ trợ JSON | |
| Rename, Remove, Set, Field operations | Đổi tên, xoá, gán hằng JSON; bước cuối gộp nhiều thao tác | 64 thao tác |
| Redact | Thay trọn giá trị | 64 trường, chuỗi thay ≤ 1.024 byte |
| Mask or hash | Che một phần, SHA-256/MD5 **không muối** | giữ 0–64 ký tự mỗi đầu |
| Filter | Bỏ hoặc chỉ giữ sự kiện khớp | |
| Sample | Giữ 1/N theo băm khoá (cùng khoá cùng quyết định), có điều kiện miễn trừ | N ≤ 1.000.000, mặc định 10 |
| Split | Một mảng → nhiều sự kiện; vượt trần là **lỗi**, không cắt im lặng | ≤ 1.000, mặc định 50 |
| Dedupe | Băm 1–16 trường, cache LRU, không TTL | mặc định 1.000, tối đa 5.000 |
| Combine | Gộp theo khoá, đếm, 7 cách trộn; xả theo số lượng hoặc thời gian | 64 nhóm, 1.000 sự kiện, 5 giây |
| Route | Gắn nhãn hoặc bỏ **trong cùng nguồn**; không gửi ra ngoài, không đổi nguồn | 16 nhánh |
| Lookup | Bảng CSV bất biến, khớp chính xác, ghim vào bản phát hành | 1.000 dòng, 16 cột mỗi phía |
| Advanced VRL | Mã tự do; `abort` là lỗi, không phải cách bỏ sự kiện | |

- Lỗi ở một bước → khôi phục như lỗi parser, sự kiện không mất. Trường định danh (`source_type`, `_nano*`, `metadata.log_source`) bị cấm sửa.
- Trạng thái Dedupe và Combine nằm trong từng tiến trình, mất khi khởi động lại.
- Nháp → xem thử (IN/OUT/DIFF từng bước, ≤ 100 đầu vào, chạy trong tiến trình cách ly, phải bật riêng) → Validate → Review (đóng băng ảnh chụp) → Publish; nháp đổi sau khi review thì từ chối. Có quay lui, nhưng không cứu được sự kiện đã bỏ.
- **Live tap**: chụp sự kiện vào của một nguồn: 30 giây/100 sự kiện (tối đa 60 giây/1.000), 64 KiB mỗi sự kiện, 8 MiB mỗi lần, lấy mẫu 50 sự kiện mỗi 500 ms. Xoá trường giống bí mật, không lưu, có ghi kiểm toán, một lần chụp mỗi người.
- **Parser extension**: một lớp phủ chạy ngay sau parser catalog, nên vẫn nhận bản sửa từ catalog mà không phải fork. Một lớp mỗi nguồn, không trạng thái.
- Thứ tự: định tuyến → pipeline/parser → extension → lấy mẫu → ghi. Bản ghi lỗi parse không bao giờ bị lấy mẫu bỏ.

### 1.5 nano/etch

| Phần | Chi tiết | Cần AI? |
|---|---|---|
| Nhận dạng định dạng | JSON, syslog, KV, CEF, LEEF | Không |
| Sinh parser | Bộ sinh tất định bằng Rust, chạy offline, là **mặc định**. AI (`use_ai_provider`) tắt mặc định, chỉ cho dạng lạ, nhiều dòng, nửa cấu trúc | Không / tuỳ chọn |
| Che dữ liệu trước khi gửi AI | Thay IP, host, email, token bằng giá trị giữ nguyên hình dạng, có muối | |
| Năm cổng + mẫu vàng | Xem dưới. Dùng chung cho parser máy sinh, AI sinh và người sửa tay | Không |
| Đổi parser nguyên tử | Dưới 1 ms, chỉ trên đường B; đường A phải nạp lại cấu hình Vector | Không |
| Theo dõi ảnh hưởng (v2.6.2) | So tập trường cũ và mới, liệt kê luật, hunt, dashboard, tìm kiếm lưu, báo cáo dùng trường bị đổi hoặc mất | Liệt kê: không. Tự sửa: có, phải bật |

**Kích hoạt tự sửa:** một vòng mỗi 60 giây trên bản `jobs` được bầu. (a) Lệch: ≥ 100 sự kiện và ≥ 5 mẫu, kèm > 15% rơi về lớp 0 **hoặc** > 25% có khoá lạ. (b) Nguồn chưa có parser: ≥ 10 sự kiện cách ly (chỉnh 1–10.000) và ≥ 3 dòng mẫu; đưa tối đa 12 mẫu vào sinh. Tên chung (`unknown`, `raw`, `audit`, `findings`, `otlp`...) không bao giờ tự sinh.

**Năm cổng:**

| Cổng | Kiểm | Chặn |
|---|---|---|
| 1 Compile | Cú pháp, kiểu, danh sách hàm cho phép | Đọc biến môi trường, tệp, mạng, abort |
| 2 Runtime | Chạy trên mẫu thật và một thân rác, trong sandbox | Panic, vòng lặp, sập vì rác |
| 3 Hợp đồng OCSF | Trường bắt buộc, enum, kiểu lồng | Thiếu `class_uid`, `category_uid`, `activity_id`, `severity_id`, `time` |
| 4 Ngữ nghĩa | 9 luật SEM001–009 | Tên miền ngoài gán cho máy nội bộ; đảo người đăng nhập với người thực hiện; đảo tiến trình cha con; `activity_id` hằng số; rác không về lớp 0; trường gán mà không bao giờ có giá trị; log tường lửa thành Authentication và ngược lại; `time` hằng số |
| 5 Độ phủ | Thực thể ánh xạ ≥ 55% (sàn cứng), `unmapped` ≤ 90% | Parser "đổ hết vào unmapped" |
| Mẫu vàng (chỉ khi sửa) | Chạy lại mẫu của bản trước, giữ ≥ 90% trường | Sửa hôm nay làm hỏng hôm qua |

**Rào an toàn:** 2 lần kích hoạt mỗi vòng; 20 lần mỗi ngày UTC (1–200); nghỉ 1 giờ sau mỗi lần thành công; thất bại lùi 15 phút → 30 phút → 1 → 2 → 6 → 24 giờ, 6 lần liên tiếp thì ngắt 24 giờ; người đã tắt parser thì không bao giờ bật lại; bản sửa là lớp phủ, không đè catalog; mỗi bản lưu bất biến kèm diff, báo cáo cổng, mẫu vàng; quay lui một bấm; biến môi trường `false` khoá hẳn, còn `true` không thắng được người quản trị đã tắt. API `/api/parsers/forge/`: profile, synth, validate, promote, repair, status, revisions, rollback. Bản: etch offline mở; AI ghi là Self-run. Nguồn: `concepts__nano-etch`.

## 2. Con số và giới hạn

| Thứ | Giá trị | Nguồn |
|---|---|---|
| Cổng, đường A Compose | 80/443 (`/ingest`, `/otlp` qua nginx), 8080 HTTP, 8088 HEC (HTTP trần), 4317/4318 loopback, 6000 mTLS, 9095 Tenzir loopback | `integrations` |
| Cổng, spool cài mới | 8080 giao diện + API, **18080** mọi cửa nhận | `rel__v2-6-0` |
| Cổng, spool thay tại chỗ | Giữ 8080, 8088, 4318; bỏ 4317, 6000 | `rel__spool-cutover` |
| HEC ở ingest host (nhiều máy) | Mỗi giây: 100 yêu cầu/token (bùng 200), 50/IP (bùng 100), 1.000/máy nhận (bùng 2.000); 16 kết nối/IP; thân 8 MiB. Cổng 8088 một máy: không giới hạn tốc độ | `int__hec` |
| HTTP | 5.000 sự kiện/giây mỗi IP (cấu hình Vector mặc định); trần thân, trần một sự kiện: không nói | `integrations` |
| OTLP | 100 MiB, không giới hạn tốc độ (Self-run) | `int__otlp` |
| Token mới có hiệu lực | ~2 giây, khuyên chờ 10; từ v2.0.25 một máy thì lệnh tạo chờ tới khi dùng được | `int__hec`, `rel__v2-0-25` |
| Bộ đệm RAM spool | 4 GiB mỗi pod ở cấu hình tham chiếu; đầy thì 429/503 | `concepts__scale-architecture` |
| Fsync hay page cache (A) | `page_cache` nhanh 1,7–2,2 lần, mất tới ~500 ms khi mất điện | `rel__v2-0-17` |
| FDR | 4 tệp song song, 64 lô; tệp nén 30–35 MB giữ trong RAM; giữ thông điệp tối đa 10 giờ; thử lại ~30 giây; 3 lần giao | `int__crowdstrike-fdr` |
| Event Hubs | 10.000 bản ghi mỗi thông điệp, thừa thì một sự kiện báo cắt | `int__azure-event-hubs` |
| Collector | Ngân sách một lần 10 phút (tối đa 60; Slack 5), thêm 30 giây để dừng; cảnh báo trễ 3 giờ, lỗi 24 giờ. Đường collector **chưa đo** dưới tải; trên vài nghìn sự kiện/giây thì khuyên Kafka hoặc S3 | `int__collectors` |

## 3. Khi hỏng, lỗi đã sửa đáng học

**Hành vi**

- Không parser hoặc parse lỗi → Base Event (`class_uid=0`), bản gốc trong `raw_data`, lý do trong `unmapped.parse_error`. Nguồn chủ yếu là lớp 0 nghĩa là sai định dạng.
- Kho chết (A): vẫn báo nhận vào disk buffer, giao sau; áp lực ngược thì 429/503. Lô kho từ chối hẳn vào dead-letter (256 MiB mỗi sink, quá thì bỏ cũ nhất), phát lại bằng tay (`rel__v2-0-32`).
- Đĩa: 92% ngừng nhận, dưới 80% tự mở lại (`rel__v2-0-27`).
- Nâng cấp: đóng cửa nhận (503, `Retry-After: 5`), xả hết buffer rồi mới thay; khoảng 2,5 phút. Không xác nhận được là đã xả hết thì dừng nâng cấp và mở lại. Tài liệu nhấn mạnh người gửi **phải** thử lại; Fluent Bit mặc định chỉ thử 1 lần.
- Collector trễ quá hạn giữ của nhà cung cấp (Netskope 7 ngày ở vài luồng) là **đang mất dữ liệu**, không phải tồn đọng, nên phải cảnh báo theo độ trễ.
- Netskope giữ mốc phía máy chủ theo tên iterator: hai bên dùng chung tên thì cướp sự kiện của nhau.

**Lỗi "200 giả" nano từng có (đường A), đều là ca kiểm cho INV "200 nghĩa là đã bền"**

1. Báo nhận khi buffer mới fsync mỗi 500 ms (sửa v2.0.15).
2. Kho từ chối đăng nhập hoặc ghi → vứt lô đã báo nhận (v2.0.23).
3. Nạp lại cấu hình làm rơi sự kiện đã báo nhận (v2.0.35).
4. Bị kill giữa lô → khởi động lại mất các bản ghi đầu lô (v2.0.36).
5. Một sự kiện có khoá phẳng `a.b` trùng khoá lồng `a: {b}` → kho từ chối **cả lô**, gồm sự kiện của nguồn khác (v2.0.35). Nay giữ cả hai, đổi tên một bản (`a~1b`).

**Lỗi khác**

- Xác thực OTLP hỏi API theo từng yêu cầu: PostgreSQL chuyển đổi dự phòng thì trả 500, exporter OTel **bỏ** lô khi gặp 500 nhưng thử lại khi 503. Sửa: 503 + `Retry-After` (v2.0.12). nginx cũng đổi 502/504 thành 503 (v2.0.36).
- Giới hạn tốc độ không có phần bùng: hai lô cách 20 ms bị 429 dù tải rất thấp (v2.0.10).
- HEC object có `message` là chuỗi: chỉ chuỗi đó tới parser, mất các khoá khác (v2.0.19). `host`/`time` của envelope đè của bản ghi, đến v2.0.36 vẫn vậy với parser chưa khai kiểu đầu vào.
- Bản ghi tự chọn được nguồn khi envelope thiếu `sourcetype` (v2.0.36). Người gửi giả được địa chỉ nhận và múi giờ; nay `unmapped.nano` dành riêng, trường trùng của người gửi được dời chỗ (v2.0.35).
- Token mặc định từng bị công khai; nay từ chối hẳn (v2.0.6).
- Bí mật nằm **trong chuỗi** log (`Authorization: Bearer ...`, cookie) lọt vào `raw_data`; nay thay bằng `[REDACTED]` ở mọi cửa (v2.0.20).
- Thiết bị ghi giờ không kèm múi: thêm múi giờ theo nguồn; offset trong log luôn thắng; không đặt thì hiểu là UTC; cảnh báo khi lệch ≥ 30 phút (v2.0.35).
- Một parser hỏng từng giữ cả cửa nhận đóng (v2.0.32).
- Cổng kiểm mẫu trước khi publish: parser mới phải có mẫu đạt hợp đồng OCSF; lần đầu được "nhận là chưa thử" và bị ghi kiểm toán (v2.0.15).

**nano tự nhận là hạn chế:** collector không lấy lại được lịch sử, không OAuth ba bên, không chạy khi không có mạng; dedupe và combine không toàn cục; parse không hồi tố; HEC 8088 không có TLS sẵn.

## 4. Chỗ khác báo cáo cũ và chỗ tự mâu thuẫn

**Khác BC cũ**

| Chuyện | BC cũ (đọc mã) | Tài liệu |
|---|---|---|
| Luật ngữ nghĩa ở cổng 4 | 6 | 9 (SEM001–009) |
| AI trong tự sửa | Có khoá AI thì mặc định dùng | `use_ai_provider=false` mặc định |
| Bản của AI trong etch | Mở, cần khoá | Ghi "Self-run" |
| Parse lại sau khi có parser mới | 20 phút gần nhất, 50.000 dòng | "Chỉ sự kiện mới, không parse lại" (`first-feed`; có thể chỉ đúng với đường A) |
| Khoá idempotency, 409 | Có, sống 15 phút | Không nhắc |
| Dòng NDJSON hỏng | 200, báo số dòng cách ly | 400 khi JSON hỏng; lô hỏng một phần: không nói |
| Trần 1 MiB sự kiện, 256 KiB bản gốc, kẹp giờ | Có | Không nhắc |
| Syslog TCP, TLS | Có | Chỉ nói RFC 3164/5424 |
| Số parser | ~60 | 64 (catalog), 66 (trang agent) |
| Mẫu cách ly | 50 mỗi dạng | Không nói trần; sinh dùng 3–12 |

**Tài liệu tự mâu thuẫn**

- OTLP: `int__otlp` nói chỉ protobuf, lớp 6003; spool nhận cả JSON và ra 6002. Hai đường, hai lớp OCSF: luật viết theo lớp sẽ lệch.
- `reference__supported-sources` và `agents__investigator__build-parsers` còn nói người gửi tự khai nguồn; mọi trang khác nói token quyết định. Trang đầu cũng ghi collector SaaS "không có" ở bản mở; `int__collectors` nói pull feed có.
- HEC: "mọi yêu cầu cần channel", nhưng ví dụ gửi lô, raw và Fluent Bit ngay trong trang đó không có channel.
- HEC ack: trang HEC mô tả đủ; `nano-connect` nói bản hiện tại từ chối kiểm ack; v2.6.0 bảo tắt ack với spool; hướng dẫn on-premise lại bật. Trang spool cũng không kể `/raw`, `/ack`.
- Chính sách IAM mẫu ở `int__aws-s3-sqs` thiếu `sqs:ChangeMessageVisibility`, quyền mà bảng `pull-permissions` ghi là cần.
- Đĩa đầy: `settings__disk-pressure` ghi ngừng nhận là tuỳ chọn, tắt mặc định, ở 95%; v2.0.27 ghi 92%, bật mặc định.
- Catalog là OCSF 1.9, etch kiểm theo 1.10.0.

## 5. Danh sách nguồn có sẵn và ý cho siem-go

### 5.1 64 parser, xếp theo mức hay gặp ở tổ chức nhỏ

Thứ hạng là **nhận định của người ghi**, nano không xếp hạng. Trong ngoặc là lớp OCSF chính.

1. **Gần như ai cũng có:** Windows Event Log (3 biến thể: gốc, văn bản, XML; 3002, 1007), Sysmon (2: gốc, XML; 1007, 4001, 4003), systemd-journald (3002), Linux auditd (1007, 3002), syslog chung, JSON chung, Nginx (4002), Apache (4002), Microsoft 365, Entra sign-in (3002), Google Workspace, Fortinet FortiGate, OpenTelemetry logs.
2. **Hay gặp:** MikroTik, Cisco Meraki, SonicWall, Sophos Firewall, Palo Alto, Cisco ASA, Cloudflare, AWS CloudTrail (6003), GuardDuty (2004), VPC Flow (4001), Azure Activity, GCP Audit, GitHub audit, Okta, Duo, 1Password, Defender for Endpoint, Suricata, Zeek, Squid, Slack access, Slack audit.
3. **Tuỳ nơi:** CrowdStrike Falcon, SentinelOne, Sysmon for Linux, Kubernetes audit, AWS ALB, AWS WAF, AWS S3 access, Azure Firewall, Check Point, Cisco Umbrella, Auth0, Juniper SRX, LimaCharlie, Carbon Black.
4. **Doanh nghiệp lớn hoặc hiếm:** Zscaler, Netskope, Broadcom ProxySG, Infoblox DHCP, F5 ASM, CyberArk, Mimecast, Proofpoint, Qualys, Rapid7 InsightVM, Conduit MITM, Moat EDR.

Không thấy trong catalog dù tổ chức nhỏ hay dùng: pfSense/OPNsense, UniFi, OpenVPN/WireGuard, GitLab, Bitwarden, Wazuh, osquery; sshd không có mục riêng. Microsoft 365 có parser nhưng không trang nào chỉ cách kéo log của nó.

**Connector kéo:** đám mây: S3+SQS, SQS, CrowdStrike FDR, Pub/Sub, Event Hubs, Kafka. SaaS: Okta System Log, Google Workspace (`login`, `admin`, `token`, `drive`), Slack access logs, Netskope (9 luồng, 4 bật mặc định). Danh tính: người dùng Okta, thư mục Entra. Còn lại qua Marketplace (Self-run; danh mục không liệt kê trong tài liệu).

### 5.2 Đáng lấy

1. **Token gắn một nguồn, không đổi được, và đếm lần khai sai.** Rẻ, chống giả nguồn, giúp tìm cấu hình nhầm.
2. **Hợp đồng mã trả lời là 503 + `Retry-After`** cho mọi lỗi phía mình; không bao giờ 500/502, vì exporter OTel bỏ lô. Bản nhận phải xác thực được khi PostgreSQL chết.
3. **Năm lỗi "200 giả" ở mục 3 thành ca kiểm có tên**, nhất là lỗi số 5: một sự kiện xấu không được kéo hỏng cả lô, và khoá phẳng trùng khoá lồng.
4. **HEC tối thiểu** (`/event`, `/raw`, `/health`, cả đường trần): mở ngay Vector, Fluent Bit, Cribl, OTel. Không bắt channel; không làm ack ở bản đầu, vì 200 đã nghĩa là bền. Quyết từ đầu rằng `host`/`time` của bản ghi thắng envelope.
5. **OTLP/HTTP log, nhận cả protobuf lẫn JSON**, một lớp OCSF duy nhất.
6. **Syslog nói rõ thứ nano bỏ lửng**: cổng, giao thức, và một listener gắn một nguồn hoặc bảng CIDR → nguồn.
7. **Kéo từ hiện tại, trừ 5 phút, mốc cố định, có cờ lấy tồn;** tiến mốc sau khi bền; cửa sổ có độ trễ và phần chồng; khoá trùng theo từng nguồn; cảnh báo theo độ trễ của luồng. Kafka và SQS trước, rồi Google Workspace hoặc Okta.
8. **Phân tầng parser:** parser catalog + lớp phủ của nguồn, để cập nhật không đụng phần tự sửa. Cổng "phải có mẫu đạt hợp đồng mới publish".
9. **Các cổng kiểm của etch chạy được ngay trong CI cho parser viết tay**, không cần bộ sinh: chạy rác, hợp đồng OCSF, luật ngữ nghĩa, độ phủ, mẫu vàng. Đây là phần giá trị nhất của etch và làm trước bộ sinh.
10. Phát hiện lệch định dạng (tỉ lệ lớp 0, tỉ lệ khoá lạ) và danh sách luật bị ảnh hưởng khi parser đổi trường: tất định, rẻ.
11. `verify` kiểu `nano-connect`; live tap có trần và ghi kiểm toán.
12. Múi giờ theo nguồn; che bí mật trong chuỗi log trước khi lưu; vùng tên dành riêng trong `unmapped`.

### 5.3 Không đáng làm trên một máy cho một người

- Vector native + CA riêng, Tenzir, ghi OCSF thẳng vào kho.
- HEC ack, chế độ định tuyến cũ theo `sourcetype`, trần tốc độ ba tầng (chỉ cần trần thân, trần byte đang chờ và một trần theo token).
- Trace, metric, RUM, SLO.
- Marketplace TypeScript trong WebAssembly; Netskope, FDR, Event Hubs.
- Trình sửa pipeline đủ 15 bước: chỉ cần lọc bỏ, che trường, tách mảng, lấy mẫu, viết bằng YAML. Dedupe và Combine theo tiến trình cho kết quả sai khi có nhiều bản nhận.
- Tự kích hoạt parser không người duyệt: với một người dùng, "sinh, chạy cổng, chờ bấm duyệt" là đủ; các rào chống dao động khi đó gần như không cần.

## Phạm vi đã đọc

**Đọc đủ:** cả 26 tệp của phần này (20 tệp `integrations*`, 5 tệp `pipelines*`, `concepts__nano-etch`); thêm `reference__supported-sources`, `concepts__nano-spool`, `getting-started__{first-feed,nano-connect,spool-and-etch}`, `releases__spool-cutover`, `user-guide__parser-extensions`, `agents__detection-as-code__parsers`, `agents__investigator__build-parsers`.

**Chỉ lướt theo từ khoá hoặc đọc từng đoạn:** `releases__v2-0-*`, `v2-6-*`, `v2-7-*`, `concepts__{deployment-models,scale-architecture}`, `settings__{disk-pressure,source-visibility}`, `getting-started__{install-compose,high-availability,kubernetes}`. Số ở các trang này chỉ lấy ở đoạn đã đọc.
