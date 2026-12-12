# Tổng quan sản phẩm mini-siem

**Thay đổi 11/12/2026:** viết lại từ tổng quan của dự án học 30 ngày sang tổng quan sản phẩm. Sửa theo: quyết định của ddevtk ngày 11/12/2026 và bản định hướng kiến trúc enterprise (Claude Doc "mini-siem: định hướng kiến trúc enterprise"). Bỏ Elasticsearch, chuyển ECS sang OCSF, tenant lấy từ danh tính kết nối. Chưa sửa theo: HLD và ADR-0001 đến 0004 chưa có trong `docs/`; khi có, tài liệu này chỉ còn là bản đọc nhanh và trỏ tới chúng.

**Thay đổi 12/12/2026 (4):** mục 1 sửa câu "người dùng phụ" thành người dùng của tenant, tách khỏi cổng tự phục vụ; mục 6 sửa danh sách vai trò theo 06-8. Sửa theo: D4 ([04-mo-hinh-tenant.md](04-mo-hinh-tenant.md)).

**Thay đổi 12/12/2026 (3):** mục 2 bỏ bảng mục tiêu đề xuất (số liệu lệch với HLD 0.2, ví dụ 500 B so với 600 B mỗi sự kiện, ≤ 30 s so với p95 ≤ 15 s tới tra cứu), trỏ về D1 và D2. Sửa theo: ticket `.scratch/phase-0/issues/02-prd-va-nfr.md`.

**Thay đổi 12/12/2026:** sửa dòng "Ngoài phạm vi bản đầu" theo ADR-0009 (Đề xuất): bỏ Vector, thêm OpenTelemetry Collector và Phase 9. Chưa sửa theo: mục 3 (sơ đồ và bảng thành phần còn một "Detection Engine"; HLD 0.2 mục 7 tách thành Detection Scheduler và Detection Matcher, thêm Content Service, Platform Monitor), mục 4 và 6 (kênh OTLP/HTTP và `event_id` của kênh đó). Kiến trúc tổng thể mới ở [kien-truc-tong-the.md](kien-truc-tong-the.md).

**Thay đổi 12/12/2026 (2):** thuật ngữ chuyển sang [`GLOSSARY.md`](../GLOSSARY.md); bảng "Khái niệm nền" chỉ còn bản đọc nhanh, sửa dòng **Cảnh báo** cho khớp tầng tín hiệu (06-10). Sửa theo: báo cáo [nano](nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) và phiên thống nhất thiết kế ngày 12/12/2026.

Tài liệu này cho bức tranh toàn cảnh: sản phẩm làm gì, cho ai, gồm những khâu nào và các nguyên tắc thiết kế. Kế hoạch phase ở [plan.md](plan.md). Các con số ở đây là đề xuất, sẽ chốt trong NFR ở Phase 0.

## 1. Bài toán và người dùng

mini-siem là SIEM cho đơn vị cung cấp dịch vụ SOC (SOCaaS, MDR): một hệ thống phục vụ nhiều khách hàng, mỗi khách là một **tenant**. Hệ thống nhận log của bên thứ ba (máy chủ, thiết bị mạng, firewall, Windows) với định dạng lỏng lẻo, và cảnh báo từ ext_edr.

- **Người dùng chính:** analyst SOC trực 24/7, trưởng ca, người viết luật.
- **Người dùng của tenant:** người phía khách hàng, đăng nhập cùng console ngay ở 1.0, chỉ có vai trò trên đúng tenant của mình: xem cảnh báo, vụ việc, báo cáo và bình luận trên vụ việc. Việc tự cấu hình nguồn và người dùng (cổng khách hàng tự phục vụ) nằm ngoài 1.0 (ĐH#11). Ma trận đầy đủ ở [04-mo-hinh-tenant.md](04-mo-hinh-tenant.md).

**Định vị:** SIEM đa tenant, lưu lâu với chi phí thấp nhờ ClickHouse nén theo cột, nhận cảnh báo ext_edr tự nhiên vì cùng lược đồ OCSF. Không cạnh tranh về số lượng connector với Splunk hay Elastic.

**Trong phạm vi bản đầu:** nhận syslog UDP/TCP/TLS, RELP, HTTP, Kafka của khách, edge collector tại khách; parser sshd, sudo, nginx, Windows/Sysmon, CEF, LEEF, JSON; kho ClickHouse nhiều tầng; luật theo lịch, luật tức thời, Sigma, tương quan nhiều bước; cảnh báo, vụ việc, thông báo; Identity & Access, kiểm toán, API.

**Ngoài phạm vi bản đầu:** agent riêng (endpoint dùng ext_edr; log máy chủ và máy trạm thu bằng OpenTelemetry Collector, Fluent Bit hoặc rsyslog theo cấu hình mẫu của mini-siem; collector có quản lý qua OpAMP là Phase 9, sau 1.0, theo ADR-0009), SOAR, UEBA dùng học máy, tìm kiếm toàn văn kiểu Lucene đầy đủ, marketplace luật, báo cáo tuân thủ đầy đủ.

### Khái niệm nền

| Khái niệm | Là gì | Ví dụ |
|---|---|---|
| **Log** | Một bản ghi thô do nguồn gửi tới | `Failed password for root from 1.2.3.4 port 22 ssh2` |
| **Sự kiện** | Log đã parse và map sang một lớp OCSF | Lớp Authentication (3002), `src_endpoint.ip = 1.2.3.4`, `status = Failure` |
| **Tín hiệu** | Một lần một luật khớp trên một thực thể | Luật SSH brute force khớp với `ip:1.2.3.4` |
| **Cảnh báo** | Tín hiệu của luật gán ở chế độ Cảnh báo, hoặc kết quả của luật rủi ro, cần analyst xem | "Brute force SSH từ 1.2.3.4" |
| **Vụ việc** | Một hoặc nhiều cảnh báo được analyst gộp lại để xử lý | "Máy web-01 bị chiếm quyền" |

Định nghĩa đầy đủ và từ nên tránh ở [`GLOSSARY.md`](../GLOSSARY.md); khi hai nơi khác nhau, `GLOSSARY.md` thắng.

**EPS** (events per second) là đơn vị đo tải. Một SOC phục vụ 50 khách có thể nhận 50.000–200.000 EPS.

## 2. Mục tiêu

Con số chất lượng (thông lượng, độ trễ, mất dữ liệu, sẵn sàng, thời gian lưu) nằm ở [02-yeu-cau-phi-chuc-nang.md](02-yeu-cau-phi-chuc-nang.md) với mã NFR-xx; bảng đề xuất cũ ở mục này đã được thay bằng D2. Phạm vi chính thức của bản 1.0 nằm ở [01-tam-nhin-prd.md](01-tam-nhin-prd.md); khi danh sách ở mục 1 khác D1, D1 thắng.

Triển khai được ở hai dạng: cụm SaaS cho SOC trên Kubernetes, và cụm nhỏ tại khách bằng Docker Compose. Không phụ thuộc dịch vụ cloud bắt buộc.

## 3. Kiến trúc

```text
nguồn log của tenant ─┐  syslog UDP/TCP/TLS · RELP · HTTP · edge collector
ext_edr (CEF/LEEF) ───┤
                      ▼
               Ingest Gateway ── danh tính → tenant ── Tenant & Source Registry
                      │ ingest.raw (Kafka)
                      ▼
                 Normalizer: parse → OCSF → GeoIP, tài sản, IoC
                      │ events.norm (Kafka)
          ┌───────────┼──────────────────────┐
     Event Sink   Correlation Engine     Detection Engine (theo lịch, tức thời)
          │            │                      │
      ClickHouse       └────── alert ─────────┴──► Alert & Case Service (PostgreSQL)
          │                                              │
     Event Search ───── API Gateway + Identity & Access ─┘
                                 │
                            Web Console
```

| Container | Việc | Dữ liệu |
|---|---|---|
| Ingest Gateway | Nhận mọi kênh; xác định tenant và nguồn từ danh tính kết nối; gán định danh; ghi `ingest.raw`; Ack sau khi Kafka xác nhận | Kafka |
| Kafka Bridge | Đọc topic Kafka có sẵn của khách | Kafka |
| Normalizer | Chọn parser theo nguồn, parse, map OCSF, làm giàu, ghi `events.norm`; parse lỗi vẫn giữ sự kiện | Kafka |
| Event Sink | Ghi ClickHouse theo lô, commit offset sau khi ghi; DLQ có toạ độ gốc | ClickHouse |
| Archiver | Xuất phân vùng cũ ra Parquet trên object storage, ghi danh mục | S3, PostgreSQL |
| Detection Engine | Luật tức thời, luật theo lịch, đối chiếu lùi IoC | ClickHouse, PostgreSQL |
| Correlation Engine | Tương quan luồng có trạng thái, checkpoint | Kafka, state store |
| Alert & Case Service | Lưu cảnh báo, bỏ trùng, vụ việc, phân công, SLA | PostgreSQL |
| Event Search | Tra cứu có giới hạn tài nguyên, việc chạy nền | ClickHouse |
| Tenant & Source Registry | Tenant, gói, nguồn, chứng chỉ, token, parser gán cho nguồn | PostgreSQL |
| API Gateway | Định tuyến, hỏi Identity & Access ở mỗi yêu cầu | |
| Identity & Access | Phiên phía server, vai trò, phạm vi tenant, kiểm toán | PostgreSQL |
| Integration Service | Email, chat, ticket, TIP, xuất sang hệ khác | PostgreSQL |
| Web Console | Giao diện analyst và cổng khách hàng | |

**Topic:** `ingest.raw`, `events.norm`, `alert`, `ingest.raw.dlq`, `events.norm.dlq`, `source.heartbeat`. Khoá partition của `ingest.raw` và `events.norm` là `tenant_id|source_id`: giữ thứ tự theo nguồn và chia tải đều hơn khoá chỉ có tenant.

Tách thành nhiều container vì mỗi khâu có đặc tính tải khác nhau: Ingest Gateway không được chặn, Normalizer tốn CPU, Event Sink bị giới hạn bởi tốc độ ghi, Detection Engine giữ trạng thái. Kafka ở giữa là bộ đệm để một khâu chậm hay sập không kéo khâu khác theo.

## 4. Các luồng chính

### 4.1 Nhận log

1. Nguồn mở kết nối. TLS, RELP, HTTP xác thực bằng chứng chỉ client hoặc token ingest; UDP và TCP thường chỉ nhận từ dải IP đã đăng ký cho nguồn.
2. Ingest Gateway tra Registry (có cache): danh tính → `tenant_id`, `source_id`, parser mặc định, hạn mức. Không ra tenant thì từ chối và đếm.
3. Tách bản ghi: LF hoặc octet-counting cho TCP/TLS (RFC 6587, RFC 5425), khung RELP, NDJSON cho HTTP. Giới hạn kích thước bản ghi.
4. Gán `received_at`, `ingest_attempt_id`, `event_id`; gói bản ghi gốc nguyên vẹn vào envelope.
5. Ghi `ingest.raw` với `acks=all` và idempotent producer.
6. RELP và HTTP: Ack sau khi Kafka xác nhận. Syslog TCP/TLS không có Ack ứng dụng, chỉ có backpressure TCP.

**Quy tắc:**

- Ack chỉ sau khi bus đã ghi.
- **Không đọc tenant từ nội dung log.** Giá trị tenant trong STRUCTURED-DATA (nếu có) chỉ để đối chiếu và cảnh báo khi lệch.
- Backpressure: khi bộ đệm producer đầy, ngừng đọc socket TCP, trả HTTP 429 kèm `Retry-After`, bỏ gói UDP có đếm theo tenant. Hạn mức và hàng đợi tách theo tenant để tenant này không chặn tenant khác.
- Hạn mức theo tenant: EPS, byte mỗi giây, số kết nối.
- **Giới hạn công bố:** UDP và syslog TLS không có Ack ứng dụng, nên gateway chết giữa chừng có thể mất phần đang trên đường. Nguồn cần chắc chắn thì dùng RELP, HTTP hoặc edge collector có đệm đĩa.

### 4.2 Chuẩn hoá và làm giàu

1. Normalizer đọc `ingest.raw` theo consumer group.
2. Chọn parser theo `source_id`, hoặc nhận dạng tự động (`CEF:`, `LEEF:`, `<PRI>1 `, JSON). Parser có phiên bản.
3. Parse và map sang lớp OCSF; giữ bản gốc ở `raw_data`, trường không map được ở `unmapped`.
4. Làm giàu: GeoIP, tài sản của tenant, nhãn IoC.
5. Ghi `events.norm`, rồi commit offset `ingest.raw`.

Parse lỗi không phải lý do bỏ sự kiện: ghi lớp Base Event (`class_uid` 0) kèm `parse_error`, vẫn tra cứu được. DLQ chỉ dành cho bản ghi không giải mã được envelope, và ghi topic, partition, offset gốc.

Ba mốc thời gian trên mỗi sự kiện: `time` (lúc sự kiện xảy ra), `received_at` (lúc Ingest Gateway nhận), `ingest_time` (lúc ghi vào kho). RFC 3164 không có năm và múi giờ: lấy múi giờ theo cấu hình nguồn, không đoán.

### 4.3 Ghi kho

Event Sink đọc `events.norm`, gom lô theo kích thước hoặc thời gian, INSERT một lô vào `events_raw` (materialized view chuyển sang `events`), rồi mới commit offset. Phải có test cho trường hợp một lô bị ClickHouse từ chối: offset không được vượt qua bản ghi chưa ghi.

### 4.4 Phát hiện

| Kiểu luật | Cách chạy | Dùng cho |
|---|---|---|
| Tức thời | Materialized view lọc lúc ghi → bảng `signals`; engine đọc mỗi 1–2 giây | Một sự kiện khớp là đủ |
| Theo lịch | Mỗi vài giây nhận lô luật đến hạn (`SELECT … FOR UPDATE SKIP LOCKED`), chạy SQL trên phần mới theo `ingest_time` | Ngưỡng, đếm, chuỗi trong cửa sổ (brute force, quét cổng) |
| Tương quan luồng | Correlation Engine giữ trạng thái theo khoá thực thể, watermark theo thời gian sự kiện, checkpoint | Chuỗi nhiều bước cần độ trễ thấp |

Làm luật theo lịch trước vì nó chạy lại được và không mất trạng thái khi khởi động lại. Mốc `ingest_time` đã xử lý của từng luật và tenant lưu ở PostgreSQL; khoảng không chạy được thì chạy bù.

- Vòng đời luật: Nháp → Chạy thử (ghi kết quả, không cảnh báo) → Bật. Mọi phiên bản luật được lưu.
- Luật bật theo tenant, có ngoại lệ theo tenant (máy quản trị, máy quét lỗ hổng).
- Sigma là định dạng nhập luật, biên dịch sang SQL ClickHouse theo bảng mapping trường Sigma → OCSF. Luật không biên dịch được thì báo rõ lý do, không lặng lẽ bỏ điều kiện.
- **Đo chất lượng:** `loggen` sinh ground truth cho từng kịch bản tấn công. Mỗi luật có kịch bản dương tính và âm tính; CI đo tỉ lệ bắt được và báo sai, chặn merge khi giảm.

### 4.5 Cảnh báo và vụ việc

1. Engine ghi cảnh báo với `alert_id = hash(tenant_id, rule_id, rule_version, entity_key, window_start)`.
2. Alert & Case Service upsert theo `alert_id` (bỏ trùng), gộp vào vụ việc đang mở theo luật gộp (cùng tenant, cùng thực thể, trong N giờ).
3. Integration Service thông báo theo mức độ và lịch trực của tenant.
4. Analyst nhận vụ việc, đổi trạng thái, ghi chú, đính kèm truy vấn bằng chứng, đóng với kết luận.

Trạng thái vụ việc: Mới, Đang xử lý, Chờ khách, Đã xử lý, Cảnh báo sai; có hạn SLA. Mọi thay đổi trạng thái là một dòng kiểm toán.

### 4.6 Tra cứu

Event Search dùng tài khoản ClickHouse chỉ đọc, có row policy theo tenant, và luôn thêm điều kiện thời gian và tenant vào truy vấn sinh ra. Mỗi truy vấn có giới hạn thời gian chạy, số dòng đọc, bộ nhớ; có hạn mức theo người dùng và tenant. Truy vấn dài chạy nền, kết quả giữ 24 giờ. Mọi lần tra cứu ghi kiểm toán: ai, tenant nào, câu truy vấn, số dòng trả về.

## 5. Mô hình đa tenant

| Lớp | Cách cách ly |
|---|---|
| Danh tính | `tenant_id` lấy từ chứng chỉ, token hoặc tài khoản người dùng; không từ payload |
| Bus | Dùng chung topic, khoá có `tenant_id`; hạn mức producer theo tenant ở Ingest Gateway |
| Kho | Bảng dùng chung, `tenant_id` đứng đầu `ORDER BY`; row policy ClickHouse; không `PARTITION BY` tenant vì sinh quá nhiều part |
| Thời gian lưu | `expires_at` tính lúc ghi theo gói của tenant, TTL theo cột này |
| Tính toán | Hạn mức truy vấn theo tenant; hàng đợi luật theo lịch chia công bằng giữa tenant |
| Dữ liệu điều khiển | Mọi bảng PostgreSQL có `tenant_id`; truy vấn qua lớp truy cập bắt buộc tham số tenant |
| Khách rất lớn | Shard hoặc cụm riêng, cùng lược đồ ("pool" mặc định, "silo" khi cần) |

Bộ test cách ly tenant chạy trong CI, thử đọc chéo qua API, Event Search, luật và xuất dữ liệu; mọi ca phải trả rỗng hoặc bị từ chối (fitness check F-03).

## 6. Lược đồ và lưu trữ

**OCSF:** lưu `ocsf_version` trên mỗi sự kiện. Lớp cần trước: Authentication (3002), Network Activity (4001), HTTP Activity (4002), Process Activity (1007), DNS Activity (4003), Detection Finding (2004). Trường riêng đặt dưới `siem.*` (`tenant_id`, `source_id`, `parser`, `parser_version`). ECS chỉ là một mapping khi xuất sang hệ dùng ECS.

**Định danh và bỏ trùng:**

| Kênh | `event_id` |
|---|---|
| Edge collector, HTTP có số thứ tự | SHA-256 của `tenant_id`, `source_id`, `queue_epoch`, `seq` |
| HTTP không có số thứ tự | Khoá idempotency của lô do client gửi + vị trí trong lô |
| Syslog trực tiếp | Gán tại Ingest Gateway từ `tenant_id`, `source_id`, `connection_id`, vị trí trong kết nối. Chỉ chống trùng do retry phía sau gateway |
| ext_edr | Giữ nguyên định danh gốc trong `siem.origin_id` |

Khi đọc, bỏ trùng logic bằng cách lấy bản sớm nhất theo `ingest_time` và `ingest_attempt_id`.

**Tầng lưu trữ:**

| Tầng | Nơi | Thời gian |
|---|---|---|
| Nóng | ClickHouse, SSD | Theo gói, 7–30 ngày |
| Lạnh | ClickHouse, HDD hoặc S3 | Tới 180 ngày |
| Lưu trữ dài hạn | Parquet trên object storage, có danh mục | Từ 1 năm |
| Cảnh báo, vụ việc, kiểm toán | PostgreSQL | Từ 365 ngày |

Tỉ lệ nén và dung lượng phải đo lại trên dữ liệu `loggen` ở quy mô lớn (Phase 3).

## 7. An toàn của chính SIEM

- **Vai trò:** Quản trị nền tảng, Trưởng ca SOC, Analyst, Người viết luật, Người dùng của tenant (có ở 1.0), Quản trị của tenant (sau 1.0); mỗi vai trò gắn với một tenant cụ thể.
- **Đăng nhập:** phiên phía server, MFA; SSO OIDC/SAML ở phase sau. Token API theo tenant, có phạm vi, có hạn, xoay vòng.
- **Kiểm toán:** đăng nhập, đổi quyền, đổi luật, tra cứu, xuất dữ liệu; bảng chỉ thêm, chuỗi băm theo ngày để phát hiện sửa.
- **Mã hoá và cấu hình:** mTLS giữa mọi dịch vụ, mã hoá đĩa, khoá CA tách khỏi máy chạy dịch vụ; không tài khoản mặc định, bí mật ngoài image, quyền DB tách theo dịch vụ.
- **Chuỗi cung ứng:** SCA, SBOM, ký image.
- **Tự giám sát:** log của chính mini-siem vào một tenant nội bộ `platform`, có luật riêng.

## 8. Theo chân một dòng log

1. `loggen` gửi `<38>Nov 25 10:00:01 web01 sshd[812]: Failed password for root from 45.9.1.2 port 51234 ssh2` qua syslog TLS, bằng chứng chỉ client của nguồn `web01` thuộc tenant `acme`.
2. Ingest Gateway xác thực chứng chỉ, tra Registry ra `tenant_id=acme`, `source_id=web01`, tách bản ghi theo octet-counting, gán `received_at` và `event_id`, rồi ghi `ingest.raw` với khoá `acme|web01`.
3. Kafka ghi xuống đĩa và sao chép sang 3 broker. Từ đây log an toàn dù phía sau sập.
4. Normalizer chọn parser sshd, map sang Authentication (3002): `src_endpoint.ip=45.9.1.2`, `user.name=root`, `status=Failure`; làm giàu quốc gia của IP; ghi `events.norm`.
5. Event Sink gom lô rồi INSERT vào ClickHouse, sau đó mới commit offset.
6. Luật theo lịch "5 lần đăng nhập SSH lỗi trong 5 phút" chạy trên phần mới theo `ingest_time` của tenant `acme`, vượt ngưỡng thì ghi cảnh báo với `alert_id` tất định.
7. Alert & Case Service bỏ trùng, mở vụ việc, thông báo cho ca trực.
8. Analyst của SOC, chỉ thấy tenant được cấp, tra cứu "45.9.1.2 còn làm gì khác không?" qua Event Search; câu truy vấn được ghi kiểm toán.

Kịch bản này là tiêu chí thoát của Phase 1 (lát cắt mỏng).

## 9. Các câu hỏi xuyên suốt

Mỗi khâu đều phải trả lời được:

- **Mất hay trùng?** Ack sau khi ghi bus, at-least-once, bỏ trùng khi đọc bằng định danh tất định.
- **Phía sau chậm thì sao?** Backpressure, bộ đệm, retry có backoff, hạn mức theo tenant.
- **Ghi từng cái hay theo lô?** Đánh đổi giữa batching và độ trễ (Kafka `linger`, INSERT lô ClickHouse).
- **Thứ tự có được giữ không?** Theo nguồn, nhờ khoá `tenant_id|source_id`.
- **Tenant này có thấy hay làm nghẽn tenant kia không?** Danh tính kết nối, row policy, hạn mức, test cách ly.
- **Biết hệ thống khoẻ hay ốm bằng cách nào?** EPS, consumer lag, tỉ lệ parse lỗi, nguồn im lặng, trace.

## 10. Đọc thêm

- Kế hoạch phase, tài liệu bắt buộc, nhịp làm việc: [plan.md](plan.md)
- Kiến trúc backend chi tiết: [03-kien-truc-backend.md](03-kien-truc-backend.md); thiết kế chi tiết từng thành phần: [06-thiet-ke-chi-tiet/](06-thiet-ke-chi-tiet/README.md)
- Kế hoạch triển khai theo phase, việc đánh số: [07-ke-hoach-trien-khai.md](07-ke-hoach-trien-khai.md)
- Quy ước làm việc trong repo: [CLAUDE.md](../CLAUDE.md)
- Go cho người viết TypeScript (tư liệu học): [hoc/go-cho-dev-ts.md](hoc/go-cho-dev-ts.md)
