# 03. Kiến trúc backend mini-siem (HLD)

**Phạm vi:** toàn bộ backend, từ lúc log rời nguồn tới lúc analyst đóng vụ việc. Web Console chỉ được nhắc ở chỗ nó gọi backend.

**Trạng thái:** Bản nháp 0.1, chờ xem xét. Các lựa chọn ghi **(tạm)** phụ thuộc một quyết định còn mở; mã `ĐH#n` là việc mở số n trong mục 18 của tài liệu định hướng, `VM-n` là việc còn mở ở [mục 19](#19-quyết-định-và-việc-còn-mở) của tài liệu này.

**Thay đổi 11/12/2026:** bản đầu. Viết theo cấu trúc HLD 04.3 của ext_edr; dùng lại các quy tắc đã kiểm chứng ở ext_edr (Ack sau khi ghi bus, `event_id` tất định, `events_raw` → `events`, checkpoint theo `ingest_time`, outbox).

**Đọc cùng:** [tong-quan.md](tong-quan.md) (vì sao và khái niệm), [plan.md](plan.md) (phase và tài liệu bắt buộc), [06-thiet-ke-chi-tiet/](06-thiet-ke-chi-tiet/README.md) (LLD từng phần), [07-ke-hoach-trien-khai.md](07-ke-hoach-trien-khai.md) (việc cụ thể theo phase).

---

## Mục lục

1. [Phạm vi](#1-phạm-vi)
2. [Mục tiêu và giới hạn](#2-mục-tiêu-và-giới-hạn)
3. [Ràng buộc](#3-ràng-buộc)
4. [Phương án đã cân nhắc](#4-phương-án-đã-cân-nhắc)
5. [Bộ công nghệ](#5-bộ-công-nghệ)
6. [C4 mức 1: ngữ cảnh hệ thống](#6-c4-mức-1-ngữ-cảnh-hệ-thống)
7. [C4 mức 2: container](#7-c4-mức-2-container)
8. [Các luồng](#8-các-luồng)
9. [Kafka: topic, khoá, phân vùng](#9-kafka-topic-khoá-phân-vùng)
10. [Dữ liệu: ai sở hữu gì](#10-dữ-liệu-ai-sở-hữu-gì)
11. [Giao tiếp giữa các thành phần](#11-giao-tiếp-giữa-các-thành-phần)
12. [Đa tenant: cách ly ở từng lớp](#12-đa-tenant-cách-ly-ở-từng-lớp)
13. [HA, chia tải và dung lượng](#13-ha-chia-tải-và-dung-lượng)
14. [Quan sát và SLO](#14-quan-sát-và-slo)
15. [Xử lý lỗi và tính idempotent](#15-xử-lý-lỗi-và-tính-idempotent)
16. [An toàn của chính SIEM](#16-an-toàn-của-chính-siem)
17. [Triển khai](#17-triển-khai)
18. [Tổ chức mã Go](#18-tổ-chức-mã-go)
19. [Quyết định và việc còn mở](#19-quyết-định-và-việc-còn-mở)
20. [Thiết kế chi tiết (LLD)](#20-thiết-kế-chi-tiết-lld)

---

## 1. Phạm vi

mini-siem là SIEM đa tenant cho đội SOC cung cấp dịch vụ giám sát (MSSP): một cụm phục vụ nhiều khách, mỗi khách là một tenant.

**Trong phạm vi bản 1.0:**

- Nhận log qua syslog UDP, TCP, TLS (có mTLS), RELP, HTTP NDJSON; nhận cảnh báo từ ext_edr qua hợp đồng riêng.
- Chuẩn hoá sang OCSF, làm giàu GeoIP, tài sản, nhãn IoC.
- Lưu nóng và lạnh trong ClickHouse; lưu dài hạn Parquet trên object storage.
- Luật theo lịch và luật tức thời, nhập Sigma; đối chiếu lùi IoC.
- Cảnh báo, vụ việc, SLA, thông báo email và webhook.
- Tra cứu có giới hạn tài nguyên, kiểm toán mọi lần tra cứu.
- Phiên phía server, MFA, vai trò theo tenant, kiểm toán chỉ thêm.

**Ngoài phạm vi bản 1.0 (đã có chỗ trong kiến trúc):** Correlation Engine (tương quan luồng có trạng thái, ĐH#10), Kafka Bridge đọc topic Kafka có sẵn của khách, cổng khách hàng (ĐH#11), SOAR, UEBA, SSO OIDC/SAML.

## 2. Mục tiêu và giới hạn

Các chỉ tiêu dưới đây là **đề xuất** để D2 ([02-yeu-cau-phi-chuc-nang.md](plan.md#3-tài-liệu-bắt-buộc)) nhận chính thức; giữ nguyên mã khi chuyển sang D2. Con số quy mô dựa trên giả định 50k EPS của ĐH#7.

| Mã | Chỉ tiêu | Mức đề xuất | Đo bằng |
|---|---|---|---|
| NFR-01 | Thông lượng bền vững một cụm chuẩn | 50.000 EPS trong 30 phút, bản ghi trung bình 600 byte | `loggen` + Prometheus (F-06) |
| NFR-02 | Độ trễ nhận | p99 từ lúc nhận tới khi Kafka xác nhận < 1 s | histogram `siem_ingest_ack_seconds` |
| NFR-03 | Độ trễ tới khi tra cứu được | p95 ≤ 15 s, p99 ≤ 60 s từ `received_at` tới khi có trong `events` | probe tổng hợp (mục 14) |
| NFR-04 | Độ trễ phát hiện | luật tức thời p95 ≤ 30 s; luật theo lịch p95 ≤ 2 phút, từ `received_at` tới cảnh báo | probe tổng hợp |
| NFR-05 | Không mất sau Ack | 0 bản ghi mất khi mất 1 node bất kỳ loại nào | F-04, diễn tập |
| NFR-06 | Tra cứu | truy vấn 24 giờ một tenant p95 < 3 s ở dữ liệu chuẩn | bộ truy vấn mẫu |
| NFR-07 | Sẵn sàng nhận log | 99,9% theo tháng | probe tổng hợp |
| NFR-08 | Tenant ồn ào | một tenant gửi gấp 5 lần hạn mức làm giảm thông lượng tenant khác < 5% | bài test noisy neighbour |
| NFR-09 | Cách ly tenant | 0 ca đọc chéo thành công trong bộ test cách ly | F-03 |
| NFR-10 | Kho điều khiển | RPO ≤ 5 phút, RTO ≤ 1 giờ cho PostgreSQL | diễn tập khôi phục |
| NFR-11 | Kho sự kiện | mất 1 replica ClickHouse không mất dữ liệu, không dừng tra cứu | diễn tập |
| NFR-12 | Kiểm toán | 100% lần đăng nhập, đổi quyền, đổi luật, tra cứu, xuất dữ liệu có dòng kiểm toán | test tích hợp |
| NFR-13 | Chất lượng phát hiện | recall 100% trên kịch bản hồi quy; báo sai không tăng so với bản trước | F-07 |

**Giới hạn công bố** (phải ghi trong tài liệu cài đặt):

- Syslog UDP và syslog TCP/TLS không có Ack ứng dụng: gateway chết khi dữ liệu còn trong socket hoặc bộ đệm có thể mất phần đó. Nguồn cần chắc chắn dùng RELP, HTTP hoặc edge collector có đệm đĩa.
- Bỏ trùng của syslog trực tiếp chỉ chống trùng do retry phía sau gateway. Nguồn gửi lại sau khi mất kết nối (kể cả RELP) có thể sinh bản trùng mà mini-siem không nhận ra.
- Sự kiện có `time` lệch quá xa (`time` sau `received_at` hơn 1 giờ, hoặc trước hơn thời gian lưu) được giữ nhưng gắn cờ `siem.time_suspect`; luật theo lịch chạy theo `ingest_time` nên vẫn xét các sự kiện này.

## 3. Ràng buộc

| Ràng buộc | Hệ quả |
|---|---|
| Đội nhỏ, một ngôn ngữ chính | Mọi dịch vụ viết bằng Go 1.25; thành phần bên thứ ba chỉ dùng loại đã phổ biến (Kafka, ClickHouse, PostgreSQL, Envoy) |
| Tenant không bao giờ lấy từ nội dung log | Mọi kênh nhận đều phải có danh tính kết nối (chứng chỉ, token, dải IP đăng ký) |
| Hợp đồng là tài sản lâu dài | Đổi protobuf, OpenAPI, DDL, mapping OCSF phải có RFC và ADR; CI chạy `buf breaking`, `oasdiff` (F-08) |
| Mỗi phase phải chạy được đầu-cuối | Kiến trúc cho phép lát cắt mỏng: Phase 1 chỉ cần Ingest Gateway, Normalizer, Event Sink, Detection Engine, Alert & Case |
| Lab trên một máy | Mọi thành phần chạy được bằng docker compose một node; HA chỉ bật ở profile chuẩn |
| Tài liệu ext_edr là nội bộ | Chỉ trích số mục, không chép nội dung sang repo này |

## 4. Phương án đã cân nhắc

| Chủ đề | Chọn | Đã cân nhắc | Lý do chọn |
|---|---|---|---|
| Kho sự kiện (ĐH#1) | ClickHouse | OpenSearch; Loki | Nén tốt, SQL đủ mạnh cho luật ngưỡng, TTL và tầng lưu trữ có sẵn. Rủi ro là tìm kiếm văn bản tự do (ĐH#12) |
| Lược đồ (ĐH#2) | OCSF | ECS | Lớp sự kiện có `class_uid` rõ, hợp với luật theo lớp; ECS chỉ làm mapping khi xuất |
| Bus (ĐH#9) | Kafka (KRaft) | Redpanda; NATS JetStream | Giấy phép Apache 2.0, hệ sinh thái lớn; Redpanda nhanh hơn nhưng giấy phép BSL |
| Kho điều khiển | PostgreSQL | Lưu luôn trong ClickHouse | Cần giao dịch, khoá hàng (`SKIP LOCKED`), ràng buộc khoá ngoại |
| Tenant trong kho | Bảng chung, `tenant_id` đầu `ORDER BY` | Database riêng mỗi tenant | Hàng trăm tenant sinh quá nhiều part và bảng; silo chỉ cho khách rất lớn (ĐH#8) |
| Luật tức thời | Một materialized view gom mọi luật tức thời | Consumer Go đọc `events.norm` | MV không thêm một khâu chạy riêng; đổi lại mỗi luật làm chậm INSERT. Đo ở Phase 5 (VM-4) |
| Cổng API | Envoy + `ext_authz` gọi Identity & Access **(tạm)** | Cổng tự viết bằng Go | Không tự viết proxy; quyết định trong LLD 06-8 |
| Edge collector (ĐH#5) | Vector theo profile cấu hình của mini-siem **(tạm)** | Tự viết | Vector có đệm đĩa; phải kiểm lỗi commit qua bản ghi bị từ chối (xem VM-6) |

## 5. Bộ công nghệ

| Lớp | Công nghệ | Ghi chú |
|---|---|---|
| Ngôn ngữ | Go 1.25 | module `github.com/duongbui234/mini-siem` |
| Bus | Apache Kafka 4.x, KRaft, client `franz-go` | `acks=all`, idempotent producer |
| Kho sự kiện | ClickHouse (bản LTS chọn ở Phase 3), client `clickhouse-go/v2` | ClickHouse Keeper cho bản sao |
| Kho điều khiển | PostgreSQL 16+, `pgx/v5` | một cụm, schema riêng cho mỗi dịch vụ **(tạm)** |
| Object storage | S3 hoặc MinIO | Archiver, Parquet |
| Giao tiếp nội bộ | gRPC + protobuf, quản lý bằng `buf` | mTLS giữa mọi dịch vụ |
| API công khai | REST JSON, OpenAPI 3.1, lỗi theo RFC 9457 | phiên bản trên đường dẫn `/v1` |
| Cổng API | Envoy **(tạm)** | `ext_authz` gRPC |
| Quan sát | Prometheus, OpenTelemetry (trace), Grafana, Jaeger | log JSON qua `log/slog` |
| Đóng gói | Image distroless, Helm cho profile chuẩn | ký image, SBOM ở Phase 8 |

## 6. C4 mức 1: ngữ cảnh hệ thống

```mermaid
flowchart LR
    src["Nguồn log của khách<br/>máy chủ, firewall, ứng dụng"]
    edge["Edge collector<br/>đặt tại khách, tuỳ chọn"]
    ext["ext_edr<br/>cảnh báo EDR"]
    analyst["Analyst và trưởng ca SOC"]
    admin["Quản trị nền tảng"]
    siem(("mini-siem"))
    tip["Nguồn tình báo mối đe doạ<br/>MISP, TAXII"]
    notify["Email, chat, ticket"]
    s3["Object storage<br/>lưu trữ dài hạn"]

    src -- "syslog, RELP, HTTP" --> siem
    src --> edge
    edge -- "HTTP có số thứ tự" --> siem
    ext -- "HTTPS NDJSON, hợp đồng 06-2" --> siem
    tip -- "IoC" --> siem
    analyst -- "Web Console, REST" --> siem
    admin -- "Web Console, REST" --> siem
    siem -- "thông báo" --> notify
    siem -- "Parquet" --> s3
```

## 7. C4 mức 2: container

Mô hình C4 chính thức nằm ở `docs/kien-truc/workspace.dsl` (D3, D9); sơ đồ dưới đây là bản đọc nhanh và phải khớp với DSL (F-10).

```mermaid
flowchart TB
    subgraph edge_in["Nhận"]
        ig["Ingest Gateway"]
        kb["Kafka Bridge<br/>sau 1.0"]
    end
    subgraph bus["Kafka"]
        traw[("ingest.raw")]
        tnorm[("events.norm")]
        talert[("alert")]
        tdlq[("*.dlq")]
        thb[("source.heartbeat")]
    end
    subgraph proc["Xử lý"]
        nz["Normalizer"]
        sink["Event Sink"]
        det["Detection Engine"]
        cor["Correlation Engine<br/>sau 1.0"]
    end
    subgraph store["Kho"]
        ch[("ClickHouse<br/>events, signals, ioc")]
        pg[("PostgreSQL<br/>schema theo dịch vụ")]
        s3[("Object storage")]
    end
    subgraph svc["Dịch vụ nghiệp vụ"]
        reg["Tenant và Source Registry"]
        ac["Alert và Case Service"]
        es["Event Search"]
        iam["Identity và Access"]
        integ["Integration Service"]
        arch["Archiver"]
    end
    gw["API Gateway"]
    ui["Web Console"]

    ig --> traw
    ig -. "tra danh tính, gRPC" .-> reg
    ig --> thb
    kb --> traw
    traw --> nz
    nz --> tnorm
    nz --> tdlq
    tnorm --> sink
    sink --> ch
    sink --> tdlq
    tnorm -.-> cor
    det --> ch
    det --> pg
    det --> talert
    cor --> talert
    talert --> ac
    ac --> pg
    ac -. "outbox" .-> integ
    es --> ch
    reg --> pg
    iam --> pg
    arch --> ch
    arch --> s3
    ui --> gw
    gw -. "Check, gRPC" .-> iam
    gw --> es
    gw --> ac
    gw --> reg
    gw --> det
```

### 7.1 Bảng container

| Container | Trách nhiệm | Trạng thái giữ ở đâu | Đọc | Ghi | Chia tải | Phase |
|---|---|---|---|---|---|---|
| Ingest Gateway | Nhận mọi kênh, xác thực danh tính kết nối, tách bản ghi, gán `event_id`, ghi `ingest.raw`, Ack sau khi Kafka xác nhận, hạn mức theo tenant | Không (cache Registry trong RAM) | Registry (gRPC) | `ingest.raw`, `source.heartbeat` | Nhiều bản sau L4 LB | 1 |
| Normalizer | Chọn parser, parse, map OCSF, làm giàu, ghi `events.norm`; parse lỗi vẫn giữ sự kiện | Không (bảng GeoIP, tài sản, IoC nạp vào RAM) | `ingest.raw`, Registry | `events.norm`, `ingest.raw.dlq` | Theo partition | 1 |
| Event Sink | Gom lô, INSERT ClickHouse, commit offset sau khi ghi | Không | `events.norm` | ClickHouse `events_raw`, `events.norm.dlq` | Theo partition | 1 |
| Detection Engine | Lập lịch và chạy luật theo lịch, đọc `signals` của luật tức thời, đối chiếu lùi IoC, quản lý vòng đời luật | PostgreSQL (`detection`) | ClickHouse, PostgreSQL | `alert`, PostgreSQL | Nhiều bản, chia việc bằng `SKIP LOCKED` | 1 (một luật cứng), 5 (đầy đủ) |
| Correlation Engine | Tương quan luồng có trạng thái theo thực thể | State store (ĐH#10) | `events.norm` | `alert` | Theo partition | sau 1.0 |
| Alert & Case Service | Bỏ trùng cảnh báo, gộp vào vụ việc, phân công, SLA, ghi chú, bằng chứng | PostgreSQL (`alertcase`) | `alert` | PostgreSQL, outbox | Consumer group + bản sao REST | 1 (tối thiểu), 6 |
| Event Search | Dịch truy vấn sang SQL an toàn, giới hạn tài nguyên, việc chạy nền, kiểm toán | PostgreSQL (`search`) cho việc nền | ClickHouse | PostgreSQL | Nhiều bản | 4 |
| Tenant & Source Registry | Tenant, gói lưu trữ, nguồn, chứng chỉ, token ingest, parser gán cho nguồn, hạn mức | PostgreSQL (`registry`) | PostgreSQL | PostgreSQL, outbox | Nhiều bản | 1 (YAML, TD-01), 2 |
| Identity & Access | Người dùng, phiên, MFA, vai trò theo tenant, token API, quyết định phân quyền, kiểm toán | PostgreSQL (`iam`, `audit`) | PostgreSQL | PostgreSQL | Nhiều bản | 4 |
| API Gateway | TLS biên, định tuyến `/v1`, hỏi Identity & Access ở mỗi yêu cầu, hạn mức theo người dùng | Không | | | Nhiều bản | 4 |
| Integration Service | Gửi thông báo, nhận IoC từ TIP, xuất sang hệ khác | PostgreSQL (`integration`) | outbox các dịch vụ | email, webhook | Nhiều bản, khoá hàng | 6 |
| Archiver | Xuất phân vùng cũ ra Parquet, danh mục, khôi phục theo yêu cầu | PostgreSQL (`archive`) | ClickHouse | S3, PostgreSQL | Một bản hoạt động (khoá advisory) | 7 |
| Web Console | Giao diện analyst | | API Gateway | | CDN hoặc tĩnh | 4 |

## 8. Các luồng

Mỗi luồng có sơ đồ trình tự, bảng bước, quy tắc và cách xử lý khi lỗi. LLD tương ứng ghi ở đầu mỗi luồng.

### 8.1 Nhận log (LLD 06-4)

```mermaid
sequenceDiagram
    autonumber
    participant S as Nguồn
    participant G as Ingest Gateway
    participant R as Registry
    participant K as Kafka ingest.raw
    S->>G: Mở kết nối TLS với chứng chỉ client
    G->>R: ResolveIdentity theo vân tay chứng chỉ (có cache)
    R-->>G: tenant_id, source_id, parser, hạn mức
    S->>G: Gửi bản ghi (octet-counting)
    G->>G: Tách bản ghi, kiểm kích thước, gán received_at và event_id
    G->>G: Trừ hạn mức của tenant
    G->>K: Produce, khoá tenant_id và source_id
    K-->>G: Xác nhận sau khi đủ min.insync.replicas
    G-->>S: Ack (chỉ RELP và HTTP)
```

| Bước | Thành phần | Việc |
|---|---|---|
| 1 | Nguồn → Gateway | Mở kết nối. TLS, RELP-TLS, HTTPS dùng chứng chỉ client hoặc token ingest; UDP và TCP thường chỉ nhận từ dải IP đăng ký của nguồn |
| 2 | Gateway → Registry | Tra danh tính ra `tenant_id`, `source_id`, kênh được phép, parser mặc định, hạn mức. Cache theo danh tính, cập nhật qua luồng `WatchSources`, hết hạn sau 60 s nếu mất luồng |
| 3 | Gateway | Tách bản ghi: LF hoặc octet-counting (RFC 6587, RFC 5425), khung RELP, NDJSON. Bản ghi quá 64 KiB **(tạm)** bị cắt và gắn cờ, không bị bỏ |
| 4 | Gateway | Gán `received_at`, `ingest_attempt_id` (UUIDv7), `event_id` theo công thức của kênh (06-1 mục 3) |
| 5 | Gateway | Kiểm hạn mức theo tenant (EPS, byte/s, số kết nối) bằng token bucket riêng mỗi tenant |
| 6 | Gateway → Kafka | Produce envelope protobuf, khoá `tenant_id\|source_id`, `acks=all`, idempotent |
| 7 | Gateway → Nguồn | RELP: `rsp 200` sau khi Kafka xác nhận. HTTP: `202` sau khi mọi bản ghi của lô đã được xác nhận |

**Quy tắc:**

- Ack chỉ sau khi Kafka xác nhận. Không có đường nào Ack trước.
- Tenant chỉ lấy từ danh tính kết nối. Giá trị tenant trong STRUCTURED-DATA chỉ dùng để đối chiếu, lệch thì tăng `siem_ingest_tenant_mismatch_total` và gắn cờ, vẫn dùng tenant của danh tính.
- Hàng đợi produce tách theo tenant: tenant hết hạn mức không chiếm bộ đệm của tenant khác.
- Mỗi kết nối nhận `connection_id` UUIDv7 mới; bản ghi trong kết nối đánh số từ 0.

**Khi lỗi:**

| Tình huống | Hành vi |
|---|---|
| Kafka chậm, bộ đệm tenant đầy | TCP/TLS: ngừng đọc socket (backpressure TCP). RELP: chưa Ack, nguồn tự dừng theo cửa sổ. HTTP: `429` kèm `Retry-After`. UDP: bỏ gói, đếm theo tenant |
| Kafka không ghi được quá 30 s | `/readyz` trả lỗi để LB rút gateway; kết nối hiện có bị đóng sau khi trả lỗi cho lô HTTP |
| Registry không trả lời | Dùng cache còn hạn; danh tính chưa có trong cache bị từ chối kết nối, đếm `siem_ingest_rejected_total{reason="registry_unavailable"}` |
| Chứng chỉ bị thu hồi | Luồng `WatchSources` đẩy thu hồi, gateway đóng mọi kết nối của nguồn trong ≤ 5 s |
| Hết hạn mức | Như Kafka chậm, nhưng chỉ với tenant đó; đếm `siem_ingest_throttled_total{tenant}` |

### 8.2 Chuẩn hoá và làm giàu (LLD 06-5)

```mermaid
sequenceDiagram
    autonumber
    participant K1 as Kafka ingest.raw
    participant N as Normalizer
    participant K2 as Kafka events.norm
    participant D as Kafka ingest.raw.dlq
    K1->>N: Poll lô bản ghi
    N->>N: Giải mã envelope
    alt Envelope hỏng
        N->>D: Ghi kèm topic, partition, offset gốc
    else Envelope hợp lệ
        N->>N: Chọn parser theo source_id hoặc nhận dạng tự động
        N->>N: Parse, map OCSF, giữ raw_data và unmapped
        N->>N: Làm giàu GeoIP, tài sản, nhãn IoC
        N->>K2: Produce cùng khoá tenant_id và source_id
    end
    K2-->>N: Xác nhận
    N->>K1: Commit offset tới bản ghi cuối đã xác nhận
```

| Bước | Thành phần | Việc |
|---|---|---|
| 1 | Normalizer | Đọc `ingest.raw` theo consumer group `normalizer`, xử lý song song theo partition, giữ thứ tự trong partition |
| 2 | Normalizer | Chọn parser: theo cấu hình nguồn; nếu nguồn để `auto` thì nhận dạng `CEF:`, `LEEF:`, `<PRI>1 `, `{` |
| 3 | Parser | Parse ra trường, map sang lớp OCSF, điền `siem.*`; trường không map đặt vào `unmapped` |
| 4 | Enricher | GeoIP cho IP công khai, tài sản theo tenant (IP, tên máy → nhóm, mức quan trọng), nhãn IoC theo tenant |
| 5 | Normalizer | Produce `events.norm` dạng protobuf có cột trích sẵn và `ocsf_json` |
| 6 | Normalizer | Commit offset `ingest.raw` chỉ tới bản ghi mà mọi bản ghi trước nó đã được xác nhận |

**Quy tắc:**

- Parse lỗi không phải lý do bỏ: sinh Base Event (`class_uid=0`) với `siem.parse_error`, vẫn tra cứu được.
- DLQ chỉ dành cho envelope không giải mã được hoặc vượt giới hạn tuyệt đối; mỗi bản DLQ có `source_topic`, `source_partition`, `source_offset`, `error`.
- Parser có phiên bản (`siem.parser`, `siem.parser_version`); đổi parser là đổi phiên bản, có fixture vàng.
- Parser chạy với giới hạn thời gian và kích thước (regex RE2, JSON có giới hạn độ sâu) để một bản ghi độc không làm treo partition.

**Khi lỗi:** Kafka `events.norm` không ghi được thì không commit, tạm dừng partition và thử lại với backoff; parser panic được `recover`, bản ghi thành Base Event kèm lỗi; bảng GeoIP hỏng khi nạp lại thì giữ bảng cũ.

### 8.3 Ghi kho (LLD 06-5)

```mermaid
sequenceDiagram
    autonumber
    participant K as Kafka events.norm
    participant E as Event Sink
    participant C as ClickHouse
    participant D as events.norm.dlq
    K->>E: Poll
    E->>E: Gom lô theo partition, tới 50 nghìn dòng hoặc 2 giây
    E->>C: INSERT INTO events_raw (một lô)
    alt Thành công
        C-->>E: OK, MV đã chuyển sang events
        E->>K: Commit offset tới cuối lô
    else Lỗi tạm thời
        E->>E: Thử lại cùng lô, backoff, không commit
    else Lô bị từ chối vì dữ liệu
        E->>E: Chia đôi lô, tìm bản ghi hỏng
        E->>D: Ghi bản hỏng kèm toạ độ
        E->>C: INSERT phần còn lại
        E->>K: Commit sau khi cả hai đã xong
    end
```

**Quy tắc:**

- Offset không bao giờ vượt qua bản ghi chưa nằm trong ClickHouse hoặc DLQ. Đây là ca test bắt buộc (lô bị từ chối 4xx nằm giữa hai lô thành công), rút từ lỗi đã gặp ở Vector (VM-6).
- Một lô chỉ chứa bản ghi của một partition Kafka, để commit đơn giản và thứ tự rõ.
- INSERT đồng bộ, `insert_deduplication_token` = băm của (topic, partition, offset đầu, offset cuối) để INSERT lặp lại sau khi mất kết nối không sinh bản trùng trên bảng có bản sao **(tạm, kiểm chứng với MV ở Phase 3)**.
- `ingest_time` do materialized view gán bằng giờ máy chủ ClickHouse, không do Event Sink gán.

### 8.4 Phát hiện (LLD 06-6)

Luật theo lịch:

```mermaid
sequenceDiagram
    autonumber
    participant W as Detection worker
    participant P as PostgreSQL detection
    participant C as ClickHouse
    participant K as Kafka alert
    loop mỗi 5 giây
        W->>P: Nhận việc đến hạn, FOR UPDATE SKIP LOCKED
        P-->>W: rule_version, tenant, checkpoint
        W->>W: Cửa sổ từ checkpoint tới now trừ safety_lag
        W->>C: SQL đã biên dịch, tenant và cửa sổ là tham số
        C-->>W: Tối đa M dòng kết quả
        W->>K: Produce cảnh báo, alert_id tất định
        K-->>W: Xác nhận
        W->>P: Lưu checkpoint mới, nhả khoá trong cùng giao dịch
    end
```

| Bước | Việc |
|---|---|
| 1 | Đơn vị việc là cặp (phiên bản luật, tenant). Mỗi worker nhận tối đa N việc, giới hạn số việc song song của một tenant |
| 2 | Cửa sổ là `[checkpoint, now − safety_lag)` theo `ingest_time`; `safety_lag` mặc định 60 s, lớn hơn thời gian INSERT dài nhất (VM-3) |
| 3 | Luật ngưỡng nhìn lùi theo `time` trong `lookback` của luật, nhưng chỉ phát cảnh báo cho nhóm có ít nhất một sự kiện mới trong cửa sổ |
| 4 | Kết quả quá M dòng: phát M cảnh báo, ghi một dòng "luật bị cắt" vào bảng khoảng trống, cảnh báo vận hành |
| 5 | Cảnh báo ghi Kafka trước, checkpoint lưu sau. Sập giữa hai bước thì chạy lại cửa sổ; `alert_id` tất định nên Alert & Case bỏ trùng |
| 6 | Không chạy được một cửa sổ (ClickHouse lỗi quá thời gian) thì ghi bảng khoảng trống, chạy bù khi hồi phục |

Luật tức thời: một materialized view `mv_signals` trên `events_raw` chứa điều kiện của mọi luật tức thời đang bật, ghi dòng khớp vào bảng `signals`. Detection Engine đọc `signals` mỗi 1–2 s theo `ingest_time` với checkpoint riêng, sinh cảnh báo như trên. Đổi tập luật tức thời thì tạo MV mới trước, xoá MV cũ sau; khoảng chồng nhau bị bỏ trùng nhờ `alert_id`.

Đối chiếu lùi IoC: khi tập IoC của tenant có phiên bản mới, Detection Engine tạo việc quét `events` của tenant trong N ngày **(tạm 30)** theo các IoC mới thêm, giới hạn tài nguyên như truy vấn nền.

Vòng đời luật: Nháp → Chạy thử (ghi kết quả vào `rule_test_results`, không cảnh báo) → Bật cảnh báo → Tắt. Mọi phiên bản luật được giữ; cảnh báo luôn ghi `rule_id` và `rule_version`.

### 8.5 Cảnh báo và vụ việc (LLD 06-7)

```mermaid
sequenceDiagram
    autonumber
    participant K as Kafka alert
    participant A as Alert và Case Service
    participant P as PostgreSQL alertcase
    participant O as Outbox
    participant I as Integration Service
    K->>A: Cảnh báo
    A->>P: Upsert theo alert_id, tăng hit_count nếu đã có
    A->>P: Tìm vụ việc mở cùng tenant và entity_key trong N giờ
    alt Có vụ việc
        A->>P: Gắn cảnh báo vào vụ việc, ghi dòng dòng thời gian
    else Chưa có
        A->>P: Tạo vụ việc, tính hạn SLA theo mức độ
    end
    A->>O: Ghi sự kiện thông báo trong cùng giao dịch
    A->>K: Commit offset
    I->>O: Đọc outbox, SKIP LOCKED
    I->>I: Gửi email hoặc webhook theo lịch trực của tenant
```

**Quy tắc:**

- Cảnh báo, vụ việc, dòng thời gian, kiểm toán và outbox ghi trong một giao dịch PostgreSQL.
- Upsert theo `alert_id` là cách bỏ trùng duy nhất; cùng cảnh báo đến 3 lần vẫn là 1 cảnh báo (tiêu chí Phase 6).
- Trạng thái vụ việc: Mới → Đang xử lý → Chờ khách → Đã xử lý hoặc Cảnh báo sai; mở lại được. Mọi chuyển trạng thái có kiểm toán và kiểm tra quyền.
- Cảnh báo từ ext_edr đi cùng đường (Normalizer → `events` → luật chuyển tiếp Detection Finding), giữ `ext_alert_id` để đối soát.

### 8.6 Tra cứu (LLD 06-8)

```mermaid
sequenceDiagram
    autonumber
    participant U as Web Console
    participant G as API Gateway
    participant I as Identity và Access
    participant S as Event Search
    participant C as ClickHouse
    participant P as PostgreSQL
    U->>G: POST /v1/search với cookie phiên
    G->>I: Check(phiên, hành động search, tenant)
    I-->>G: Cho phép, danh sách tenant được cấp
    G->>S: Chuyển tiếp kèm principal đã xác minh
    S->>S: Phân tích truy vấn, ép tenant và khoảng thời gian, từ chối trường lạ
    S->>C: SQL tham số hoá, user chỉ đọc, giới hạn tài nguyên
    C-->>S: Kết quả hoặc lỗi giới hạn
    S->>P: Ghi kiểm toán: ai, tenant, câu truy vấn, số dòng
    S-->>U: Kết quả, con trỏ trang tiếp
```

**Quy tắc:**

- Event Search không bao giờ nhận SQL từ client. Ngôn ngữ truy vấn là bộ lọc có cấu trúc (trường, toán tử, giá trị) cộng tìm văn bản trên `raw_data`; mọi giá trị đi qua tham số.
- Mỗi truy vấn có `max_execution_time`, `max_rows_to_read`, `max_memory_usage`, `max_result_rows`; hạn mức đồng thời theo người dùng và tenant.
- Khoảng thời gian quá 24 giờ hoặc ước lượng quá ngưỡng đọc: chuyển thành việc chạy nền, kết quả giữ 24 giờ.
- Ghi kiểm toán xong mới trả kết quả; ghi kiểm toán lỗi thì trả lỗi.

### 8.7 Đăng nhập, phân quyền và kiểm toán (LLD 06-8)

| Bước | Việc |
|---|---|
| 1 | Người dùng gửi tên và mật khẩu tới `POST /v1/auth/login`; Identity & Access kiểm mật khẩu (argon2id), yêu cầu TOTP |
| 2 | Tạo phiên phía server, trả cookie `__Host-siem_session` (HttpOnly, Secure, SameSite=Strict); bảng phiên lưu băm của token |
| 3 | Mỗi yêu cầu, API Gateway gọi `Check` với phiên, phương thức, đường dẫn, tenant đích; kết quả cache tối đa 5 s **(tạm)** |
| 4 | Gateway xoá mọi header principal client tự gửi, gắn principal đã xác minh cho dịch vụ phía sau |
| 5 | Dịch vụ phía sau tự kiểm lại tenant đích nằm trong danh sách được cấp (phòng thủ hai lớp) |
| 6 | Mọi thay đổi ghi kiểm toán bằng thư viện chung trong cùng giao dịch với thay đổi |

### 8.8 Đưa tenant và nguồn vào hệ thống (LLD 06-4)

| Bước | Thành phần | Việc |
|---|---|---|
| 1 | Quản trị nền tảng | Tạo tenant: slug bất biến, gói lưu trữ, hạn mức |
| 2 | Registry | Tạo nguồn: `source_id`, kênh, parser, múi giờ (cho RFC 3164), dải IP với UDP/TCP |
| 3 | Registry | Cấp chứng chỉ client từ CA ingest (khoá CA không nằm trên máy dịch vụ, ký qua dịch vụ ký riêng hoặc HSM ở profile chuẩn) hoặc cấp token ingest; token chỉ hiện một lần, lưu băm |
| 4 | Registry | Ghi outbox; luồng `WatchSources` đẩy thay đổi tới mọi Ingest Gateway |
| 5 | Source health | Gateway ghi `source.heartbeat` mỗi phút cho mỗi nguồn đang gửi; Registry tính nguồn im lặng quá ngưỡng của nguồn và tạo cảnh báo vận hành |

### 8.9 Nhận cảnh báo từ ext_edr (LLD 06-2)

ext_edr là một nguồn đặc biệt: kênh HTTPS NDJSON, chứng chỉ client riêng mỗi tenant, parser `ext-edr-alert` map sang Detection Finding (2004). Detection Engine có luật chuyển tiếp tức thời biến mỗi Detection Finding từ nguồn ext_edr thành cảnh báo, giữ mức độ và `ext_alert_id`. Hợp đồng (trường, phiên bản, cách đối soát) nằm ở [06-2](06-thiet-ke-chi-tiet/06-2-hop-dong-ext-edr.md). Tên trường CEF/LEEF cho kênh dự phòng phụ thuộc ĐH#4.

### 8.10 IoC (LLD 06-6)

| Bước | Việc |
|---|---|
| 1 | IoC vào từ REST (nhập tay, CSV) hoặc Integration Service (MISP, TAXII, Phase 6+) |
| 2 | Lưu trong ClickHouse `ioc` (ReplacingMergeTree theo phiên bản), danh mục nguồn IoC ở PostgreSQL |
| 3 | Normalizer nạp tập IoC đang hiệu lực của mỗi tenant vào RAM mỗi 60 s, gắn nhãn sự kiện khớp |
| 4 | Detection Engine tạo việc đối chiếu lùi cho IoC mới (mục 8.4) |

### 8.11 Lưu trữ dài hạn (LLD 06-5, Phase 7)

Archiver chọn phân vùng (`storage_class`, ngày) sắp tới hạn xoá của các gói có lưu trữ dài hạn, xuất Parquet theo tenant (`s3://…/tenant=acme/date=2026-11-25/part-*.parquet`), ghi danh mục (đường dẫn, số dòng, băm SHA-256) vào PostgreSQL, rồi mới cho TTL xoá. Khôi phục là việc nền nạp Parquet vào bảng `events_restored` có TTL ngắn, tra cứu được qua Event Search.

## 9. Kafka: topic, khoá, phân vùng

| Topic | Producer | Consumer | Khoá | Partition **(tạm, ĐH#7)** | Lưu | Lược đồ | ACL |
|---|---|---|---|---|---|---|---|
| `ingest.raw` | Ingest Gateway, Kafka Bridge | Normalizer | `tenant_id\|source_id` | 48 | 72 giờ | `siem.ingest.v1.RawRecord` | ghi: gateway, bridge; đọc: normalizer |
| `events.norm` | Normalizer | Event Sink, Correlation Engine | `tenant_id\|source_id` | 48 | 24 giờ | `siem.event.v1.NormalizedEvent` | ghi: normalizer; đọc: sink, correlation |
| `alert` | Detection Engine, Correlation Engine | Alert & Case | `tenant_id` | 12 | 7 ngày | `siem.alert.v1.Alert` | ghi: detection, correlation; đọc: alertcase |
| `ingest.raw.dlq` | Normalizer | Vận hành (công cụ xem lại) | khoá gốc | 6 | 14 ngày | `siem.dlq.v1.DeadLetter` | |
| `events.norm.dlq` | Event Sink | Vận hành | khoá gốc | 6 | 14 ngày | `siem.dlq.v1.DeadLetter` | |
| `source.heartbeat` | Ingest Gateway | Registry | `tenant_id\|source_id` | 6 | compact | `siem.ingest.v1.SourceHeartbeat` | |

**Cấu hình chung:** replication factor 3, `min.insync.replicas=2`, producer `acks=all`, `enable.idempotence=true`, nén `zstd`, `max.message.bytes` 1 MiB. Mỗi dịch vụ có tài khoản SASL/mTLS riêng và ACL chỉ đúng topic của nó.

**Vì sao khoá `tenant_id|source_id`:** giữ thứ tự theo nguồn (parser đa dòng, luật chuỗi cần thứ tự) và chia đều hơn khoá chỉ có tenant. Nguồn rất nóng (một firewall 20k EPS) vẫn dồn vào một partition: VM-2.

**Vì sao 48 partition:** Normalizer cần khoảng 12–16 nhân ở 50k EPS (ước 4k EPS mỗi nhân cho parse + map + làm giàu, đo lại ở Phase 3); 48 cho phép tới 48 consumer mà không chia lại partition, và chia hết cho 2, 3, 4, 6, 8, 12, 16, 24.

## 10. Dữ liệu: ai sở hữu gì

Mỗi kho dữ liệu chỉ có một dịch vụ được ghi. Dịch vụ khác muốn đọc thì gọi API, trừ hai ngoại lệ ghi rõ.

| Dữ liệu | Kho | Dịch vụ sở hữu (ghi) | Ai đọc trực tiếp |
|---|---|---|---|
| `events_raw`, `events` | ClickHouse | Event Sink | Event Search, Detection Engine, Archiver (ngoại lệ 1: đọc qua tài khoản chỉ đọc có row policy) |
| `signals` | ClickHouse | MV do Detection Engine quản lý | Detection Engine |
| `ioc`, `ioc_versions` | ClickHouse | Detection Engine | Normalizer (ngoại lệ 2: nạp tập IoC), Detection Engine |
| `registry.*` | PostgreSQL | Registry | |
| `detection.*` (luật, phiên bản, lịch, checkpoint, khoảng trống) | PostgreSQL | Detection Engine | |
| `alertcase.*` | PostgreSQL | Alert & Case | |
| `iam.*` | PostgreSQL | Identity & Access | |
| `audit.audit_log` | PostgreSQL | Mọi dịch vụ chỉ được INSERT qua thư viện kiểm toán | Identity & Access (API kiểm toán) |
| `search.*` (việc nền, kết quả) | PostgreSQL | Event Search | |
| `integration.*` | PostgreSQL | Integration Service | |
| `archive.*` | PostgreSQL | Archiver | |

**PostgreSQL:** một cụm, một database `siem`, mỗi dịch vụ một schema và một role chỉ có quyền trên schema của mình, cộng quyền INSERT trên `audit.audit_log` **(tạm)**. Chọn một database để thư viện kiểm toán ghi được trong cùng giao dịch với thay đổi. Tách cụm khi một dịch vụ cần, không đổi mã (chỉ đổi chuỗi kết nối và kiểm toán chuyển sang outbox).

## 11. Giao tiếp giữa các thành phần

| Từ → Tới | Kiểu | Giao diện | LLD |
|---|---|---|---|
| Ingest Gateway → Registry | gRPC | `siem.registry.v1.RegistryService/ResolveIdentity`, `WatchSources` | 06-3, 06-4 |
| Normalizer → Registry | gRPC | `GetSourceConfig`, `WatchSources` | 06-3 |
| API Gateway → Identity & Access | gRPC | `siem.iam.v1.AuthzService/Check` (Envoy `ext_authz`) | 06-3, 06-8 |
| Web Console → API Gateway | REST | `/v1/...` OpenAPI | 06-3 |
| Dịch vụ ↔ dịch vụ qua dữ liệu | Kafka | topic ở mục 9 | 06-1 |
| Dịch vụ → Integration | Outbox PostgreSQL | bảng `*.outbox` | 06-7 |
| ext_edr → Ingest Gateway | HTTPS NDJSON | hợp đồng 06-2 | 06-2 |

**Quy ước chung:** mọi gRPC nội bộ qua mTLS, chứng chỉ dịch vụ do CA nội bộ cấp, tên dịch vụ nằm trong SAN và được kiểm ở phía nhận. Deadline gRPC luôn đặt (mặc định 2 s). REST trả lỗi theo RFC 9457, phân trang bằng con trỏ, `Idempotency-Key` cho POST có tác dụng phụ. Chi tiết ở [06-3](06-thiet-ke-chi-tiet/06-3-giao-dien-api.md).

## 12. Đa tenant: cách ly ở từng lớp

| Lớp | Cơ chế | Kiểm bằng |
|---|---|---|
| Danh tính kết nối | Chứng chỉ, token, dải IP → tenant. Không có đường nào đọc tenant từ payload | Test: gửi log ghi `tenant="globex"` bằng chứng chỉ `acme`, sự kiện thuộc `acme` |
| Bus | Topic chung, khoá có tenant, hàng đợi produce và hạn mức theo tenant | Test noisy neighbour (NFR-08) |
| Parser và làm giàu | Bảng tài sản, IoC tra theo `(tenant_id, …)`; không có bảng tra không có tenant | Test đơn vị của enricher |
| Kho sự kiện | `tenant_id` đầu `ORDER BY`; mọi truy vấn qua `internal/storage/chquery` bắt buộc tham số tenant (F-02); row policy là lớp thứ hai | F-02, F-03 |
| Luật | Việc luật là cặp (phiên bản luật, tenant); SQL đã biên dịch nhận tenant là tham số | Test: luật bật cho `acme` không sinh cảnh báo cho `globex` |
| Dữ liệu điều khiển | Mọi bảng có `tenant_id`, khoá chính bắt đầu bằng `tenant_id`; truy vấn qua lớp repo bắt buộc tenant; RLS PostgreSQL ở các bảng nghiệp vụ **(tạm)** | Test cách ly qua API |
| API | Identity & Access cấp danh sách tenant; dịch vụ phía sau kiểm lại | F-03 |
| Tính toán | Hạn mức truy vấn, số việc luật song song, hàng đợi nền theo tenant | Test tải |
| Khách rất lớn | Topic, shard ClickHouse hoặc cụm riêng, cùng lược đồ (ĐH#8) | Phase 7 |

**Row policy ClickHouse:** người dùng `siem_search` và `siem_detect` chỉ đọc được dòng có `tenant_id` thuộc danh sách trong custom setting `SQL_siem_tenants` của phiên. Lớp này bắt lỗi quên điều kiện tenant trong bộ dựng truy vấn; nó **không** chống được một Event Search đã bị chiếm, vì dịch vụ đặt được setting của chính nó. Cú pháp cụ thể ở 06-1, cần kiểm chứng trên bản ClickHouse chọn (VM-5).

## 13. HA, chia tải và dung lượng

### 13.1 Mỗi thành phần chịu lỗi thế nào

| Thành phần | Bản sao tối thiểu (profile chuẩn) | Chia tải | Mất một bản |
|---|---|---|---|
| Ingest Gateway | 3 | L4 LB: TCP/TLS theo kết nối, UDP băm theo IP nguồn | Kết nối trên bản đó đứt, nguồn kết nối lại; dữ liệu chưa Ack của RELP/HTTP được gửi lại |
| Normalizer, Event Sink | 3 mỗi loại | Consumer group | Rebalance, xử lý lại từ offset đã commit (at-least-once) |
| Detection Engine | 2 | `SKIP LOCKED` trên bảng việc | Khoá hàng nhả khi giao dịch chết; worker khác nhận |
| Alert & Case, Event Search, Registry, IAM, Integration | 2 mỗi loại | LB HTTP/gRPC | Không mất trạng thái (trạng thái ở PostgreSQL) |
| Kafka | 3 broker KRaft | | RF 3, `min.insync=2`: mất 1 broker vẫn ghi được |
| ClickHouse | 2 shard × 2 replica, Keeper 3 node | `Distributed` theo `cityHash64(tenant_id, source_id)` **(tạm)** | Replica còn lại phục vụ đọc và ghi |
| PostgreSQL | 1 primary + 1 standby đồng bộ | | Chuyển đổi tự động bằng Patroni hoặc CloudNativePG **(tạm)** |

### 13.2 Ước lượng dung lượng ở 50k EPS (ĐH#7)

| Đại lượng | Phép tính | Kết quả |
|---|---|---|
| Băng thông nhận | 50.000 × 600 B | ≈ 30 MB/s, ≈ 2,6 TB/ngày dữ liệu gốc |
| Kafka `ingest.raw` | 2,6 TB/ngày × 3 ngày × RF 3 ÷ nén zstd ~5 | ≈ 4,7 TB đĩa cụm Kafka |
| Kafka `events.norm` | bản ghi chuẩn hoá ~1,5 KB (có `raw_data`) × 4,32 tỉ/ngày × 1 ngày × RF 3 ÷ 5 | ≈ 3,9 TB |
| Số sự kiện | 50.000 × 86.400 | 4,32 tỉ/ngày |
| ClickHouse | ~500 B/sự kiện chưa nén × 4,32 tỉ ÷ nén ~8 **(tạm, đo ở Phase 3)** × 2 replica | ≈ 0,54 TB/ngày; 30 ngày nóng ≈ 16 TB |
| Normalizer | ~4k EPS mỗi nhân **(tạm)** | 12–16 nhân + dự phòng |

Các hệ số nén và tốc độ parse là giả định; Phase 3 đo trên dữ liệu `loggen` và cập nhật bảng này.

## 14. Quan sát và SLO

**Metric bắt buộc** (Prometheus, tiền tố `siem_`, nhãn `tenant` chỉ ở metric có số tenant giới hạn):

| Khâu | Metric |
|---|---|
| Nhận | `siem_ingest_records_total{tenant,channel}`, `siem_ingest_bytes_total`, `siem_ingest_ack_seconds` (histogram), `siem_ingest_throttled_total`, `siem_ingest_rejected_total{reason}`, `siem_ingest_udp_dropped_total`, `siem_ingest_connections` |
| Chuẩn hoá | `siem_normalize_records_total{tenant,class_uid}`, `siem_normalize_parse_errors_total{parser}`, `siem_normalize_seconds`, `siem_dlq_records_total{topic}` |
| Ghi kho | `siem_sink_rows_total`, `siem_sink_batch_rows`, `siem_sink_insert_seconds`, `siem_sink_insert_errors_total{kind}` |
| Kafka | consumer lag theo group và partition (exporter) |
| Phát hiện | `siem_detect_job_seconds`, `siem_detect_job_lag_seconds{rule}` (now − checkpoint), `siem_detect_gaps_total`, `siem_detect_truncated_total`, `siem_detect_alerts_total{tenant,severity}` |
| Cảnh báo | `siem_alert_received_total`, `siem_alert_deduplicated_total`, `siem_case_sla_breached_total` |
| Tra cứu | `siem_search_seconds`, `siem_search_rows_read`, `siem_search_rejected_total{reason}` |
| Nguồn | `siem_source_silent{tenant,source}` (gauge 0/1) |

**Probe tổng hợp:** mỗi phút, công cụ `probe` gửi một bản ghi đánh dấu tới tenant nội bộ `platform` qua mỗi kênh, đo thời gian tới khi nó xuất hiện trong `events` (NFR-03) và tới khi luật probe sinh cảnh báo (NFR-04).

**Trace:** OpenTelemetry. Ingest Gateway tạo trace cho mẫu 1% bản ghi **(tạm)** và bản ghi probe, đặt `traceparent` vào header envelope; các khâu sau nối tiếp span. Mọi yêu cầu REST có trace.

**Log của chính mini-siem:** JSON qua `slog`, gửi vào tenant `platform` bằng chính đường nhận, có luật riêng (đăng nhập sai liên tục, đổi quyền ngoài giờ).

**SLO đề xuất:** nhận log 99,9%/tháng (NFR-07); 99% bản ghi probe tra cứu được trong 60 s; 99% luật có `job_lag` < 5 phút.

## 15. Xử lý lỗi và tính idempotent

| Loại lỗi | Ví dụ | Xử lý chung |
|---|---|---|
| Tạm thời | Kafka leader đổi, ClickHouse quá tải, PostgreSQL chuyển đổi | Thử lại với backoff mũ có jitter (100 ms tới 30 s), không commit, không Ack; quá ngưỡng thì `/readyz` báo lỗi |
| Dữ liệu độc | Envelope hỏng, dòng ClickHouse từ chối | DLQ có toạ độ gốc, đếm, cảnh báo vận hành khi tỉ lệ > 0,1% |
| Vượt hạn mức | Tenant gửi quá EPS | Backpressure hoặc `429`, chỉ với tenant đó |
| Vi phạm hợp đồng | Trường bắt buộc thiếu ở HTTP | `400` kèm chi tiết RFC 9457; không vào bus |
| Lỗi lập trình | panic | `recover` ở biên mỗi bản ghi trong parser; ở chỗ khác thì để tiến trình chết, orchestrator khởi động lại, cảnh báo khi khởi động lại > 3 lần/10 phút |

**Idempotent ở từng khâu:**

| Khâu | Cơ chế |
|---|---|
| Gateway → Kafka | Idempotent producer chống trùng do retry trong một phiên producer |
| Kafka → Normalizer → Kafka | At-least-once; `event_id` giữ nguyên nên bản trùng bị bỏ khi đọc |
| Event Sink → ClickHouse | `insert_deduplication_token` theo dải offset **(tạm)**; bỏ trùng khi đọc theo `event_id` |
| Detection → `alert` | `alert_id` tất định; Alert & Case upsert |
| REST POST | `Idempotency-Key` lưu 24 giờ theo (tenant, người dùng, khoá) |
| Outbox → Integration | Khoá `outbox_id`; nơi nhận hỗ trợ thì gửi kèm khoá idempotency |

## 16. An toàn của chính SIEM

Mô hình đe doạ đầy đủ là D5 ([05-mo-hinh-de-doa.md](plan.md#3-tài-liệu-bắt-buộc)); bảng dưới là danh sách đề xuất để D5 nhận, giữ mã T-xx.

| Mã | Mối đe doạ | Biện pháp trong kiến trúc |
|---|---|---|
| T-01 | Giả tenant bằng nội dung log | Tenant chỉ từ danh tính kết nối (mục 12) |
| T-02 | Đọc chéo tenant qua tra cứu hoặc API | Bộ dựng truy vấn bắt buộc tenant, row policy, kiểm hai lớp, F-03 |
| T-03 | Nguồn bị chiếm gửi lũ log | Hạn mức theo tenant và nguồn, backpressure, cảnh báo tăng đột biến |
| T-04 | Chèn mã độc qua log hiển thị trên console | Console mã hoá đầu ra; ký tự điều khiển và ANSI được escape khi hiển thị, giữ nguyên trong kho |
| T-05 | Lộ token ingest | Token có phạm vi một nguồn, hạn dùng, lưu băm, thu hồi đẩy qua `WatchSources` |
| T-06 | Analyst xuất dữ liệu trái phép | Hạn mức xuất, kiểm toán mọi lần xuất, cảnh báo xuất lớn |
| T-07 | Sửa hoặc xoá kiểm toán | Bảng chỉ thêm (không cấp UPDATE, DELETE), chuỗi băm theo ngày, bản niêm phong gửi ra object storage |
| T-08 | Luật độc làm cạn tài nguyên | Luật chạy với giới hạn như truy vấn nền; luật mới phải qua Chạy thử |
| T-09 | Bản ghi độc làm treo parser | RE2, giới hạn kích thước và độ sâu, timeout mỗi bản ghi |
| T-10 | Chuỗi cung ứng | Khoá phiên bản phụ thuộc, `govulncheck`, Trivy (F-09), SBOM, ký image |
| T-11 | Lộ bí mật vận hành | Bí mật ngoài image, nạp từ Kubernetes Secret hoặc Vault, xoay vòng; không tài khoản mặc định |
| T-12 | Truy cập trực tiếp kho | ClickHouse, PostgreSQL, Kafka không mở ra ngoài mạng nội bộ; mỗi dịch vụ một tài khoản tối thiểu quyền |

## 17. Triển khai

| Profile | Dùng cho | Thành phần |
|---|---|---|
| Lab | Phát triển, CI E2E | docker compose một node mỗi loại; cổng theo [plan.md mục 7](plan.md); không HA |
| Chuẩn | Beta, khách thường | Kubernetes + Helm; Kafka 3, ClickHouse 2×2 + Keeper 3, PostgreSQL 2, mỗi dịch vụ ≥ 2 bản |
| Silo | Khách rất lớn (ĐH#8) | Như chuẩn nhưng ClickHouse và topic riêng cho một tenant; dịch vụ điều khiển dùng chung |

Sơ đồ triển khai chi tiết (D10) vẽ trong `workspace.dsl` ở Phase 7. Mỗi dịch vụ có `/healthz` (sống), `/readyz` (sẵn sàng nhận việc) và `/metrics` trên cổng quản trị chỉ mở trong cụm.

## 18. Tổ chức mã Go

```text
cmd/
  ingest-gateway/   normalizer/   event-sink/   detection-engine/
  alert-case/       event-search/ registry/     iam/
  integration/      archiver/     loggen/       probe/       siemctl/
internal/
  ingest/        # nhận kênh, framing, hạn mức (chỉ ingest-gateway)
  normalize/     # parser, mapping OCSF, enricher
  sink/          # gom lô, ghi ClickHouse
  detect/        # lập lịch, biên dịch Sigma, chạy luật
  alertcase/     # cảnh báo, vụ việc, SLA
  search/        # ngôn ngữ truy vấn, bộ dựng SQL
  registry/  iam/  integration/  archive/
  platform/      # dùng chung: config, log, metric, trace, kafka, pg, mtls
    kafkax/  pgx/  otel/  audit/  outbox/  health/
  storage/chquery/  # client ClickHouse duy nhất, bắt buộc tenant (F-01, F-02)
api/
  proto/siem/...   # protobuf, quản lý bằng buf
  openapi/v1.yaml  # REST công khai
deploy/
  compose/  helm/  clickhouse/  postgres/  kafka/
```

**Ranh giới (F-01, kiểm bằng depguard):** chỉ `internal/sink`, `internal/search`, `internal/detect`, `internal/archive` được import `internal/storage/chquery`; không gói nào ngoài `chquery` được import `clickhouse-go`. Gói nghiệp vụ không import gói nghiệp vụ khác; dùng chung chỉ qua `internal/platform` và `api/`.

## 19. Quyết định và việc còn mở

### 19.1 Quyết định

| Quyết định | Trạng thái | ADR |
|---|---|---|
| ClickHouse là kho sự kiện duy nhất | Đã chốt hướng (ddevtk, 11/12/2026), chờ ADR Accepted | ADR-0001 |
| OCSF là lược đồ chuẩn, trường riêng dưới `siem.*` | Đã chốt hướng, chờ ADR | ADR-0002 |
| Tenant từ danh tính kết nối, không từ nội dung | Đã chốt hướng, chờ ADR | ADR-0003 |
| Kafka làm bus, PostgreSQL làm kho điều khiển | Đã chốt hướng, chờ ADR | ADR-0004 |
| Một cụm PostgreSQL, schema theo dịch vụ | Đề xuất trong tài liệu này | ADR mới khi duyệt |
| Envoy + `ext_authz` làm API Gateway | Đề xuất | ADR mới ở Phase 4 |
| Luật tức thời bằng một MV gom | Đề xuất, đo ở Phase 5 | ADR mới ở Phase 5 |
| Correlation Engine sau 1.0 | Đề xuất (ĐH#10) | |

### 19.2 Lựa chọn tạm và quyết định chúng phụ thuộc

| Lựa chọn tạm | Phụ thuộc |
|---|---|
| 48 partition, cụm chuẩn 2×2 ClickHouse, ước lượng dung lượng | ĐH#7 quy mô thật |
| `storage_class` ≤ 8 gói lưu trữ, TTL theo cột | ĐH#6 gói lưu trữ |
| Silo cho khách lớn | ĐH#8 |
| Sigma là định dạng nhập luật | ĐH#3 |
| Tên khoá CEF/LEEF trong hợp đồng ext_edr | ĐH#4 |
| Vector làm edge collector | ĐH#5 |
| Tìm văn bản trên `raw_data` bằng index của ClickHouse | ĐH#12 |
| Không có cổng khách hàng ở 1.0 | ĐH#11 |

### 19.3 Việc còn mở

| Mã | Việc | Hạn |
|---|---|---|
| VM-1 | Chọn bản ClickHouse LTS và đo hệ số nén, tốc độ INSERT trên dữ liệu `loggen` | Phase 3 |
| VM-2 | Nguồn rất nóng dồn vào một partition: chia nguồn thành nhiều `source_id` hay thêm hậu tố khoá có thứ tự yếu hơn | Phase 2 |
| VM-3 | `ingest_time` gán lúc MV chạy nhưng dòng chỉ thấy khi part được commit: đo thời gian INSERT dài nhất để chốt `safety_lag` | Phase 5 |
| VM-4 | Chi phí INSERT khi MV `mv_signals` có 50, 200 luật; ngưỡng chuyển sang consumer Go | Phase 5 |
| VM-5 | Kiểm chứng row policy dùng custom setting trên bản ClickHouse chọn | Phase 3 |
| VM-6 | Edge collector Vector: kiểm lỗi commit offset qua bản ghi bị từ chối trước khi khuyến nghị | Phase 2 |
| VM-7 | `insert_deduplication_token` có đi qua MV `events_raw` → `events` như mong đợi không | Phase 3 |
| VM-8 | Định danh ổn định cho mỗi lần khớp của ext_edr (`ext_match_id`) cần ext_edr bổ sung | Phase 6 |
| VM-9 | RLS PostgreSQL có đáng chi phí vận hành không, hay chỉ dựa vào lớp repo | Phase 4 |

## 20. Thiết kế chi tiết (LLD)

| LLD | Nội dung |
|---|---|
| [06-1 Lược đồ sự kiện và kho](06-thiet-ke-chi-tiet/06-1-luoc-do-su-kien.md) | Envelope, `event_id`, mapping OCSF, DDL ClickHouse và PostgreSQL |
| [06-2 Hợp đồng ext_edr](06-thiet-ke-chi-tiet/06-2-hop-dong-ext-edr.md) | Kênh, trường, đối soát |
| [06-3 Giao diện API](06-thiet-ke-chi-tiet/06-3-giao-dien-api.md) | gRPC nội bộ, REST công khai, quy ước lỗi |
| [06-4 Nhận log](06-thiet-ke-chi-tiet/06-4-nhan-log.md) | Ingest Gateway, Registry |
| [06-5 Chuẩn hoá và ghi kho](06-thiet-ke-chi-tiet/06-5-chuan-hoa-va-ghi-kho.md) | Normalizer, Event Sink, Archiver |
| [06-6 Phát hiện](06-thiet-ke-chi-tiet/06-6-phat-hien.md) | Detection Engine, Sigma, IoC |
| [06-7 Cảnh báo và vụ việc](06-thiet-ke-chi-tiet/06-7-canh-bao-vu-viec.md) | Alert & Case, Integration |
| [06-8 Truy cập, tra cứu, kiểm toán](06-thiet-ke-chi-tiet/06-8-truy-cap-tra-cuu-kiem-toan.md) | API Gateway, Identity & Access, Event Search, kiểm toán |
