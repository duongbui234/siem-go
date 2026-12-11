# 06-4. Nhận log: Ingest Gateway và Tenant & Source Registry

**HLD cha:** [03 mục 8.1, 8.8](../03-kien-truc-backend.md#81-nhận-log-lld-06-4)

**Trạng thái:** Bản nháp. Phần syslog TLS + mTLS và Registry dạng YAML cần duyệt trước Phase 1; phần còn lại trước Phase 2.

**Thay đổi 11/12/2026:** bản đầu. DDL `registry` đã chạy thử trên PostgreSQL 16.

---

## 1. Mục tiêu và ranh giới

**Ingest Gateway** nhận bản ghi qua mọi kênh, xác định tenant và nguồn từ danh tính kết nối, ghi `ingest.raw`, và chỉ Ack khi Kafka đã xác nhận. Nó không parse nội dung (trừ đọc header syslog để lấy `tenant_hint`), không ghi kho, không gọi dịch vụ nào ngoài Registry và Kafka.

**Tenant & Source Registry** là nguồn sự thật về tenant, gói lưu trữ, nguồn, thông tin xác thực của nguồn, parser gán cho nguồn, hạn mức và sức khoẻ nguồn.

| Phase | Phạm vi |
|---|---|
| 1 | Syslog TLS + mTLS; Registry là tệp YAML nạp lúc khởi động (TD-01); một gateway |
| 2 | UDP, TCP, RELP, HTTP NDJSON, `/v1/ingest/seq`; Registry PostgreSQL + `WatchSources`; hạn mức, backpressure, nhiều gateway sau LB; nhịp tim nguồn |
| 6 | Kênh ext_edr (06-2) |

## 2. Kênh và cổng

| Kênh | Cổng lab | Cổng chuẩn | Xác thực | Tách bản ghi | Ack |
|---|---|---|---|---|---|
| Syslog UDP | 5514/udp | 514/udp | IP nguồn trong dải đăng ký | Một datagram một bản ghi | Không |
| Syslog TCP | 5514/tcp | 514/tcp | IP nguồn trong dải đăng ký | Octet-counting nếu bắt đầu bằng chữ số, ngược lại LF (RFC 6587) | Không |
| Syslog TLS | 6514 | 6514 | mTLS, chứng chỉ client của nguồn | Octet-counting (RFC 5425), chấp nhận LF | Không |
| RELP | 2514 **(đề xuất thêm vào plan.md mục 7)** | 2514 | TLS + mTLS bắt buộc | Khung RELP | `rsp 200` sau Kafka |
| HTTP NDJSON | 8443 **(đề xuất)** | 443 | mTLS hoặc token ingest | Dòng NDJSON | `202` sau Kafka |

TLS: chỉ TLS 1.2 và 1.3, bộ mã theo cấu hình "intermediate" của Mozilla; chứng chỉ client phải do CA ingest ký, còn hạn, không bị thu hồi. Vân tay SHA-256 của chứng chỉ là khoá tra Registry.

## 3. Trình tự trong gateway

```mermaid
flowchart LR
    L["Listener theo kênh"] --> A["Xác thực, tra cache Registry"]
    A --> F["Tách bản ghi"]
    F --> Q{"Hạn mức tenant còn?"}
    Q -- "còn" --> E["Dựng RawRecord, tính event_id"]
    Q -- "hết" --> B["Backpressure hoặc 429 hoặc bỏ UDP"]
    E --> P["Hàng đợi produce của tenant"]
    P --> K["franz-go producer"]
    K -- "xác nhận" --> C["Ack cho nguồn nếu kênh có Ack"]
```

| Bước | Chi tiết |
|---|---|
| Listener | Mỗi kết nối TCP/TLS/RELP một goroutine đọc; UDP có N goroutine đọc chung socket (`SO_REUSEPORT`) |
| Xác thực | Kết nối mới: tra cache theo vân tay chứng chỉ, băm token hoặc (IP, cổng). Không ra nguồn: đóng kết nối, `siem_ingest_rejected_total{reason="unknown_identity"}` |
| Kênh được phép | Nguồn phải cho phép kênh đang dùng (`allowed_channels`), nếu không thì từ chối |
| Tách bản ghi | Giới hạn `max_record_bytes` của nguồn (mặc định 64 KiB). Quá thì cắt, `truncated=true`, giữ `original_size`. Octet-counting khai báo độ dài quá 1 MiB thì đóng kết nối (dấu hiệu tấn công hoặc lệch khung) |
| `tenant_hint` | Đọc `[siem@32473 tenant="…"]` trong STRUCTURED-DATA nếu có, chỉ để so; lệch thì đếm |
| Hạn mức | Token bucket theo tenant (EPS và byte/s) và theo nguồn nếu nguồn có `eps_limit` riêng; số kết nối đồng thời theo tenant |
| Hàng đợi | Mỗi tenant một hàng đợi có giới hạn byte (mặc định 8 MiB). Hàng đợi đầy là tín hiệu backpressure của riêng tenant đó |
| Producer | Một client `franz-go` dùng chung, `ProducerLinger(5ms)`, `ProducerBatchCompression(zstd)`, `RequiredAcks(AllISRAcks)`, idempotent; callback xác nhận gắn với từng bản ghi |
| Ack | RELP: trả `rsp` theo `txnr` khi bản ghi đó được xác nhận. HTTP: chờ mọi bản ghi của lô rồi trả `202`; một bản lỗi thì trả `503` cho cả lô (client gửi lại cùng `Idempotency-Key`, `event_id` không đổi) |

**Đóng gateway an toàn:** khi nhận SIGTERM, `/readyz` báo không sẵn sàng, ngừng nhận kết nối mới, chờ tối đa 20 s để producer xả hàng đợi, đóng kết nối còn lại. RELP và HTTP chưa Ack sẽ được nguồn gửi lại.

## 4. Module Go

```text
cmd/ingest-gateway/main.go        # đọc cấu hình, dựng phụ thuộc, chạy
internal/ingest/
  listener/        # udp.go, tcp.go, tls.go, relp.go, http.go
  framing/         # octet-counting, LF, RELP, NDJSON; không phụ thuộc mạng, test bằng fuzz
  identity/        # Resolver: cache + RegistryClient + WatchSources
  quota/           # token bucket theo tenant và nguồn
  envelope/        # dựng RawRecord, tính event_id (dùng internal/platform/ids)
  publish/         # Publisher: hàng đợi theo tenant + franz-go
internal/registry/
  store/           # repo PostgreSQL, bắt buộc tenant_id
  service/         # gRPC RegistryService, REST nguồn và tenant
  watch/           # đọc registry.changes, phát cho subscriber
  ca/              # ký chứng chỉ client qua dịch vụ ký
  yamlsource/      # Phase 1: đọc tệp YAML (TD-01)
```

Interface chính:

```go
// identity.Resolver trả cấu hình nguồn cho một danh tính kết nối.
// Lỗi ErrUnknownIdentity nghĩa là phải từ chối kết nối.
type Resolver interface {
    Resolve(ctx context.Context, id Identity) (Source, Tenant, error)
}

// publish.Publisher ghi một bản ghi và gọi done khi Kafka xác nhận hoặc lỗi.
// Publish trả ErrBackpressure ngay khi hàng đợi của tenant đầy, không chặn.
type Publisher interface {
    Publish(ctx context.Context, rec *ingestv1.RawRecord, done func(error)) error
}
```

## 5. Dữ liệu

### 5.1 Phase 1: tệp YAML (TD-01)

```yaml
# deploy/compose/registry.yaml
storage_classes:
  - {storage_class: 0, name: standard-30d, hot_days: 7, retention_days: 30}
tenants:
  - tenant_id: acme
    storage_class: 0
    eps_limit: 5000
    sources:
      - source_id: web01
        kind: linux-syslog
        allowed_channels: [syslog_tls]
        parser: sshd
        timezone: Asia/Ho_Chi_Minh
        cert_fingerprint_sha256: "…"   # in ra bởi make lab-certs
```

Trả TD-01 ở Phase 2: thay `yamlsource` bằng `store`, giữ nguyên interface `Resolver`.

### 5.2 Phase 2: schema `registry`

```sql
CREATE SCHEMA IF NOT EXISTS registry;
CREATE EXTENSION IF NOT EXISTS btree_gist;

CREATE SEQUENCE registry.revision_seq;

CREATE TABLE registry.storage_classes (
    storage_class  smallint PRIMARY KEY CHECK (storage_class BETWEEN 0 AND 7),
    name           text NOT NULL UNIQUE,
    hot_days       integer NOT NULL CHECK (hot_days > 0),
    retention_days integer NOT NULL,
    archive_days   integer NOT NULL DEFAULT 0,
    CHECK (hot_days <= retention_days)
);

CREATE TABLE registry.tenants (
    tenant_id              text PRIMARY KEY CHECK (tenant_id ~ '^[a-z][a-z0-9-]{1,31}$'),
    display_name           text NOT NULL,
    storage_class          smallint NOT NULL REFERENCES registry.storage_classes,
    eps_limit              integer NOT NULL CHECK (eps_limit > 0),
    bytes_per_second_limit bigint NOT NULL CHECK (bytes_per_second_limit > 0),
    max_connections        integer NOT NULL DEFAULT 1000,
    suspended              boolean NOT NULL DEFAULT false,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    row_version            bigint NOT NULL DEFAULT 1,
    revision               bigint NOT NULL DEFAULT nextval('registry.revision_seq')
);

CREATE TABLE registry.sources (
    tenant_id                 text NOT NULL REFERENCES registry.tenants,
    source_id                 text NOT NULL CHECK (source_id ~ '^[a-z][a-z0-9-]{1,31}$'),
    display_name              text NOT NULL,
    kind                      text NOT NULL,
    allowed_channels          text[] NOT NULL CHECK (cardinality(allowed_channels) > 0),
    parser                    text NOT NULL DEFAULT 'auto',
    parser_version            text NOT NULL DEFAULT '',
    timezone                  text NOT NULL DEFAULT 'UTC',
    max_record_bytes          integer NOT NULL DEFAULT 65536 CHECK (max_record_bytes BETWEEN 1024 AND 1048576),
    eps_limit                 integer NOT NULL DEFAULT 0,
    expected_interval_seconds integer NOT NULL DEFAULT 900,
    trusted_proxy             boolean NOT NULL DEFAULT false,
    status                    text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    row_version               bigint NOT NULL DEFAULT 1,
    revision                  bigint NOT NULL DEFAULT nextval('registry.revision_seq'),
    PRIMARY KEY (tenant_id, source_id)
);

-- Một dải IP trên một cổng chỉ thuộc một nguồn, để IP → tenant không mơ hồ.
CREATE TABLE registry.source_ip_ranges (
    tenant_id     text NOT NULL,
    source_id     text NOT NULL,
    cidr          cidr NOT NULL,
    listener_port integer NOT NULL,
    PRIMARY KEY (tenant_id, source_id, cidr, listener_port),
    FOREIGN KEY (tenant_id, source_id) REFERENCES registry.sources ON DELETE CASCADE,
    EXCLUDE USING gist (cidr inet_ops WITH &&, listener_port WITH =)
);

CREATE TABLE registry.credentials (
    credential_id           uuid PRIMARY KEY,
    tenant_id               text NOT NULL,
    source_id               text NOT NULL,
    kind                    text NOT NULL CHECK (kind IN ('client_cert', 'ingest_token')),
    cert_fingerprint_sha256 text UNIQUE,
    token_sha256            text UNIQUE,
    not_after               timestamptz NOT NULL,
    revoked_at              timestamptz,
    revoked_reason          text,
    created_at              timestamptz NOT NULL DEFAULT now(),
    created_by              text NOT NULL,
    FOREIGN KEY (tenant_id, source_id) REFERENCES registry.sources ON DELETE CASCADE,
    CHECK ((kind = 'client_cert') = (cert_fingerprint_sha256 IS NOT NULL)),
    CHECK ((kind = 'ingest_token') = (token_sha256 IS NOT NULL))
);

-- Nhật ký thay đổi cho WatchSources, ghi cùng giao dịch với thay đổi, giữ 24 giờ.
CREATE TABLE registry.changes (
    revision   bigint PRIMARY KEY,
    changed_at timestamptz NOT NULL DEFAULT now(),
    kind       text NOT NULL CHECK (kind IN ('source_upserted', 'source_removed', 'tenant_upserted', 'credential_revoked')),
    tenant_id  text NOT NULL,
    source_id  text,
    payload    jsonb NOT NULL
);
CREATE INDEX changes_time_idx ON registry.changes (changed_at);

CREATE TABLE registry.source_health (
    tenant_id      text NOT NULL,
    source_id      text NOT NULL,
    last_seen_at   timestamptz,
    last_records   bigint NOT NULL DEFAULT 0,
    silent_since   timestamptz,
    PRIMARY KEY (tenant_id, source_id),
    FOREIGN KEY (tenant_id, source_id) REFERENCES registry.sources ON DELETE CASCADE
);
```

**Thông tin xác thực:**

- Chứng chỉ client: Registry tạo CSR hộ hoặc nhận CSR từ khách, gửi sang dịch vụ ký (khoá CA không ở máy Registry), lưu vân tay. Hạn mặc định 397 ngày, gia hạn trước 30 ngày có thông báo.
- Token ingest: 32 byte ngẫu nhiên, mã hoá base64url, tiền tố `sit_` để quét bí mật nhận ra; chỉ hiện một lần; lưu SHA-256.
- Thu hồi: đặt `revoked_at`, ghi `registry.changes` kind `credential_revoked` trong cùng giao dịch, kiểm toán.

**WatchSources:** mỗi bản Registry giữ một vòng đọc `registry.changes` theo `revision` (đánh thức bằng `LISTEN registry_changes`, phòng mất thông báo thì đọc lại mỗi 5 s) và phát cho subscriber. Dòng cũ hơn 24 giờ bị xoá bởi việc định kỳ.

**Nhịp tim nguồn:** gateway gom số bản ghi mỗi phút theo nguồn và ghi `source.heartbeat`. Registry đọc topic này, cập nhật `source_health`; nguồn không có nhịp tim quá `expected_interval_seconds` thì đặt `silent_since` và ghi outbox để Integration thông báo vận hành.

## 6. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| Kafka chậm, hàng đợi tenant đầy | TCP/TLS ngừng đọc socket; RELP chưa Ack; HTTP `429`; UDP bỏ và đếm | `siem_ingest_throttled_total`, `siem_ingest_udp_dropped_total` |
| Kafka không xác nhận quá 30 s | `/readyz` lỗi, LB rút gateway | `siem_ingest_ack_seconds`, cảnh báo `IngestKafkaStalled` |
| Producer báo lỗi vĩnh viễn với một bản ghi (quá `max.message.bytes`) | RELP/HTTP: trả lỗi cho bản đó; syslog: đếm và ghi log cấp lỗi (không Ack nên không có cách báo nguồn) | `siem_ingest_publish_errors_total{kind}` |
| Registry mất | Dùng cache còn hạn; danh tính mới bị từ chối | `siem_ingest_rejected_total{reason="registry_unavailable"}` |
| Luồng `WatchSources` đứt | Nối lại với backoff; cache hết hạn sau 60 s nếu chưa nối lại được | `siem_registry_watch_connected` |
| Khung octet-counting sai | Đóng kết nối, ghi log có IP nguồn | `siem_ingest_framing_errors_total` |
| Tenant bị tạm ngừng | Đóng kết nối, từ chối kết nối mới | `siem_ingest_rejected_total{reason="tenant_suspended"}` |
| Gateway bị kill -9 | RELP/HTTP: nguồn gửi lại phần chưa Ack. Syslog: mất phần trong bộ đệm (giới hạn công bố) | Kiểm toán số lượng F-04 chỉ tính phần đã Ack |

## 7. Vận hành

- Metric ở HLD mục 14; thêm `siem_registry_cache_entries`, `siem_ingest_queue_bytes{tenant}`.
- Cảnh báo vận hành: `IngestKafkaStalled`, `IngestRejectSpike` (tỉ lệ từ chối > 1% trong 5 phút), `SourceSilent`, `TenantMismatchSeen`, `ClientCertExpiringSoon`.
- Runbook: `docs/runbooks/ingest-kafka-stalled.md`, `docs/runbooks/source-silent.md`, `docs/runbooks/rotate-ingest-ca.md` (Phase 7).

## 8. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Không Ack trước khi ghi bus | Có test: Kafka chậm 10 s thì RELP và HTTP không Ack trong 10 s đó |
| Tenant từ danh tính | Có test: chứng chỉ `acme` gửi `tenant="globex"` → sự kiện thuộc `acme`, `tenant_mismatch` tăng |
| Framing | Fuzz test cho `framing` chạy ít nhất 10 phút trong CI hằng đêm, không panic |
| Backpressure tách tenant | Test: `globex` vượt hạn mức gấp 5, thông lượng `acme` giảm < 5% (NFR-08) |
| Thu hồi | Test: thu hồi chứng chỉ → kết nối đang mở bị đóng trong ≤ 5 s |
| Kiểm toán số lượng | Bộ đếm Ack theo (tenant, giờ) xuất ra được để F-04 so với số dòng trong kho |

## 9. Việc còn mở

1. Thêm cổng RELP 2514 và HTTP 8443 vào bảng cổng lab ở plan.md mục 7.
2. UDP qua LB: L4 LB có giữ IP nguồn không (cần để xác thực theo dải IP). Phương án: DSR hoặc PROXY protocol v2 trên TCP; UDP đặt gateway ở mạng có IP thật.
3. VM-2 nguồn rất nóng.
4. Dịch vụ ký chứng chỉ: tự viết nhỏ hay dùng step-ca, Vault PKI. Chốt ở Phase 2.
