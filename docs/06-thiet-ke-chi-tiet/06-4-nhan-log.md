# 06-4. Nhận log: Ingest Gateway và Tenant & Source Registry

**HLD cha:** [03 mục 8.1, 8.8](../03-kien-truc-backend.md#81-nhận-log-lld-06-4)

**Trạng thái:** Bản nháp. Phần syslog TLS + mTLS và Registry dạng YAML (mục 2 dòng Syslog TLS, 3, 5.1, 6) đã duyệt cho Phase 1 (ddevtk, 12/12/2026, ticket 05); phần còn lại trước Phase 2.

**Thay đổi 13/12/2026:** khớp mã Phase 1 của ticket 04. Mục 4: listener syslog TLS nằm ngay trong `internal/ingest` (một kênh; tách `listener/` khi có kênh thứ hai), Registry YAML là `identity.Static` trong `internal/ingest/identity` thay vì `internal/registry/yamlsource` (F-01 cấm gateway import gói của container Registry), chưa có `quota/` (Phase 2); `Publisher` có thêm `PublishWait` chặn cho TCP/TLS; `tenant.ID` của kết nối đi qua `tenant.FromPeerCertificate`. Mục 3: luật tách khung chi tiết, lý do từ chối, hạn bắt tay 10 s, bộ đếm Ack xuất thành `siem_ingest_acked_records_total{tenant,hour}`. Mục 5.1: tệp lab do `make lab-certs` sinh. Mục 7: cấu hình `ingest.*`, metric thêm. Mục 9: việc mở 9 (fuzz hằng đêm). Topic Phase 1 tạo bằng `make lab-topics`. Sửa theo: ticket `.scratch/phase-1/issues/04-ingest-gateway.md`.

**Thay đổi 11/12/2026:** bản đầu. DDL `registry` đã chạy thử trên PostgreSQL 16.

**Thay đổi 12/12/2026 (6):** mục 4: Ingest Gateway là target của binary `mini-siem` (ADR-0005). Phần Phase 1 đã duyệt. Sửa theo: ticket `.scratch/phase-0/issues/14-ap-hld-0-2-vao-lld.md`.

**Thay đổi 12/12/2026:** chưa sửa nội dung. Phần của [HLD 0.2](../03-kien-truc-backend.md) chưa áp vào tài liệu này, **không phần nào dùng ở Phase 1** (Phase 1 chỉ có syslog TLS + mTLS và Registry YAML; kiểm lại ở ticket 14), làm ở Phase 2 trừ ext_edr ở Phase 6: mục 2, thêm kênh OTLP/HTTP (06-11 mục 2.1), ext_edr gửi CEF qua syslog TLS với một chứng chỉ mỗi bản cài thay HTTPS NDJSON (06-2 mục 2); mục 3, Gateway ghi số đếm vào `audit.counts` (HLD mục 8.13); mục 5.2, Registry thêm `data_region`, kênh nội dung của tenant, ngữ cảnh tài sản có khoảng hiệu lực, sức khoẻ nguồn theo lệch khối lượng (HLD mục 8.8); mục 9, việc đánh giá Vector thay bằng kiểm cấu hình OTel Collector (06-11 mục 2.3, ADR-0009).

**Thay đổi 12/12/2026 (5):** việc mở 6 (cột `status` theo D4), 7 (T-22), 8 (T-23). Sửa theo: ticket `.scratch/phase-0/issues/04-mo-hinh-tenant-va-stride.md`.

**Thay đổi 12/12/2026 (4):** mục 2 thêm điều kiện mạng riêng cho listener UDP/TCP xác thực bằng dải IP (cờ `private_network`). Sửa theo: ADR-0003 thay đổi (3).

**Thay đổi 12/12/2026 (3):** cổng HTTPS của lab đổi từ 8443 sang 8444 (mục 2, việc mở 1). Sửa theo: việc 0.8.

**Thay đổi 12/12/2026 (2):** danh tính nguồn quyết định cả tenant, nguồn và tập parser được phép (`allowed_parsers`, mục 5.3); gỡ nguồn là xoá mềm (`status = 'removed'`, mục 5.4); thu hồi thông tin xác thực có trạng thái hiệu lực đo được (`registry.gateway_state`, mục 5.5, NFR-18); token có tiền tố hiển thị; hành vi khi lỗi chia theo nhóm lỗi (quy-tac-code mục 3). Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) (K-6, K-7, K-10) và phiên thống nhất thiết kế ngày 12/12/2026. Chạm hợp đồng `RegistryService` ở 06-3.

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
| Syslog UDP | 5514/udp | 514/udp | IP nguồn trong dải đăng ký; chỉ listener ở mạng riêng (ADR-0003) | Một datagram một bản ghi | Không |
| Syslog TCP | 5514/tcp | 514/tcp | IP nguồn trong dải đăng ký; chỉ listener ở mạng riêng (ADR-0003) | Octet-counting nếu bắt đầu bằng chữ số, ngược lại LF (RFC 6587) | Không |
| Syslog TLS | 6514 | 6514 | mTLS, chứng chỉ client của nguồn | Octet-counting (RFC 5425), chấp nhận LF | Không |
| RELP | 2514 **(đề xuất thêm vào plan.md mục 7)** | 2514 | TLS + mTLS bắt buộc | Khung RELP | `rsp 200` sau Kafka |
| HTTP NDJSON | 8444 **(đề xuất)** | 443 | mTLS hoặc token ingest | Dòng NDJSON | `202` sau Kafka |

**Listener UDP/TCP và mạng riêng (ADR-0003):** dải IP là danh tính yếu vì IP nguồn của UDP giả được dễ dàng. Listener `syslog_udp` và `syslog_tcp` chỉ bật được khi cấu hình có `private_network: true`; lúc khởi động, gateway từ chối chạy nếu địa chỉ nghe của listener đó là IP công cộng (không thuộc loopback, RFC 1918, RFC 6598, ULA `fc00::/7`). Cờ này là lời khẳng định của người vận hành rằng mạng phía trước listener là mạng riêng (bản tại chỗ, VPN site-to-site); máy không kiểm được điều đó, nên cờ phải được đặt tường minh, không có mặc định. Listener nghe trên Internet chỉ có `syslog_tls`, `relp`, `http`.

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

**Phase 1 (mã ticket 04), chi tiết đã chốt:**

- **Tách khung** (`internal/ingest/framing`): chọn kiểu theo byte đầu của từng khung như rsyslog (chữ số 1–9 là octet-counting, còn lại là LF), nên một kết nối trộn được hai kiểu. Dòng rỗng giữa các bản ghi LF bị bỏ. Bản ghi LF cuối không có ký tự LF trước khi nguồn đóng kết nối vẫn được nhận. Dòng LF dài quá 1 MiB cũng đóng kết nối như octet-counting. Luồng đứt giữa một khung octet-counting thì khung đó mất và đếm `siem_ingest_framing_errors_total`.
- **Lý do từ chối** (nhãn `reason` của `siem_ingest_rejected_total`): `tls_handshake` (chứng chỉ lạ, hết hạn, không do CA ingest ký, không có chứng chỉ, hoặc quá hạn bắt tay 10 s), `unknown_identity`, `channel_not_allowed`, `unverified`, `registry_unavailable`. Bắt tay hỏng log DEBUG (máy quét Internet sinh rất nhiều); danh tính lạ log WARN kèm vân tay để người vận hành thêm vào Registry.
- **`tenant_hint`**: đọc trong STRUCTURED-DATA của bản ghi RFC 5424, cắt còn 64 byte; khác tenant của danh tính thì tăng `siem_ingest_tenant_mismatch_total{tenant}`.
- **Hàng đợi**: `Publish` trả `ErrBackpressure` ngay khi hàng đợi tenant đầy (cho HTTP 429 ở Phase 2); `PublishWait` chặn tới khi có chỗ, kết nối TCP/TLS dùng hàm này nên đầy là ngừng đọc socket. Một bản ghi lớn hơn cả giới hạn vẫn vào được khi hàng đợi rỗng.
- **Bộ đếm Ack** theo (tenant, giờ UTC của `received_at`) chỉ tăng trong callback xác nhận của Kafka; xuất qua `/metrics` thành `siem_ingest_acked_records_total{tenant,hour}` (giữ 48 giờ) để F-04 và E2E đọc. Bản ghi lỗi vĩnh viễn không được đếm.
- **Kafka không tới được**: franz-go thử lại lỗi tạm thời không giới hạn; bản ghi nằm trong hàng đợi có giới hạn, không bỏ. Có bản ghi chờ mà Kafka im lặng quá 30 s thì `/readyz` lỗi, hồi phục thì sẵn sàng lại.

**Đóng gateway an toàn:** khi nhận SIGTERM, `/readyz` báo không sẵn sàng, ngừng nhận kết nối mới, chờ tối đa 20 s để producer xả hàng đợi, đóng kết nối còn lại. RELP và HTTP chưa Ack sẽ được nguồn gửi lại.

## 4. Module Go

Target `ingest-gateway` của binary `mini-siem` (ADR-0005), đăng ký trong `internal/app`; không có `cmd/` riêng.

Phase 1 (ticket 04) có: `internal/ingest` (target: `gateway.go`, `conn.go` là listener syslog TLS), `framing/`, `identity/` (gồm `Static` đọc Registry YAML, TD-01), `envelope/`, `publish/`. Registry YAML nằm trong `identity` vì F-01 cấm gateway import gói của container Registry; Phase 2 thay `Static` bằng client gRPC của Registry, giữ `Resolver`. Cây đầy đủ khi xong Phase 2:

```text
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
// Publish trả ErrBackpressure ngay khi hàng đợi của tenant đầy, không chặn;
// PublishWait chặn tới khi có chỗ (TCP/TLS: ngừng đọc socket).
type Publisher interface {
    Publish(ctx context.Context, rec *ingestv1.RawRecord, done func(error)) error
    PublishWait(ctx context.Context, rec *ingestv1.RawRecord, done func(error)) error
}

// identity.FromTLS xác thực kết nối đã bắt tay: tenant đi qua tenant.FromPeerCertificate,
// chỉ chấp nhận chứng chỉ đã xác minh chuỗi (VerifiedChains khác rỗng).
func FromTLS(ctx context.Context, r Resolver, cs tls.ConnectionState, channel string) (Conn, error)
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

Trả TD-01 ở Phase 2: thay `identity.Static` bằng client của Registry (`store` phía Registry), giữ nguyên interface `Resolver`.

Phase 1: tệp nạp một lần lúc khởi động, sai thì gateway không khởi động; trường lạ là lỗi (gõ sai tên trường không được âm thầm thành nguồn không ai kết nối được); một vân tay chỉ thuộc một nguồn; `max_record_bytes` mặc định 65536, trong khoảng 1024–1048576; `timezone` mặc định `UTC`. Trên lab, `make lab-certs` sinh `deploy/lab/certs/registry.yaml` (gitignore) với acme/web01 và globex/web01.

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
    -- parser = 'auto' chỉ được chọn trong tập này; định dạng tự khai không vượt được nó (mục 5.3).
    allowed_parsers           text[] NOT NULL DEFAULT '{}',
    timezone                  text NOT NULL DEFAULT 'UTC',
    max_record_bytes          integer NOT NULL DEFAULT 65536 CHECK (max_record_bytes BETWEEN 1024 AND 1048576),
    eps_limit                 integer NOT NULL DEFAULT 0,
    expected_interval_seconds integer NOT NULL DEFAULT 900,
    trusted_proxy             boolean NOT NULL DEFAULT false,
    status                    text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'removed')),
    removed_at                timestamptz,
    removed_by                text,
    created_at                timestamptz NOT NULL DEFAULT now(),
    updated_at                timestamptz NOT NULL DEFAULT now(),
    row_version               bigint NOT NULL DEFAULT 1,
    revision                  bigint NOT NULL DEFAULT nextval('registry.revision_seq'),
    PRIMARY KEY (tenant_id, source_id),
    CHECK (parser <> 'auto' OR cardinality(allowed_parsers) > 0),
    CHECK ((status = 'removed') = (removed_at IS NOT NULL))
);

-- Một dải IP trên một cổng chỉ thuộc một nguồn, để IP → tenant không mơ hồ.
CREATE TABLE registry.source_ip_ranges (
    tenant_id     text NOT NULL,
    source_id     text NOT NULL,
    cidr          cidr NOT NULL,
    listener_port integer NOT NULL,
    PRIMARY KEY (tenant_id, source_id, cidr, listener_port),
    FOREIGN KEY (tenant_id, source_id) REFERENCES registry.sources ON DELETE RESTRICT,
    EXCLUDE USING gist (cidr inet_ops WITH &&, listener_port WITH =)
);

CREATE TABLE registry.credentials (
    credential_id           uuid PRIMARY KEY,
    tenant_id               text NOT NULL,
    source_id               text NOT NULL,
    kind                    text NOT NULL CHECK (kind IN ('client_cert', 'ingest_token')),
    cert_fingerprint_sha256 text UNIQUE,
    token_sha256            text UNIQUE,
    token_prefix            text CHECK (token_prefix ~ '^sit_[A-Za-z0-9_-]{4}$'),  -- 8 ký tự đầu, chỉ để hiển thị
    not_after               timestamptz NOT NULL,
    revoked_at              timestamptz,
    revoked_reason          text,
    created_at              timestamptz NOT NULL DEFAULT now(),
    created_by              text NOT NULL,
    FOREIGN KEY (tenant_id, source_id) REFERENCES registry.sources ON DELETE RESTRICT,
    CHECK ((kind = 'client_cert') = (cert_fingerprint_sha256 IS NOT NULL)),
    CHECK ((kind = 'ingest_token') = (token_sha256 IS NOT NULL AND token_prefix IS NOT NULL))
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
    FOREIGN KEY (tenant_id, source_id) REFERENCES registry.sources ON DELETE RESTRICT
);

-- Revision Registry mà từng gateway đã áp vào cache; dùng để tính hiệu lực của thu hồi (mục 5.5).
CREATE TABLE registry.gateway_state (
    gateway_id        text PRIMARY KEY,
    applied_revision  bigint NOT NULL,
    last_seen         timestamptz NOT NULL,
    registered_at     timestamptz NOT NULL DEFAULT now(),
    retired_at        timestamptz          -- gateway đã rút khỏi cụm, không còn tính
);
```

**Thông tin xác thực:**

- Chứng chỉ client: Registry tạo CSR hộ hoặc nhận CSR từ khách, gửi sang dịch vụ ký (khoá CA không ở máy Registry), lưu vân tay. Hạn mặc định 397 ngày, gia hạn trước 30 ngày có thông báo.
- Token ingest: 32 byte ngẫu nhiên, mã hoá base64url, tiền tố `sit_` để quét bí mật nhận ra; chỉ hiện một lần; lưu SHA-256.
- Token hiện một lần lúc tạo; Registry chỉ giữ SHA-256 và `token_prefix` (8 ký tự đầu, ví dụ `sit_Q3xa`) để quản trị nhận ra token trong danh sách mà không lộ giá trị.
- Thu hồi: đặt `revoked_at`, ghi `registry.changes` kind `credential_revoked` trong cùng giao dịch, kiểm toán. API trả `202` kèm `revision` và `effective` (mục 5.5).

### 5.3 Chọn parser trong phạm vi nguồn

Danh tính nguồn quyết định parser, không phải nội dung log. Nguồn khai một parser cụ thể, hoặc `auto` kèm `allowed_parsers` không rỗng. Với `auto`, Normalizer chỉ dò định dạng (06-5 mục 2.2) **trong** `allowed_parsers`; định dạng tự khai trỏ ra ngoài tập đó (APP-NAME `sshd` trên nguồn chỉ cho `nginx`) không đổi parser: bản ghi đi theo nhánh không parser được, và giá trị tự khai được giữ ở `unmapped.claimed_format`. Nguồn gom nhiều ứng dụng (máy chủ rsyslog trung gian) khai đủ các parser nó cần.

Lý do: nếu nội dung chọn được parser, một nguồn bị chiếm có thể đẩy bản ghi vào parser khác để tạo sự kiện lớp OCSF mà nguồn đó không bao giờ sinh ra (T-19). nano đi tới cùng kết luận sau một lỗi thật (báo cáo nano mục 3).

### 5.4 Gỡ nguồn

Nguồn không bị xoá cứng (`DELETE …/sources/{source}` của 06-3 là gỡ). Trong một giao dịch: `status = 'removed'`, đặt `removed_at`, `removed_by`; thu hồi mọi thông tin xác thực còn hiệu lực; xoá dải IP khỏi `source_ip_ranges` để dải đó cấp được cho nguồn khác; ghi `registry.changes` kind `source_removed`; kiểm toán.

- `source_id` của nguồn đã gỡ không cấp lại trong cùng tenant (khoá chính giữ dòng), để sự kiện cũ trong kho không bị gán nhầm cho nguồn mới cùng tên.
- Cảnh báo "nguồn im lặng" bỏ qua nguồn đã gỡ. Không thể dùng việc gỡ để che một luồng đang chạy, vì gỡ cũng thu hồi danh tính: luồng đó bị từ chối ngay và hiện ở `siem_ingest_rejected_total{reason="source_removed"}`.
- Khôi phục nguồn đã gỡ là tạo nguồn mới với `source_id` mới.

### 5.5 Hiệu lực của thu hồi

Thu hồi ở `revision` R có hiệu lực (`effective = true`) khi mọi gateway trong `registry.gateway_state` có `retired_at IS NULL` thoả một trong hai:

1. `applied_revision ≥ R`, hoặc
2. `last_seen < now() − 60 s`: gateway đó mất liên lạc quá thời hạn cache (mục 6), nên đã tự bỏ cache và đang từ chối mọi danh tính.

Gateway báo `applied_revision` bằng `ReportApplied` (06-3 mục 2.2) mỗi 2 s và ngay sau khi áp một thay đổi. Không gateway nào được coi là "đã áp" khi chưa có bằng chứng. `GET …/credentials/{id}` trả `effective` và `effective_at`. NFR-18: p99 tới `effective` ≤ 5 s khi mọi gateway khoẻ, và luôn ≤ 60 s.

**WatchSources:** mỗi bản Registry giữ một vòng đọc `registry.changes` theo `revision` (đánh thức bằng `LISTEN registry_changes`, phòng mất thông báo thì đọc lại mỗi 5 s) và phát cho subscriber. Dòng cũ hơn 24 giờ bị xoá bởi việc định kỳ.

**Nhịp tim nguồn:** gateway gom số bản ghi mỗi phút theo nguồn và ghi `source.heartbeat`. Registry đọc topic này, cập nhật `source_health`; nguồn không có nhịp tim quá `expected_interval_seconds` thì đặt `silent_since` và ghi outbox để Integration thông báo vận hành.

## 6. Hành vi khi lỗi

Nhóm lỗi theo [quy-tac-code.md mục 3](../quy-tac-code.md#3-lỗi-panic-và-thoát-chương-trình): `Transient` (Kafka, Registry, mạng) thì giữ bản ghi và chờ hoặc dồn áp lực ngược, không bỏ phần đã nhận qua kênh có Ack; `Data` (một bản ghi hỏng) thì xử lý riêng bản ghi đó và đi tiếp.

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| Kafka chậm, hàng đợi tenant đầy (`Transient`) | TCP/TLS ngừng đọc socket; RELP chưa Ack; HTTP `429`; UDP bỏ và đếm | `siem_ingest_throttled_total`, `siem_ingest_udp_dropped_total` |
| Kafka không xác nhận quá 30 s | `/readyz` lỗi, LB rút gateway | `siem_ingest_ack_seconds`, cảnh báo `IngestKafkaStalled` |
| Producer báo lỗi vĩnh viễn với một bản ghi (quá `max.message.bytes`, `Data`) | RELP/HTTP: trả lỗi cho bản đó; syslog: đếm và ghi log cấp lỗi (không Ack nên không có cách báo nguồn) | `siem_ingest_publish_errors_total{kind}` |
| Registry mất (`Transient`) | Dùng cache còn hạn; danh tính mới bị từ chối | `siem_ingest_rejected_total{reason="registry_unavailable"}` |
| Luồng `WatchSources` đứt | Nối lại với backoff; cache hết hạn sau 60 s nếu chưa nối lại được | `siem_registry_watch_connected` |
| Khung octet-counting sai | Đóng kết nối, ghi log có IP nguồn | `siem_ingest_framing_errors_total` |
| Tenant bị tạm ngừng | Đóng kết nối, từ chối kết nối mới | `siem_ingest_rejected_total{reason="tenant_suspended"}` |
| Gateway bị kill -9 | RELP/HTTP: nguồn gửi lại phần chưa Ack. Syslog: mất phần trong bộ đệm (giới hạn công bố) | Kiểm toán số lượng F-04 chỉ tính phần đã Ack |

## 7. Vận hành

- Metric ở HLD mục 14; thêm `siem_registry_cache_entries`, `siem_ingest_queue_bytes{tenant}`. Phase 1 có thêm `siem_ingest_acked_records_total{tenant,hour}`, `siem_ingest_tenant_mismatch_total{tenant}`, `siem_ingest_truncated_total{tenant}`, `siem_ingest_framing_errors_total`, `siem_ingest_publish_errors_total`; `siem_ingest_records_total{tenant,channel}` và `siem_ingest_ack_seconds` chỉ tính bản ghi đã được Kafka xác nhận.
- Cấu hình (`internal/platform/config`, biến môi trường `SIEM_INGEST_*`): `ingest.listen_addr` (mặc định `127.0.0.1:6514`), `ingest.tls_cert`, `ingest.tls_key`, `ingest.client_ca`, `ingest.registry_file` (bắt buộc khi chạy target), `ingest.topic` (mặc định `ingest.raw`), `ingest.queue_bytes` (mặc định 8 MiB), `ingest.gateway_id` (mặc định tên máy).
- Topic Phase 1 (`ingest.raw`, `events.norm`, hai DLQ, `signals`, `alert`, `sink.watermark`) tạo bằng `make lab-topics` theo HLD mục 9; `make lab-up` gọi nó, `make lab-check` kiểm số partition.
- Cảnh báo vận hành: `IngestKafkaStalled`, `IngestRejectSpike` (tỉ lệ từ chối > 1% trong 5 phút), `SourceSilent`, `TenantMismatchSeen`, `ClientCertExpiringSoon`.
- Runbook: `docs/runbooks/ingest-kafka-stalled.md`, `docs/runbooks/source-silent.md`, `docs/runbooks/rotate-ingest-ca.md` (Phase 7).

## 8. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Không Ack trước khi ghi bus | Có test: Kafka chậm 10 s thì RELP và HTTP không Ack trong 10 s đó |
| Tenant từ danh tính | Có test: chứng chỉ `acme` gửi `tenant="globex"` → sự kiện thuộc `acme`, `tenant_mismatch` tăng |
| Framing | Fuzz test cho `framing` chạy ít nhất 10 phút trong CI hằng đêm, không panic |
| Backpressure tách tenant | Test: `globex` vượt hạn mức gấp 5, thông lượng `acme` giảm < 5% (NFR-08) |
| Thu hồi | Test: thu hồi chứng chỉ → kết nối đang mở bị đóng trong ≤ 5 s; `effective` chỉ thành true khi mọi gateway đã báo `applied_revision ≥ R` hoặc mất liên lạc quá 60 s (test với một gateway treo) |
| Parser trong phạm vi nguồn | Test (T-19): nguồn `allowed_parsers = [nginx]` gửi dòng APP-NAME `sshd` → không ra sự kiện lớp 3002, `unmapped.claimed_format = "sshd"` |
| Gỡ nguồn | Test: gỡ nguồn → credential bị thu hồi trong cùng giao dịch, kết nối bị từ chối với `reason="source_removed"`, tạo lại cùng `source_id` bị từ chối |
| Kiểm toán số lượng | Bộ đếm Ack theo (tenant, giờ) xuất ra được để F-04 so với số dòng trong kho |

## 9. Việc còn mở

1. ~~Thêm cổng RELP 2514 và HTTP vào bảng cổng lab ở plan.md mục 7.~~ Xong 12/12/2026: RELP 2514, HTTPS 8444 (8443 do ext-lab giữ).
2. UDP qua LB: L4 LB có giữ IP nguồn không (cần để xác thực theo dải IP). Phương án: DSR hoặc PROXY protocol v2 trên TCP; UDP đặt gateway ở mạng có IP thật.
3. VM-2 nguồn rất nóng.
4. Dịch vụ ký chứng chỉ: tự viết nhỏ hay dùng step-ca, Vault PKI. Chốt ở Phase 2.
5. Kiểm tra sức khoẻ nguồn lệch múi giờ (K-41 của báo cáo nano): cờ "múi giờ giả định" trên sự kiện và cảnh báo khi trung vị `time − received_at` gần một độ lệch múi giờ thật. Viết khi làm sức khoẻ nguồn ở Phase 2.
6. Đổi cột `suspended boolean` của `registry.tenants` sang `status` (`active`, `suspended`, `deleted`) theo vòng đời tenant ở [D4 mục 3](../04-mo-hinh-tenant.md#3-vòng-đời-tenant). Làm khi viết schema Registry ở Phase 2.
7. T-22 ([D5](../05-mo-hinh-de-doa.md)): giới hạn số kết nối chưa xác thực theo IP nguồn và toàn gateway, hạn chót bắt tay TLS và đọc khung đầu, đóng kết nối nhàn rỗi; lỗi trả cho nguồn chỉ có mã lý do chung. Chốt con số ở Phase 2.
8. T-23: HTTP NDJSON có nhận nén (`Content-Encoding: gzip`, `zstd`) không; nếu có thì giới hạn thân request và kích thước sau giải nén. Chốt ở Phase 2.
9. Fuzz `framing` chạy dài trong CI hằng đêm (mục 8): Phase 1 có `FuzzReader` chạy các hạt giống trong `make test` và đã chạy tay; chưa có job hằng đêm. Thêm khi có workflow hằng đêm đầu tiên.
