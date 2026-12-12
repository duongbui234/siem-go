# 06-1. Lược đồ sự kiện và kho

**HLD cha:** [03 mục 8.1–8.3, 9, 10, 12](../03-kien-truc-backend.md)

**Trạng thái:** Bản nháp

**Thay đổi 11/12/2026:** bản đầu. DDL PostgreSQL (`alertcase.outbox`) và protobuf đã chạy thử (PostgreSQL 16, `protoc` của `grpcio-tools`); DDL ClickHouse chưa chạy trên máy chủ thật, phải chạy lại khi chọn bản LTS (VM-1).

**Thay đổi 12/12/2026 (3):** mục 6.2 thêm một dòng số đo spike 0.9; việc mở 1 đóng phần phiên bản OCSF; thêm việc mở 5 (`event_id` nhị phân). Sửa theo: ticket `.scratch/phase-0/issues/09-spike-clickhouse.md`.

**Thay đổi 12/12/2026 (2):** mục 6.2 đánh dấu `ocsf_json String` và `unmapped_json String` là **(tạm)**, chờ [RFC-0001](../rfc/0001-kho-su-kien-cot-json.md) (cột `JSON` gốc, cột trích sinh từ một tệp nguồn); mục 5.1 thêm `metadata.tenant_uid` (luôn ghi đè từ envelope), `unmapped.claimed_format` và quy tắc khoá `siem.*` chỉ do Normalizer ghi (T-19, 06-5 mục 2.3). Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) (K-8).

**Thay đổi 12/12/2026:** chưa sửa nội dung. Phần của [HLD 0.2](../03-kien-truc-backend.md) chưa áp vào tài liệu này, nguồn khi sửa ghi trong ngoặc: mục 3.1, công thức `event_id` kênh ext dùng `ext_match_id` → theo nội dung CEF (06-2 mục 4.3), thêm kênh OTLP (VM-15); mục 4, `go_package` từ `api/gen/…` sang `gen/…` (HLD mục 18), `siem.alert.v1.Alert` thêm `risk_score`, `signal_ids`, `mitre_tactics`, `ORIGIN_RISK_RULE` (06-10 mục 3.1), `Channel` thêm OTLP/HTTP; mục 5.7, ext_edr ánh xạ từ CEF (06-2 mục 4.1); mục 6.2, `tokenbf_v1` → text index (HLD mục 13, VM-11) và Event Sink ghi bảng local từng shard với `insert_quorum` (HLD mục 8.3); mục 6.3, DDL `signals` cũ của MV thay bằng 06-10 mục 3.2, thêm bảng `pipeline_counts` (HLD mục 8.13); mục 6.4, đối chiếu thiết lập row policy bắt buộc ở HLD mục 12.

---

## 1. Mục tiêu và ranh giới

Tài liệu này là hợp đồng dữ liệu chung: envelope trên `ingest.raw`, sự kiện chuẩn hoá trên `events.norm`, cảnh báo trên `alert`, bản DLQ, cách tính định danh, mapping OCSF của các parser đầu tiên, DDL ClickHouse và quy ước PostgreSQL. Bảng PostgreSQL riêng của từng dịch vụ nằm trong LLD của dịch vụ đó.

Không nằm ở đây: ngôn ngữ truy vấn (06-8), biên dịch luật (06-6), REST (06-3).

## 2. Từ nguồn tới kho

| Chặng | Dạng dữ liệu | Thêm gì | Ai thêm |
|---|---|---|---|
| Nguồn → Ingest Gateway | Bản ghi gốc (syslog, NDJSON) | | |
| `ingest.raw` | `RawRecord` | `tenant_id`, `source_id`, `event_id`, `received_at`, `ingest_attempt_id`, `connection_id`, `record_index` | Ingest Gateway |
| `events.norm` | `NormalizedEvent` | `time`, lớp OCSF, cột trích sẵn, `ocsf_json`, `storage_class`, `cold_at`, `expires_at`, nhãn IoC | Normalizer |
| `events_raw` → `events` | Dòng ClickHouse | `ingest_time` | Materialized view |

Ba mốc thời gian:

| Trường | Nghĩa | Dùng cho |
|---|---|---|
| `time` | Lúc sự kiện xảy ra, theo nguồn | Tra cứu, cửa sổ của luật ngưỡng |
| `received_at` | Lúc Ingest Gateway nhận | Phân vùng, TTL, độ trễ |
| `ingest_time` | Lúc dòng vào bảng `events` | Checkpoint của luật, đọc tăng dần |

RFC 3164 không có năm và múi giờ: lấy múi giờ từ cấu hình nguồn; năm lấy theo `received_at`, nếu ra thời điểm sau `received_at` hơn 1 ngày thì lùi một năm (log tháng 12 nhận vào tháng 1).

## 3. Định danh

### 3.1 `event_id`

`event_id` = SHA-256 của một chuỗi UTF-8 theo kênh, lưu 32 byte nhị phân (`FixedString(32)` trong ClickHouse, `bytes` trong protobuf), hiển thị hex chữ thường 64 ký tự ở API.

| Kênh | Chuỗi đầu vào |
|---|---|
| Syslog UDP, TCP, TLS, RELP | `siem-v1\|syslog\|{tenant_id}\|{source_id}\|{connection_id}\|{record_index}` |
| HTTP NDJSON không số thứ tự | `siem-v1\|http\|{tenant_id}\|{source_id}\|{Idempotency-Key}\|{vị trí trong lô}` |
| Edge collector, HTTP có số thứ tự | `siem-v1\|seq\|{tenant_id}\|{source_id}\|{queue_epoch}\|{seq}` |
| ext_edr | `siem-v1\|ext\|{tenant_id}\|{source_id}\|{ext_match_id}` |

- `connection_id` là UUIDv7 do gateway sinh cho mỗi kết nối; với UDP là UUIDv7 sinh cho mỗi gateway mỗi phút, `record_index` đếm trong phút đó.
- `tenant_id`, `source_id` là slug `^[a-z][a-z0-9-]{1,31}$`; `Idempotency-Key` phải khớp `^[A-Za-z0-9_-]{8,64}$`. Vì vậy ký tự `|` không xuất hiện trong thành phần, chuỗi ghép không mơ hồ.
- Tiền tố `siem-v1` cho phép đổi công thức mà không đụng định danh cũ.
- Khác ext_edr: ext_edr lưu `event_id` dạng hex 64 ký tự; mini-siem lưu nhị phân để giảm một nửa dung lượng cột và kích thước khoá.

**Fixture** (test `TestEventIDFixtures` phải ra đúng các giá trị này):

| Đầu vào | `event_id` (hex) |
|---|---|
| `siem-v1\|syslog\|acme\|web01\|0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b\|0` | `675b1b9cc1722078e1e30a469d45718f16e377933e343b1c24b8ef904b8e89a8` |
| `siem-v1\|syslog\|acme\|web01\|0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b\|1` | `7a3ebf03f6aa886d3934265786474460d5582e5c928fda9a7e802eaceaab88df` |
| `siem-v1\|http\|acme\|fw-edge\|batch-20261125-0001\|3` | `d9076d6d478e8bd90617bd689717c86f139982f4288440e03f573b3a390ca5aa` |
| `siem-v1\|seq\|globex\|dc01\|7\|42` | `3c1375cd2089658ab1192e5aefa4f44b2b99a66d7dfe98dd921e63062b0e34f8` |
| `siem-v1\|ext\|acme\|ext-edr\|7f3e9c1a-5b2d-4e8f-9a1c-3d5e7f9b1c2d` | `879f8b4a72e0e38d975cdf3b87e3a7cfb2756f70bb55f48880f49969b89dc473` |

### 3.2 `ingest_attempt_id`

UUIDv7 do gateway sinh cho mỗi lần nhận một bản ghi. Hai bản cùng `event_id` mà khác `ingest_attempt_id` nghĩa là nguồn đã gửi lại (ví dụ client HTTP gửi lại cùng `Idempotency-Key`); cùng cả hai nghĩa là bản trùng do retry phía sau gateway.

### 3.3 `alert_id`

`alert_id` = SHA-256 hex của `siem-v1|alert|{tenant_id}|{rule_id}|{rule_version}|{entity_key}|{window_start RFC 3339 UTC}`.

Fixture: `siem-v1|alert|acme|ssh-bruteforce|3|ip:45.9.1.2|2026-11-25T10:00:00Z` → `b2112e3434e29b0b33c4fd55bbdccb96a972e848b6f0e1d61592ef497eac352b`.

`entity_key` có dạng `{loại}:{giá trị}` (`ip:`, `user:`, `host:`, `proc:`), loại chữ thường, giá trị đã chuẩn hoá (IP dạng chuẩn, tên người dùng chữ thường). Cách chọn `window_start` và cơ chế nén cảnh báo liên tiếp ở 06-6 mục 4.

## 4. Protobuf trên bus

Gói `siem.*.v1` nằm ở `api/proto/` khi bắt đầu Phase 1; bản dưới là nội dung hợp đồng. Quy tắc tiến hoá: chỉ thêm trường mới với số mới, không đổi kiểu, không dùng lại số; `buf breaking` chạy trong CI (F-08).

```protobuf
// api/proto/siem/ingest/v1/ingest.proto
syntax = "proto3";

package siem.ingest.v1;

option go_package = "github.com/duongbui234/mini-siem/api/gen/siem/ingest/v1;ingestv1";

import "google/protobuf/timestamp.proto";

enum Channel {
  CHANNEL_UNSPECIFIED = 0;
  CHANNEL_SYSLOG_UDP = 1;
  CHANNEL_SYSLOG_TCP = 2;
  CHANNEL_SYSLOG_TLS = 3;
  CHANNEL_RELP = 4;
  CHANNEL_HTTP = 5;
  CHANNEL_EDGE = 6;
  CHANNEL_KAFKA_BRIDGE = 7;
}

// Một bản ghi gốc, đúng như nguồn gửi. Khoá Kafka: "{tenant_id}|{source_id}".
message RawRecord {
  uint32 envelope_version = 1;            // hiện là 1
  bytes event_id = 2;                     // 32 byte, mục 3.1
  string tenant_id = 3;                   // từ danh tính kết nối, không từ payload
  string source_id = 4;
  Channel channel = 5;
  google.protobuf.Timestamp received_at = 6;
  string ingest_attempt_id = 7;           // UUIDv7
  string connection_id = 8;               // UUIDv7, rỗng với HTTP
  uint64 record_index = 9;
  bytes payload = 10;                     // bản ghi gốc nguyên vẹn, có thể đã cắt
  bool truncated = 11;
  uint32 original_size = 12;              // byte, trước khi cắt
  string peer_addr = 13;                  // IP:cổng của nguồn
  string gateway_id = 14;
  string tenant_hint = 15;                // tenant đọc được trong payload, chỉ để đối chiếu
  string traceparent = 16;                // W3C, rỗng nếu không lấy mẫu
  string idempotency_key = 17;            // HTTP
  uint64 queue_epoch = 18;                // edge collector
  uint64 seq = 19;                        // edge collector
}

message SourceHeartbeat {
  string tenant_id = 1;
  string source_id = 2;
  google.protobuf.Timestamp window_end = 3;   // cuối phút
  uint64 records = 4;
  uint64 bytes = 5;
  string gateway_id = 6;
}
```

```protobuf
// api/proto/siem/event/v1/event.proto
syntax = "proto3";

package siem.event.v1;

option go_package = "github.com/duongbui234/mini-siem/api/gen/siem/event/v1;eventv1";

import "google/protobuf/timestamp.proto";

// Sự kiện đã chuẩn hoá. Khoá Kafka giữ nguyên "{tenant_id}|{source_id}".
message NormalizedEvent {
  uint32 schema_version = 1;              // hiện là 1
  bytes event_id = 2;
  string tenant_id = 3;
  string source_id = 4;
  string ingest_attempt_id = 5;
  google.protobuf.Timestamp time = 6;
  google.protobuf.Timestamp received_at = 7;
  uint32 class_uid = 8;
  uint32 category_uid = 9;
  uint32 activity_id = 10;
  uint64 type_uid = 11;
  uint32 severity_id = 12;
  uint32 status_id = 13;
  string ocsf_version = 14;
  string parser = 15;
  string parser_version = 16;
  uint32 storage_class = 17;
  google.protobuf.Timestamp cold_at = 18;
  google.protobuf.Timestamp expires_at = 19;
  Columns columns = 20;
  bytes ocsf_json = 21;                   // toàn bộ sự kiện OCSF, kể cả siem.*
  bytes raw_data = 22;                    // bản ghi gốc
  string unmapped_json = 23;
  string parse_error = 24;
  repeated string ioc_labels = 25;
  bool time_suspect = 26;
  string traceparent = 27;
}

// Cột trích sẵn để lọc nhanh trong ClickHouse. Rỗng nghĩa là không có.
message Columns {
  string user_name = 1;
  bytes src_ip = 2;                       // 16 byte, IPv4 dạng IPv4-mapped
  uint32 src_port = 3;
  bytes dst_ip = 4;
  uint32 dst_port = 5;
  string device_hostname = 6;
  string process_name = 7;
  string process_cmd_line = 8;
  string http_url = 9;
  uint32 http_status = 10;
  string dns_query = 11;
  string src_country = 12;               // ISO 3166-1 alpha-2
}
```

```protobuf
// api/proto/siem/alert/v1/alert.proto
syntax = "proto3";

package siem.alert.v1;

option go_package = "github.com/duongbui234/mini-siem/api/gen/siem/alert/v1;alertv1";

import "google/protobuf/timestamp.proto";

enum Severity {
  SEVERITY_UNSPECIFIED = 0;
  SEVERITY_INFO = 1;
  SEVERITY_LOW = 2;
  SEVERITY_MEDIUM = 3;
  SEVERITY_HIGH = 4;
  SEVERITY_CRITICAL = 5;
}

enum Origin {
  ORIGIN_UNSPECIFIED = 0;
  ORIGIN_SCHEDULED_RULE = 1;
  ORIGIN_INSTANT_RULE = 2;
  ORIGIN_IOC_BACKMATCH = 3;
  ORIGIN_CORRELATION = 4;
  ORIGIN_EXT_EDR = 5;
}

// Khoá Kafka: tenant_id.
message Alert {
  uint32 schema_version = 1;
  string alert_id = 2;                    // hex, mục 3.3
  string tenant_id = 3;
  string rule_id = 4;
  uint32 rule_version = 5;
  string rule_name = 6;
  Severity severity = 7;
  string entity_key = 8;
  google.protobuf.Timestamp window_start = 9;
  google.protobuf.Timestamp window_end = 10;
  google.protobuf.Timestamp first_event_time = 11;
  google.protobuf.Timestamp last_event_time = 12;
  uint64 event_count = 13;
  repeated bytes sample_event_ids = 14;   // tối đa 20
  map<string, string> fields = 15;        // giá trị nhóm, ví dụ user.name
  repeated string mitre_techniques = 16;  // ví dụ T1110
  Origin origin = 17;
  string origin_ref = 18;                 // ext_alert_id với ORIGIN_EXT_EDR
  google.protobuf.Timestamp detected_at = 19;
}
```

```protobuf
// api/proto/siem/dlq/v1/dlq.proto
syntax = "proto3";

package siem.dlq.v1;

option go_package = "github.com/duongbui234/mini-siem/api/gen/siem/dlq/v1;dlqv1";

import "google/protobuf/timestamp.proto";

message DeadLetter {
  string source_topic = 1;
  int32 source_partition = 2;
  int64 source_offset = 3;
  bytes key = 4;
  bytes value = 5;                        // nguyên văn bản ghi gốc
  string stage = 6;                       // "normalize" hoặc "sink"
  string error = 7;
  google.protobuf.Timestamp failed_at = 8;
  string tenant_id = 9;                   // nếu đọc được từ khoá
}
```

## 5. Mapping OCSF

### 5.1 Trường chung mọi lớp

| OCSF | Nguồn giá trị |
|---|---|
| `metadata.version` | Phiên bản OCSF đã chọn **(tạm 1.3.0)**, cũng lưu ở cột `ocsf_version` |
| `metadata.uid` | `event_id` hex |
| `metadata.product.name` | Theo parser (`OpenSSH`, `nginx`, `Sysmon`, nhà sản xuất firewall đọc từ CEF) |
| `metadata.log_name` | Kênh nhận |
| `time` | Thời điểm sự kiện, mili giây epoch |
| `raw_data` | Bản ghi gốc |
| `unmapped` | Trường parser đọc được nhưng chưa có chỗ |
| `unmapped.claimed_format` | Định dạng tự khai (APP-NAME, tiền tố `CEF:`…) khi nó không được dùng để chọn parser (06-5 mục 2.2) |
| `metadata.tenant_uid` | Luôn bằng `tenant_id` của envelope; Normalizer ghi đè mọi giá trị parser đặt (T-19) |
| `siem.tenant_id`, `siem.source_id` | Từ envelope |
| `siem.parser`, `siem.parser_version` | Parser đã chạy |
| `siem.received_at`, `siem.ingest_attempt_id` | Từ envelope |
| `siem.parse_error` | Lỗi parse nếu có |
| `siem.time_suspect` | `true` khi `time` lệch quá giới hạn ở HLD mục 2 |
| `siem.ioc` | Danh sách nhãn IoC khớp |
| `siem.origin_id` | Định danh gốc ở hệ khác (ext_edr) |

Mọi khoá `siem.*` là trường hệ thống: chỉ Normalizer ghi. Parser không được ánh xạ vào `siem.*`, và khoá `siem.*` đến từ log bị xoá trước khi làm giàu (06-5 mục 2.3).

`type_uid = class_uid × 100 + activity_id` theo OCSF.

### 5.2 sshd → Authentication (3002)

Ví dụ: `Failed password for root from 45.9.1.2 port 51234 ssh2`

| OCSF | Giá trị | Từ đâu |
|---|---|---|
| `class_uid` | 3002 | |
| `category_uid` | 3 | |
| `activity_id` | 1 (Logon) | Mọi dòng `Accepted`, `Failed`, `Invalid user` |
| `status_id` | 2 (Failure) hoặc 1 (Success) | `Failed`, `Invalid user` → 2; `Accepted` → 1 |
| `auth_protocol` | `password`, `publickey`, `keyboard-interactive` | Từ sau `Failed`/`Accepted` |
| `user.name` | `root` | Sau `for` (bỏ `invalid user`) |
| `src_endpoint.ip`, `src_endpoint.port` | `45.9.1.2`, `51234` | Sau `from`, `port` |
| `dst_endpoint.hostname` | `web01` | HOSTNAME của syslog |
| `service.name` | `sshd` | APP-NAME |
| `severity_id` | 1 với Success; 2 với Failure | |
| `unmapped.ssh_version` | `ssh2` | |

Cột trích: `user_name`, `src_ip`, `src_port`, `device_hostname`.

### 5.3 nginx access log → HTTP Activity (4002)

| OCSF | Từ đâu |
|---|---|
| `activity_id` | Theo method: GET 3, POST 6, PUT 7, DELETE 2, khác 99 |
| `http_request.http_method`, `http_request.url.path`, `http_request.url.query_string`, `http_request.user_agent` | Dòng combined log |
| `http_response.code` | status |
| `src_endpoint.ip` | `$remote_addr` (không lấy `X-Forwarded-For` trừ khi nguồn cấu hình là proxy tin cậy) |
| `status_id` | 1 với mã < 400, 2 với ≥ 400 |

Cột trích: `src_ip`, `http_url` (đường dẫn và query), `http_status`, `device_hostname`.

### 5.4 Sysmon → Process Activity (1007)

Sysmon EventID 1 (Process Create) → `activity_id` 1 (Launch). `process.name`, `process.cmd_line`, `process.pid`, `process.parent_process.*`, `actor.user.name`, `device.hostname`. Cột trích: `process_name`, `process_cmd_line`, `user_name`, `device_hostname`. EventID 3 (Network connection) → Network Activity 4001. Các EventID khác → Base Event có `unmapped`.

### 5.5 Firewall CEF → Network Activity (4001)

| CEF | OCSF |
|---|---|
| `src`, `spt` | `src_endpoint.ip`, `src_endpoint.port` |
| `dst`, `dpt` | `dst_endpoint.ip`, `dst_endpoint.port` |
| `proto` | `connection_info.protocol_name` |
| `act` (`allow`, `deny`, `drop`) | `activity_id` 6 (Traffic) với `disposition_id` 1 (Allowed) hoặc 2 (Blocked) |
| Device Vendor, Device Product | `metadata.product.vendor_name`, `metadata.product.name` |
| Severity CEF 0–10 | `severity_id`: 0–3 → 1, 4–6 → 3, 7–8 → 4, 9–10 → 5 |

### 5.6 Parse lỗi → Base Event (0)

`class_uid=0`, `category_uid=0`, `activity_id=0`, `raw_data` nguyên văn, `siem.parse_error` ghi lý do (`no_parser`, `syntax`, `timeout`, `panic`). Cột trích để trống, trừ `device_hostname` nếu đọc được header syslog.

### 5.7 ext_edr → Detection Finding (2004)

Ở [06-2 mục 4.1](06-2-hop-dong-ext-edr.md#41-ánh-xạ-ocsf).

## 6. DDL ClickHouse

Cụm chuẩn dùng `ReplicatedMergeTree` và bảng `Distributed`; dưới đây là dạng một node (lab), cùng cột và khoá. Migration nằm ở `deploy/clickhouse/migrations/`, chạy bằng tài khoản `siem_ddl`.

### 6.1 Cấu hình máy chủ

```xml
<!-- deploy/clickhouse/config.d/siem.xml -->
<clickhouse>
  <custom_settings_prefixes>SQL_</custom_settings_prefixes>
  <storage_configuration>
    <disks>
      <hot><path>/var/lib/clickhouse/hot/</path></hot>
      <cold><path>/var/lib/clickhouse/cold/</path></cold>
    </disks>
    <policies>
      <siem_tiered>
        <volumes>
          <hot><disk>hot</disk></hot>
          <cold><disk>cold</disk></cold>
        </volumes>
      </siem_tiered>
    </policies>
  </storage_configuration>
</clickhouse>
```

Ở profile chuẩn, đĩa `cold` là HDD hoặc S3 (`type s3`).

### 6.2 Bảng sự kiện

```sql
CREATE DATABASE IF NOT EXISTS siem;

-- Event Sink chỉ INSERT vào đây. Engine Null: không lưu, chỉ kích hoạt MV.
CREATE TABLE siem.events_raw
(
    tenant_id         LowCardinality(String),
    source_id         LowCardinality(String),
    event_id          FixedString(32),
    ingest_attempt_id UUID,
    time              DateTime64(3, 'UTC'),
    received_at       DateTime64(3, 'UTC'),
    class_uid         UInt32,
    category_uid      UInt16,
    activity_id       UInt16,
    type_uid          UInt64,
    severity_id       UInt8,
    status_id         UInt8,
    ocsf_version      LowCardinality(String),
    parser            LowCardinality(String),
    parser_version    LowCardinality(String),
    storage_class     UInt8,
    cold_at           DateTime('UTC'),
    expires_at        DateTime('UTC'),
    user_name         String,
    src_ip            IPv6,
    src_port          UInt16,
    dst_ip            IPv6,
    dst_port          UInt16,
    device_hostname   String,
    process_name      String,
    process_cmd_line  String,
    http_url          String,
    http_status       UInt16,
    dns_query         String,
    src_country       LowCardinality(String),
    ioc_labels        Array(LowCardinality(String)),
    time_suspect      UInt8,
    parse_error       LowCardinality(String),
    raw_data          String,
    ocsf_json         String,
    unmapped_json     String
)
ENGINE = Null;

CREATE TABLE siem.events
(
    tenant_id         LowCardinality(String),
    source_id         LowCardinality(String),
    event_id          FixedString(32),
    ingest_attempt_id UUID,
    time              DateTime64(3, 'UTC'),
    received_at       DateTime64(3, 'UTC'),
    ingest_time       DateTime64(3, 'UTC'),
    class_uid         UInt32,
    category_uid      UInt16,
    activity_id       UInt16,
    type_uid          UInt64,
    severity_id       UInt8,
    status_id         UInt8,
    ocsf_version      LowCardinality(String),
    parser            LowCardinality(String),
    parser_version    LowCardinality(String),
    storage_class     UInt8,
    cold_at           DateTime('UTC'),
    expires_at        DateTime('UTC'),
    user_name         String,
    src_ip            IPv6,
    src_port          UInt16,
    dst_ip            IPv6,
    dst_port          UInt16,
    device_hostname   String,
    process_name      String,
    process_cmd_line  String CODEC(ZSTD(3)),
    http_url          String CODEC(ZSTD(3)),
    http_status       UInt16,
    dns_query         String,
    src_country       LowCardinality(String),
    ioc_labels        Array(LowCardinality(String)),
    time_suspect      UInt8,
    parse_error       LowCardinality(String),
    raw_data          String CODEC(ZSTD(3)),
    ocsf_json         String CODEC(ZSTD(3)),   -- (tạm) RFC-0001 đề xuất event JSON
    unmapped_json     String CODEC(ZSTD(3)),   -- (tạm) RFC-0001 đề xuất unmapped JSON

    INDEX idx_ingest_time ingest_time TYPE minmax GRANULARITY 1,
    INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dst_ip dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user user_name TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_host device_hostname TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_raw raw_data TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY (storage_class, toDate(received_at))
ORDER BY (tenant_id, toStartOfHour(time), class_uid, time)
TTL toDateTime(cold_at) TO VOLUME 'cold',
    expires_at DELETE
SETTINGS storage_policy = 'siem_tiered',
         ttl_only_drop_parts = 1,
         index_granularity = 8192;

CREATE MATERIALIZED VIEW siem.mv_events TO siem.events
AS SELECT
    tenant_id, source_id, event_id, ingest_attempt_id,
    time, received_at, now64(3, 'UTC') AS ingest_time,
    class_uid, category_uid, activity_id, type_uid, severity_id, status_id,
    ocsf_version, parser, parser_version,
    storage_class, cold_at, expires_at,
    user_name, src_ip, src_port, dst_ip, dst_port, device_hostname,
    process_name, process_cmd_line, http_url, http_status, dns_query,
    src_country, ioc_labels, time_suspect, parse_error,
    raw_data, ocsf_json, unmapped_json
FROM siem.events_raw;
```

**Vì sao như vậy:**

- `ocsf_json String`, `unmapped_json String` và danh sách cột trích viết tay là **(tạm)**. [RFC-0001](../rfc/0001-kho-su-kien-cot-json.md) đề xuất cột `JSON` gốc (`event`, `unmapped`), cột trích tính trong MV và sinh từ `schema/promoted.yaml`; quyết sau spike đầu Phase 3, trước khi bảng có dữ liệu khách. Phase 1 dùng DDL dưới đây.

- `PARTITION BY (storage_class, ngày nhận)`: không phân vùng theo tenant (quá nhiều part khi có hàng trăm tenant). `storage_class` là mã gói lưu trữ (≤ 8 gói, ĐH#6), nên mọi dòng trong một phân vùng hết hạn cùng ngày và `ttl_only_drop_parts` xoá cả part thay vì viết lại.
- `cold_at`, `expires_at` do Normalizer tính: `toStartOfDay(received_at) + (số ngày của gói + 1) ngày`. Thời gian lưu là "ít nhất N ngày", và mọi dòng một phân vùng có cùng mốc.
- `ORDER BY (tenant_id, toStartOfHour(time), class_uid, time)` **(tạm)**: truy vấn gần như luôn lọc tenant và khoảng thời gian, thường thêm lớp. Phase 3 đo với bộ truy vấn mẫu (VM-1), đổi trước khi có dữ liệu khách.
- Luật theo lịch đọc theo `ingest_time`, không nằm trong khoá sắp xếp; index `minmax` trên `ingest_time` loại được hầu hết granule vì `ingest_time` gần với `received_at`.
- `tokenbf_v1` trên `raw_data` cho tìm từ khoá; đủ hay không là ĐH#12.
- **Số đo spike 0.9 (12/12/2026, 10 triệu dòng `loggen`, ClickHouse 26.8 một node):** 124 B/dòng trên đĩa, nén 8,2 lần, nạp 59 s; ba truy vấn theo tenant ≤ 8 ms, lọc trường chưa trích qua `JSONExtractString(ocsf_json, …)` 49 ms và đọc 234 MiB. Chi tiết và so với cột `JSON` ở [RFC-0001 mục Số đo](../rfc/0001-kho-su-kien-cot-json.md#số-đo-spike-09-12122026).
- IP lưu `IPv6` (IPv4 dạng `::ffff:a.b.c.d`), giá trị `::` nghĩa là không có; tránh `Nullable` vì tốn thêm cột ẩn.

### 6.3 Bảng phục vụ phát hiện

```sql
-- Dòng khớp luật tức thời. MV mv_signals do Detection Engine sinh (06-6 mục 5).
CREATE TABLE siem.signals
(
    tenant_id    LowCardinality(String),
    rule_id      LowCardinality(String),
    rule_version UInt32,
    event_id     FixedString(32),
    time         DateTime64(3, 'UTC'),
    ingest_time  DateTime64(3, 'UTC'),
    entity_key   String,
    fields       Map(String, String)
)
ENGINE = MergeTree
PARTITION BY toDate(ingest_time)
ORDER BY (tenant_id, ingest_time, rule_id)
TTL toDateTime(ingest_time) + INTERVAL 7 DAY DELETE
SETTINGS ttl_only_drop_parts = 1;

-- IoC có phiên bản; dòng mới cùng khoá thay dòng cũ, is_deleted = 1 là đã gỡ.
CREATE TABLE siem.ioc
(
    tenant_id   LowCardinality(String),
    ioc_type    LowCardinality(String),   -- ip, domain, url, sha256
    value       String,
    feed_id     LowCardinality(String),
    severity_id UInt8,
    labels      Array(LowCardinality(String)),
    valid_from  DateTime('UTC'),
    valid_until DateTime('UTC'),
    version     UInt64,
    is_deleted  UInt8
)
ENGINE = ReplacingMergeTree(version, is_deleted)
ORDER BY (tenant_id, ioc_type, value);

-- Khôi phục từ Parquet (Phase 7), giữ ngắn hạn.
CREATE TABLE siem.events_restored AS siem.events
ENGINE = MergeTree
PARTITION BY toDate(received_at)
ORDER BY (tenant_id, toStartOfHour(time), class_uid, time)
TTL toDateTime(ingest_time) + INTERVAL 14 DAY DELETE;
```

### 6.4 Tài khoản, quyền, row policy

```sql
CREATE SETTINGS PROFILE IF NOT EXISTS siem_reader SETTINGS
    readonly = 2,
    SQL_siem_tenants = '',
    max_execution_time = 30,
    max_rows_to_read = 2000000000,
    max_memory_usage = 8000000000,
    max_result_rows = 100000,
    result_overflow_mode = 'break';

CREATE USER IF NOT EXISTS siem_writer IDENTIFIED WITH sha256_password BY '...';
CREATE USER IF NOT EXISTS siem_search IDENTIFIED WITH sha256_password BY '...' SETTINGS PROFILE siem_reader;
CREATE USER IF NOT EXISTS siem_detect IDENTIFIED WITH sha256_password BY '...' SETTINGS PROFILE siem_reader;
CREATE USER IF NOT EXISTS siem_archive IDENTIFIED WITH sha256_password BY '...';

GRANT INSERT ON siem.events_raw TO siem_writer;
GRANT SELECT ON siem.events TO siem_search, siem_detect, siem_archive;
GRANT SELECT ON siem.events_restored TO siem_search;
GRANT SELECT ON siem.signals TO siem_detect;
GRANT SELECT, INSERT ON siem.ioc TO siem_detect;
GRANT INSERT ON siem.events_restored TO siem_archive;

-- Lớp phòng thủ thứ hai: quên điều kiện tenant thì vẫn chỉ thấy tenant trong setting của phiên.
CREATE ROW POLICY IF NOT EXISTS tenant_scope ON siem.events
    USING has(splitByChar(',', getSetting('SQL_siem_tenants')), tenant_id)
    TO siem_search, siem_detect;
CREATE ROW POLICY IF NOT EXISTS tenant_scope ON siem.events_restored
    USING has(splitByChar(',', getSetting('SQL_siem_tenants')), tenant_id)
    TO siem_search;
CREATE ROW POLICY IF NOT EXISTS tenant_scope ON siem.signals
    USING has(splitByChar(',', getSetting('SQL_siem_tenants')), tenant_id)
    TO siem_detect;
```

- Mật khẩu là chỗ giữ chỗ; giá trị thật nạp từ bí mật lúc triển khai, không nằm trong repo.
- Materialized view chạy với quyền của người tạo (`SQL SECURITY DEFINER` trên bản hỗ trợ) để `siem_writer` không cần quyền trên `siem.events`.
- Archiver đọc mọi tenant nên không có row policy; nó chỉ chạy việc xuất có danh sách tenant từ Registry.
- Kiểm chứng trên bản LTS đã chọn: cú pháp `getSetting` với custom setting, hành vi của người dùng không có policy nào áp dụng (VM-5).

## 7. Hợp đồng đọc

**Bỏ trùng khi trả kết quả cho người:**

```sql
SELECT ...
FROM siem.events
WHERE tenant_id = {tenant:String}
  AND time >= {from:DateTime64(3)} AND time < {to:DateTime64(3)}
  AND ...
ORDER BY ingest_time, ingest_attempt_id
LIMIT 1 BY event_id
```

Sau bước bỏ trùng mới sắp theo `time` để trả trang. Event Search chỉ bỏ trùng trên tập kết quả của trang, không trên cả khoảng.

**Đếm trong luật:** dùng `uniqExact(event_id)` thay cho `count()`, để bản trùng không làm vượt ngưỡng. Luật đọc tăng dần theo `ingest_time`, nên một bản trùng đến muộn có thể rơi vào cửa sổ sau; luật ngưỡng nhìn lùi theo `time` trong `lookback` nên vẫn đếm đúng một lần.

**Không ai đọc `events_raw`** (engine Null, luôn rỗng).

## 8. Quy ước PostgreSQL

- Database `siem`, mỗi dịch vụ một schema: `registry`, `detection`, `alertcase`, `iam`, `audit`, `search`, `integration`, `archive`.
- Mỗi dịch vụ một role đăng nhập `svc_<schema>`, `USAGE` và quyền DML trên schema của mình, `INSERT` trên `audit.audit_log`; không role dịch vụ nào có `UPDATE`, `DELETE` trên `audit`. Migration chạy bằng role `siem_migrate`.
- Khoá chính bảng nghiệp vụ là `(tenant_id, <id>)`; `id` là UUIDv7 sinh trong ứng dụng (sắp được theo thời gian).
- Cột thời gian là `timestamptz`, lưu UTC. Có `created_at`, `updated_at`; bảng sửa được có `row_version bigint` cho khoá lạc quan.
- Migration dạng expand → migrate → contract, công cụ `goose` **(tạm)**, mỗi tệp chạy được hai lần mà không lỗi.

Bảng outbox dùng chung một khuôn (mỗi schema có bảng `outbox` riêng):

```sql
CREATE TABLE alertcase.outbox (
    outbox_id    uuid PRIMARY KEY,
    tenant_id    text NOT NULL,
    kind         text NOT NULL,               -- ví dụ notification.case_opened
    payload      jsonb NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    available_at timestamptz NOT NULL DEFAULT now(),
    attempts     integer NOT NULL DEFAULT 0,
    sent_at      timestamptz,
    last_error   text
);
CREATE INDEX outbox_pending_idx ON alertcase.outbox (available_at) WHERE sent_at IS NULL;
```

Bên đọc outbox lấy việc bằng `SELECT … FOR UPDATE SKIP LOCKED LIMIT n`, gửi, rồi đặt `sent_at`; lỗi thì tăng `attempts` và lùi `available_at` theo backoff. Dòng đã gửi xoá sau 7 ngày.

## 9. Test lược đồ

| Test | Kiểm gì | Ở đâu |
|---|---|---|
| `TestEventIDFixtures` | Công thức mục 3.1, 3.3 ra đúng fixture | `internal/platform/ids` |
| Golden parser | Mỗi parser có cặp tệp vào/ra; ra là `NormalizedEvent` dạng JSON ổn định | `internal/normalize/parsers/*/testdata` |
| Đi hết đường | Bản ghi `loggen` → ClickHouse thật (testcontainers), đọc lại bằng `chquery`, so cột | `test/e2e` |
| Bỏ trùng | INSERT cùng lô hai lần, truy vấn hợp đồng đọc ra đúng một dòng mỗi `event_id` | `internal/storage/chquery` |
| TTL | Dòng có `expires_at` đã qua bị xoá sau `OPTIMIZE … FINAL` hoặc merge TTL | `test/integration` |
| Row policy | `siem_search` với `SQL_siem_tenants='acme'` không đọc được dòng `globex` dù câu SQL không lọc tenant | `test/integration` (F-03) |
| Tương thích protobuf | `buf breaking` so với nhánh chính | CI (F-08) |
| Migration | Chạy toàn bộ migration trên DB rỗng hai lần | CI |

## 10. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Công thức định danh | Có fixture, có test, người duyệt tính lại được bằng `sha256sum` |
| DDL | Chạy được trên bản ClickHouse đã chọn, có kết quả `EXPLAIN indexes = 1` cho 3 truy vấn mẫu |
| Mapping | Mỗi lớp OCSF dùng ở Phase 1–3 có bảng mapping và golden test |
| Tiến hoá | Có ví dụ thêm một cột mới theo expand → migrate → contract |

## 11. Việc còn mở

1. ~~Chọn phiên bản OCSF.~~ Đã chốt OCSF 1.10.0 (ADR-0002). Còn cách nâng phiên bản khi đã có dữ liệu.
2. Cột trích sẵn đủ chưa cho các luật Sigma phổ biến; thêm cột theo thống kê trường dùng trong luật ở Phase 5.
3. Có cần bảng tổng hợp theo giờ (số sự kiện theo tenant, nguồn, lớp) cho console và kiểm toán số lượng (F-04) không; nếu có thì dùng MV `SummingMergeTree`.
4. VM-1, VM-5, VM-7 ở HLD.
5. `event_id FixedString(32)` dạng hex chiếm 26% bảng ở spike 0.9 vì băm không nén được; đổi sang 16 byte nhị phân (`FixedString(16)` hoặc `UInt128`) trước khi có dữ liệu khách. Quyết ở việc 1.6 (migration ClickHouse Phase 1).
