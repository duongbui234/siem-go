# 06-10. Tín hiệu, thực thể và rủi ro

**HLD cha:** [03 mục 8.4, 8.5](../03-kien-truc-backend.md#84-phát-hiện-lld-06-6-06-10); quyết định ở [ADR-0007](../adr/0007-tang-tin-hieu-va-rui-ro.md) (Đề xuất).

**Trạng thái:** Bản nháp 0.1. Mục 2.1 (chỉ chế độ `alert`), 2.4 (định danh), 3.1 (protobuf `Signal`, `Alert`) và 9 (`Emitter`) đã duyệt cho Phase 1 (ddevtk, 12/12/2026); phần còn lại trước Phase 5.

**Thay đổi 12/12/2026 (6):** mục 2.4: fixture `signal_id` có giá trị hex, khớp `TestSignalIDFixtures`. Sửa theo: ticket `.scratch/phase-1/issues/02-khung-ung-dung.md`.

**Thay đổi 12/12/2026 (5):** ddevtk duyệt phần Phase 1 (mục 2.1, 2.4, 3.1, 9). Sửa theo: ticket `.scratch/phase-0/issues/16-dong-phase-0.md`.

**Thay đổi 12/12/2026 (4):** fixture `signal_id` dùng `anchor` là `event_id` 32 ký tự hex. Các "Chưa sửa theo" ở dòng đầu đã sửa ở ticket 14 (`be716c6`): 06-1 mục 4, 6.3; 06-6 mục 2, 4, 5, 9; 06-7 mục 3. Sửa theo: review ticket 05–16 (12/12/2026), ticket `.scratch/phase-0/issues/16-dong-phase-0.md`.

**Thay đổi 12/12/2026 (3):** `signal_id` và `event_ids` dài 16 byte (ticket 05 Q4); `Alert` thêm `signal_id` của lần phát (Q1), đã áp vào 06-1 mục 4. Sửa theo: ticket `.scratch/phase-0/issues/14-ap-hld-0-2-vao-lld.md`.

**Thay đổi 12/12/2026 (2):** chỉ thêm việc mở 6–8 từ [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md); nội dung chưa đổi. Thuật ngữ chế độ gán theo [GLOSSARY.md](../../GLOSSARY.md).

**Thay đổi 12/12/2026:** bản đầu, theo HLD 0.2 thay đổi (2). DDL `detection` mới đã chạy thử trên PostgreSQL 16 (gồm ca suppression quá 30 ngày bị từ chối); DDL `signals` và SQL luật rủi ro đã chạy trên ClickHouse 26.3 một node (mục 3.2); protobuf qua `buf lint` (STANDARD). Chưa sửa theo: 06-1 mục 4 (protobuf `siem.alert.v1.Alert` chưa có `risk_score`, `signal_ids`, `mitre_tactics`) và mục 6.3 (DDL `signals` cũ của MV); 06-6 mục 2, 4, 5, 9 (kiểu luật, nén, luật tức thời, bảng PostgreSQL); 06-7 mục 3 (nhận cảnh báo có tín hiệu kèm theo). Khi các mục đó sửa, tài liệu này là nguồn.

---

## 1. Mục tiêu và ranh giới

Tài liệu này định nghĩa tầng nằm giữa "luật khớp" và "analyst phải xem":

- **Tín hiệu:** mỗi lần một luật khớp một thực thể. Luôn được ghi, rẻ, không ai xử lý từng cái.
- **Cảnh báo:** sinh từ tín hiệu của luật ở chế độ `alert`, sau ba lớp giảm nhiễu (ngoại lệ, nén và suppression, giới hạn); hoặc sinh từ luật rủi ro.
- **Điểm rủi ro theo thực thể:** tổng điểm tín hiệu của một thực thể trong cửa sổ trượt, cộng số tactic MITRE khác nhau. Luật rủi ro sinh cảnh báo khi vượt ngưỡng.

Lý do: cả bốn hãng lớn đều có tầng này (Splunk risk/finding, Elastic building block và risk score, Google composite, Sumo signal → insight), và nó là cách chính giảm báo sai cho MSSP mà không cần học máy (NC-1 mục 7.2 ý 6, mục 10.2 ý 1).

**Không làm:** UEBA học máy, baseline hành vi theo người dùng, điểm rủi ro chéo tenant, luật rủi ro chạy dạng luồng (để sau nếu cần độ trễ dưới phút).

## 2. Mô hình

### 2.1 Chế độ của gán luật

Mỗi gán luật cho tenant (06-6 mục 7) có một chế độ:

| Chế độ | Ghi `signals` | Sinh cảnh báo | Dùng khi |
|---|---|---|---|
| `test` (Chạy thử) | có, `mode = test` | không | Luật mới, hoặc luật bị giới hạn tự hạ (mục 6) |
| `signal` | có, `mode = signal` | không | Building block: hành vi đơn lẻ ít giá trị nhưng góp điểm rủi ro (ví dụ: chạy `whoami`, tạo tác vụ lập lịch) |
| `alert` | có, `mode = alert` | có, sau ba lớp giảm nhiễu | Hành vi đủ rõ để analyst xem ngay |
| `off` | không | không | |

Tín hiệu ở chế độ `test` không góp vào điểm rủi ro, để luật đang thử không làm sai luật rủi ro.

### 2.2 Thực thể

`entity_key` có dạng `{loại}:{giá trị chuẩn hoá}` như 06-1 mục 3.3.

| Loại | Giá trị chuẩn hoá | Ví dụ |
|---|---|---|
| `user` | chữ thường; `DOMAIN\user` đổi thành `user@domain` chữ thường | `user:nguyenvana@acme` |
| `host` | tên máy chữ thường, bỏ hậu tố miền nếu tenant cấu hình | `host:ws-023` |
| `ip` | dạng chuẩn của `net/netip` | `ip:45.9.1.2` |
| `proc` | SHA-256 chữ thường của tệp thực thi | `proc:9f86d0…` |
| `domain` | chữ thường, bỏ dấu chấm cuối, IDNA | `domain:evil.example` |
| `file` | SHA-256 chữ thường | `file:2c26b4…` |

Mỗi luật khai báo danh sách thực thể trong metadata (06-9 mục 3.3), ví dụ `entities: [ip: src_ip, user: user_name]`. Một lần khớp sinh **một tín hiệu cho mỗi thực thể có giá trị**; thực thể đầu danh sách là thực thể chính, dùng cho `alert_id` và gom vụ việc. Ngoại lệ duy nhất là luật chuyển tiếp `ext-edr-passthrough`: `alert_id` dùng khoá riêng theo cảnh báo của ext_edr để mỗi cảnh báo bên đó ứng với đúng một cảnh báo ở đây (06-2 mục 5).

### 2.3 Điểm rủi ro của một tín hiệu

```text
risk_score = min(100, round(base_risk_score × hệ_số_mức_quan_trọng))
```

| Mức quan trọng của thực thể (ngữ cảnh tài sản tại `time`) | Hệ số |
|---|---|
| `low` | 0,5 |
| `normal` (mặc định khi không có ngữ cảnh) | 1,0 |
| `high` | 1,5 |
| `critical` (máy chủ miền, máy của lãnh đạo) | 2,0 |

- `base_risk_score` (0–100) do luật khai báo; bắt buộc với mọi luật (06-9 mục 3.3), vì thêm sau phải sửa mọi luật (NC-3 mục 5.3).
- Mức quan trọng lấy từ trường làm giàu của sự kiện (`siem.asset.criticality` cho từng thực thể, Normalizer gắn theo ngữ cảnh có khoảng hiệu lực của Registry). Luật gộp nhiều sự kiện lấy mức cao nhất trong nhóm.
- Hệ số nằm trong cấu hình của tenant, có giá trị mặc định ở trên.

### 2.4 Định danh

`signal_id` = 16 byte đầu của SHA-256 (cùng cách cắt với `event_id`, 06-1 mục 3.1; hiển thị hex 32 ký tự) của:

```text
siem-v1|signal|{tenant_id}|{rule_id}|{rule_version}|{entity_key}|{anchor}
```

- `anchor` là `event_id` hex với luật một sự kiện, `window_start` RFC 3339 UTC với luật gộp.
- Chạy lại cùng cửa sổ sau khi sập, hay Matcher xử lý lại cùng sự kiện sau rebalance, sinh lại cùng `signal_id`. Bản trùng bị bỏ khi đọc (mục 3.2).

Fixture (`TestSignalIDFixtures`; tính lại bằng `printf '%s' "<đầu vào>" | sha256sum`, lấy 32 ký tự hex đầu):

| Đầu vào | `signal_id` (hex) |
|---|---|
| `siem-v1\|signal\|acme\|ssh-bruteforce\|3\|ip:45.9.1.2\|2026-11-25T10:00:00Z` | `1d681e0a9e21b93c6de8bfd7256392a7` |
| `siem-v1\|signal\|acme\|ps-encoded\|2\|host:ws-023\|675b1b9cc1722078e1e30a469d45718f` | `c38bf2659d5989cf85186e659dbd2abb` |

## 3. Dữ liệu

### 3.1 Protobuf

```protobuf
// api/proto/siem/signal/v1/signal.proto
syntax = "proto3";

package siem.signal.v1;

option go_package = "github.com/duongbui234/mini-siem/gen/siem/signal/v1;signalv1";

import "google/protobuf/timestamp.proto";

enum RuleMode {
  RULE_MODE_UNSPECIFIED = 0;
  RULE_MODE_TEST = 1;
  RULE_MODE_SIGNAL = 2;
  RULE_MODE_ALERT = 3;
}

// Tín hiệu sinh từ lần chạy nào; như "detection type" của Google SecOps.
enum RunKind {
  RUN_KIND_UNSPECIFIED = 0;
  RUN_KIND_REALTIME = 1;   // Detection Matcher
  RUN_KIND_SCHEDULED = 2;  // lần chạy theo lịch bình thường
  RUN_KIND_BACKFILL = 3;   // chạy bù khoảng trống
  RUN_KIND_RESCORE = 4;    // tính lại điểm khi ngữ cảnh đổi (mục 8)
  RUN_KIND_BACKMATCH = 5;  // đối chiếu lùi IoC
}

enum Criticality {
  CRITICALITY_UNSPECIFIED = 0;
  CRITICALITY_LOW = 1;
  CRITICALITY_NORMAL = 2;
  CRITICALITY_HIGH = 3;
  CRITICALITY_CRITICAL = 4;
}

// Khoá Kafka: "{tenant_id}|{entity_key}".
message Signal {
  uint32 schema_version = 1;                       // hiện là 1
  bytes signal_id = 2;                             // 16 byte, mục 2.4
  string tenant_id = 3;
  string rule_id = 4;
  uint32 rule_version = 5;
  string content_ref = 6;                          // gói chứa luật, ví dụ "vendor-core@1.4.0"
  RuleMode mode = 7;
  RunKind run_kind = 8;
  string entity_key = 9;
  bool primary_entity = 10;                        // thực thể chính của luật
  uint32 base_risk_score = 11;                     // 0..100, từ luật
  Criticality entity_criticality = 12;
  uint32 risk_score = 13;                          // đã nhân hệ số, tối đa 100
  repeated string mitre_tactics = 14;              // ví dụ "TA0002"
  repeated string mitre_techniques = 15;           // ví dụ "T1059.001"
  google.protobuf.Timestamp time = 16;             // time của sự kiện, hoặc sự kiện cuối của nhóm
  google.protobuf.Timestamp window_start = 17;     // rỗng với luật một sự kiện
  repeated bytes event_ids = 18;                   // tối đa 20
  map<string, string> fields = 19;                 // giá trị nhóm, đã che theo cấu hình tenant
  string suppression_id = 20;                      // khác rỗng nếu bị suppression chặn cảnh báo
  uint64 version = 21;                             // tăng khi tính lại điểm (mục 8)
  google.protobuf.Timestamp detected_at = 22;      // giờ máy của Detection lúc sinh
}
```

Thay đổi đi kèm ở `siem.alert.v1.Alert` (đã áp vào 06-1 mục 4): thêm `uint32 risk_score = 20`, `repeated bytes signal_ids = 21` (tối đa 50), `repeated string mitre_tactics = 22`, `bytes signal_id = 23` (lần phát, để Alert & Case bỏ trùng, 06-7 mục 3), `Origin` thêm `ORIGIN_RISK_RULE = 6`. Chỉ thêm trường số mới, `buf breaking` không đỏ.

### 3.2 ClickHouse

```sql
-- Bảng local trên mỗi shard; Event Sink (nhóm signal-sink) ghi thẳng vào đây (HLD 8.3).
CREATE TABLE siem.signals_local ON CLUSTER siem
(
    tenant_id          LowCardinality(String),
    signal_id          FixedString(16),
    rule_id            LowCardinality(String),
    rule_version       UInt32,
    content_ref        LowCardinality(String),
    mode               Enum8('test' = 1, 'signal' = 2, 'alert' = 3),
    run_kind           Enum8('realtime' = 1, 'scheduled' = 2, 'backfill' = 3, 'rescore' = 4, 'backmatch' = 5),
    entity_key         String,
    entity_type        LowCardinality(String) MATERIALIZED splitByChar(':', entity_key)[1],
    primary_entity     Bool,
    base_risk_score    UInt8,
    entity_criticality Enum8('unspecified' = 0, 'low' = 1, 'normal' = 2, 'high' = 3, 'critical' = 4),
    risk_score         UInt8,
    mitre_tactics      Array(LowCardinality(String)),
    mitre_techniques   Array(LowCardinality(String)),
    time               DateTime64(3, 'UTC'),
    window_start       Nullable(DateTime64(3, 'UTC')),
    event_ids          Array(FixedString(16)),
    fields             Map(LowCardinality(String), String) CODEC(ZSTD(3)),
    suppression_id     String,
    version            UInt64,
    detected_at        DateTime64(3, 'UTC'),
    ingest_time        DateTime64(3, 'UTC') DEFAULT now64(3, 'UTC'),
    INDEX idx_ingest ingest_time TYPE minmax GRANULARITY 1,
    INDEX idx_rule rule_id TYPE set(1000) GRANULARITY 4
)
ENGINE = ReplicatedReplacingMergeTree('/clickhouse/tables/{shard}/signals', '{replica}', version)
PARTITION BY toYYYYMM(time)
ORDER BY (tenant_id, entity_key, time, signal_id)
TTL toDateTime(time) + INTERVAL 13 MONTH DELETE
SETTINGS ttl_only_drop_parts = 1;

-- Bảng đọc qua mọi shard.
CREATE TABLE siem.signals ON CLUSTER siem AS siem.signals_local
ENGINE = Distributed(siem, siem, signals_local, cityHash64(tenant_id, entity_key));
```

- `ORDER BY (tenant_id, entity_key, time, …)`: luật rủi ro và trang thực thể đều lọc tenant rồi thực thể rồi thời gian.
- `ReplacingMergeTree(version)`: bản trùng do chạy lại có cùng khoá sắp xếp và cùng `version`, nên merge giữ một; tính lại điểm (mục 8) ghi `version` lớn hơn. Vì merge chỉ "dần dần đúng", mọi truy vấn đọc `signals` phải tự bỏ trùng bằng `LIMIT 1 BY signal_id` sau `ORDER BY version DESC` (mục 4). `chquery` có hàm dựng sẵn cho việc này.
- Event Sink chọn shard theo `cityHash64(tenant_id, entity_key)` cho `signals`, khác khoá của `events`, để mọi tín hiệu của một thực thể nằm một shard.
- Giữ 13 tháng (không theo gói lưu trữ của tenant): tín hiệu là bằng chứng của cảnh báo và vụ việc, khối lượng nhỏ (HLD mục 13.2), và phải đủ 12 tháng theo CMP-02.
- Đã chạy thử ngày 12/12/2026 trên ClickHouse 26.3 một node (bỏ `ON CLUSTER`, engine không Replicated, `signals` là view trên bảng local): DDL tạo được; truy vấn mục 4 trên dữ liệu mẫu cho đúng tổng điểm khi có bản trùng chưa merge, bản tính lại, tín hiệu Chạy thử, tín hiệu bị suppression và tín hiệu cùng thực thể ở tenant khác. Chạy trên cụm nhiều shard chờ VM-1 như phần còn lại của 06-1.

### 3.3 PostgreSQL (schema `detection`)

```sql
-- Suppression do analyst tạo từ hàng đợi; luôn có hạn (mục 5).
CREATE TABLE detection.suppressions (
    tenant_id      text        NOT NULL,
    suppression_id uuid        NOT NULL,                  -- UUIDv7
    rule_id        text,                                  -- NULL: mọi luật
    match          jsonb       NOT NULL,                  -- {"entity_key":"ip:10.1.4.250"} hoặc {"fields.user_name":"svc_backup"}
    reason         text        NOT NULL CHECK (length(reason) BETWEEN 10 AND 1000),
    created_by     text        NOT NULL,                  -- principal đã xác minh
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz,
    revoked_by     text,
    source_alert_id text,                                 -- cảnh báo nơi analyst bấm "không báo lại"
    PRIMARY KEY (tenant_id, suppression_id),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '30 days'),
    CHECK (jsonb_typeof(match) = 'object' AND match <> '{}'::jsonb)
);

CREATE INDEX suppressions_active
    ON detection.suppressions (tenant_id, rule_id)
    WHERE revoked_at IS NULL;

-- Bộ đếm cảnh báo theo giờ cho giới hạn (mục 6).
CREATE TABLE detection.rule_alert_rate (
    tenant_id   text        NOT NULL,
    rule_id     text        NOT NULL,
    hour_bucket timestamptz NOT NULL,                     -- date_trunc('hour', detected_at)
    alert_count integer     NOT NULL DEFAULT 0 CHECK (alert_count >= 0),
    PRIMARY KEY (tenant_id, rule_id, hour_bucket)
);

-- Tình trạng sức khoẻ luật theo tenant (mục 7).
CREATE TABLE detection.rule_health (
    tenant_id      text        NOT NULL,
    rule_id        text        NOT NULL,
    status         text        NOT NULL CHECK (status IN ('ok', 'needs_attention', 'rate_limited', 'matcher_disabled')),
    detail         text        NOT NULL DEFAULT '',
    checked_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, rule_id)
);
```

Suppression hết hạn không bị xoá; truy vấn áp dụng lọc `expires_at > now() AND revoked_at IS NULL`. Bảng giữ lịch sử để kiểm toán và để đo "allowlist có tích tụ không".

## 4. Luật rủi ro

Luật rủi ro là luật theo lịch (06-6 mục 3), đọc `signals` thay vì `events`, cùng cách nhận việc, cùng watermark, cùng checkpoint theo `ingest_time`.

**Mẫu dựng sẵn trong gói `vendor-core`:**

| Luật | Điều kiện trên một thực thể | Lookback | Mặc định |
|---|---|---|---|
| `risk-threshold` | tổng `risk_score` ≥ 100 | 24 giờ | `alert`, mức `high` |
| `risk-multi-tactic` | ≥ 3 tactic MITRE khác nhau và ≥ 4 luật khác nhau | 7 ngày | `alert`, mức `high` |
| `risk-critical-asset` | thực thể `critical` có tổng ≥ 60 | 24 giờ | `alert`, mức `critical` |

Ngưỡng là tham số ghi đè được theo tenant (06-9 mục 4). Mẫu `risk-multi-tactic` theo ESCU của Splunk; ngưỡng tổng điểm theo cách Sumo dùng tổng severity của signal (NC-1 mục 10.2 ý 1).

**SQL biên dịch của `risk-threshold`:**

```sql
WITH latest AS (
    -- Bỏ trùng và lấy bản điểm mới nhất của mỗi tín hiệu (mục 3.2).
    SELECT *
    FROM siem.signals
    WHERE tenant_id = {tenant:String}
      AND time >= {lookback_from:DateTime64(3)}
      AND ingest_time < {to:DateTime64(3)}
      AND mode IN ('signal', 'alert')           -- tín hiệu Chạy thử không góp điểm
      AND suppression_id = ''
    ORDER BY signal_id, version DESC
    LIMIT 1 BY signal_id
)
SELECT
    entity_key,
    sum(risk_score)                                   AS total_risk,
    uniqExact(rule_id)                                AS rule_count,
    length(arrayDistinct(arrayFlatten(groupArray(mitre_tactics)))) AS tactic_count,
    min(time)                                         AS first_time,
    max(time)                                         AS last_time,
    arrayMap(x -> x.2, arraySlice(arrayReverseSort(groupArray((risk_score, signal_id))), 1, 50)) AS sample_signal_ids,  -- điểm cao trước
    arrayDistinct(arrayFlatten(groupArray(mitre_techniques))) AS techniques
FROM latest
GROUP BY entity_key
HAVING total_risk >= {threshold:UInt32}
   AND max(ingest_time) >= {from:DateTime64(3)}   -- chỉ phát cho thực thể có tín hiệu mới
ORDER BY total_risk DESC
LIMIT {max_results:UInt32}
```

- Cùng mẫu với luật ngưỡng ở 06-6 mục 3.3: nhìn lùi theo `time`, chỉ phát cho nhóm có dữ liệu mới trong cửa sổ `ingest_time`.
- `alert_id` của luật rủi ro: `entity_key` là thực thể, `window_start` căn theo `lookback`. Nén theo (tenant, luật, thực thể) với `suppress_for = lookback`: một thực thể có tối đa một cảnh báo rủi ro mỗi lookback; điểm tăng tiếp thì cảnh báo cũ tăng `hit_count` và cập nhật `risk_score`.
- Cảnh báo rủi ro mang `signal_ids` (tối đa 50, điểm cao trước), `mitre_tactics`, `risk_score = total_risk` (chặn 1000 khi hiển thị).

**Trang thực thể (Event Search, 06-8):** `GET /v1/entities/{entity_key}/timeline?tenant=…&from=…&to=…` trả tín hiệu theo thời gian, tổng điểm theo ngày, cảnh báo và vụ việc liên quan. Chạy dưới quyền tenant của người gọi; analyst có nhiều tenant xem từng tenant một, không có trang thực thể gộp chéo tenant (NT-13).

## 5. Suppression do analyst tạo

Ba lớp giảm nhiễu, mỗi lớp có chủ và có hạn (NC-1 mục 7.2 ý 7):

| Lớp | Ai đặt | Áp ở đâu | Tín hiệu còn ghi? | Hạn |
|---|---|---|---|---|
| Ngoại lệ | Quản trị tenant, trên gán luật (06-6 mục 7) | Biên dịch vào điều kiện luật | Không | Không hạn, có kiểm toán, rà định kỳ |
| Suppression | Analyst, từ hàng đợi cảnh báo | Sau khi khớp, trước khi sinh cảnh báo | Có, với `suppression_id` | Bắt buộc, tối đa 30 ngày |
| Nén | Tự động, theo luật | Sau suppression | Có | `suppress_for` của luật |

**Trình tự tạo suppression:**

| Bước | Thành phần | Việc |
|---|---|---|
| 1 | Web Console | Analyst bấm "không báo lại" trên một cảnh báo, chọn trường cần khớp (thực thể, hoặc một số trường trong `fields`), phạm vi (luật này hay mọi luật), thời hạn (1 ngày, 7 ngày, 30 ngày), lý do |
| 2 | Alert & Case | Kiểm quyền `suppression:create` trên tenant; gọi `SuppressionService/Create` của Detection Scheduler |
| 3 | Detection Scheduler | Kiểm ràng buộc (mục 3.3), ghi `detection.suppressions` và kiểm toán trong một giao dịch, ghi outbox |
| 4 | Matcher, Scheduler | Nạp lại tập suppression đang hiệu lực của tenant (đẩy qua outbox, và nạp lại toàn bộ mỗi 60 s) |
| 5 | Alert & Case | Ghi dòng thời gian của vụ việc: ai tạo suppression nào, hạn tới khi nào |

- Suppression khớp thì vẫn ghi tín hiệu (có `suppression_id`), không sinh cảnh báo, và **không** góp điểm rủi ro (luật rủi ro lọc `suppression_id = ''`). Lý do: analyst đã kết luận hành vi đó lành tính.
- Hết hạn thì tự gỡ, không cần ai xoá, để allowlist không tích tụ vĩnh viễn (NC-1 mục 10.2 ý 6).
- Hàng đợi có báo cáo "suppression sắp hết hạn trong 3 ngày" để analyst gia hạn có chủ đích.

## 6. Giới hạn cảnh báo

| Tham số | Mặc định | Ghi đè |
|---|---|---|
| `alert_rate_limit` mỗi (tenant, luật) mỗi giờ | 100 | Theo gói dịch vụ của tenant, theo luật |

- Mỗi lần sinh cảnh báo mới (không tính cảnh báo nén vào `alert_id` cũ), Detection tăng `detection.rule_alert_rate` trong cùng giao dịch với checkpoint (Scheduler) hoặc theo lô (Matcher).
- Vượt giới hạn: phần cảnh báo dư không được sinh; gán luật của tenant đó chuyển sang `test` với lý do `rate_limited`; `rule_health.status = rate_limited`; một cảnh báo vận hành gửi cho tenant và cho `platform`; tín hiệu vẫn ghi. Luật chỉ bật lại bằng thao tác có kiểm toán sau khi đã chỉnh.
- Theo alert limiter của Panther (1.000 mỗi giờ, NC-1 mục 10.2 ý 7); mặc định thấp hơn vì khách MSSP nhỏ hơn.

## 7. Sức khoẻ luật

Detection Scheduler chạy một việc hằng ngày cho mỗi tenant:

| Kiểm | Cách tính | Kết quả |
|---|---|---|
| Luật thiếu dữ liệu | Luật tham chiếu `class_uid` (hoặc cột) mà tenant không có sự kiện nào trong 7 ngày (truy vấn `uniqExact(class_uid)` theo tenant trên `events`) | `needs_attention`, hiện trên trang luật, như `healthStatus` của Datadog (NC-1 mục 10.2 ý 7) |
| Luật im lặng bất thường | Luật có tín hiệu trung bình mỗi ngày ≥ 10 trong 30 ngày trước mà 3 ngày nay không có | Cảnh báo vận hành mức thấp: nguồn có thể đã đổi định dạng |
| Luật bị giới hạn | Mục 6 | `rate_limited` |
| Luật bị Matcher tạm tắt | HLD 8.4, bước 3 của luật tức thời | `matcher_disabled` |

Sức khoẻ nguồn (im lặng, lệch khối lượng) do Registry tính (HLD 8.8 bước 5); trang luật hiện cả hai để analyst thấy vì sao luật không chạy.

## 8. Tính lại khi ngữ cảnh đổi (sau Phase 5)

Khi tenant sửa mức quan trọng của một tài sản với `valid_from` trong quá khứ (ví dụ phát hiện `ws-023` thật ra là máy của giám đốc), điểm của tín hiệu cũ phải đổi theo (NC-1 mục 10.2 ý 8):

1. Registry ghi outbox `AssetContextChanged{tenant, entity_key, valid_from, valid_to}`.
2. Detection Scheduler tạo việc `rescore` cho thực thể đó trong cửa sổ `[max(valid_from, now − lookback dài nhất), valid_to)`.
3. Việc đọc tín hiệu bản mới nhất, tính lại `risk_score` với mức quan trọng mới, ghi lại cùng `signal_id` với `version` tăng và `run_kind = rescore`.
4. Luật rủi ro tự thấy điểm mới ở lần chạy sau nhờ `LIMIT 1 BY signal_id … ORDER BY version DESC`. Vì bản tính lại có `ingest_time` mới, thực thể đó được xét lại ngay ở cửa sổ kế tiếp.

Cảnh báo cũ không bị sửa; nếu điểm mới vượt ngưỡng, luật rủi ro sinh hoặc cập nhật cảnh báo như bình thường.

## 9. Module Go

```text
internal/detect/
  signal/      # kiểu Signal, signal_id, chuẩn hoá entity_key, tính risk_score
  suppress/    # tập suppression trong RAM theo tenant, khớp nhanh theo rule_id rồi match
  ratelimit/   # bộ đếm theo giờ, quyết định hạ chế độ
  emit/        # đường ra chung cho Scheduler và Matcher: ngoại lệ → suppression → nén → giới hạn → produce
  risk/        # mẫu luật rủi ro, biên dịch SQL
  health/      # việc kiểm sức khoẻ hằng ngày
```

```go
// Emitter là đường ra duy nhất từ "luật đã khớp" tới Kafka, dùng chung cho
// Detection Scheduler và Detection Matcher, để hai nơi không thể áp ba lớp
// giảm nhiễu theo thứ tự khác nhau.
type Emitter interface {
	// Emit nhận các lần khớp của một lần chạy luật (một cửa sổ, hoặc một lô sự kiện
	// với Matcher) và trả về tín hiệu, cảnh báo cần produce cùng thay đổi trạng thái
	// (nén, bộ đếm) phải lưu sau khi Kafka xác nhận. Emit không tự produce: người gọi
	// produce rồi mới lưu trạng thái, theo thứ tự ở HLD 8.4 bước 7.
	Emit(ctx context.Context, run RuleRun, matches []Match) (Emission, error)
}
```

## 10. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| PostgreSQL không đọc được tập suppression | Dùng tập trong RAM tối đa 10 phút; quá hạn thì **vẫn sinh cảnh báo** (thà báo thừa còn hơn mất cảnh báo) và cảnh báo vận hành | `siem_detect_suppression_stale_seconds` |
| Kafka `signals` không ghi được | Không lưu checkpoint, không commit offset; thử lại với backoff | lag, `siem_detect_job_lag_seconds` |
| Event Sink nhóm `signal-sink` chậm | Luật rủi ro thấy tín hiệu muộn; watermark của sink đó đứng nên luật rủi ro chờ, không bỏ sót | `siem_sink_watermark_lag_seconds` |
| Bộ đếm giới hạn ghi lỗi | Không sinh cảnh báo mới của lần chạy đó, lưu khoảng trống lý do `rate_counter_failed`, chạy lại | `siem_detect_gaps_total{reason}` |
| Tính lại điểm chạy dở | Việc `rescore` có checkpoint theo `signal_id`; chạy lại ghi cùng `version`, merge giữ một | `siem_detect_rescore_jobs{status}` |

## 11. Vận hành

- Metric: `siem_detect_signals_total{tenant,mode}`, `siem_detect_alerts_total{tenant,severity}`, `siem_alert_suppressed_total{tenant}`, `siem_detect_rule_limited_total{rule}`, `siem_detect_rule_needs_attention{rule}`, `siem_detect_risk_entities_over_threshold{tenant}`.
- Runbook: "luật bị giới hạn", "suppression tích tụ", "luật rủi ro không chạy vì watermark đứng".
- Báo cáo hằng tuần cho trưởng ca: số tín hiệu, số cảnh báo, tỉ lệ đóng là cảnh báo sai theo luật, số suppression đang hiệu lực theo luật.

## 12. Tiêu chí xem xét trước khi viết mã

1. Fixture `signal_id` có giá trị hex, test `TestSignalIDFixtures` đỏ khi đổi công thức.
2. Ca bắt buộc: chạy lại cùng cửa sổ hai lần cho cùng tập `signal_id`; luật rủi ro đếm mỗi tín hiệu một lần dù bảng có bản trùng chưa merge.
3. Ca bắt buộc: tín hiệu `test` và tín hiệu bị suppression không góp điểm.
4. Ca bắt buộc: thực thể `ip:45.9.1.2` có tín hiệu ở `acme` và `globex` cho hai điểm riêng; luật rủi ro của `acme` không thấy tín hiệu `globex` (F-03).
5. Ca bắt buộc: vượt `alert_rate_limit` thì gán luật chuyển `test` trong cùng lần chạy, cảnh báo vận hành sinh đúng một lần.
6. Suppression hết hạn ngừng áp trong ≤ 60 s mà không cần thao tác.
7. Đo trên dữ liệu `loggen` 7 ngày: số cảnh báo khi bật tầng rủi ro (một nửa luật chuyển `signal`) so với khi mọi luật là `alert`; recall trên kịch bản hồi quy không giảm (F-07).

## 13. Việc còn mở

| # | Việc | Hạn |
|---|---|---|
| 1 | Bảng hệ số mức quan trọng có nên theo loại thực thể (user khác host) | Phase 5 |
| 2 | `signal_id` của luật một sự kiện dùng `event_id` làm `anchor`: luật bắt cùng hành vi qua hai sự kiện khác nhau (hai nguồn log cùng một hành vi) sinh hai tín hiệu. Có cần khử trùng theo nội dung không | Phase 5 |
| 3 | Luật rủi ro theo lịch có độ trễ cỡ phút; có tenant cần dưới phút không (nếu có thì chạy luật rủi ro dạng luồng trên topic `signals`, đã khoá theo thực thể) | Sau beta |
| 4 | Ngưỡng mặc định 100 điểm trong 24 giờ cần hiệu chỉnh trên dữ liệu thật của tenant beta | Phase 7 |
| 5 | Có cho tenant tự viết luật rủi ro (SQL trên `signals`) hay chỉ chỉnh tham số mẫu | Phase 5 |
| 6 | Điểm rủi ro có suy giảm theo tuổi tín hiệu (ví dụ 1,0 trong 24 giờ, 0,7 tới 3 ngày, 0,4 tới 5 ngày, 0,2 tới 7 ngày) thay tổng phẳng trong lookback; hệ số theo tenant; SQL ở **một** builder dùng chung cho luật `risk-threshold` và trang thực thể (K-47 của [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md)) | Phase 5 |
| 7 | Luật "lần đầu thấy" và baseline: cửa sổ nền phải loại trừ cửa sổ đang xét; thực thể chưa có lịch sử thì không coi mọi giá trị là bất thường, chỉ gắn cờ. Ghi thành tiêu chí test ở mục 12 khi thêm loại luật này (K-48) | Khi có luật baseline |
| 8 | `signals` có nên là tập con của sự kiện OCSF Detection Finding (2004) trong kho để tra cứu và viết luật trên luật không (K-12, cùng 06-6 việc mở 7) | Khi duyệt 06-10 |
