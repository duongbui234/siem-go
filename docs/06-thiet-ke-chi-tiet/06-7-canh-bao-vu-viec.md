# 06-7. Cảnh báo và vụ việc: Alert & Case Service, Integration Service

**HLD cha:** [03 mục 8.5](../03-kien-truc-backend.md#85-cảnh-báo-và-vụ-việc-lld-06-7)

**Trạng thái:** Bản nháp. Mục 3 (nhận cảnh báo, upsert) và đọc cảnh báo đã duyệt cho Phase 1 (ddevtk, 12/12/2026, ticket 05); vụ việc, SLA, Integration trước Phase 6. Phần chi tiết thêm ngày 22/12/2026 (mục 3.1, 3.2, 3.3) chờ ddevtk duyệt.

**Thay đổi 22/12/2026 (2):** trả TD-12. Mục 8: nhóm lỗi hỏi `errclass.Of`, sự cố PostgreSQL quá 5 phút có một dòng ERROR (`OutageTracker`). Mục 9: thêm seam `consume.Loop` với kho giả. Sửa theo: TD-12 trong `docs/no-ky-thuat.md`.

**Thay đổi 22/12/2026:** chi tiết phần Phase 1 trước mã của ticket `.scratch/phase-1/issues/09-alertcase-va-api-canh-bao.md`. Mục 3.1: điều kiện một `Alert` hợp lệ, tên `origin` trong bảng, cách gộp mảng, ký tự NUL. Mục 3.2: hình dạng phản hồi của `GET /v1/alerts`, con trỏ, mã lỗi. Mục 3.3: cấu hình, thứ tự tắt. Mục 6: `alerts_recent_idx` thêm `alert_id` để phân trang không sót hay lặp dòng cùng `created_at`; Phase 1 chỉ tạo `alerts` và `alert_signals`, khoá ngoại `alerts_case_fk` thêm cùng bảng `cases` ở Phase 6. Mục 8, 8.1: hành vi khi lỗi và metric của phần Phase 1. DDL và câu upsert đã chạy trên PostgreSQL 18.7 của lab.

**Thay đổi 11/12/2026:** bản đầu. DDL `alertcase`, `integration` đã chạy thử trên PostgreSQL 16.

**Thay đổi 12/12/2026 (2):** áp HLD 0.2 và vòng duyệt ticket 05. Mục 3: bỏ trùng theo `signal_id` của lần phát; `hit_count` chỉ tăng khi `signal_id` mới, nên bản phát lại sau sự cố không làm phồng số đếm (Q1); cảnh báo nhận thêm `risk_score`, `signal_ids`, `mitre_tactics`, nguồn luật rủi ro (06-10 mục 3.1, 4); cảnh báo chuyển tiếp ext_edr giữ `externalId` ở `origin_ref` (06-2 mục 5). Mục 6: thêm bảng `alertcase.alert_signals`, cột `risk_score`, `mitre_tactics`. Mục 7: Alert & Case và Integration là target của binary `mini-siem` (ADR-0005). Sửa theo: ticket `.scratch/phase-0/issues/14-ap-hld-0-2-vao-lld.md`.

**Thay đổi 12/12/2026:** chưa sửa nội dung. Phần mục 3 nay đã áp ở thay đổi (2). **Chưa sửa theo** (không dùng ở Phase 1, làm ở Phase 6): mục 4, nút "không báo lại" gọi `SuppressionService` của Detection Scheduler (06-10 mục 5); mục 5, kênh xuất cảnh báo cho cơ quan có thẩm quyền (CMP-11, định dạng chưa rõ).

---

## 1. Mục tiêu và ranh giới

**Alert & Case Service** lưu cảnh báo (bỏ trùng theo `alert_id`), gộp cảnh báo thành vụ việc, quản lý trạng thái, phân công, ghi chú, bằng chứng, hạn SLA, và phát sự kiện thông báo qua outbox.

**Integration Service** đọc outbox của các dịch vụ, gửi email và webhook theo kênh và lịch trực của tenant; sau này nhận IoC từ MISP/TAXII.

Không làm: sinh cảnh báo (06-6), tra cứu sự kiện (06-8; vụ việc chỉ lưu truy vấn bằng chứng và mẫu `event_id`).

## 2. Mô hình

```mermaid
erDiagram
    CASE ||--o{ CASE_ALERT : "gồm"
    ALERT ||--o| CASE_ALERT : "thuộc"
    CASE ||--o{ CASE_EVENT : "dòng thời gian"
    CASE ||--o{ CASE_NOTE : "ghi chú"
    CASE ||--o{ CASE_EVIDENCE : "bằng chứng"
    SLA_POLICY ||--o{ CASE : "áp hạn"
```

| Khái niệm | Nghĩa |
|---|---|
| Cảnh báo | Một kết luận của một luật về một thực thể trong một cửa sổ. Định danh `alert_id` tất định |
| Vụ việc | Đơn vị làm việc của analyst: một hoặc nhiều cảnh báo về cùng thực thể, có người phụ trách và trạng thái |
| Dòng thời gian | Mọi việc đã xảy ra với vụ việc, chỉ thêm |
| SLA | Hạn nhận việc và hạn xử lý theo mức độ, theo tenant |

## 3. Nhận cảnh báo

| Bước | Việc |
|---|---|
| 1 | Consumer group `alert-case` đọc `alert`, xử lý tuần tự trong partition |
| 2 | Một giao dịch. (a) `INSERT INTO alertcase.alert_signals (tenant_id, alert_id, signal_id) … ON CONFLICT DO NOTHING`. Không chèn được nghĩa là bản phát lại của một lần phát đã nhận (Detection chạy lại cửa sổ sau sự cố, hai worker cùng chạy một cửa sổ): không đổi gì, sang bước 5. (b) Chèn được: `INSERT INTO alertcase.alerts … ON CONFLICT (tenant_id, alert_id) DO UPDATE` tăng `hit_count`, cập nhật `last_event_time`, `event_count = greatest(…)`, `risk_score = greatest(…)`, gộp `sample_event_ids` (tối đa 20), `mitre_tactics`. Cảnh báo chuyển tiếp ext_edr giữ `externalId` ở `origin_ref` (06-2 mục 5) |
| 3 | Cảnh báo mới (không phải cập nhật) và chưa thuộc vụ việc: tìm vụ việc mở của cùng tenant có `primary_entity` = `entity_key` và `last_activity_at` trong `group_window` (mặc định 24 giờ). Có thì gắn, ghi `case_events`; không thì tạo vụ việc |
| 4 | Vụ việc mới hoặc mức độ vụ việc tăng: ghi `outbox` kind `case.opened` hoặc `case.escalated` |
| 5 | Commit giao dịch rồi commit offset Kafka. Sập giữa hai bước thì xử lý lại; `signal_id` đã có nên lần xử lý lại không đổi kết quả |

**`hit_count` là số lần phát khác nhau, không phải số bản nhận được.** Một lần phát có `signal_id` cố định (06-10 mục 2.4): luật theo lịch là (luật, phiên bản, thực thể, `window_start`), luật một sự kiện là (luật, phiên bản, thực thể, `event_id`). Nén (06-6 mục 4) dùng lại `alert_id` cũ cho cửa sổ mới, nên một cảnh báo gom nhiều lần phát.

**Bỏ trùng là upsert, không phải "đọc rồi ghi":** hai bản cùng cảnh báo đến cùng lúc ở hai partition không thể xảy ra (khoá Kafka là `tenant_id`), nhưng ràng buộc khoá chính vẫn là bảo đảm cuối cùng.

**Mức độ vụ việc** = mức cao nhất của các cảnh báo trong vụ việc.

Phase 1 làm bước 1, 2 và 5; bước 3, 4 (vụ việc, outbox) ở Phase 6.

### 3.1 Kiểm và ghi một cảnh báo

Tenant lấy từ khoá Kafka (`tenant.FromRecordKey`), không từ `tenant_id` trong thân. Một bản ghi **sai lược đồ** khi gặp một trong các điều kiện dưới; nó được đếm, log ERROR kèm toạ độ (topic, partition, offset, lý do, không kèm nội dung) rồi commit qua (mục 8):

- Khoá không phải slug tenant, thân không giải mã được, hoặc `tenant_id` trong thân khác khoá.
- `alert_id` không phải 64 ký tự hex thường; `signal_id` không đủ 16 byte.
- `rule_id` hoặc `entity_key` rỗng; `severity` ngoài 1–5; `origin` không có trong bảng dưới; `risk_score` > 100.
- Thiếu một trong `window_start`, `first_event_time`, `last_event_time`, `detected_at`.
- `rule_version` hoặc `event_count` vượt kiểu cột.

| `Origin` | Cột `origin`, trường JSON `origin` |
|---|---|
| `ORIGIN_SCHEDULED_RULE` | `scheduled_rule` |
| `ORIGIN_INSTANT_RULE` | `instant_rule` |
| `ORIGIN_IOC_BACKMATCH` | `ioc_backmatch` |
| `ORIGIN_CORRELATION` | `correlation` |
| `ORIGIN_EXT_EDR` | `ext_edr` |
| `ORIGIN_RISK_RULE` | `risk_rule` |

- **Ký tự NUL** trong giá trị lấy từ log (`entity_key`, `fields`, `origin_ref`) đổi thành U+FFFD trước khi ghi. PostgreSQL từ chối NUL trong `text` và `jsonb`, nên không đổi thì kẻ tấn công chỉ cần một tên đăng nhập chứa NUL là làm mất cảnh báo về chính mình.
- **Gộp `sample_event_ids`, `mitre_tactics`:** giữ thứ tự cũ, thêm giá trị chưa có vào cuối, bỏ trùng; `sample_event_ids` dừng ở 20. `last_event_time` lấy giá trị lớn hơn.
- `signal_ids` (bằng chứng) và `window_end` của `Alert` chưa có cột; thêm khi vụ việc cần (Phase 6).

### 3.2 `GET /v1/alerts` (Phase 1)

Theo quy ước 06-3 mục 3.1. Xác thực bằng token tĩnh gắn với đúng một tenant (TD-04): `tenant.FromAPIToken` băm SHA-256 token client trình rồi so với token cấu hình trong thời gian không đổi.

| Tham số | Nghĩa |
|---|---|
| `limit` | 1–500, mặc định 50; ngoài khoảng hoặc không phải số thì `400` |
| `cursor` | `next_cursor` của trang trước |
| `tenant` | Lặp lại được (06-3 mục 3.1); giá trị khác tenant của token thì `403`, không lọc âm thầm |

Thứ tự: `created_at` giảm dần, cùng `created_at` thì `alert_id` giảm dần. `created_at` không đổi khi cảnh báo nhận thêm lần khớp, nên lật trang không sót và không lặp.

```json
{
  "alerts": [
    {
      "alert_id": "b2112e3434e29b0b33c4fd55bbdccb96a972e848b6f0e1d61592ef497eac352b",
      "tenant_id": "acme",
      "rule_id": "ssh-bruteforce",
      "rule_version": 3,
      "rule_name": "SSH brute force",
      "origin": "scheduled_rule",
      "origin_ref": "",
      "severity": "high",
      "risk_score": 60,
      "entity_key": "ip:45.9.1.2",
      "window_start": "2026-11-25T10:00:00.000Z",
      "first_event_time": "2026-11-25T10:00:03.120Z",
      "last_event_time": "2026-11-25T10:01:41.000Z",
      "event_count": 12,
      "hit_count": 1,
      "sample_event_ids": ["675b1b9cc1722078e1e30a469d45718f"],
      "fields": {"src_ip": "45.9.1.2"},
      "mitre_techniques": ["T1110"],
      "mitre_tactics": ["TA0006"],
      "detected_at": "2026-11-25T10:02:00.000Z",
      "created_at": "2026-11-25T10:02:00.412Z",
      "updated_at": "2026-11-25T10:02:00.412Z"
    }
  ],
  "next_cursor": ""
}
```

- `severity` là `info`, `low`, `medium`, `high`, `critical` (1–5 trong bảng). Mảng và `fields` rỗng ra `[]`, `{}`, không ra `null`.
- **Con trỏ** mang vị trí (`created_at`, `alert_id`) và hạn 1 giờ, ký HMAC-SHA256 cùng với tenant, nên con trỏ của tenant khác không dùng được. Khoá ký sinh ngẫu nhiên lúc khởi động: tiến trình khởi động lại thì con trỏ cũ trả `400` và client đọc lại từ đầu, và chưa chạy được nhiều bản API sau một địa chỉ (việc mở 4).

| Mã | `type` (`urn:siem:problem:…`) | Khi |
|---|---|---|
| 400 | `invalid-parameter`, `invalid-cursor` | `limit` sai; con trỏ sai chữ ký, sai tenant hoặc hết hạn |
| 401 | `unauthenticated` | Thiếu hoặc sai token; kiểm trước mọi thứ khác, kể cả đường dẫn, và không chạm kho |
| 403 | `tenant-forbidden` | `tenant` khác tenant của token |
| 404, 405 | `not-found`, `method-not-allowed` | Đường dẫn, phương thức khác |
| 500, 503 | `internal`, `unavailable` | Lỗi của mini-siem; PostgreSQL không tới được hoặc quá 5 s. Chi tiết chỉ ở log, cùng `request_id` |

Mọi phản hồi có `X-Request-Id` (server sinh, bỏ giá trị client gửi), `Cache-Control: no-store` và `X-Content-Type-Options: nosniff` (thân mang chuỗi do kẻ tấn công đặt được). Client bỏ đi trước khi có phản hồi thì log và metric ghi mã 499, không tính là lỗi của mini-siem. Mỗi yêu cầu một dòng log INFO: `request_id`, mã trạng thái, thời lượng, địa chỉ gọi, `tenant_id` khi đã xác thực. Dòng này tạm thay kiểm toán cho tới khi có `audit.audit_log` (Phase 4).

### 3.3 Cấu hình và vòng đời target

| Trường | Biến môi trường | Mặc định | Ý nghĩa, sai thì |
|---|---|---|---|
| `alertcase.listen_addr` | `SIEM_ALERTCASE_LISTEN_ADDR` | `127.0.0.1:8086` | Cổng REST, HTTP không TLS: chỉ nghe loopback hoặc mạng nội bộ của Compose; TLS do API Gateway ở Phase 4 |
| `alertcase.api_token` | `SIEM_ALERTCASE_API_TOKEN` | không có | `Secret`, tối thiểu 32 ký tự trong `A-Z a-z 0-9 . _ ~ + / -` (`openssl rand -hex 32`); thiếu, ngắn hoặc lẫn khoảng trắng thì target không khởi động |
| `alertcase.api_tenant` | `SIEM_ALERTCASE_API_TENANT` | không có | Tenant của token; không phải slug thì target không khởi động |
| `alertcase.postgres_dsn` | `SIEM_ALERTCASE_POSTGRES_DSN` | `postgres.dsn` | DSN của role `svc_alertcase`. Có trường riêng vì `-target=all` chạy cùng Detection, mà mỗi dịch vụ một role (ADR-0010) |

- **Khởi động:** mở pool PostgreSQL và đọc thử một trang cảnh báo, để thiếu migration hay sai role thì hỏng ngay lúc khởi động chứ không ở cảnh báo đầu tiên. Cổng REST mở trong `Run`, rồi `/readyz` mới bật.
- **Tắt:** hai việc chạy song song để nằm trong `shutdown_timeout`: REST ngừng nhận kết nối mới và chờ yêu cầu dở tối đa 10 s; consumer làm xong bản ghi đang ghi, commit offset của phần đã ghi trong lô, bỏ phần còn lại (đọc lại lần sau).
- Lô Kafka ghi từng cảnh báo một giao dịch, commit offset một lần cho cả lô.

## 4. Trạng thái vụ việc

```mermaid
stateDiagram-v2
    [*] --> Moi
    Moi --> DangXuLy: nhận việc
    DangXuLy --> ChoKhach: hỏi khách
    ChoKhach --> DangXuLy: khách trả lời
    DangXuLy --> DaXuLy: đóng có kết luận
    DangXuLy --> CanhBaoSai: đóng là báo sai
    Moi --> CanhBaoSai: đóng nhanh
    DaXuLy --> DangXuLy: mở lại
    CanhBaoSai --> DangXuLy: mở lại
```

| Chuyển | Điều kiện |
|---|---|
| → Đang xử lý | Có người phụ trách |
| → Đã xử lý, Cảnh báo sai | Có kết luận (`resolution`) và ghi chú |
| Mở lại | Quyền `case:write`; cảnh báo mới gắn vào vụ việc đã đóng trong `reopen_window` (mặc định 72 giờ) tự mở lại vụ việc thay vì tạo vụ việc mới |

Mỗi chuyển là một dòng `case_events` và một dòng kiểm toán trong cùng giao dịch, dùng khoá lạc quan (`row_version`).

**SLA:** chính sách theo (tenant, mức độ): hạn nhận việc và hạn xử lý. `ack_due_at`, `resolve_due_at` tính lúc tạo vụ việc; thời gian ở trạng thái Chờ khách không tính vào hạn xử lý **(tạm)**. Một việc định kỳ mỗi phút đánh dấu vụ việc quá hạn và ghi outbox `case.sla_breached`.

## 5. Integration Service

| Việc | Chi tiết |
|---|---|
| Đọc outbox | Mỗi bản đọc outbox của `alertcase`, `registry`, `iam` bằng `FOR UPDATE SKIP LOCKED`, gửi, đặt `sent_at`; lỗi thì backoff tới 24 giờ rồi đánh dấu thất bại và cảnh báo vận hành |
| Kênh | Email (SMTP có xác thực), webhook (Slack, Teams, HTTP chung) có ký HMAC; Phase 7+: ticket (Jira, ServiceNow) |
| Định tuyến | Quy tắc theo tenant: mức độ tối thiểu, kênh, giờ trực (lịch theo múi giờ của tenant), người nhận |
| Nội dung | Không gửi `raw_data` hay dữ liệu sự kiện ra ngoài; chỉ tiêu đề luật, mức độ, thực thể, đường dẫn tới console |
| Idempotent | Header `X-Siem-Delivery-Id` = `outbox_id`; email có `Message-ID` dựng từ `outbox_id` |

## 6. Dữ liệu PostgreSQL

```sql
CREATE SCHEMA IF NOT EXISTS alertcase;

CREATE TABLE alertcase.alerts (
    tenant_id        text NOT NULL,
    alert_id         text NOT NULL CHECK (alert_id ~ '^[0-9a-f]{64}$'),
    rule_id          text NOT NULL,
    rule_version     integer NOT NULL,
    rule_name        text NOT NULL,
    origin           text NOT NULL,
    origin_ref       text,
    severity         smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
    entity_key       text NOT NULL,
    window_start     timestamptz NOT NULL,
    first_event_time timestamptz NOT NULL,
    last_event_time  timestamptz NOT NULL,
    event_count      bigint NOT NULL,
    hit_count        integer NOT NULL DEFAULT 1,   -- số signal_id khác nhau trong alert_signals
    risk_score       smallint NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    mitre_tactics    text[] NOT NULL DEFAULT '{}',
    sample_event_ids text[] NOT NULL DEFAULT '{}',
    fields           jsonb NOT NULL DEFAULT '{}',
    mitre            text[] NOT NULL DEFAULT '{}',
    case_id          uuid,
    detected_at      timestamptz NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alert_id)
);
CREATE INDEX alerts_recent_idx ON alertcase.alerts (tenant_id, created_at DESC, alert_id DESC);
CREATE INDEX alerts_origin_ref_idx ON alertcase.alerts (tenant_id, origin_ref) WHERE origin_ref IS NOT NULL;

-- Mỗi lần phát của một cảnh báo; khoá chính chặn đếm hai lần bản phát lại (mục 3 bước 2).
CREATE TABLE alertcase.alert_signals (
    tenant_id   text NOT NULL,
    alert_id    text NOT NULL,
    signal_id   bytea NOT NULL CHECK (octet_length(signal_id) = 16),
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alert_id, signal_id),
    FOREIGN KEY (tenant_id, alert_id) REFERENCES alertcase.alerts DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE alertcase.sla_policies (
    tenant_id          text NOT NULL,
    severity           smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
    ack_within         interval NOT NULL,
    resolve_within     interval NOT NULL,
    PRIMARY KEY (tenant_id, severity)
);

CREATE TABLE alertcase.cases (
    tenant_id        text NOT NULL,
    case_id          uuid NOT NULL,
    case_number      bigint NOT NULL,
    title            text NOT NULL,
    status           text NOT NULL CHECK (status IN ('new', 'in_progress', 'waiting_customer', 'resolved', 'false_positive')),
    severity         smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
    primary_entity   text NOT NULL,
    assignee_id      text,
    resolution       text,
    ack_due_at       timestamptz,
    resolve_due_at   timestamptz,
    acknowledged_at  timestamptz,
    resolved_at      timestamptz,
    sla_breached     boolean NOT NULL DEFAULT false,
    last_activity_at timestamptz NOT NULL DEFAULT now(),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    row_version      bigint NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, case_id),
    UNIQUE (tenant_id, case_number),
    CHECK (status NOT IN ('resolved', 'false_positive') OR resolution IS NOT NULL)
);
CREATE INDEX cases_open_entity_idx ON alertcase.cases (tenant_id, primary_entity, last_activity_at)
    WHERE status NOT IN ('resolved', 'false_positive');
CREATE INDEX cases_queue_idx ON alertcase.cases (status, severity DESC, created_at);

ALTER TABLE alertcase.alerts
    ADD CONSTRAINT alerts_case_fk FOREIGN KEY (tenant_id, case_id) REFERENCES alertcase.cases (tenant_id, case_id);

CREATE TABLE alertcase.case_events (
    tenant_id   text NOT NULL,
    case_id     uuid NOT NULL,
    seq         bigint GENERATED ALWAYS AS IDENTITY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_id    text NOT NULL,
    kind        text NOT NULL,                -- alert_attached, status_changed, assigned, note_added, evidence_added, sla_breached
    data        jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (tenant_id, case_id, seq),
    FOREIGN KEY (tenant_id, case_id) REFERENCES alertcase.cases
);

CREATE TABLE alertcase.case_notes (
    tenant_id  text NOT NULL,
    case_id    uuid NOT NULL,
    note_id    uuid NOT NULL,
    author_id  text NOT NULL,
    body       text NOT NULL CHECK (length(body) <= 20000),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id, note_id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES alertcase.cases
);

CREATE TABLE alertcase.case_evidence (
    tenant_id   text NOT NULL,
    case_id     uuid NOT NULL,
    evidence_id uuid NOT NULL,
    kind        text NOT NULL CHECK (kind IN ('search_query', 'event_ids')),
    payload     jsonb NOT NULL,              -- truy vấn đã lưu hoặc danh sách event_id
    added_by    text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, case_id, evidence_id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES alertcase.cases
);

CREATE TABLE alertcase.case_counters (
    tenant_id   text PRIMARY KEY,
    last_number bigint NOT NULL DEFAULT 0
);

CREATE TABLE alertcase.idempotency_keys (
    tenant_id     text NOT NULL,
    subject_id    text NOT NULL,
    key           text NOT NULL,
    request_hash  text NOT NULL,
    response_code integer NOT NULL,
    response_body jsonb NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, subject_id, key)
);

CREATE SCHEMA IF NOT EXISTS integration;

CREATE TABLE integration.routes (
    tenant_id    text NOT NULL,
    route_id     uuid NOT NULL,
    min_severity smallint NOT NULL CHECK (min_severity BETWEEN 1 AND 5),
    channel      text NOT NULL CHECK (channel IN ('email', 'webhook')),
    target       text NOT NULL,             -- địa chỉ email hoặc mã webhook đã đăng ký
    schedule     jsonb NOT NULL DEFAULT '{}', -- giờ trực
    enabled      boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, route_id)
);

CREATE TABLE integration.webhooks (
    tenant_id    text NOT NULL,
    webhook_id   uuid NOT NULL,
    url          text NOT NULL CHECK (url LIKE 'https://%'),
    secret_ref   text NOT NULL,             -- tên bí mật trong kho bí mật, không lưu giá trị
    PRIMARY KEY (tenant_id, webhook_id)
);

CREATE TABLE integration.deliveries (
    tenant_id    text NOT NULL,
    delivery_id  uuid NOT NULL,             -- bằng outbox_id gốc
    source       text NOT NULL,
    route_id     uuid NOT NULL,
    status       text NOT NULL CHECK (status IN ('sent', 'failed')),
    attempts     integer NOT NULL,
    last_error   text,
    sent_at      timestamptz,
    PRIMARY KEY (tenant_id, delivery_id, route_id)
);
```

Số vụ việc (`case_number`) tăng theo tenant bằng `UPDATE alertcase.case_counters … RETURNING` trong cùng giao dịch, để người dùng gọi "vụ việc #128 của acme".

## 7. Module Go

Target `alert-case` và `integration` của binary `mini-siem` (ADR-0005); không có `cmd/` riêng.

```text
internal/alertcase/
  consume/      # đọc topic alert, upsert, gộp
  grouping/     # luật gộp vụ việc, thuần, test bảng
  cases/        # máy trạng thái, SLA, khoá lạc quan
  api/          # REST /v1/alerts, /v1/cases; token, con trỏ, lỗi RFC 9457
  store/        # repo PostgreSQL, bắt buộc tenant
internal/integration/
  relay/        # đọc outbox các schema
  channels/     # email, webhook
  routing/      # quy tắc theo tenant và giờ trực
```

## 8. Hành vi khi lỗi

Nhóm lỗi do `errclass.Of` trả (06-12 mục 3), cho cả vòng đọc topic lẫn API.

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| PostgreSQL chuyển đổi, không tới được, hoặc một giao dịch quá 10 s (nhóm `Transient` của quy-tac-code mục 3) | Giao dịch lỗi, không commit offset, thử lại với backoff 100 ms tới 10 s, `/readyz` 503 tới khi ghi được; API trả `503` | lag `alert-case`; WARN mỗi lần thử, ERROR đúng một lần khi sự cố quá 5 phút, INFO khi ghi lại được, cả ba kèm số lần lỗi và thời lượng (`OutageTracker`) |
| Cảnh báo sai lược đồ (mục 3.1), hoặc PostgreSQL từ chối giá trị của nó (nhóm `Data`) | Ghi log lỗi, đếm, commit qua (cảnh báo do chính hệ sinh, lỗi là lỗi phần mềm) và cảnh báo vận hành đỏ | `siem_alert_invalid_total` |
| Lỗi khác của PostgreSQL (nhóm `Bug`: thiếu bảng, thiếu quyền) | Commit phần trước bản ghi lỗi, target dừng với lỗi đó; không bỏ qua cảnh báo | Mã thoát 1, stderr |
| Kafka không commit được | WARN; lô được đọc lại, `signal_id` đã có nên không đổi kết quả | `siem_alert_deduplicated_total` tăng |
| Hai analyst sửa cùng vụ việc | Người sau nhận `412`, tải lại | |
| Webhook trả lỗi | Backoff tới 24 giờ, rồi `failed` | `siem_integration_delivery_failed_total` |
| Email bị máy chủ từ chối vĩnh viễn | `failed` ngay, cảnh báo quản trị tenant | như trên |

### 8.1 Metric (Phase 1)

| Metric | Nghĩa |
|---|---|
| `siem_alert_received_total` | Bản ghi đã xử lý xong trên topic `alert`, gồm cả bản phát lại và bản sai lược đồ |
| `siem_alert_created_total{severity}` | Cảnh báo mới (dòng mới trong `alerts`) |
| `siem_alert_deduplicated_total` | Bản phát lại của một `signal_id` đã có |
| `siem_alert_invalid_total` | Bản ghi bị bỏ vì sai lược đồ |
| `siem_alert_api_request_seconds{code}` | Histogram thời lượng mỗi yêu cầu REST theo mã trạng thái |
| `siem_kafka_consumer_lag_records{group="alert-case",topic,partition}` | Lag của consumer group (06-12 mục 6) |

Số lần khớp thêm vào cảnh báo cũ bằng `received − created − deduplicated − invalid`. Không metric nào có nhãn `tenant`.

## 9. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Bỏ trùng | Test bảng: cùng `alert_id` với 3 `signal_id` khác nhau → 1 dòng, `hit_count=3`; cùng một `signal_id` đến 3 lần (phát lại) → 1 dòng, `hit_count=1`; sập giữa commit giao dịch và commit offset → kết quả như không sập |
| Gộp | Bảng test: cùng thực thể trong 24 giờ → cùng vụ việc; khác tenant cùng IP → khác vụ việc |
| Kiểm toán | Mọi chuyển trạng thái có dòng kiểm toán trong cùng giao dịch (test lấy giao dịch lỗi giữa chừng → không có cả hai) |
| Không gửi dữ liệu sự kiện ra ngoài | Test nội dung thông báo không chứa `raw_data` |
| API đọc (F-03) | Token sai hoặc thiếu → `401`; token `acme` không thấy cảnh báo `globex` dù cùng `alert_id`; lật trang ra đủ, không lặp; con trỏ bị sửa, hết hạn hay của tenant khác → `400` |

**Seam test của Phase 1** (tầng 2, 3 của spec Phase 1):

| Seam | Bắt được | Bỏ sót |
|---|---|---|
| Target `alert-case` trên Kafka và PostgreSQL của lab (`integration`): vào là topic `alert`, ra là `GET /v1/alerts` và offset đã commit | KT-09 qua cả đường, đọc lại sau sập, PostgreSQL mất rồi có lại, role `svc_alertcase` | Nhiều bản cùng group |
| `store` trên PostgreSQL của lab (`integration`) | Upsert, gộp mảng, phân trang, cách ly tenant | |
| `consume.Loop` với topic và kho giả ở interface của chính gói `consume` (`synctest`) | Log và `/readyz` theo sự cố dài 7 phút, 1 phút, sự cố kéo qua nhiều bản ghi; không commit khi chưa ghi; dừng ở lỗi `Bug` | SQL và Kafka thật (dòng đầu) |
| `consume.Decode` không I/O | Mọi điều kiện sai lược đồ của mục 3.1 | |
| `api.Handler` với kho giả ở interface của chính gói `api` | Từ chối trước khi chạm kho, con trỏ hết hạn (`synctest`), mã lỗi | SQL thật (đã có ở hai dòng đầu) |
| Quét chuỗi SQL trong `store` | Câu nào thiếu `tenant_id = $1` | |

## 10. Việc còn mở

1. Luật gộp ngoài "cùng thực thể": gộp theo chiến dịch (cùng IP tấn công nhiều máy) để ở Phase 6 hay sau 1.0.
2. Vụ việc liên tenant (một IP tấn công nhiều khách): chỉ hiện ở màn hình của SOC, không gộp dữ liệu giữa tenant.
3. Thời gian Chờ khách có tính vào SLA không: hỏi đội SOC.
4. Khoá ký con trỏ dùng chung giữa các bản API: cần khi chạy từ hai bản (Phase 7) hoặc khi con trỏ phải sống qua lần khởi động lại; làm cùng việc bỏ token tĩnh (TD-04, Phase 4).
