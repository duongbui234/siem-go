# 06-7. Cảnh báo và vụ việc: Alert & Case Service, Integration Service

**HLD cha:** [03 mục 8.5](../03-kien-truc-backend.md#85-cảnh-báo-và-vụ-việc-lld-06-7)

**Trạng thái:** Bản nháp. Mục 3 (nhận cảnh báo, upsert) và đọc cảnh báo đã duyệt cho Phase 1 (ddevtk, 12/12/2026, ticket 05); vụ việc, SLA, Integration trước Phase 6.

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
CREATE INDEX alerts_recent_idx ON alertcase.alerts (tenant_id, created_at DESC);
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
  api/          # REST /v1/alerts, /v1/cases
  store/        # repo PostgreSQL, bắt buộc tenant
internal/integration/
  relay/        # đọc outbox các schema
  channels/     # email, webhook
  routing/      # quy tắc theo tenant và giờ trực
```

## 8. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| PostgreSQL chuyển đổi | Giao dịch lỗi, không commit offset, thử lại | lag `alert-case` |
| Cảnh báo sai lược đồ | Ghi log lỗi, đếm, commit qua (cảnh báo do chính hệ sinh, lỗi là lỗi phần mềm) và cảnh báo vận hành đỏ | `siem_alert_invalid_total` |
| Hai analyst sửa cùng vụ việc | Người sau nhận `412`, tải lại | |
| Webhook trả lỗi | Backoff tới 24 giờ, rồi `failed` | `siem_integration_delivery_failed_total` |
| Email bị máy chủ từ chối vĩnh viễn | `failed` ngay, cảnh báo quản trị tenant | như trên |

## 9. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Bỏ trùng | Test bảng: cùng `alert_id` với 3 `signal_id` khác nhau → 1 dòng, `hit_count=3`; cùng một `signal_id` đến 3 lần (phát lại) → 1 dòng, `hit_count=1`; sập giữa commit giao dịch và commit offset → kết quả như không sập |
| Gộp | Bảng test: cùng thực thể trong 24 giờ → cùng vụ việc; khác tenant cùng IP → khác vụ việc |
| Kiểm toán | Mọi chuyển trạng thái có dòng kiểm toán trong cùng giao dịch (test lấy giao dịch lỗi giữa chừng → không có cả hai) |
| Không gửi dữ liệu sự kiện ra ngoài | Test nội dung thông báo không chứa `raw_data` |

## 10. Việc còn mở

1. Luật gộp ngoài "cùng thực thể": gộp theo chiến dịch (cùng IP tấn công nhiều máy) để ở Phase 6 hay sau 1.0.
2. Vụ việc liên tenant (một IP tấn công nhiều khách): chỉ hiện ở màn hình của SOC, không gộp dữ liệu giữa tenant.
3. Thời gian Chờ khách có tính vào SLA không: hỏi đội SOC.
