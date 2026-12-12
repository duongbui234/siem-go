# 06-6. Phát hiện: Detection Scheduler, Detection Matcher, Sigma, IoC

**HLD cha:** [03 mục 8.4, 8.10](../03-kien-truc-backend.md#84-phát-hiện-lld-06-6-06-10)

**Trạng thái:** Bản nháp. Mục 3 (lập lịch, checkpoint) và mục 4 (cảnh báo, nén) đã duyệt cho Phase 1 với một luật SQL viết tay (ddevtk, 12/12/2026, ticket 05); phần còn lại trước Phase 5.

**Thay đổi 11/12/2026:** bản đầu. DDL `detection` đã chạy thử trên PostgreSQL 16; SQL ClickHouse chưa chạy trên máy chủ thật.

**Thay đổi 12/12/2026 (3):** áp HLD 0.2 và vòng duyệt ticket 05. Mục 1: Detection Engine tách thành hai target Detection Scheduler và Detection Matcher (ADR-0005, ADR-0006). Mục 2: luật một sự kiện chạy ở Matcher; thêm kiểu `risk` và chế độ `signal` (06-10 mục 2.1). Mục 3.2: `safety_lag` → watermark của Event Sink, biên 5 s (Q2). Mục 3.4, 4: mọi lần khớp ra tín hiệu và đi qua `Emitter` (06-10 mục 9); cảnh báo mang `signal_id` của lần phát (Q1). Mục 5: MV `mv_signals` → bộ khớp Go (ADR-0006). Mục 9, 11: bảng nén đổi tên `detection.suppressions` → `detection.throttle_state` để không trùng bảng suppression của analyst ở 06-10; bỏ `instant_cursor`, `instant_rulesets` và dòng lỗi tạo MV. Sửa theo: ticket `.scratch/phase-0/issues/14-ap-hld-0-2-vao-lld.md`.

**Thay đổi 12/12/2026 (2):** thêm mục 3.5 (tenant và nguồn của kết quả lấy từ việc, T-20); mục 7 tách **phiên bản luật** (Nháp, Phát hành) khỏi **chế độ gán** (Chạy thử, Tín hiệu, Cảnh báo, Tắt) theo [GLOSSARY.md](../../GLOSSARY.md) và 06-10 mục 2.1; mục 11 chia theo nhóm lỗi: lỗi `Transient` giữ checkpoint thay vì đẩy qua sau 3 lần; mục 13 thêm khuyến nghị nano để làm ở Phase 5. Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) (K-18, K-20) và phiên thống nhất thiết kế ngày 12/12/2026.

**Thay đổi 12/12/2026:** sửa liên kết HLD cha theo tiêu đề mới của HLD mục 8.4. Phần HLD 0.2 nay đã áp ở thay đổi (3). **Chưa sửa theo** (không dùng ở Phase 1, làm ở Phase 5): mục 6, bảng ánh xạ Sigma chuyển vào gói nội dung (06-9 mục 3.3); mục 7, thư viện luật lấy từ gói nội dung và ghi đè theo tenant (06-9 mục 4); mục 9, bảng `suppressions`, `rule_alert_rate`, `rule_health` của 06-10 mục 3.3 chưa chép vào đây.

---

## 1. Mục tiêu và ranh giới

Phát hiện gồm hai target của binary `mini-siem` (ADR-0005): **Detection Scheduler** chạy luật theo lịch trên kho, **Detection Matcher** khớp luật một sự kiện trên `events.norm` (ADR-0006). Cả hai biến lần khớp thành tín hiệu trên topic `signals`, và với luật ở chế độ `alert` thành cảnh báo trên topic `alert`, qua cùng một `Emitter` (06-10). Chúng:

- quản lý thư viện luật, phiên bản, gán luật cho tenant, ngoại lệ, chế độ (Chạy thử, Tín hiệu, Cảnh báo, Tắt; mục 7);
- lập lịch và chạy luật theo lịch theo `ingest_time` với checkpoint và bảng khoảng trống;
- khớp luật tức thời trong Matcher (mục 5), không dùng materialized view;
- chạy luật rủi ro theo thực thể trên `signals` (06-10 mục 4);
- biên dịch Sigma sang SQL ClickHouse;
- quản lý IoC và đối chiếu lùi.

Không làm: lưu cảnh báo, gộp vụ việc, thông báo (06-7); tương quan luồng có trạng thái (Correlation Engine, sau 1.0).

## 2. Kiểu luật

| Kiểu | Ví dụ | Cách chạy | Độ trễ mục tiêu |
|---|---|---|---|
| Ngưỡng theo lịch | 5 lần SSH lỗi từ một IP trong 5 phút | SQL trên phần mới theo `ingest_time`, nhóm theo thực thể | NFR-04: p95 ≤ 2 phút |
| Chuỗi đơn giản theo lịch | Quét cổng: một IP chạm > 50 cổng đích trong 1 phút | Như trên, `uniqExact(dst_port)` | như trên |
| Một sự kiện | PowerShell có `-enc` | Tức thời, Detection Matcher (mục 5) | NFR-04: p95 ≤ 30 s |
| Chuyển tiếp | Detection Finding từ ext_edr | Tức thời, Detection Matcher, luật dựng sẵn | như trên |
| Rủi ro | Một host có tổng điểm ≥ 100 trong 24 giờ | Theo lịch trên `signals` (06-10 mục 4) | vài phút |
| Đối chiếu lùi IoC | IP mới vào danh sách đen, tìm trong 30 ngày | Việc nền | trong 1 giờ **(tạm)** |

## 3. Luật theo lịch

### 3.1 Nhận việc

Đơn vị việc là cặp (luật, tenant) với phiên bản đang gán. Worker nhận việc bằng **thuê có hạn** (lease) trong một giao dịch ngắn, chạy truy vấn ngoài giao dịch, rồi lưu kết quả. Cách này giữ ý `SKIP LOCKED` của ext_edr nhưng không giữ giao dịch PostgreSQL mở trong lúc ClickHouse chạy tới 30 s.

```sql
-- Nhận tối đa $3 việc đến hạn, mỗi tenant không quá $4 việc đang chạy.
WITH due AS (
    SELECT s.tenant_id, s.rule_id
    FROM detection.schedule s
    WHERE s.next_run_at <= now()
      AND (s.leased_until IS NULL OR s.leased_until < now())
      AND (SELECT count(*) FROM detection.schedule r
           WHERE r.tenant_id = s.tenant_id AND r.leased_until > now()) < $4
    ORDER BY s.next_run_at
    FOR UPDATE SKIP LOCKED
    LIMIT $3
)
UPDATE detection.schedule s
SET leased_by = $1, leased_until = now() + $2::interval
FROM due
WHERE s.tenant_id = due.tenant_id AND s.rule_id = due.rule_id
RETURNING s.tenant_id, s.rule_id, s.rule_version, s.checkpoint;
```

- Thời hạn thuê = 2 × timeout truy vấn (mặc định 60 s). Worker chết thì việc tự nhả khi hết hạn.
- Ghi kết quả chỉ thành công nếu `leased_by` vẫn là worker đó (chống hai worker cùng ghi khi thuê đã hết hạn).

### 3.2 Cửa sổ

| Đại lượng | Giá trị |
|---|---|
| `from` | `checkpoint` (lần đầu: lúc bật luật) |
| `to` | `min(W − biên, from + max_window)`; W là watermark nhỏ nhất của các Event Sink còn sống, đọc từ `sink.watermark` (06-5 mục 3.1, HLD mục 8.3) |
| `biên` | 5 s, trừ lệch đồng hồ giữa Event Sink và ClickHouse (ticket 05 Q2); NTP lệch quá 500 ms thì cảnh báo vận hành |
| W đứng yên | Event Sink chậm thì luật chờ, không bỏ sót. W đứng quá 5 phút: ghi `gaps` lý do `watermark_stalled`, cảnh báo vận hành; khi W chạy lại thì chạy bù bình thường |
| `max_window` | 15 phút; khi chạy bù sau sự cố, mỗi lần chỉ xử lý tối đa 15 phút để truy vấn không quá lớn |
| Lặp | Nếu `to < W − biên` sau khi chạy (đang chạy bù) thì đặt `next_run_at = now()` để chạy tiếp ngay |

### 3.3 SQL mẫu: SSH brute force

```sql
SELECT
    src_ip,
    toStartOfInterval(time, INTERVAL 5 MINUTE) AS window_start,
    uniqExact(event_id)                        AS event_count,
    min(time)                                  AS first_time,
    max(time)                                  AS last_time,
    groupUniqArray(10)(user_name)              AS users,
    groupArray(20)(event_id)                   AS sample_ids
FROM siem.events
WHERE tenant_id = {tenant:String}
  AND class_uid = 3002
  AND status_id = 2
  AND time >= {lookback_from:DateTime64(3)}
  AND ingest_time < {to:DateTime64(3)}
GROUP BY src_ip, window_start
HAVING event_count >= 5
   AND max(ingest_time) >= {from:DateTime64(3)}
ORDER BY window_start
LIMIT {max_results:UInt32}
```

- `lookback_from = to − lookback` (lookback của luật, ở đây 1 giờ): đếm cả sự kiện cũ để ngưỡng đúng khi sự kiện đến rải rác.
- `HAVING max(ingest_time) >= from`: chỉ phát cảnh báo cho nhóm có ít nhất một sự kiện mới, để không phát lại nhóm đã báo.
- `ingest_time < to`: không đọc dòng mới hơn cửa sổ, để lần chạy sau thấy đúng các dòng đó.
- `uniqExact(event_id)`: bản trùng không làm vượt ngưỡng (06-1 mục 7).
- `tenant` là tham số; `chquery` còn đặt `SQL_siem_tenants` cho row policy.

### 3.4 Lưu kết quả

Kết quả đi qua `Emitter` (06-10 mục 9): mỗi dòng khớp thành một tín hiệu (`signal_id` có `anchor` là `window_start`), luật ở chế độ `alert` thêm một cảnh báo mang `signal_id` đó. Thứ tự bắt buộc: produce tín hiệu lên `signals` và cảnh báo lên `alert`, chờ Kafka xác nhận → một giao dịch PostgreSQL cập nhật `checkpoint = to`, `next_run_at`, xoá thuê, ghi `throttle_state`. Sập giữa hai bước thì lần sau chạy lại cùng cửa sổ, sinh lại cùng `signal_id` và `alert_id`; Alert & Case thấy `signal_id` đã có nên không tăng `hit_count` (06-7 mục 3). Phase 1 chưa có bảng `signals` trong ClickHouse; topic `signals` vẫn được ghi để hợp đồng không đổi ở Phase 5.

Kết quả bằng `max_results`: phát `max_results` cảnh báo, ghi `detection.gaps` lý do `truncated`, tăng `siem_detect_truncated_total` (cách giữ đủ thực thể khi tràn: mục 13 việc 6).

Lỗi truy vấn theo nhóm của [quy-tac-code.md mục 3](../quy-tac-code.md#3-lỗi-panic-và-thoát-chương-trình):

- `Transient` (ClickHouse khởi động lại, mất kết nối, quá tải): **không** đẩy checkpoint. Thử lại có backoff, theo dõi bằng `OutageTracker`; khi hồi phục, chạy bù theo lát `max_window` từ checkpoint cũ (mục 3.2). Một lần ClickHouse dừng không được biến thành khoảng trống phát hiện.
- Không phải `Transient` (SQL sai, vượt giới hạn tài nguyên của profile, kiểu dữ liệu) lặp 3 lần liên tiếp cho một cửa sổ: ghi `gaps` lý do `query_failed`, đẩy checkpoint qua để luật không kẹt, đặt luật ở trạng thái lỗi kèm cảnh báo vận hành; `siemctl detect backfill` đọc bảng `gaps` để chạy lại sau khi sửa.

### 3.5 Tenant và nguồn của kết quả

Tenant của tín hiệu và cảnh báo lấy từ **việc phát hiện** đã nhận (`tenant.FromJob`, quy-tac-code mục 8), không bao giờ từ dòng kết quả của truy vấn (T-20). Lý do: SQL của luật do người viết luật hoặc gói nội dung cung cấp; một alias như `SELECT 'globex' AS tenant_id` không được làm cảnh báo rơi sang tenant khác. nano gặp đúng lỗi này với trường nguồn (báo cáo nano mục 4.6).

- Trình biên dịch luật (Sigma → SQL, khối `sql` của 06-9 mục 3.3) từ chối luật có cột đầu ra, alias hay biểu thức gán tên `tenant_id`, `source_id` hoặc tên trường hệ thống khác (06-5 mục 2.3), trừ cột do chính trình biên dịch thêm.
- Trình biên dịch tự thêm `tenant_id` và `source_id` lấy thẳng từ cột của bảng `events` vào SELECT. Lúc chạy, dòng có `tenant_id` khác tenant của việc bị bỏ, log ERROR, tăng `siem_detect_tenant_mismatch_total`; mỗi lần tăng là một bug.
- Nguồn của tín hiệu là `source_id` của sự kiện gốc; luật gom nhiều sự kiện giữ danh sách các nguồn khác nhau.

## 4. Cảnh báo, `alert_id` và nén cảnh báo liên tiếp

- `alert_id` theo [06-1 mục 3.3](06-1-luoc-do-su-kien.md#33-alert_id), `window_start` là đầu cửa sổ căn theo kích thước cửa sổ của luật.
- Cửa sổ căn có thể cắt một đợt tấn công làm hai. Để không sinh hai cảnh báo cho một đợt, engine giữ **nén** theo (tenant, luật, thực thể): nếu thực thể đã có cảnh báo trong `suppress_for` (mặc định bằng 2 cửa sổ), cảnh báo mới dùng lại `alert_id` cũ và gia hạn nén. Alert & Case thấy cùng `alert_id` với `signal_id` mới nên tăng `hit_count` và cập nhật `last_event_time`.
- Nén được ghi trong cùng giao dịch với checkpoint, nên chạy lại một cửa sổ sau khi sập ra cùng kết quả: cửa sổ chưa lưu thì chưa có nén mới.

## 5. Luật tức thời

Chạy ở target `detection-matcher` (ADR-0006, HLD mục 8.4), không nằm trên đường ghi kho. Phase 1 chưa có Matcher; làm ở Phase 5 (việc 5.5).

- Đọc `events.norm` bằng consumer group `matcher`, song song theo partition. Tiến độ là offset Kafka, không có watermark chung cho mọi luật: một bản ghi làm một luật lỗi vì dữ liệu đi DLQ riêng bản đó, không giữ các luật khác.
- Tập luật một sự kiện đang bật của mọi tenant biên dịch thành hàm Go, chỉ mục theo `(tenant_id, class_uid)`; mỗi sự kiện chỉ chạy qua luật của đúng tenant và lớp của nó. Điều kiện viết bằng regex RE2, không truy vấn con, không join.
- Mỗi luật có giới hạn thời gian mỗi sự kiện; vượt nhiều lần thì tạm tắt luật đó cho tenant, `rule_health = matcher_disabled` (06-10 mục 7).
- Khớp thì gọi `Emitter` như luật theo lịch (06-10 mục 9): `signal_id` có `anchor` là `event_id` (06-10 mục 2.4); produce `signals` và `alert`, chờ xác nhận, rồi mới commit offset. Trạng thái nén đọc và ghi `detection.throttle_state` theo lô.
- Đổi tập luật (gói nội dung mới, gán luật mới): biên dịch bản mới bên cạnh, chuyển ở ranh giới lô; offset chỉ commit sau khi xử lý nên không mất, không lặp sự kiện.
- Luật chuyển tiếp ext_edr là luật một sự kiện trên lớp 2004 với `parser = 'ext-edr-cef'`, `entity_key = ext:{finding_info.uid}` (06-2 mục 5).
- Số luật tối đa và thông lượng đo ở VM-4; không đạt thì viết ADR mới thay ADR-0006 (quay về MV).

## 6. Biên dịch Sigma (ĐH#3)

```mermaid
flowchart LR
    y["Sigma YAML"] --> p["Phân tích: logsource, detection, condition"]
    p --> m["Map trường Sigma sang cột hoặc đường dẫn OCSF"]
    m --> c["Sinh biểu thức WHERE"]
    c --> k{"Có aggregation hoặc correlation?"}
    k -- "không" --> i["Luật tức thời hoặc luật một sự kiện theo lịch"]
    k -- "có" --> t["Luật ngưỡng theo lịch"]
    m -- "trường không map được" --> e["Lỗi biên dịch có lý do"]
```

| Phần Sigma | Cách xử lý |
|---|---|
| `logsource` | Bảng ánh xạ sang `class_uid` (và `parser`): `process_creation` → 1007, `network_connection` → 4001, `product: linux, service: sshd` → 3002, `webserver` → 4002, `dns` → 4003 |
| Trường | Bảng `sigma_field_map` theo logsource: `Image` → `process_name` (cột) hoặc `JSONExtractString(ocsf_json, 'process','file','path')`; `CommandLine` → `process_cmd_line`; `User` → `user_name`; `SourceIp`/`src_ip` → `src_ip` |
| Toán tử | `contains`, `startswith`, `endswith`, `re`, `cidr`, `all`, `base64offset`, so sánh số. Chữ hoa thường theo chuẩn Sigma (không phân biệt) |
| `condition` | `and`, `or`, `not`, `1 of selection_*`, `all of them` |
| Correlation rules (`event_count`, `value_count`) | Luật ngưỡng theo lịch |
| Không hỗ trợ | Báo lỗi rõ (trường không map, toán tử chưa có), **không** lặng lẽ bỏ điều kiện |

- Viết bằng Go trong `internal/detect/sigma`; không gọi pySigma lúc chạy để giữ một ngôn ngữ, nhưng dùng bộ luật SigmaHQ làm tập kiểm: mục tiêu Phase 5 là biên dịch được ≥ 80% luật thuộc các logsource đã có parser, và mỗi lỗi biên dịch có lý do.
- Giá trị trong luật luôn là tham số hoặc literal đã escape bằng hàm của `chquery`; không ghép chuỗi SQL tay.

## 7. Phiên bản luật và chế độ gán

Hai khái niệm tách nhau ([GLOSSARY.md](../../GLOSSARY.md)): **phiên bản luật** là thuộc tính của luật, **chế độ gán** là thuộc tính của gán luật cho một tenant. Một phiên bản đã phát hành có thể đang ở chế độ Cảnh báo với tenant này và Chạy thử với tenant khác.

**Phiên bản luật:**

```mermaid
stateDiagram-v2
    [*] --> Nhap
    Nhap --> Nhap: sửa
    Nhap --> PhatHanh: biên dịch được, test đi kèm xanh
    PhatHanh --> [*]
```

- Phiên bản ở Nháp sửa được và chỉ chạy được qua `…:test` (chạy trên dữ liệu đã có, không gán cho tenant).
- Phiên bản đã Phát hành bất biến. Sửa luật là tạo phiên bản Nháp mới.

**Chế độ gán** (định nghĩa đầy đủ ở 06-10 mục 2.1):

```mermaid
stateDiagram-v2
    [*] --> ChayThu: gán phiên bản đã phát hành
    ChayThu --> TinHieu: người có quyền rule enable duyệt
    ChayThu --> CanhBao: người có quyền rule enable duyệt
    TinHieu --> CanhBao: rule enable
    CanhBao --> TinHieu: hạ chế độ
    TinHieu --> ChayThu: hạ chế độ
    CanhBao --> ChayThu: hạ chế độ, hoặc giới hạn tự hạ (06-10 mục 6)
    ChayThu --> Tat
    TinHieu --> Tat
    CanhBao --> Tat
    Tat --> ChayThu
```

- Gán luật mới, hay đổi phiên bản của một gán, luôn bắt đầu ở Chạy thử.
- Chạy thử: chạy như thật nhưng chỉ ghi tín hiệu `mode = test`, không góp điểm rủi ro, không produce `alert`. Console hiện số kết quả mỗi ngày để người viết luật ước báo sai trước khi nâng chế độ.
- Tránh các từ "Bật cảnh báo", "Live", "Staging": không còn dùng.
- Ngoại lệ theo tenant: danh sách điều kiện loại trừ (máy quản trị, máy quét lỗ hổng) gắn với gán luật, biên dịch thành `AND NOT (...)`.
- Mọi thay đổi luật, phiên bản, gán, ngoại lệ có kiểm toán.

## 8. IoC

| Việc | Chi tiết |
|---|---|
| Nhập | REST (một cái, CSV), sau này MISP/TAXII qua Integration Service. Chuẩn hoá giá trị (IP chuẩn, domain chữ thường, bỏ dấu chấm cuối) |
| Lưu | ClickHouse `siem.ioc` (06-1 mục 6.3), `version` tăng dần theo thời gian ghi; gỡ là ghi dòng `is_deleted=1` |
| Khớp lúc nhận | Normalizer nạp tập hiệu lực của tenant mỗi 60 s (06-5 mục 2.4), gắn `ioc_labels`. Luật tức thời có sẵn `ioc-match` sinh cảnh báo khi `ioc_labels` không rỗng |
| Đối chiếu lùi | Khi tenant có IoC mới, tạo việc trong `detection.backmatch_jobs`; chạy truy vấn `events` của tenant trong 30 ngày với danh sách giá trị mới, theo lô 1.000 giá trị; cảnh báo `origin=ORIGIN_IOC_BACKMATCH` |

## 9. Dữ liệu PostgreSQL

```sql
CREATE SCHEMA IF NOT EXISTS detection;

CREATE TABLE detection.rules (
    rule_id      text PRIMARY KEY CHECK (rule_id ~ '^[a-z0-9][a-z0-9-]{2,63}$'),
    name         text NOT NULL,
    kind         text NOT NULL CHECK (kind IN ('scheduled', 'instant', 'passthrough')),
    source       text NOT NULL CHECK (source IN ('native', 'sigma', 'builtin')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   text NOT NULL
);

CREATE TABLE detection.rule_versions (
    rule_id          text NOT NULL REFERENCES detection.rules,
    version          integer NOT NULL CHECK (version > 0),
    definition       text NOT NULL,                -- YAML Sigma hoặc định nghĩa native
    compiled_sql     text,
    compile_error    text,
    severity         smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
    mitre            text[] NOT NULL DEFAULT '{}',
    interval_seconds integer NOT NULL DEFAULT 60,
    window_seconds   integer NOT NULL DEFAULT 300,
    lookback_seconds integer NOT NULL DEFAULT 3600,
    suppress_seconds integer NOT NULL DEFAULT 600,
    max_results      integer NOT NULL DEFAULT 100,
    created_at       timestamptz NOT NULL DEFAULT now(),
    created_by       text NOT NULL,
    PRIMARY KEY (rule_id, version),
    CHECK ((compiled_sql IS NULL) <> (compile_error IS NULL))
);

CREATE TABLE detection.rule_bindings (
    tenant_id    text NOT NULL,
    rule_id      text NOT NULL,
    rule_version integer NOT NULL,
    mode         text NOT NULL CHECK (mode IN ('off', 'test', 'alert')),
    exceptions   jsonb NOT NULL DEFAULT '[]',
    updated_at   timestamptz NOT NULL DEFAULT now(),
    updated_by   text NOT NULL,
    row_version  bigint NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, rule_id),
    FOREIGN KEY (rule_id, rule_version) REFERENCES detection.rule_versions
);

CREATE TABLE detection.schedule (
    tenant_id    text NOT NULL,
    rule_id      text NOT NULL,
    rule_version integer NOT NULL,
    checkpoint   timestamptz NOT NULL,
    next_run_at  timestamptz NOT NULL,
    leased_by    text,
    leased_until timestamptz,
    last_run_at  timestamptz,
    last_error   text,
    PRIMARY KEY (tenant_id, rule_id),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES detection.rule_bindings ON DELETE CASCADE
);
CREATE INDEX schedule_due_idx ON detection.schedule (next_run_at);
CREATE INDEX schedule_lease_idx ON detection.schedule (tenant_id, leased_until);

-- Trạng thái nén cảnh báo liên tiếp (mục 4). Khác detection.suppressions của 06-10 (do analyst tạo).
CREATE TABLE detection.throttle_state (
    tenant_id    text NOT NULL,
    rule_id      text NOT NULL,
    entity_key   text NOT NULL,
    alert_id     text NOT NULL,
    window_start timestamptz NOT NULL,
    until        timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, rule_id, entity_key)
);

CREATE TABLE detection.gaps (
    tenant_id    text NOT NULL,
    gap_id       uuid NOT NULL,
    rule_id      text NOT NULL,
    rule_version integer NOT NULL,
    window_from  timestamptz NOT NULL,
    window_to    timestamptz NOT NULL,
    reason       text NOT NULL CHECK (reason IN ('query_failed', 'truncated', 'engine_down', 'watermark_stalled')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    resolved_at  timestamptz,
    PRIMARY KEY (tenant_id, gap_id)
);
CREATE INDEX gaps_open_idx ON detection.gaps (tenant_id, rule_id) WHERE resolved_at IS NULL;

CREATE TABLE detection.test_results (
    tenant_id    text NOT NULL,
    rule_id      text NOT NULL,
    rule_version integer NOT NULL,
    result_id    uuid NOT NULL,
    window_start timestamptz NOT NULL,
    entity_key   text NOT NULL,
    event_count  bigint NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, result_id)
);

-- instant_cursor và instant_rulesets của bản 0.1 (MV gom luật) đã bỏ theo ADR-0006:
-- Matcher theo dõi tiến độ bằng offset Kafka, tập luật nằm trong RAM.

CREATE TABLE detection.backmatch_jobs (
    tenant_id    text NOT NULL,
    job_id       uuid NOT NULL,
    ioc_version  bigint NOT NULL,
    status       text NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed')),
    leased_by    text,
    leased_until timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    PRIMARY KEY (tenant_id, job_id)
);
```

## 10. Đo chất lượng (F-07)

| Thành phần | Việc |
|---|---|
| Kịch bản | `loggen` có `ssh-bruteforce`, `port-scan`, `web-attack`, `encoded-powershell`, cộng lưu lượng bình thường; ghi ground truth JSONL (`-truth`) gồm kịch bản, thực thể, khoảng thời gian |
| Dương tính | Mỗi luật có ít nhất một kịch bản phải bắt được, ghi trong `test/detection/cases.yaml` |
| Âm tính | Lưu lượng bình thường 1 giờ (seed cố định) không được sinh cảnh báo của luật đó; số báo sai cho phép mỗi luật ghi trong cùng tệp |
| CI | E2E chạy toàn đường ống, so cảnh báo với ground truth, xuất recall và báo sai theo luật; recall giảm hoặc báo sai tăng so với nhánh chính thì chặn merge |

## 11. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| ClickHouse lỗi `Transient` | Thử lại trong thời hạn thuê; hết thì nhả, lần sau chạy lại cùng cửa sổ; checkpoint không tiến dù lỗi kéo dài; ERROR một lần sau 5 phút (`OutageTracker`) | `siem_detect_job_errors_total{class="transient"}` |
| Lỗi không phải `Transient` 3 lần liên tiếp | Ghi `gaps`, đẩy checkpoint, luật vào trạng thái lỗi, cảnh báo vận hành (mục 3.4) | `siem_detect_gaps_total` |
| Dòng kết quả mang `tenant_id` khác tenant của việc | Bỏ dòng, log ERROR (bug, mục 3.5) | `siem_detect_tenant_mismatch_total` |
| Kafka `alert` không ghi được (`Transient`) | Không lưu checkpoint; cửa sổ được chạy lại | `siem_detect_publish_errors_total` |
| Engine dừng 10 phút | Khi chạy lại, mỗi luật chạy bù theo `max_window` cho tới khi bắt kịp; tiêu chí Phase 5: bắt kịp không mất cảnh báo | `siem_detect_job_lag_seconds` |
| Luật mới biên dịch ra SQL quá nặng | Chạy thử bị giới hạn bởi profile `siem_reader`; vượt giới hạn ghi `compile_error` hoặc `last_error`, không bật được | `siem_detect_rule_limit_hits_total` |
| Watermark đứng yên quá 5 phút | Luật chờ; ghi `gaps` lý do `watermark_stalled`, cảnh báo vận hành | `siem_detect_watermark_age_seconds` |

## 12. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Không mất cửa sổ | Test: kill worker giữa produce và lưu checkpoint → không thiếu cảnh báo, không trùng sau bỏ trùng |
| Không đọc chéo tenant | Test: luật gán cho `acme` không sinh cảnh báo cho `globex` dù `globex` có sự kiện khớp |
| Tenant từ việc (T-20) | Test: luật có `SELECT 'globex' AS tenant_id` bị trình biên dịch từ chối; dòng kết quả giả lập lệch tenant bị bỏ và đếm |
| Lỗi tạm thời không tạo khoảng trống | Test: ClickHouse dừng 20 phút giữa lúc chạy → không có dòng `gaps`, checkpoint không tiến, khi hồi phục chạy bù đủ, đúng một ERROR |
| Nén | Test: đợt brute force cắt qua ranh giới cửa sổ → đúng 1 cảnh báo, `hit_count` 2 |
| Công bằng | Test: `acme` có 500 luật, `globex` có 5 → `globex` vẫn chạy đúng lịch (độ trễ < 2 × interval) |
| Sigma | Bộ luật mẫu từ SigmaHQ biên dịch có báo cáo thành công và lỗi theo lý do |

## 13. Việc còn mở

1. ĐH#3: Sigma có phải ngôn ngữ luật duy nhất; nếu ext_edr cũng dùng Sigma thì chia sẻ bảng mapping trường.
2. VM-3, VM-4 ở HLD.
3. Luật chuỗi nhiều bước (A rồi B trong 10 phút) bằng SQL `windowFunnel` theo lịch, hay chờ Correlation Engine.
4. Giới hạn số luật bật mỗi tenant theo gói dịch vụ.

Khuyến nghị từ [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md), làm khi viết bản LLD Phase 5:

5. Lệch pha lịch `hash(tenant_id, rule_id) mod min(chu kỳ/2, cap)` để nhiều luật cùng chu kỳ không chạy cùng giây (K-13); bất biến cấu hình `lease ≥ timeout truy vấn + biên`, kiểm lúc khởi động (K-14); lát chạy bù lỗi vì kích thước thì chia đôi và nhánh "lần chạy đầu thất bại" (K-15); metric `siem_detect_schedule_lag_seconds` theo tenant làm thước đo NFR độ trễ phát hiện (K-16).
6. Chạy có giới hạn mà không mất thực thể: khi vượt `max_results`, lấy đại diện mới nhất của mỗi thực thể (`LIMIT 1 BY`), đánh dấu lần chạy `partial`; không phủ đủ thì sinh cảnh báo "phủ không đủ" ở mức của luật thay vì cắt im lặng (K-17).
7. Chế độ gán **Tạm dừng** nhớ chế độ trước đó, khác Tắt (K-11); kết quả Chạy thử và tín hiệu ghi thành OCSF Detection Finding (2004) để tra cứu và viết luật trên luật (K-12, quyết cùng 06-10).
8. Đối chiếu lùi IoC (mục 8): chống trùng ba lớp (tập giá trị đã săn, sự kiện đã khớp theo id ổn định, gộp theo IoC và lần thấy cuối), phần dư chuyển sang lần sau và ghi vào lịch sử chạy, kết quả đi cùng đường với cảnh báo thường (K-19).
