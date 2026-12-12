# 06-8. Truy cập, tra cứu, kiểm toán: API Gateway, Identity & Access, Event Search

**HLD cha:** [03 mục 8.6, 8.7, 12, 16](../03-kien-truc-backend.md#86-tra-cứu-lld-06-8)

**Trạng thái:** Bản nháp, cần duyệt trước Phase 4. Thư viện kiểm toán (mục 5) cần duyệt trước Phase 2 vì Registry dùng nó.

**Thay đổi 11/12/2026:** bản đầu. DDL `iam`, `audit`, `search` đã chạy thử trên PostgreSQL 16.

**Thay đổi 12/12/2026 (3):** mục 2.1: người dùng của tenant có ở 1.0 với `alert:read`, `case:read`, `case:comment` (quyền mới, chỉ bình luận), `report:read`; quản trị của tenant vẫn sau 1.0. Sửa theo: D4, ticket `.scratch/phase-0/issues/04-mo-hinh-tenant-va-stride.md`.

**Thay đổi 12/12/2026 (2):** thêm mục 2.4 (tập tenant được cấp tính ở một gói `internal/authz/scope`, dùng chung cho đọc, đếm, xuất và sửa; đóng khi lỗi, không cache lỗi); tiêu chí F-03 phủ cả đường đếm và sửa; mục 8 thêm khuyến nghị nano cho Phase 4. Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md) (K-26) và phiên thống nhất thiết kế ngày 12/12/2026.

**Thay đổi 12/12/2026:** chưa sửa nội dung. Phần của [HLD 0.2](../03-kien-truc-backend.md) chưa áp vào tài liệu này: mục 2.1, quyền mới `suppression:create`, `content:publish` (06-10 mục 5, 06-9 mục 6); mục 3.1 và việc mở về tìm văn bản, `tokenbf_v1` → text index với `hasAllTokens`, `hasAnyTokens` (HLD mục 13, VM-11); mục 3, trang thực thể theo tenant (06-10 mục 4).

---

## 1. Mục tiêu và ranh giới

- **API Gateway:** TLS biên cho console và API, định tuyến `/v1`, gọi Identity & Access ở mỗi yêu cầu, xoá header giả mạo, hạn mức theo chủ thể. Không có logic nghiệp vụ.
- **Identity & Access:** người dùng, mật khẩu, MFA, phiên phía server, token API, vai trò gắn với tập tenant, quyết định phân quyền, API kiểm toán, niêm phong kiểm toán.
- **Event Search:** nhận truy vấn có cấu trúc, dựng SQL an toàn, chạy với giới hạn, quản lý việc nền và xuất, ghi kiểm toán mọi lần tra cứu.
- **Thư viện kiểm toán** `internal/platform/audit`: mọi dịch vụ dùng để ghi kiểm toán trong cùng giao dịch.

## 2. Phân quyền

### 2.1 Vai trò

| Vai trò | Quyền chính | Phạm vi |
|---|---|---|
| Quản trị nền tảng | `tenant:admin`, `user:admin`, `audit:read`, `source:admin` | mọi tenant |
| Trưởng ca SOC | `case:*`, `alert:read`, `search:run`, `export:run`, `rule:enable` | tenant được gán |
| Analyst | `case:read`, `case:write`, `alert:read`, `search:run` | tenant được gán |
| Người viết luật | `rule:read`, `rule:write`, `search:run` | tenant được gán (chạy thử) |
| Người dùng của tenant | `alert:read`, `case:read`, `case:comment`, `report:read` | đúng một tenant, có ở 1.0 ([D4 mục 2.1](../04-mo-hinh-tenant.md#21-ma-trận-theo-chủ-thể)) |
| Quản trị của tenant | `source:admin`, `user:admin` trong tenant của mình | một tenant (sau 1.0, cổng tự phục vụ, ĐH#11) |

Quyết định = có `role_binding` của chủ thể cho tenant đích mà vai trò chứa quyền được hỏi. Quyền nhạy cảm (`export:run`, `user:admin`, `tenant:admin`) yêu cầu phiên đã xác minh MFA trong 12 giờ gần nhất **(tạm)**.

### 2.2 Đăng nhập và phiên

| Việc | Quy tắc |
|---|---|
| Mật khẩu | argon2id (m=64 MiB, t=3, p=2 **(tạm)**), tối thiểu 12 ký tự, kiểm danh sách mật khẩu lộ cục bộ |
| MFA | TOTP (RFC 6238) bắt buộc với mọi người dùng nội bộ; mã khôi phục dùng một lần, lưu băm. WebAuthn ở phase sau |
| Khoá tài khoản | 5 lần sai trong 15 phút → chậm dần theo cấp số; 20 lần → khoá, cần quản trị mở |
| Phiên | Token 32 byte ngẫu nhiên trong cookie `__Host-siem_session`; lưu SHA-256 của token; hết hạn sau 30 phút không hoạt động hoặc 12 giờ tuyệt đối |
| CSRF | Token CSRF gắn với phiên, header `X-CSRF-Token` với phương thức ghi |
| Token API | Tiền tố `sat_`, gắn một chủ thể, tập quyền con, tập tenant con, hạn ≤ 1 năm; lưu băm |
| Đăng xuất, thu hồi | Xoá dòng phiên; cache quyết định ở gateway tối đa 5 s nên thu hồi có hiệu lực trong 5 s |

### 2.3 Gateway

Envoy với bộ lọc `ext_authz` (gRPC) **(tạm, ADR ở Phase 4)**. Cấu hình route sinh từ OpenAPI (`x-siem-permission`), nên không có route nào thiếu quyền. Trình tự ở [HLD mục 8.6](../03-kien-truc-backend.md#86-tra-cứu-lld-06-8); principal chuyển xuống bằng JWS ở [06-3 mục 2.3](06-3-giao-dien-api.md#23-identity--access).

### 2.4 Tập tenant được cấp

Mọi đường chạm dữ liệu của tenant (đọc, đếm, thống kê, xuất, sửa) lấy tập tenant được cấp của principal từ **một** gói, `internal/authz/scope`. Không dịch vụ nào tự viết lại vị từ tenant.

```go
// Scope là tập tenant một principal được dùng cho một quyền.
// Chỉ tạo được qua Resolver; giá trị rỗng nghĩa là không được gì.
type Scope struct{ /* tenant.ID đã xác minh */ }

type Resolver interface {
    // Lỗi khi không xác định được quyền: người gọi trả 503, không đoán.
    Resolve(ctx context.Context, p Principal, perm Permission) (Scope, error)
}
```

| Quy tắc | Lý do |
|---|---|
| Một vị từ cho đọc, đếm, xuất và sửa của alert, case, tín hiệu, việc tra cứu nền | nano từng lọc đúng đường đọc nhưng quên đường đếm và đường sửa, thành lỗi đọc chéo và IDOR (báo cáo nano mục 5.3) |
| PostgreSQL hay Identity & Access lỗi → `Resolve` trả lỗi, người gọi trả `503` | Đóng khi lỗi: không bao giờ trả về tập rỗng "tạm" hay tập cũ quá hạn |
| Chỉ cache kết quả thành công, tối đa 5 s (mục 2.2); không cache lỗi | Cache một lỗi sẽ kéo dài sự cố sau khi PostgreSQL đã hồi phục; cache một tập rỗng do lỗi sẽ thành từ chối dính |
| Thao tác theo id (`PATCH /v1/alerts/{id}`) nạp bản ghi rồi kiểm `tenant_id` của bản ghi thuộc `Scope`; không thuộc thì `404` | Không để lộ việc id tồn tại ở tenant khác |
| Hàm truy cập dữ liệu nhận `Scope` hoặc `tenant.ID` đã lấy từ `Scope`, không nhận danh sách tenant dạng chuỗi | Kiểu dữ liệu ngăn bỏ qua bước kiểm (quy-tac-code mục 8) |

## 3. Event Search

### 3.1 Ngôn ngữ truy vấn

Client gửi đối tượng JSON có cấu trúc, không gửi SQL:

```json
{
  "tenants": ["acme"],
  "time_range": {"from": "2026-11-25T09:00:00Z", "to": "2026-11-25T11:00:00Z"},
  "filter": {
    "and": [
      {"field": "src_endpoint.ip", "op": "eq", "value": "45.9.1.2"},
      {"not": {"field": "class_uid", "op": "eq", "value": 3002}}
    ]
  },
  "text": "powershell",
  "fields": ["time", "class_uid", "device.hostname", "user.name", "raw_data"],
  "sort": "time_desc",
  "limit": 100
}
```

| Thành phần | Quy tắc |
|---|---|
| `tenants` | Bắt buộc; phải là tập con của tenant được cấp (lấy từ principal, không tin client) |
| `time_range` | Bắt buộc; tối đa 24 giờ cho truy vấn đồng bộ; xa hơn thì thành việc nền |
| `field` | Chỉ trường trong danh mục: trường có cột trích (dùng cột) hoặc đường dẫn OCSF được phép (dùng `JSONExtract*` trên `ocsf_json`). Trường lạ → `400` |
| `op` | `eq`, `neq`, `in`, `prefix`, `contains`, `cidr`, `gt`, `gte`, `lt`, `lte`, `exists` |
| `text` | Tìm từ khoá trên `raw_data` bằng `hasToken` (dùng index `tokenbf_v1`) hoặc `ILIKE` khi không phải từ đơn **(tạm, ĐH#12)** |
| `limit` | Tối đa 1.000 dòng một trang; trang sau qua con trỏ |

Bộ dựng SQL nằm ở `internal/search/sqlbuild`; mọi giá trị là tham số `{pN:Type}`, tên cột lấy từ danh mục cố định, không từ chuỗi client. Kết quả trả theo hợp đồng đọc (06-1 mục 7).

### 3.2 Giới hạn

| Giới hạn | Mặc định **(tạm)** | Ở đâu |
|---|---|---|
| Thời gian chạy | 30 s đồng bộ, 15 phút việc nền | `max_execution_time` |
| Số dòng đọc | 2 tỉ | `max_rows_to_read` |
| Bộ nhớ | 8 GB mỗi truy vấn | `max_memory_usage` |
| Truy vấn đồng thời | 3 mỗi người dùng, 10 mỗi tenant | Event Search, bộ đếm trong Redis hoặc PostgreSQL **(tạm)** |
| Việc nền đang chạy | 2 mỗi người dùng | `search.jobs` |
| Xuất | 1 triệu dòng mỗi lần, có kiểm toán riêng | `export:run` |

Trước khi chạy, Event Search hỏi `EXPLAIN ESTIMATE`; ước lượng vượt ngưỡng đọc của truy vấn đồng bộ thì trả `202` kèm việc nền.

### 3.3 Việc nền

Bảng `search.jobs`; worker nhận việc bằng thuê có hạn như Detection (06-6 mục 3.1). Kết quả ghi Parquet hoặc NDJSON nén vào object storage (lab: thư mục cục bộ), giữ 24 giờ, đọc qua `GET /v1/search/jobs/{job}/results` theo trang. Chỉ người tạo việc (hoặc Trưởng ca có cùng tenant) đọc được kết quả.

## 4. Kiểm toán

### 4.1 Ghi gì

| Nhóm | Hành động |
|---|---|
| Phiên | đăng nhập thành công, thất bại, MFA sai, đăng xuất, khoá tài khoản |
| Quyền | tạo hoặc sửa người dùng, gán vai trò, tạo hoặc thu hồi token |
| Cấu hình | tenant, nguồn, thông tin xác thực nguồn, luật, gán luật, ngoại lệ, IoC, quy tắc thông báo |
| Dữ liệu | mọi truy vấn Event Search (câu truy vấn, tenant, số dòng trả về, thời gian chạy), mọi lần xuất, mọi khôi phục |
| Vụ việc | chuyển trạng thái, phân công, đóng |
| Bị từ chối | mọi quyết định `deny` của Identity & Access (gom theo phút để không thành lũ) |

### 4.2 Chỉ thêm và chuỗi băm

- Role dịch vụ chỉ có `INSERT` trên `audit.audit_log`; không ai có `UPDATE`, `DELETE` trừ role bảo trì dùng cho xoá theo thời gian lưu, và việc đó cũng ghi kiểm toán.
- Niêm phong theo ngày: mỗi ngày (UTC) việc `audit-seal` của Identity & Access đọc các dòng của ngày trước theo `seq`, tính `hash_n = SHA-256(hash_{n-1} || canonical_json(dòng))` cho từng tenant, lưu `audit.audit_seals` (tenant, ngày, số dòng, `seq` đầu cuối, băm cuối, băm của niêm phong hôm trước), và ghi bản niêm phong ra object storage có khoá đối tượng (object lock) ở profile chuẩn.
- `siemctl audit verify --tenant acme --from … --to …` tính lại và so; lệch là sự cố an ninh.

### 4.3 Thư viện

```go
// audit.Record ghi một dòng kiểm toán bằng chính giao dịch tx của thay đổi.
// Gọi trước khi commit; lỗi ghi kiểm toán làm hỏng cả giao dịch.
func Record(ctx context.Context, tx pgx.Tx, e Entry) error

type Entry struct {
    TenantID   string         // "platform" cho hành động cấp nền tảng
    Actor      Actor          // lấy từ principal trong ctx
    Action     string         // ví dụ "case.transition"
    TargetType string
    TargetID   string
    Outcome    Outcome        // Success, Denied, Error
    Details    map[string]any // không chứa bí mật; thư viện từ chối khoá có tên password, token, secret
}
```

Event Search ghi kiểm toán qua cùng thư viện vào giao dịch của `search.queries` (lịch sử truy vấn), xong mới trả kết quả.

## 5. Dữ liệu PostgreSQL

```sql
CREATE SCHEMA IF NOT EXISTS iam;
CREATE SCHEMA IF NOT EXISTS audit;
CREATE SCHEMA IF NOT EXISTS search;

CREATE TABLE iam.users (
    user_id         uuid PRIMARY KEY,
    email           text NOT NULL UNIQUE,
    display_name    text NOT NULL,
    password_hash   text NOT NULL,
    totp_secret_enc bytea,                      -- mã hoá bằng khoá ngoài DB
    status          text NOT NULL CHECK (status IN ('active', 'locked', 'disabled')),
    failed_logins   integer NOT NULL DEFAULT 0,
    locked_until    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    row_version     bigint NOT NULL DEFAULT 1
);

CREATE TABLE iam.roles (
    role_id     text PRIMARY KEY,
    permissions text[] NOT NULL
);

CREATE TABLE iam.role_bindings (
    user_id    uuid NOT NULL REFERENCES iam.users ON DELETE CASCADE,
    role_id    text NOT NULL REFERENCES iam.roles,
    tenant_id  text NOT NULL,                  -- '*' nghĩa là mọi tenant, chỉ cho Quản trị nền tảng
    granted_by text NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id, tenant_id)
);
CREATE INDEX role_bindings_tenant_idx ON iam.role_bindings (tenant_id);

CREATE TABLE iam.sessions (
    session_id   uuid PRIMARY KEY,
    token_sha256 text NOT NULL UNIQUE,
    user_id      uuid NOT NULL REFERENCES iam.users ON DELETE CASCADE,
    mfa_at       timestamptz,
    csrf_token   text NOT NULL,
    client_ip    inet,
    user_agent   text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX sessions_user_idx ON iam.sessions (user_id);

CREATE TABLE iam.recovery_codes (
    user_id     uuid NOT NULL REFERENCES iam.users ON DELETE CASCADE,
    code_sha256 text NOT NULL,
    used_at     timestamptz,
    PRIMARY KEY (user_id, code_sha256)
);

CREATE TABLE iam.api_tokens (
    token_id     uuid PRIMARY KEY,
    token_sha256 text NOT NULL UNIQUE,
    owner_id     uuid NOT NULL REFERENCES iam.users,
    name         text NOT NULL,
    permissions  text[] NOT NULL,
    tenants      text[] NOT NULL,
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    last_used_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit.audit_log (
    seq         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    audit_id    uuid NOT NULL UNIQUE,
    tenant_id   text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_type  text NOT NULL CHECK (actor_type IN ('user', 'api_token', 'service')),
    actor_id    text NOT NULL,
    action      text NOT NULL,
    target_type text NOT NULL,
    target_id   text,
    outcome     text NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    request_id  text,
    client_ip   inet,
    details     jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_tenant_time_idx ON audit.audit_log (tenant_id, occurred_at);

CREATE TABLE audit.audit_seals (
    tenant_id      text NOT NULL,
    day            date NOT NULL,
    row_count      bigint NOT NULL,
    first_seq      bigint,
    last_seq       bigint,
    chain_hash     text NOT NULL,
    prev_seal_hash text,
    sealed_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, day)
);

CREATE TABLE search.queries (
    tenant_scope text[] NOT NULL,
    query_id     uuid PRIMARY KEY,
    subject_id   text NOT NULL,
    query        jsonb NOT NULL,
    rows_read    bigint,
    rows_returned bigint,
    duration_ms  integer,
    outcome      text NOT NULL CHECK (outcome IN ('ok', 'limit', 'error', 'denied')),
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE search.jobs (
    job_id       uuid PRIMARY KEY,
    subject_id   text NOT NULL,
    tenants      text[] NOT NULL,
    query        jsonb NOT NULL,
    kind         text NOT NULL CHECK (kind IN ('search', 'export')),
    status       text NOT NULL CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    leased_by    text,
    leased_until timestamptz,
    result_uri   text,
    rows         bigint,
    error        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz,
    expires_at   timestamptz NOT NULL
);
CREATE INDEX jobs_queue_idx ON search.jobs (status, created_at) WHERE status IN ('queued', 'running');
```

`iam.role_bindings.tenant_id`, `search.jobs.tenants` không có khoá ngoại sang `registry.tenants` vì khác schema sở hữu; Registry gửi sự kiện xoá tenant qua outbox để IAM dọn.

## 6. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| Identity & Access không trả lời | Gateway từ chối (`503`), không mở cửa khi lỗi | `envoy ext_authz` metric, cảnh báo `AuthzUnavailable` |
| `scope.Resolve` lỗi trong dịch vụ (PostgreSQL mất) | `503`, không cache, không dùng tập cũ quá 5 s (mục 2.4) | `siem_authz_scope_errors_total` |
| Ghi kiểm toán lỗi | Hành động bị huỷ, trả `500` | `siem_audit_write_errors_total` |
| Truy vấn vượt giới hạn | `422` có loại giới hạn, gợi ý thu hẹp hoặc chạy nền | `siem_search_rejected_total{reason}` |
| ClickHouse quá tải | Event Search trả `503` + `Retry-After`, không xếp hàng vô hạn | `siem_search_seconds` |
| Niêm phong ngày lệch | Cảnh báo an ninh đỏ, không tự sửa | `siem_audit_seal_mismatch_total` |

## 7. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Cách ly (F-03) | Bộ test: người dùng chỉ có `acme` thử đọc `globex` qua mọi điểm cuối có tenant, qua Event Search với `tenants=["globex"]`, qua việc nền của người khác, qua con trỏ trang của truy vấn khác → 100% rỗng hoặc `403`/`404`. Bộ test phủ cả đường **đếm** (số cảnh báo, thống kê theo luật) và đường **sửa** theo id (đổi trạng thái cảnh báo, gán case) |
| Đóng khi lỗi | Test: PostgreSQL dừng giữa phiên → mọi điểm cuối có tenant trả `503`; PostgreSQL hồi phục → trả lời đúng ngay lần gọi sau, không chờ cache lỗi hết hạn |
| Không SQL từ client | Fuzz bộ dựng SQL với giá trị độc (dấu nháy, `--`, `\`, Unicode) → SQL sinh ra luôn tham số hoá; có test giá trị không bao giờ xuất hiện trong chuỗi SQL |
| Kiểm toán | 100% điểm cuối ghi dữ liệu và mọi truy vấn có dòng kiểm toán (test quét route từ OpenAPI) |
| Phiên | Test cookie thiếu `Secure`/`HttpOnly` làm CI đỏ; test phiên hết hạn |
| Hiệu năng | Truy vấn 24 giờ một tenant p95 < 3 s trên dữ liệu chuẩn (NFR-06) |

## 8. Việc còn mở

1. Envoy hay cổng Go (`net/http/httputil.ReverseProxy` + middleware): chốt bằng ADR ở đầu Phase 4.
2. Bộ đếm truy vấn đồng thời: PostgreSQL advisory lock hay thêm Redis. Tránh thêm thành phần nếu PostgreSQL đủ.
3. SSO OIDC/SAML cho khách doanh nghiệp: sau 1.0.
4. ĐH#12: tìm văn bản tự do có đủ nhanh với `tokenbf_v1`, hay cần index văn bản mới của ClickHouse. Đo thêm `text(tokenizer = splitByNonAlpha)` trên `lower(raw_data)` (K-4 của [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md), RFC-0001).

Khuyến nghị từ [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md), làm khi viết bản LLD Phase 4:

5. Giới hạn độ sâu lồng `and`/`or`/`not` và số nút của bộ lọc JSON (mục 3.1) trước khi dựng SQL (K-23).
6. Thay "3 mỗi người dùng, 10 mỗi tenant" (mục 3.2) bằng hàng đợi công bằng: ngân sách chờ do client gửi, chia lượt theo (tenant, người dùng), permit là lease có hạn, truy vấn của Detection không xếp hàng, `429` kèm `Retry-After` khi hết ngân sách (K-24). Giới hạn theo principal, không theo IP.
7. Dùng lại kết quả việc nền khi cửa sổ đã ổn định (việc chạy xong sau `to` + thời gian ân hạn đến muộn), khoá gồm truy vấn chuẩn hoá và tập tenant được cấp (K-25).
8. Kiểm toán hai lớp: sự kiện quan trọng về bảo mật ghi PostgreSQL trước rồi mới tới kho, có outbox thử lại; sự kiện thường không vào PostgreSQL để không bị dùng làm ngập control plane (K-39).
