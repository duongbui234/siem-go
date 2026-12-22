# 06-3. Giao diện API

**HLD cha:** [03 mục 11](../03-kien-truc-backend.md#11-giao-tiếp-giữa-các-thành-phần)

**Trạng thái:** Bản nháp

**Thay đổi 22/12/2026:** mục 3.2 trỏ tới hình dạng phản hồi của `GET /v1/alerts` bản Phase 1 ở 06-7 mục 3.2; quy ước không đổi. Sửa theo: ticket `.scratch/phase-1/issues/09-alertcase-va-api-canh-bao.md`.

**Thay đổi 11/12/2026:** bản đầu. Protobuf đã biên dịch thử bằng `protoc` (bản đi kèm `grpcio-tools`, protobuf 7.36), cùng các tệp của 06-1.

**Thay đổi 12/12/2026 (2):** `RegistryService` thêm `ReportApplied` và `allowed_parsers`, trạng thái `SOURCE_STATUS_REMOVED`; `DELETE …/sources/{source}` là gỡ (xoá mềm); thu hồi thông tin xác thực trả `202` kèm `effective`. Sửa theo: [báo cáo nano](../nghien-cuu/2026-12-12-nano-kien-truc-va-y-tuong.md), 06-4 mục 5.3–5.5.

**Thay đổi 12/12/2026:** chưa sửa nội dung. Phần của [HLD 0.2](../03-kien-truc-backend.md) chưa áp vào tài liệu này: mục 2, thêm `ContentService` (06-9 mục 9) và `SuppressionService` (06-10 mục 5), `go_package` sang `gen/…` (HLD mục 18); mục 3.2, thêm điểm cuối nội dung (06-9 mục 9), trang thực thể (06-10 mục 4), suppression; mục 3.3, thêm OTLP/HTTP logs (06-11 mục 2.1).

---

## 1. Mục tiêu và ranh giới

Quy ước chung cho mọi giao diện đồng bộ: gRPC giữa các dịch vụ, REST cho Web Console và khách dùng API, REST nhận log trên Ingest Gateway. Giao diện bất đồng bộ (Kafka) ở 06-1. Đặc tả OpenAPI đầy đủ nằm ở `api/openapi/v1.yaml` khi bắt đầu Phase 4; tài liệu này chốt quy ước và danh sách điểm cuối.

## 2. gRPC nội bộ

### 2.1 Quy ước

- mTLS bắt buộc; phía nhận kiểm tên dịch vụ trong SAN chứng chỉ khớp danh sách được gọi phương thức đó.
- Mọi lời gọi có deadline (mặc định 2 s, `WatchSources` là luồng dài, gửi heartbeat 15 s).
- Lỗi dùng mã gRPC chuẩn; chi tiết trong `google.rpc.ErrorInfo` với `reason` dạng `SOURCE_NOT_FOUND`.
- Retry chỉ cho `UNAVAILABLE` và `DEADLINE_EXCEEDED` với phương thức chỉ đọc; backoff mũ, tối đa 3 lần.

### 2.2 Registry

```protobuf
// api/proto/siem/registry/v1/registry.proto
syntax = "proto3";

package siem.registry.v1;

option go_package = "github.com/duongbui234/mini-siem/api/gen/siem/registry/v1;registryv1";

import "siem/ingest/v1/ingest.proto";

service RegistryService {
  // Ingest Gateway gọi khi có kết nối mới (kết quả được cache).
  rpc ResolveIdentity(ResolveIdentityRequest) returns (ResolveIdentityResponse);
  rpc GetSourceConfig(GetSourceConfigRequest) returns (SourceConfig);
  // Luồng thay đổi từ một revision; dùng để cập nhật cache và thu hồi ngay.
  rpc WatchSources(WatchSourcesRequest) returns (stream RegistryChange);
  // Gateway báo revision đã áp vào cache, mỗi 2 s và ngay sau mỗi thay đổi;
  // Registry dùng nó để tính hiệu lực của thu hồi (06-4 mục 5.5).
  rpc ReportApplied(ReportAppliedRequest) returns (ReportAppliedResponse);
}

message ReportAppliedRequest {
  string gateway_id = 1;
  uint64 applied_revision = 2;
}

message ReportAppliedResponse {}

message ResolveIdentityRequest {
  oneof identity {
    string cert_fingerprint_sha256 = 1;   // hex, của chứng chỉ client
    string token_sha256 = 2;              // băm của token ingest, gateway không gửi token gốc
    string peer_ip = 3;                   // UDP và TCP thường
  }
  uint32 listener_port = 4;
  siem.ingest.v1.Channel channel = 5;
}

message ResolveIdentityResponse {
  SourceConfig source = 1;
  TenantConfig tenant = 2;
}

message GetSourceConfigRequest {
  string tenant_id = 1;
  string source_id = 2;
}

enum SourceStatus {
  SOURCE_STATUS_UNSPECIFIED = 0;
  SOURCE_STATUS_ACTIVE = 1;
  SOURCE_STATUS_DISABLED = 2;
  SOURCE_STATUS_REMOVED = 3;               // đã gỡ: mọi danh tính bị từ chối, source_id không cấp lại
}

message SourceConfig {
  string tenant_id = 1;
  string source_id = 2;
  string display_name = 3;
  string kind = 4;                         // ví dụ linux-syslog, nginx, sysmon, cef-firewall, ext-edr
  repeated siem.ingest.v1.Channel allowed_channels = 5;
  string parser = 6;                       // tên parser hoặc "auto" (chỉ chọn trong allowed_parsers)
  string parser_version = 7;               // rỗng là bản mới nhất đã phát hành
  string timezone = 8;                     // IANA, dùng cho RFC 3164
  uint32 max_record_bytes = 9;
  uint32 eps_limit = 10;                   // 0 là dùng hạn mức tenant
  uint32 expected_interval_seconds = 11;   // im lặng quá thì cảnh báo
  bool trusted_proxy = 12;
  SourceStatus status = 13;
  uint64 revision = 14;
  repeated string allowed_parsers = 15;    // bắt buộc khác rỗng khi parser = "auto" (06-4 mục 5.3)
}

message TenantConfig {
  string tenant_id = 1;
  uint32 storage_class = 2;
  uint32 hot_days = 3;
  uint32 retention_days = 4;
  uint32 eps_limit = 5;
  uint64 bytes_per_second_limit = 6;
  uint32 max_connections = 7;
  bool suspended = 8;
  uint64 revision = 9;
}

message WatchSourcesRequest {
  uint64 since_revision = 1;
}

message RegistryChange {
  uint64 revision = 1;
  oneof change {
    SourceConfig source_upserted = 2;
    SourceRef source_removed = 3;
    TenantConfig tenant_upserted = 4;
    CredentialRevoked credential_revoked = 5;
  }
  bool heartbeat = 6;
}

message SourceRef {
  string tenant_id = 1;
  string source_id = 2;
}

message CredentialRevoked {
  string tenant_id = 1;
  string source_id = 2;
  string cert_fingerprint_sha256 = 3;
  string token_sha256 = 4;
}
```

`revision` tăng đơn điệu toàn cục (sequence PostgreSQL). Client mất luồng thì nối lại với `since_revision` cuối cùng đã thấy; Registry giữ nhật ký thay đổi 24 giờ, quá thì trả `OUT_OF_RANGE` và client tải lại toàn bộ.

### 2.3 Identity & Access

API Gateway (Envoy) gọi `envoy.service.auth.v3.Authorization/Check` theo giao thức `ext_authz` chuẩn của Envoy; Identity & Access cài giao thức đó và chuyển sang quyết định nội bộ dưới đây. Dịch vụ khác (ví dụ Event Search cần biết danh sách tenant của một việc nền) gọi `AuthzService` trực tiếp.

```protobuf
// api/proto/siem/iam/v1/authz.proto
syntax = "proto3";

package siem.iam.v1;

option go_package = "github.com/duongbui234/mini-siem/api/gen/siem/iam/v1;iamv1";

service AuthzService {
  rpc Check(CheckRequest) returns (CheckResponse);
}

message CheckRequest {
  oneof credential {
    string session_token = 1;
    string api_token = 2;
  }
  string permission = 3;                  // ví dụ case:write, lấy từ bảng định tuyến
  repeated string target_tenants = 4;
  string client_ip = 5;
  string request_id = 6;
}

enum SubjectType {
  SUBJECT_TYPE_UNSPECIFIED = 0;
  SUBJECT_TYPE_USER = 1;
  SUBJECT_TYPE_API_TOKEN = 2;
  SUBJECT_TYPE_SERVICE = 3;
}

message Principal {
  string subject_id = 1;
  SubjectType subject_type = 2;
  string display_name = 3;
  repeated string tenants = 4;            // tenant được cấp cho permission đang hỏi
  string session_id = 5;
  bool mfa_verified = 6;
}

message CheckResponse {
  bool allowed = 1;
  string deny_reason = 2;                 // UNAUTHENTICATED, MFA_REQUIRED, FORBIDDEN, TENANT_FORBIDDEN
  Principal principal = 3;
  string principal_jws = 4;               // Envoy chuyển xuống dịch vụ trong header x-siem-principal
  uint32 cache_ttl_seconds = 5;
}
```

**Principal chuyển xuống dịch vụ:** header `x-siem-principal` chứa JWS ký bằng khoá của Identity & Access (Ed25519, hạn 60 s), gồm `sub`, `typ`, `tenants`, `sid`, `rid` (request id). Envoy xoá mọi header `x-siem-*` client gửi lên trước khi gọi `ext_authz`. Dịch vụ phía sau kiểm chữ ký và hạn, rồi kiểm lại tenant trong đường dẫn nằm trong `tenants`. Ký thay vì tin mạng nội bộ để một dịch vụ nội bộ bị chiếm không tự xưng được là người dùng khác.

## 3. REST công khai

### 3.1 Quy ước

| Chủ đề | Quy ước |
|---|---|
| Phiên bản | Tiền tố `/v1`. Thêm trường là tương thích; xoá hay đổi nghĩa trường thì sang `/v2`, giữ `/v1` ít nhất 6 tháng |
| Tenant | Tài nguyên của tenant nằm dưới `/v1/tenants/{tenant}/...`. Danh sách nhiều tenant (hàng đợi vụ việc của SOC) dùng tham số `tenant` lặp lại, mặc định là mọi tenant được cấp |
| Xác thực | Console: cookie phiên `__Host-siem_session`, kèm header `X-CSRF-Token` với phương thức ghi. API: `Authorization: Bearer <token>` |
| Định dạng | JSON UTF-8, `snake_case`, thời gian RFC 3339 UTC có mili giây, định danh dạng chuỗi |
| Lỗi | `application/problem+json` theo RFC 9457 |
| Phân trang | Con trỏ: `?limit=` (mặc định 50, tối đa 500) và `?cursor=`; phản hồi có `next_cursor`, rỗng khi hết. Con trỏ mờ, có chữ ký, hạn 1 giờ |
| Lọc và sắp | Tham số tường minh theo từng điểm cuối, không có ngôn ngữ lọc chung trên REST (trừ Event Search) |
| Idempotency | `Idempotency-Key` bắt buộc với `POST` tạo tài nguyên hoặc gây tác dụng phụ; lưu 24 giờ theo (tenant, chủ thể, khoá); gửi lại cùng khoá khác nội dung thì `422` |
| Khoá lạc quan | Tài nguyên sửa được có `ETag`; `PATCH` cần `If-Match`, lệch thì `412` |
| Hạn mức | Header `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`; vượt thì `429` + `Retry-After` |
| Truy vết | Header `X-Request-Id` trả về mọi phản hồi, nằm trong dòng kiểm toán |

Ví dụ lỗi:

```json
{
  "type": "urn:siem:problem:tenant-forbidden",
  "title": "Không có quyền trên tenant",
  "status": 403,
  "detail": "Tài khoản không được cấp quyền case:write trên tenant globex",
  "instance": "/v1/tenants/globex/cases/0193b0c4-1f2e-7a3b-9c4d-5e6f7a8b9c0d",
  "request_id": "0193b0c4-2a1b-7c3d-8e4f-5a6b7c8d9e0f"
}
```

### 3.2 Điểm cuối

Cột Quyền là giá trị `x-siem-permission` trong OpenAPI, API Gateway dùng nó khi gọi `Check`.

| Nhóm | Phương thức và đường dẫn | Quyền | Dịch vụ | Phase |
|---|---|---|---|---|
| Phiên | `POST /v1/auth/login`, `POST /v1/auth/mfa`, `POST /v1/auth/logout`, `GET /v1/me` | công khai hoặc phiên | IAM | 4 |
| Tenant | `GET, POST /v1/tenants`; `GET, PATCH /v1/tenants/{tenant}` | `tenant:admin` | Registry | 2 |
| Nguồn | `GET, POST /v1/tenants/{tenant}/sources`; `GET, PATCH, DELETE …/sources/{source}` (`DELETE` là gỡ, 06-4 mục 5.4) | `source:admin` | Registry | 2 |
| Thông tin xác thực nguồn | `POST …/sources/{source}/credentials` (token trả một lần); `GET …/credentials/{id}` (`effective`, `effective_at`); `POST …/credentials/{id}:revoke` (`202` kèm `revision`, `effective`, 06-4 mục 5.5) | `source:admin` | Registry | 2 |
| Sức khoẻ nguồn | `GET …/sources/{source}/health` | `source:read` | Registry | 2 |
| Tra cứu | `POST /v1/tenants/{tenant}/search` | `search:run` | Event Search | 4 |
| Việc tra cứu nền | `POST /v1/search/jobs`; `GET /v1/search/jobs/{job}`; `GET …/jobs/{job}/results`; `DELETE …/jobs/{job}` | `search:run` | Event Search | 4 |
| Xuất | `POST /v1/search/jobs/{job}:export` | `export:run` | Event Search | 4 |
| Luật | `GET, POST /v1/rules`; `POST /v1/rules:import-sigma`; `GET /v1/rules/{rule}/versions` | `rule:read`, `rule:write` | Detection | 5 |
| Chạy thử luật | `POST /v1/rules/{rule}/versions/{version}:test` | `rule:write` | Detection | 5 |
| Gán luật cho tenant | `PUT /v1/tenants/{tenant}/rule-bindings/{rule}` (chế độ, phiên bản, ngoại lệ) | `rule:enable` | Detection | 5 |
| IoC | `GET, POST /v1/tenants/{tenant}/iocs`; `POST …/iocs:import` | `ioc:write` | Detection | 5 |
| Cảnh báo | `GET /v1/alerts`; `GET /v1/tenants/{tenant}/alerts/{alert}` | `alert:read` | Alert & Case | 1 (đọc tối thiểu), 6 |
| Vụ việc | `GET /v1/cases`; `POST /v1/tenants/{tenant}/cases`; `GET, PATCH …/cases/{case}` | `case:read`, `case:write` | Alert & Case | 6 |
| Thao tác vụ việc | `POST …/cases/{case}:assign`; `POST …/cases/{case}:transition`; `POST …/cases/{case}/notes`; `POST …/cases/{case}/evidence` | `case:write` | Alert & Case | 6 |
| Người dùng | `GET, POST /v1/users`; `PUT /v1/users/{user}/role-bindings` | `user:admin` | IAM | 4 |
| Token API | `GET, POST /v1/api-tokens`; `POST /v1/api-tokens/{id}:revoke` | `token:admin` | IAM | 4 |
| Kiểm toán | `GET /v1/audit` | `audit:read` | IAM | 4 |
| Đối soát ext_edr | `GET /v1/integrations/ext-edr/reconciliation` | `integration:ext-read` | Alert & Case | 6 |

Phase 1 dùng `GET /v1/alerts` với token tĩnh trong cấu hình thay cho IAM (TD-04 ở kế hoạch triển khai); phản hồi, con trỏ và mã lỗi ở [06-7 mục 3.2](06-7-canh-bao-vu-viec.md#32-get-v1alerts-phase-1).

### 3.3 Nhận log qua HTTP

Trên Ingest Gateway, tên miền và cổng riêng, không đi qua API Gateway (tải và cách xác thực khác).

| Điểm cuối | Thân | Xác thực | Phản hồi |
|---|---|---|---|
| `POST /v1/ingest/events` | NDJSON, mỗi dòng một bản ghi (chuỗi JSON thô hoặc đối tượng `{"message": …}`), tối đa 5 MiB, `Content-Encoding: gzip` được phép | mTLS hoặc `Authorization: Bearer <token ingest>` | `202 {"accepted": n}` sau khi Kafka xác nhận; `400`, `413`, `429`, `503` |
| `POST /v1/ingest/seq` | Như trên, có header `X-Siem-Queue-Epoch`, mỗi dòng có `seq` | Như trên | Như trên, kèm `last_seq` |
| `POST /v1/ingest/ext-edr/alerts` | Hợp đồng 06-2 | mTLS | Ở 06-2 mục 6 |

`Idempotency-Key` bắt buộc với `/v1/ingest/events`; nó vào công thức `event_id`, gateway không lưu khoá.

## 4. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Protobuf | `buf lint` sạch với cấu hình mặc định `STANDARD`; `buf breaking` bật trong CI |
| OpenAPI | Mỗi điểm cuối có `x-siem-permission`, ví dụ lỗi, và test hợp đồng sinh từ đặc tả |
| Phân quyền | Bảng định tuyến của API Gateway sinh từ OpenAPI, không viết tay; test: điểm cuối thiếu `x-siem-permission` làm CI đỏ |
| Cách ly | Mọi điểm cuối có `{tenant}` có test gọi bằng người dùng không được cấp tenant đó, trả `403` hoặc `404` (F-03) |

## 5. Việc còn mở

1. Trả `403` hay `404` khi tài nguyên tồn tại ở tenant không được cấp: `404` không lộ sự tồn tại, `403` dễ gỡ lỗi. Đề xuất `404` cho tài nguyên, `403` cho tenant.
2. Có cần GraphQL hay gRPC-Web cho console không. Đề xuất không ở 1.0.
3. Khoá ký JWS của principal: xoay vòng thế nào, phân phối khoá công khai qua `GET /internal/jwks` của IAM.
