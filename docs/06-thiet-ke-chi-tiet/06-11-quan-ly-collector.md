# 06-11. Quản lý collector

**HLD cha:** [03 mục 8.14](../03-kien-truc-backend.md#814-quản-lý-collector-lld-06-11-sau-10); quyết định ở [ADR-0009](../adr/0009-chien-luoc-thu-thap.md) (Đề xuất).

**Trạng thái:** Bản nháp 0.1. Phần A (cấu hình mẫu) dùng từ Phase 2; phần B (Fleet Manager) là thiết kế cho Phase 9, sau 1.0, viết sớm để hợp đồng nhận log của Phase 2 không phải đổi về sau.

**Thay đổi 12/12/2026 (2):** ví dụ cấu hình dùng cổng HTTPS lab 8444. Sửa theo: việc 0.8.

**Thay đổi 12/12/2026:** bản đầu, theo HLD 0.2 thay đổi (6). DDL `fleet` đã chạy thử trên PostgreSQL 16; cấu hình mẫu mục 2.2 chưa chạy (VM-6). Chưa sửa theo: 06-4 mục 2 (kênh OTLP/HTTP chưa có trong bảng kênh) và mục 9 (việc đánh giá Vector, VM-6 cũ).

---

## 1. Mục tiêu và ranh giới

**Làm:**

- **Phần A, từ Phase 2:** cấu hình mẫu đã kiểm thử cho OpenTelemetry Collector (khuyến nghị), Fluent Bit và rsyslog, gửi tới Ingest Gateway qua kênh có Ack, có đệm đĩa, không mất khi gateway trả `503` kéo dài hay khi collector bị kill.
- **Phần B, Phase 9:** "mini-siem collector" là một bản build OTel Collector rút gọn, chạy dưới OpAMP Supervisor; Fleet Manager là máy chủ OpAMP trong cụm mini-siem: đăng ký, cấu hình theo nhóm, sức khoẻ, phiên bản, thu hồi.

**Không làm:** agent kiểu EDR, phản ứng trên máy, quét lỗ hổng, SCA (dùng ext_edr). FIM và inventory để sau (mục 8).

**Vì sao OTel Collector:** có receiver `filelog` và `windowseventlog` mức beta với vị trí đọc bền qua `file_storage`, persistent queue sống qua khi bị kill, và giao thức quản lý OpAMP đã có Supervisor (NC-3 mục 4.1, 4.2). Vector không có Ack ở nguồn `syslog` và không có quản lý đội (NC-3 mục 4.3).

**Giới hạn đã biết (12/2026, NC-3 mục 4.4):** đặc tả OpAMP còn Beta; Supervisor alpha, chưa nhận gói và chưa nâng cấp binary (issue #47272, #33947); OpAMP extension không restart được trên Windows; luồng CSR xin chứng chỉ ở mức Development. Thiết kế dưới đây không dựa vào các phần đó.

## 2. Phần A: cấu hình mẫu

### 2.1 Kênh nhận dành cho collector

| Kênh | Đường dẫn | Ack | `event_id` | Dùng cho |
|---|---|---|---|---|
| HTTP NDJSON có số thứ tự | `POST /v1/ingest/seq` | `202` sau khi Kafka xác nhận cả lô | `siem-v1\|seq\|…\|{queue_epoch}\|{seq}` (06-1 mục 3.1) | Fluent Bit, collector tự viết |
| OTLP/HTTP logs | `POST /v1/logs` (đường chuẩn của OTLP/HTTP), protobuf hoặc JSON | `200` sau khi Kafka xác nhận; `429`, `503` kèm `Retry-After` | Băm nội dung bản ghi (VM-15 của HLD) | OTel Collector (exporter `otlphttp`) |

- Danh tính: chứng chỉ client (mTLS) hoặc token ingest trong header `Authorization: Bearer`, theo NT-01. Với OTel Collector, token đặt qua extension `bearertokenauth`.
- Thuộc tính `tenant` trong resource của OTLP bị bỏ qua khi chọn tenant; lệch với danh tính thì đếm `siem_ingest_tenant_mismatch_total` như mọi kênh.
- Gateway trả `503` khi Kafka chậm và `429` khi tenant vượt hạn mức, để collector giữ dữ liệu trong hàng đợi đĩa thay vì bỏ.

### 2.2 Cấu hình mẫu OTel Collector (Linux, tệp log)

```yaml
# deploy/collector/otelcol-linux.yaml: cấu hình mẫu, kiểm ở VM-6 trước khi công bố.
extensions:
  file_storage:                       # lưu vị trí đọc tệp và hàng đợi gửi ra đĩa
    directory: /var/lib/mini-siem-collector
  bearertokenauth:
    token: ${env:MINI_SIEM_INGEST_TOKEN}

receivers:
  filelog:
    include: [/var/log/auth.log, /var/log/nginx/access.log]
    start_at: beginning               # chỉ có tác dụng lần đầu; sau đó đọc tiếp từ vị trí đã lưu
    storage: file_storage             # không có dòng này thì khởi động lại sẽ mất hoặc lặp dữ liệu

processors:
  batch:
    send_batch_size: 1000
    timeout: 2s

exporters:
  otlphttp:
    endpoint: https://ingest.example.com:8444
    auth: {authenticator: bearertokenauth}
    compression: zstd
    sending_queue:
      enabled: true
      storage: file_storage           # hàng đợi trên đĩa, sống qua khi bị kill
      queue_size: 5000
      block_on_overflow: true         # mặc định false: hàng đợi đầy thì từ chối dữ liệu mới
    retry_on_failure:
      enabled: true
      max_elapsed_time: 0             # mặc định 300 s rồi bỏ batch; 0 là thử lại mãi

service:
  extensions: [file_storage, bearertokenauth]
  pipelines:
    logs:
      receivers: [filelog]
      processors: [batch]
      exporters: [otlphttp]
```

Ba dòng có chú thích "mặc định" là chỗ cấu hình mặc định của Collector có thể làm mất dữ liệu (NC-3 mục 4.1). Bản Windows thêm receiver `windowseventlog` với `storage: file_storage` và `ignore_channel_errors: true` (kênh không tồn tại lúc khởi động làm dừng Collector nếu không bật).

### 2.3 Kiểm thử cấu hình mẫu (VM-6 của HLD)

| Ca | Kỳ vọng |
|---|---|
| Gateway trả `503` trong 30 phút khi `loggen` ghi tệp 1.000 dòng/s | Không mất dòng nào sau khi gateway trở lại (đối soát `pipeline_counts` với ground truth của `loggen`) |
| `kill -9` Collector giữa lúc gửi, rồi khởi động lại | Không mất; trùng chỉ trong cửa sổ batch cuối, bị bỏ khi đọc theo `event_id` |
| Xoay vòng tệp log (logrotate) | Không mất dòng cuối của tệp cũ |
| Đĩa của hàng đợi đầy | Collector ngừng đọc tệp (backpressure), không bỏ dữ liệu cũ; có metric |

Kết quả ghi vào 06-4 và vào trang hướng dẫn cài đặt nguồn. Fluent Bit có cùng bộ ca; lưu ý `storage.total_limit_size` của Fluent Bit **bỏ chunk cũ nhất** khi chạm giới hạn (NC-3 mục 4.3), nên hướng dẫn phải đặt giới hạn đủ lớn và có cảnh báo.

## 3. Phần B: kiến trúc quản lý (Phase 9)

```mermaid
flowchart LR
    subgraph host["Máy của khách"]
        sup["OpAMP Supervisor"]
        col["mini-siem collector<br/>OTel Collector rút gọn"]
        sup -- "chạy, ghi cấu hình, restart" --> col
    end
    subgraph siem["Cụm mini-siem"]
        fm["Fleet Manager<br/>máy chủ OpAMP"]
        ig["Ingest Gateway"]
        reg["Registry"]
        pg[("PostgreSQL fleet")]
    end
    sup -- "OpAMP qua WebSocket, mTLS" --> fm
    col -- "log: OTLP/HTTP, mTLS" --> ig
    fm --> pg
    fm -. "cấp chứng chỉ nguồn, gRPC" .-> reg
```

- Log không đi qua Fleet Manager. Fleet Manager chết thì collector vẫn gửi log; chỉ mất khả năng đổi cấu hình và xem sức khoẻ (cách Bindplane làm, NC-3 mục 4.2).
- Collector là một **nguồn** trong Registry (`source_id` riêng, loại `collector`), nên mọi quy tắc tenant, hạn mức, nhịp im lặng áp như nguồn khác.

### 3.1 Bản build collector

| Thành phần | Có | Lý do |
|---|---|---|
| Receiver | `filelog`, `windowseventlog`, `journald`, `syslog` (cho thiết bị mạng gửi về collector), `hostmetrics` (tuỳ chọn, cho sức khoẻ máy) | Đủ cho log máy chủ và Windows |
| Processor | `batch`, `memory_limiter`, `attributes`, `filter`, `transform` | Lọc và che tại nguồn khi khách cần |
| Exporter | `otlphttp` | Một đường ra duy nhất tới Ingest Gateway |
| Extension | `file_storage`, `health_check`, `opamp` (chỉ để báo sức khoẻ, trên Linux) | |

- Build bằng OpenTelemetry Collector Builder (`ocb`) với manifest khoá phiên bản, trong CI của mini-siem; cùng quy trình ký, SBOM, provenance như binary chính (quy-trinh-ky-thuat.md mục 7).
- Phiên bản collector theo phiên bản OTel Collector gốc cộng hậu tố của mini-siem (ví dụ `0.167.0-ms.1`), để khách biết đang chạy bản upstream nào.

### 3.2 Đăng ký

| Bước | Ai | Việc |
|---|---|---|
| 1 | Quản trị tenant | Tạo token đăng ký trên console: thuộc tenant, nhóm collector, hạn dùng ≤ 24 giờ, số lần dùng tối đa; token chỉ hiện một lần, lưu băm |
| 2 | Trình cài (MSI, deb, rpm) | Cài Supervisor và collector, ghi token đăng ký và địa chỉ Fleet Manager vào tệp cấu hình chỉ root đọc được |
| 3 | Supervisor | Sinh khoá riêng tại máy (không rời máy), gửi CSR cùng token tới `POST /v1/fleet/enroll` của Fleet Manager qua TLS một chiều |
| 4 | Fleet Manager | Kiểm token, tạo nguồn trong Registry, nhờ Registry ký chứng chỉ client (cùng CA ingest, HLD 8.8 bước 3), trả chứng chỉ, xoá hiệu lực token nếu hết lần dùng |
| 5 | Supervisor | Mở kết nối OpAMP bằng mTLS với chứng chỉ vừa nhận; Collector dùng cùng chứng chỉ để gửi log |

- Không dùng luồng CSR trong OpAMP (đang ở mức Development); đăng ký là một điểm cuối HTTPS riêng.
- Chứng chỉ client có hạn 90 ngày; Supervisor xin cấp lại qua cùng điểm cuối bằng chứng chỉ còn hạn khi còn 30 ngày. Thu hồi đi qua Registry như mọi nguồn (`WatchSources`, đóng kết nối trong ≤ 5 s).

### 3.3 Cấu hình theo nhóm

- Mỗi collector thuộc đúng một **nhóm** của tenant (ví dụ `linux-web`, `windows-dc`). Cấu hình là một mẫu YAML của nhóm, có phiên bản, cộng tham số theo máy (tên máy, đường dẫn).
- Fleet Manager gửi `AgentRemoteConfig` với cấu hình đã ghép và băm của nó; Supervisor ghi tệp, khởi động lại Collector, báo `RemoteConfigStatus` (áp được hay lỗi) và `EffectiveConfig`.
- Supervisor quay về cấu hình tốt gần nhất nếu Collector không khởi động được với cấu hình mới (NC-3 mục 4.2).
- **Danh sách cho phép:** Fleet Manager từ chối lưu mẫu cấu hình có thành phần ngoài bản build (mục 3.1) hay có exporter trỏ tới địa chỉ khác Ingest Gateway của cụm. Lý do: kẻ chiếm tài khoản quản trị tenant không được biến collector thành công cụ gửi dữ liệu ra ngoài (T-14).
- Triển khai cấu hình mới theo lô: 5% máy của nhóm trước, chờ 10 phút không có lỗi `RemoteConfigStatus` và nhịp log không giảm, rồi phần còn lại.

### 3.4 Sức khoẻ và trạng thái

| Trạng thái | Định nghĩa |
|---|---|
| `pending` | Đã đăng ký, chưa có kết nối OpAMP |
| `healthy` | Có kết nối OpAMP trong 2 phút gần nhất, `ComponentHealth` tốt, Ingest Gateway thấy log của nguồn này |
| `degraded` | Có kết nối nhưng thành phần báo lỗi, hoặc hàng đợi đĩa > 50% |
| `disconnected` | Mất kết nối OpAMP > 5 phút |
| `silent` | Có kết nối OpAMP nhưng không có log tới gateway quá ngưỡng của nguồn |
| `revoked` | Chứng chỉ đã thu hồi |

Trạng thái `silent` là ca quan trọng nhất: collector "sống" mà không gửi gì (cấu hình sai đường dẫn tệp). Nó ghép hai nguồn tin: OpAMP (Fleet Manager) và `source.heartbeat` (Registry).

### 3.5 Nâng cấp

- **Trong lúc Supervisor chưa hỗ trợ packages:** nâng cấp bằng trình quản lý gói của hệ điều hành từ kho gói riêng của mini-siem (MSI qua công cụ của khách như Intune/GPO; apt, yum repo có ký). Fleet Manager chỉ hiện phiên bản đang chạy (từ `AgentDescription`) và danh sách máy cần nâng.
- **Khi Supervisor có packages (theo dõi #47272, #33947):** chuyển sang `PackagesAvailable` của OpAMP với gói ký; bản ghi quyết định là một ADR mới thay một phần ADR-0009.
- Chính sách hỗ trợ: Fleet Manager chấp nhận collector N và N−1 (bản minor); cũ hơn thì cảnh báo trên console và vẫn nhận log.

## 4. Dữ liệu PostgreSQL (schema `fleet`)

```sql
CREATE TABLE fleet.groups (
    tenant_id     text   NOT NULL,
    group_id      text   NOT NULL,                       -- slug
    config_version integer NOT NULL DEFAULT 1,
    config_yaml   text   NOT NULL,                        -- mẫu, đã qua kiểm danh sách cho phép
    config_sha256 bytea  NOT NULL CHECK (length(config_sha256) = 32),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    updated_by    text   NOT NULL,
    PRIMARY KEY (tenant_id, group_id)
);

CREATE TABLE fleet.enrollment_tokens (
    tenant_id   text        NOT NULL,
    token_id    uuid        NOT NULL,
    token_hash  bytea       NOT NULL CHECK (length(token_hash) = 32),
    group_id    text        NOT NULL,
    expires_at  timestamptz NOT NULL,
    max_uses    integer     NOT NULL CHECK (max_uses BETWEEN 1 AND 10000),
    used_count  integer     NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, token_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES fleet.groups,
    CHECK (expires_at <= created_at + interval '24 hours')
);

CREATE TABLE fleet.collectors (
    tenant_id          text        NOT NULL,
    instance_uid       uuid        NOT NULL,             -- instance_uid của OpAMP
    source_id          text        NOT NULL,             -- nguồn trong Registry
    group_id           text        NOT NULL,
    hostname           text        NOT NULL,
    os                 text        NOT NULL,
    collector_version  text        NOT NULL DEFAULT '',
    applied_config_sha256 bytea,
    status             text        NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'healthy', 'degraded', 'disconnected', 'silent', 'revoked')),
    last_seen_at       timestamptz,
    enrolled_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, instance_uid),
    UNIQUE (tenant_id, source_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES fleet.groups
);
```

Trạng thái chi tiết mỗi lần báo (sức khoẻ từng thành phần, effective config) không lưu lịch sử trong PostgreSQL: Fleet Manager ghi sự kiện thay đổi trạng thái vào tenant `platform` qua chính đường nhận log, để tra cứu được như mọi sự kiện.

## 5. Module Go

```text
internal/fleet/
  enroll/     # điểm cuối đăng ký, kiểm token, gọi Registry ký chứng chỉ
  opampsrv/   # máy chủ OpAMP dùng github.com/open-telemetry/opamp-go/server
  config/     # ghép mẫu nhóm, kiểm danh sách cho phép, băm, triển khai theo lô
  status/     # máy trạng thái của collector, ghép với source.heartbeat
deploy/collector/
  builder-config.yaml   # manifest của ocb, khoá phiên bản thành phần
  otelcol-linux.yaml    # cấu hình mẫu phần A
  otelcol-windows.yaml
  packaging/            # MSI, deb, rpm, cấu hình Supervisor
```

## 6. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| Fleet Manager chết | Collector tiếp tục gửi log với cấu hình đang có; Supervisor kết nối lại với backoff | `siem_fleet_connected_collectors` giảm |
| Cấu hình mới làm Collector không chạy | Supervisor quay về cấu hình cũ, báo `RemoteConfigStatus` lỗi; Fleet Manager dừng triển khai lô tiếp theo | `siem_fleet_config_failures_total{group}` |
| Token đăng ký bị lộ | Token có hạn ≤ 24 giờ và số lần dùng; thu hồi token; chứng chỉ đã cấp từ token đó thu hồi theo danh sách | kiểm toán đăng ký |
| Chứng chỉ collector sắp hết hạn mà không gia hạn được | Cảnh báo vận hành khi còn 14 ngày | `siem_fleet_cert_expiry_seconds` |
| Collector báo phiên bản không còn hỗ trợ | Cảnh báo trên console; vẫn nhận log | `siem_fleet_unsupported_versions` |

## 7. Tiêu chí xem xét trước khi viết mã

1. Phần A: bốn ca ở mục 2.3 xanh cho OTel Collector trên Linux và Windows, và cho Fluent Bit trên Linux.
2. Phần B: cấu hình có exporter trỏ ra ngoài bị từ chối khi lưu; test có ca này (T-14).
3. Phần B: tắt Fleet Manager 1 giờ khi 100 collector đang gửi: đối soát `missing = 0`.
4. Phần B: triển khai cấu hình hỏng cho một nhóm 100 máy: chỉ lô 5% nhận, tự dừng, mọi máy trong lô quay về cấu hình cũ.
5. Phần B: một tenant không thấy, không cấu hình được collector của tenant khác qua mọi API (F-03).

## 8. Việc còn mở

| # | Việc | Hạn |
|---|---|---|
| 1 | Thời điểm Supervisor hỗ trợ packages và restart trên Windows; quyết lúc bỏ trình cài riêng | Theo dõi mỗi quý |
| 2 | FIM: osquery cùng receiver `osquery` (alpha) hay receiver Go tự viết (theo dõi tệp, băm SHA-256); cần yêu cầu thật của khách MSSP | Sau 1.0 |
| 3 | Inventory phần mềm và phần cứng, ánh xạ sang lớp Inventory của OCSF | Sau 1.0 |
| 4 | Thiết bị mạng chỉ gửi syslog UDP: có nên đặt collector ở mạng khách làm điểm gom (relay) có đệm đĩa, để có Ack từ relay tới cụm | Phase 9 |
| 5 | Cách tính `event_id` cho OTLP (VM-15 của HLD) | Phase 2 |
