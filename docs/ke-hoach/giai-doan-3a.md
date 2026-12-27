# Giai đoạn 3A: Màn hình và con người

**Trạng thái:** Đang grill. Vòng 1 chốt ngày 27/12/2026 (ddevtk), vòng 2 đang hỏi ở mục 9. Trước đó đã soát lại theo mã giai đoạn 2 và [đo trước](../nghien-cuu/2026-12-27-do-truoc-giai-doan-3.md). Chưa có mã.

**Cần xong trước:** mã của [giai đoạn 1](giai-doan-1.md) và [2](giai-doan-2.md), đã có. Khôi phục thử đã đạt một lượt, đủ theo G2-10. **ADR:** [0016](../adr/0016-mot-schema-postgresql.md), [0019](../adr/0019-web-html-template.md), [0020](../adr/0020-san-pham-ha-mot-to-chuc.md), [0023](../adr/0023-ban-chup-nguon-va-token.md), [0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0027](../adr/0027-luat-theo-lich-nhieu-ban.md), [0029](../adr/0029-can-bang-tai-va-san-sang.md), [0031](../adr/0031-kho-clickhouse-va-nhanh-hoc.md), [0033](../adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md), [0034](../adr/0034-hanh-vi-va-tep-luat.md), [0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md), [0041](../adr/0041-luat-lam-sap-jobs.md), [0042](../adr/0042-kafka-khong-xoa-theo-gio.md); còn Đề xuất: [0046](../adr/0046-tai-khoan-rieng-cho-api.md), [0047](../adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md), [0048](../adr/0048-mot-mui-gio-cho-ban-cai.md). **Tag khi xong:** không có; `v0.3.0` đặt sau 3C.

## 1. Xong thì bạn làm được gì

Bạn mở trình duyệt, đăng nhập, thấy cảnh báo và câu "vì sao có cảnh báo này", bấm một cái ra đúng log gốc, rồi đóng kèm kết luận. Bạn tìm kiếm bằng 16 lệnh, câu nặng thì chạy nền và huỷ được. Bạn viết luật ngay trên web, thử nó với log tuần trước, cho nó "chỉ ghi nhận" vài ngày rồi mới bật. Mỗi người chỉ thấy nguồn mình được xem, và mọi thao tác để lại một dòng kiểm toán không sửa lén được. Máy khác gửi log vào được qua TLS bằng Splunk HEC, OpenTelemetry, hoặc syslog thường.

Việc chia bốn đợt. **Hết đợt 1 là bạn mở được web** trên chính máy này: `http://localhost:8086` là lab, `http://localhost:8087` là bản cài hằng ngày. Mỗi đợt xong thì nâng bản cài hằng ngày một lần, để dùng thật.

| Đợt | Xong thì thấy gì |
|---|---|
| 1. Mở được web | Đăng nhập, danh sách cảnh báo, đóng cảnh báo |
| 2. Tìm được | Ô tìm kiếm, tiến độ, huỷ, xem một sự kiện |
| 3. Sửa được luật | Luật, ngoại lệ, nguồn, sức khoẻ trên web |
| 4. Mở ra máy khác | TLS, OIDC, mã hai lớp, HEC, OTLP, syslog UDP và TCP |

Kết quả lệnh trong cả tệp này là **dự kiến**, chưa chạy.

```sh
# hết đợt 1
make lab-up && make migrate && make build && make run
bin/siemctl user create -name admin-1 -role admin     # hỏi mật khẩu hai lần, không nhận qua tham số
# đã tạo admin-1, vai trò admin, xem mọi nguồn
xdg-open http://localhost:8086

# hết đợt 4
# chứng chỉ của 8086 và 8444 do CA sẵn có của bản cài ký, có tên siem.lan (3A.6d)
curl --cacert deploy/lab/certs/ca.crt https://siem.lan:8444/services/collector/event \
  -H "Authorization: Splunk $TOKEN" -d '{"event":"Failed password for root from 45.9.1.2 port 4022 ssh2"}'
# {"text":"Success","code":0}
bin/siemctl audit verify
# 1.204 dòng, chuỗi liền; bản sao ngoài khớp tới dòng 1.190, 14 dòng đang chờ xuất
```

## 2. Hôm nay có gì

Cột trái là mã đọc ngày 27/12/2026, sau 35 trên 40 ticket của giai đoạn 2.

| Có trong mã | Còn thiếu |
|---|---|
| `internal/api`: xem danh sách và chi tiết cảnh báo, nhận, đóng kèm kết luận; một token tĩnh; xác thực đứng trước định tuyến; chỉ nghe loopback | Người dùng, phiên, vai trò, quyền. Không biết ai làm gì (TD-04). `api` chưa nối ClickHouse, nên chưa tìm kiếm được |
| Con trỏ phân trang ký HMAC; `HandlerConfig.CursorKey` nhận khoá từ ngoài | Chưa ai đưa khoá vào: khoá vẫn sinh theo tiến trình (TD-04) |
| `internal/contract/problem.go`: lỗi theo RFC 9457 cho API và cửa nhận | Mã cho "thiếu quyền", "cần đăng nhập lại" |
| Khoá bản cài `install.key` và gói `secretbox` để khoá bí mật trong PostgreSQL | Dùng nó cho bí mật mã hai lớp, refresh token, khoá ký con trỏ |
| `internal/query`, `internal/storage`: phép so cơ bản, `stats count() by` tối đa bốn trường, `where`; hai đường tính có test so (INV-08) | 14 lệnh, ký tự đại diện, regex, tìm chữ trong log gốc, hàm; chạy nền |
| `internal/detect`: luật đọc từ thư mục `jobs.rules_dir`, chế độ `alert` và `paused`; lùi dần khi luật làm sập `jobs` (ADR-0041); khoảng hở ghi trong bảng | Luật trong PostgreSQL, "nháp" và "chỉ ghi nhận", tín hiệu, ngoại lệ, nguội, cửa sổ gối nhau. Khoá `author`, `cooldown`, `technique`, `tests`, `dataset` đang bị từ chối "chưa hỗ trợ" |
| `internal/monitor`, `internal/notify`, `internal/lease`: sự cố, việc nền, hộp thư chờ, email, webhook, Slack, Telegram | Trang web cho chúng; Teams; dọn hộp thư chờ (TD-40) |
| `POST /ingest` và syslog TLS, cả hai có TLS bằng `ingest.tls_cert`, `ingest.tls_key`; CA và chứng chỉ do `scripts/certs.sh` sinh, `deploy/single/setup.sh` gọi | TLS cho `api`; tên máy ngoài `localhost` trong chứng chỉ; đổi chứng chỉ khi đang chạy (TD-28); HEC, OTLP, syslog UDP và TCP |
| `ingest.proto`: kênh `SYSLOG_UDP`, `SYSLOG_TCP`, `HTTP`, `OTLP_HTTP` | Kênh HEC; chỗ để `host`, `sourcetype` và thuộc tính mà người gửi kèm theo |
| `siem.events`: chỉ mục chữ trên `lower(raw_data)`, cột IP kiểu IPv6 | Chưa câu truy vấn nào dùng chỉ mục chữ |

Chưa có dòng nào dùng `html/template`, SSE, `net.PacketConn`. Cửa HTTP trả 415 cho thân nén.

**Hai điều có sẵn mà giai đoạn này va vào:**

- **`siem_app` cố ý không ghi được** bảng nguồn, token, lớp thời hạn, kênh gửi (T-05): ai chiếm được một tiến trình cũng không tự cấp được token. Trang quản trị của 3A.6c lại cần ghi đúng các bảng đó. Ngược lại, bảng **mới** thì `siem_app` mặc định ghi được hết, nên bảng người dùng mà không chặn thì tiến trình `ingest` tự tạo được quản trị. Cách vá: [ADR-0046](../adr/0046-tai-khoan-rieng-cho-api.md).
- **Bản cài hằng ngày đang giữ dữ liệu thật.** Mỗi ticket có migration phải nâng được một bản có dữ liệu cũ, và lượt khôi phục thử hằng tuần chạy trên lược đồ mới đó.

## 3. Làm và không làm

**Làm:**

- Bảy khối 3A.1 đến 3A.7 của kế hoạch cũ.
- **TLS cho cổng 8086, và đổi chứng chỉ khi đang chạy cho cả hai cổng** (3A.6d). Cổng 8444 đã có TLS từ 1.3. Không có TLS thì web chỉ mở được trên chính máy đó (T-21).
- **Đường đếm nhanh** cho câu gom cả ngày (3A.4e): đo rồi, đường hiện có mất khoảng 10 giây ở 86 triệu sự kiện, NFR-21 cần 3 giây.
- Loại luật "ít hơn N", mà giai đoạn 1 từ chối để TD-16 không sinh ra.
- Trả nợ: TD-04 (3A.1), TD-37 (3A.3b, vì từ đó `events.norm` có hai bên ghi), TD-15 và TD-30 (3A.5), TD-40 (3A.6c), TD-28 (3A.6d).

**Không làm:**

- Luật tức thời: 3B.4. `lookup`, danh sách IP xấu: 3B.5. Tệp luật trong Git, Sigma: 3B.7. Dashboard: 3B.8.
- Parser khai báo, trang thử parser, che bí mật trong log: 3B.1.
- Cân bằng tải, PROXY protocol, hạn mức chia theo bản: 3C.1, 3C.2.
- Lệnh `siemctl cert`, CA nội bộ, mTLS giữa các hệ, chứng chỉ tự gia hạn: 5.1. Tới đó chứng chỉ vẫn do `scripts/certs.sh` sinh.
- Vụ việc, phân công, ghi chú trên cảnh báo: 6.1. Bảy lệnh truy vấn còn lại, điểm rủi ro: 6.2.
- SAML, SCIM: không có trong kế hoạch.

## 4. Đi theo một ví dụ

Kẻ ở `45.9.1.2` thử mật khẩu 12 lần, từ 09:03:50 tới 09:06:20, đều nhau. Luật `do-mat-khau`: 10 lần trong 5 phút, cửa sổ gối nhau mỗi 1 phút, nguội 60 phút. `truc-1` có vai trò "trực máy chủ", chỉ xem được nguồn `bastion`.

```text
1. Collector gửi POST /services/collector/event, thân nén gzip
   TLS, Authorization: Splunk sgo_…        → tra bản chụp: source_id = bastion, source_auth = token
   thân tự khai "host":"db-9"              → giữ ở unmapped["envelope.host"]; KHÔNG đổi nguồn (INV-03)
   giữ chỗ 4 MiB rồi mới giải nén          → 3 KB, đủ chỗ
   Kafka xác nhận cả 12 bản ghi            → 200 {"text":"Success","code":0}
2. jobs, nhịp 09:06:30, các cửa sổ bị chạm, theo thứ tự thời gian
   [08:59, 09:04), [09:00, 09:05)          → 1 và 6 lần, dưới ngưỡng
   [09:01, 09:06)                          → 10 lần: ĐẠT, ra cảnh báo ở bước 4
   [09:02, 09:07), [09:03, 09:08)          → 12 và 12 lần: ĐẠT, nhập vào cảnh báo vừa có
   [09:04, 09:09)                          → 11 lần: ĐẠT, cũng nhập
   [09:05, 09:10), [09:06, 09:11)          → 6 và 2 lần, dưới ngưỡng
   (cửa sổ rời nhau thì chỉ có 6 và 6: không có cảnh báo nào. Đó là TD-15)
3. ngoại lệ nào khớp 45.9.1.2?             → "máy quét" chỉ khớp 10.0.0.7: không
   ghi tín hiệu vào events.norm            → nguồn findings, signal_id tất định, chờ Kafka xác nhận
4. một giao dịch PostgreSQL
   có cảnh báo nào của (luật, 45.9.1.2)
   đang trong thời gian nguội không?       → không: TẠO cảnh báo, source_ids = {bastion},
                                             im tới 09:06 + 60 phút = 10:06
                                             số sự kiện = 12, đếm lại theo event_id
   mốc của luật đi tiếp, commit
5. 09:20, thêm 40 lần nữa                  → đang nguội: không cảnh báo mới; cảnh báo cũ ghi 52 lần
   10.0.0.7 thử 300 lần                    → khớp ngoại lệ: tín hiệu mang cờ "bị chặn", không cảnh báo
6. truc-1 mở /alerts                       → câu SQL có source_ids <@ {bastion}: thấy cảnh báo
   truc-2, chỉ xem nguồn web, mở đúng URL  → 404, không phải 403: không lộ là có cảnh báo này
7. truc-1 bấm "xem sự kiện"                → tạo một tìm kiếm, bộ lọc nguồn {bastion} ghép vào truy vấn
   kiểm toán, dòng 41                      → events.search, kèm nguyên câu truy vấn
   52 dòng log gốc; một dòng có <script>   → hiện ra thành chữ, không chạy
8. 09:25, truc-1 đóng: true_positive       → một giao dịch: đổi trạng thái, kiểm toán dòng 42
                                             hash(42) = SHA-256(… , hash(41))
9. 09:40, 45.9.1.2 thử thêm 200 lần        → đã đóng là tấn công nên hết nguội: cảnh báo MỚI
10. jobs đẩy dòng 41, 42 vào events.norm   → nguồn audit → ClickHouse → Parquet ngoài máy
```

## 5. Các lát, theo thứ tự làm

Mã khối giữ nguyên. Chữ cái sau mã là lát của khối đó, vì bốn khối phải làm xen kẽ nhau.

| Khối | Lát | Cần trước | Số ticket dự kiến |
|---|---|---|---|
| **Đợt 1** | | | |
| 3A.1a | Người dùng, mật khẩu, phiên, `siemctl user` | 1.7 | 2 |
| 3A.1b | Vai trò, phạm vi nguồn, một chỗ kiểm quyền; tài khoản PostgreSQL của `api` | 3A.1a | 3 |
| 3A.3a | Ghi kiểm toán, chuỗi băm | 3A.1a | 1 |
| 3A.6a | Khung web, đăng nhập, trang cảnh báo | 3A.1b, 3A.3a | 3 |
| **Đợt 2** | | | |
| 3A.1c | Khoá API; bỏ token tĩnh, trả TD-04 | 3A.1b | 1 |
| 3A.4a | Phép so và hàm | 1.5 | 2 |
| 3A.4b | 14 lệnh, tính bằng Go | 3A.4a | 2 |
| 3A.4c | Đẩy xuống ClickHouse, so hai đường | 3A.4b, 1.6 | 2 |
| 3A.4d | Chạy nền, tiến độ, huỷ, lưu | 3A.1b | 2 |
| 3A.6b | Trang tìm kiếm, trang một sự kiện | 3A.4d | 2 |
| 3A.4e | Đường đếm nhanh cho khoảng không trùng | 3A.4c, 2.1 | 2 |
| **Đợt 3** | | | |
| 3A.5a | Luật trong PostgreSQL, bốn chế độ | 1.8, 3A.1b | 2 |
| 3A.5b | Tín hiệu, ngoại lệ, thời gian nguội | 3A.5a | 3 |
| 3A.5c | Cửa sổ gối nhau, luật "ít hơn N" | 3A.5b | 2 |
| 3A.5d | Thử trên dữ liệu cũ, sức khoẻ luật | 3A.4d, 3A.5c | 2 |
| 3A.6c | Trang luật, ngoại lệ, nguồn, sức khoẻ, tin đã gửi; dọn hộp thư chờ | 3A.5d | 3 |
| **Đợt 4** | | | |
| 3A.6d | TLS cho web, đổi chứng chỉ khi đang chạy | 3A.6a | 2 |
| 3A.2a | OIDC, thu quyền theo nhà cung cấp | 3A.6d | 3 |
| 3A.2b | Mã hai lớp, tài khoản khẩn cấp | 3A.1a | 2 |
| 3A.7a | Lõi nhận chung, gzip, HEC | 1.3, 3A.6d | 2 |
| 3A.7b | OTLP | 3A.7a | 1 |
| 3A.7c | Syslog UDP và TCP | 1.2 | 2 |
| 3A.7d | Mẫu cấu hình cho bốn collector | 3A.7a–c | 1 |
| 3A.3b | Đẩy bản sao ra ngoài, `siemctl audit verify` | 3A.3a, 2.3 | 1 |
| Thoát | Chạy trọn mục 7, đo NFR-21 | tất cả | 1 |

Tổng khoảng 49 ticket. Việc cần bạn ngồi máy (Keycloak, tự đi hết đường trên trình duyệt, bài 9 và 10 của mục 7) dồn vào ticket "Thoát", không chặn lát nào. Đợt 4 không được đảo lên trước: trước nó, web chỉ nghe loopback nên chưa có mã hai lớp vẫn chấp nhận được.

**Khái niệm Go của giai đoạn:** `html/template`, SSE, `go/ast` để viết test quét mã, `crypto/*`, `net.PacketConn`, máy trạng thái bằng kiểu.

### 3A.1 Người dùng, phiên, vai trò, quyền theo nguồn, khoá API

**Việc:** Mọi yêu cầu vào `api` có một danh tính, và chỉ một chỗ trong mã quyết danh tính đó được làm gì. Quyền xem theo nguồn nằm **trong câu truy vấn**, không lọc sau khi đọc: lọc sau thì số đếm và phân trang vẫn lộ.

**Chỗ chạm:** mới `internal/auth`, `internal/siemctl` lệnh `user`; sửa `internal/api`, `internal/alert`, `internal/contract` (kiểu `Scope`), `migrations/postgres/siem/`.

**Hợp đồng:**

```sql
CREATE TABLE siem.roles (
    role_id text PRIMARY KEY, permissions text[] NOT NULL,
    source_ids text[],                           -- NULL: mọi nguồn, kể cả nguồn thêm sau
    builtin boolean NOT NULL DEFAULT false       -- admin, analyst, viewer: không sửa, không xoá
);
CREATE TABLE siem.users (
    user_id uuid PRIMARY KEY, login text NOT NULL UNIQUE,
    role_id text NOT NULL REFERENCES siem.roles,
    password_hash text,                          -- Argon2id; NULL khi chỉ vào bằng OIDC
    oidc_issuer text, oidc_subject text, UNIQUE (oidc_issuer, oidc_subject),
    totp_secret bytea, totp_last_step bigint,    -- bí mật mã hoá bằng khoá bản cài
    emergency boolean NOT NULL DEFAULT false,
    failed_logins integer NOT NULL DEFAULT 0, retry_at timestamptz,
    disabled_at timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE siem.sessions (
    token_sha256 bytea PRIMARY KEY, user_id uuid NOT NULL REFERENCES siem.users,
    created_at timestamptz NOT NULL, last_seen_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
    mfa_at timestamptz, client_ip inet, user_agent text
);
CREATE TABLE siem.api_keys (
    key_id uuid PRIMARY KEY, token_sha256 bytea NOT NULL UNIQUE, name text NOT NULL,
    owner_id uuid NOT NULL REFERENCES siem.users, permissions text[] NOT NULL,
    expires_at timestamptz NOT NULL, last_used_at timestamptz, revoked_at timestamptz
);
```

**Ai ghi được các bảng này** ([ADR-0046](../adr/0046-tai-khoan-rieng-cho-api.md)): role mới `siem_api`, chỉ tiến trình `api` dùng, ghi được bảng người, vai trò, phiên, khoá API, nguồn, token, kênh gửi, luật. `siem_app` của `ingest`, `normalizer`, `event-sink`, `jobs` không đọc được mật khẩu băm hay phiên, và không ghi được bảng nào trong số đó. `siemctl` vẫn dùng tài khoản quản trị.

Mỗi người có **đúng một** vai trò; vai trò gồm quyền và phạm vi nguồn. Người cần hai vai trò thì tạo một vai trò ghép. Được: nhìn một dòng là biết ai làm được gì. Cái mất: nhiều nhóm chồng nhau thì phải đẻ thêm vai trò.

| Quyền | `admin` | `analyst` | `viewer` |
|---|---|---|---|
| `alerts.read`, `events.search`, `health.read` | có | có | có |
| `alerts.triage` (nhận, đóng) | có | có | |
| `rules.read`, `rules.draft`, `exceptions.write`, `sources.read`, `apikeys.own` | có | có | |
| `rules.publish` (đổi chế độ), `sources.write`, `notify.write`, `audit.read`, `users.write`, `searches.cancel_any` | có | | |

Khối sau chỉ **thêm** quyền, cùng dạng `<vật>.<việc>`. Công cụ MCP ở 6.11 dùng lại danh sách này.

```go
// Route là một đường của api. Mux chỉ bị chạm ở một hàm Mount, nên không có Route thì không có đường.
type Route struct {
    Pattern string     // "POST /v1/alerts/{id}/close"
    Perm    Permission // rỗng: tiến trình không khởi động. Đường công khai phải ghi Public
    Action  string     // tên trong kiểm toán; đường đổi trạng thái mà để rỗng cũng không khởi động
    Handler func(http.ResponseWriter, *http.Request, Principal)
}

// Scope là tập nguồn được xem. Giá trị zero KHÔNG thấy gì: quên điền thì thiếu, không lộ.
type Scope struct { /* trường riêng; chỉ tạo bằng AllSources() hoặc OnlySources(ids) */ }

func (s *Store) List(ctx context.Context, scope contract.Scope, f Filter) ([]Alert, error)
```

Mọi hàm đọc cảnh báo, sự kiện, tín hiệu đều đòi `Scope`, nên quên lọc là lỗi biên dịch.

- **Cảnh báo:** `source_ids <> '{}' AND source_ids <@ $1`. Vế đầu là bắt buộc, vì tập rỗng nằm trong mọi tập.
- **Tín hiệu** (nguồn `findings`): cần cột mới `origin_source_ids` trong kho, vì `source_id` của nó luôn là `findings`. Không có cột này thì người bị cấm nguồn `bastion` vẫn đọc được IP tấn công `bastion`.
- **Nguồn `audit`:** chỉ người có `audit.read`.
- **404 hay 403:** đối tượng ngoài phạm vi nguồn là 404. Cả đường mà vai trò không có quyền là 403.
- **Quản trị viên cuối:** xoá, khoá hay hạ vai trò `admin` phải khoá các dòng quản trị viên trong giao dịch rồi đếm lại; còn 0 thì 409. Tài khoản khẩn cấp không được tính.
- Không cấp được quyền mình không có. Chỉ `admin` gán được `admin`.
- `rules.publish` và `exceptions.write` chỉ có tác dụng khi vai trò xem được mọi nguồn (G3A-5). Người chỉ xem vài nguồn vẫn viết nháp và thử được, trong phạm vi của họ.

Phiên: token 32 byte ngẫu nhiên, kho giữ SHA-256. Hết hạn sau 60 phút không dùng, tối đa 12 giờ; [NIST 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) khuyên không quá 1 giờ và 24 giờ ở mức AAL2. Mỗi yêu cầu tra PostgreSQL một lần, nên khoá người dùng là hết quyền ngay ở yêu cầu kế (INV-09). Cookie `HttpOnly`, `SameSite=Lax`; có TLS thì thêm `Secure` và tiền tố `__Host-`. Chống yêu cầu giả từ trang khác bằng `http.CrossOriginProtection` của thư viện chuẩn.

Mật khẩu: Argon2id 19 MiB, 2 vòng, theo [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), từ `golang.org/x/crypto` (đang là phụ thuộc gián tiếp; thư viện chuẩn không có, và ta không tự viết mật mã). Tối thiểu 15 ký tự. Tối đa 4 phép băm cùng lúc, không thì trang đăng nhập là chỗ làm cạn RAM. Tên không tồn tại vẫn băm một lần, để thời gian trả lời không lộ tên nào có thật. Sai nhiều thì chậm dần tới 60 giây, đếm theo địa chỉ gửi trước rồi mới theo tài khoản. **Cái mất:** kẻ biết tên đăng nhập và có nhiều địa chỉ vẫn làm chủ tài khoản phải chờ; mở bằng `siemctl user unlock`.

Khoá API: tiền tố `sgk_`, hạn bắt buộc, tối đa một năm. Quyền lúc chạy là phần chung của quyền ghi trên khoá và quyền **hiện tại** của chủ; phạm vi nguồn là của chủ. Khoá ký con trỏ phân trang dẫn xuất từ **khoá bản cài** (`install.key`, có từ 2.8), đưa vào `HandlerConfig.CursorKey` đang có, nên bản `api` nào cũng đọc được con trỏ của bản kia.

**Khi hỏng:** PostgreSQL chết: mọi yêu cầu có đăng nhập trả 503, không trả 401, để trình duyệt không vứt phiên. Mất khoá bản cài: `api` không khởi động và nói rõ thiếu tệp nào.

**Test:**

- `TestRoutes_OnlyMountTouchesMux`: `go/ast` quét `internal/api`, `internal/web`; gọi `Handle`, `HandleFunc` ngoài `Mount` là đỏ.
- `TestRoutes_EveryRouteDenied`: chạy **từng dòng** của bảng `Route`: không phiên thì 401 hoặc về trang đăng nhập, vai trò rỗng thì 403.
- `TestAlerts_AllSourcesRequired_Nano16` (ca nano số 16): cảnh báo góp từ `bastion` và `web`; người chỉ xem `bastion` không thấy ở danh sách, ở số đếm, ở URL thẳng, ở tín hiệu.
- `TestUsers_LastAdmin_Nano17` (ca nano số 17): hai quản trị khoá nhau cùng lúc, còn đúng một người.
- `TestRoles_AppCannotWriteUsers_T05`: `siem_app` thử tạo người, phiên, token, kênh; PostgreSQL từ chối cả bốn.
- `TestSession_DisabledNextRequest_INV09`; `TestAPIKey_FollowsOwner_INV09`; `TestCursor_AcrossInstances` (TD-04).
- `TestLogin_HashFlood_T08`: 200 đăng nhập cùng lúc, RAM không vượt trần. `TestAuth_PostgresDown`: 503, phiên còn dùng được khi PostgreSQL sống lại.

**Bài học Go:** kiểu có giá trị zero an toàn; tham số bắt buộc thay cho guard: trong NestJS quên `@UseGuards` thì đường vẫn chạy, ở đây quên `Perm` thì tiến trình không lên. `go/ast` đọc mã Go như dữ liệu, giống viết luật ESLint.

**Xong khi:** `go test ./internal/api -run 'Routes|LastAdmin|Nano16'` xanh, và `git grep api_token` rỗng.

### 3A.2 OIDC, mã hai lớp, tài khoản khẩn cấp

**Việc:** OIDC là cách đăng nhập qua một nhà cung cấp danh tính chung của tổ chức (Keycloak, Entra…). Người vào bằng OIDC nhận vai trò theo nhóm. Quản trị phải có lớp thứ hai (MFA, ở đây là mã sáu số đổi mỗi 30 giây, gọi là TOTP). Một tài khoản khẩn cấp vào được khi nhà cung cấp chết.

**Chỗ chạm:** sửa `internal/auth`, `internal/web`; thêm thư viện `go-oidc` và `golang.org/x/oauth2`; lab thêm container Dex, nhẹ đủ để chạy cả trong CI (G3A-4).

**Hợp đồng:**

```yaml
oidc:                              # chỉ trong tệp cấu hình, không sửa được qua web
  issuer: https://id.example.org
  client_id: siem-go
  client_secret_file: /etc/siem-go/oidc.secret
  groups_claim: groups
  role_map:                        # theo thứ tự, dòng khớp đầu tiên thắng
    - {group: siem-admins, role: admin}
    - {group: soc, role: analyst}
```

- Luồng authorization code có PKCE, `state`, `nonce`. Người dùng được nhận ra theo cặp (`iss`, `sub`), **không** theo email: email đổi được và cấp lại được.
- Người mới có nhóm khớp thì được tạo ở lần vào đầu. Không nhóm nào khớp thì từ chối, không có vai trò mặc định; trang chỉ nói "không có quyền vào", lý do nằm ở kiểm toán.
- Cấu hình không qua web vì ai sửa được `issuer` thì tự phong mình làm quản trị được.
- **Bật OIDC thì chỉ tài khoản khẩn cấp còn dùng mật khẩu** (G3A-3). Trang sức khoẻ nhắc khi 90 ngày chưa ai thử tài khoản đó.
- Google [không gửi nhóm trong ID token](https://docs.upbound.io/hub/iam/identity/google-workspace/), nên với `role_map` ở trên thì không ai từ Google vào được. Cách xử lý nằm ở câu G3A-21.
- TOTP theo RFC 6238 viết trên `crypto/hmac`, khoảng 30 dòng. Mỗi mã dùng một lần (`totp_last_step`). Mười mã khôi phục, chỉ giữ băm. Quản trị chưa đăng ký MFA thì chỉ mở được trang đăng ký.
- `siemctl user create -emergency`: mật khẩu ngẫu nhiên in một lần, vẫn cần TOTP. Mỗi lần dùng gửi thông báo qua kênh của 2.8.

**Khi hỏng:** nhà cung cấp chết: phiên đang mở chạy tiếp tới hạn, người mới vào bằng tài khoản khẩn cấp. Không tải được khoá ký của nhà cung cấp: từ chối đăng nhập, không bỏ qua bước kiểm. Giờ máy lệch quá 30 giây: TOTP và `exp` cùng sai, trang lỗi nói thẳng là lệch giờ.

**Test:**

- `TestOIDC_RejectsBadToken`: nhà cung cấp giả bằng `httptest`; sai `aud`, sai `iss`, hết hạn, sai `nonce`, `alg: none`, ký bằng khoá khác.
- `TestOIDC_SameEmailOtherSubject`: hai `sub`, một email, ra hai người.
- `TestOIDC_ProviderDown_EmergencyWorks`: đăng nhập được, có thông báo, có dòng kiểm toán.
- `TestTOTP_RFC6238Vectors`, `TestTOTP_ReplayRejected`; `TestE2E_LoginThroughLabProvider` qua container thật.

**Bài học Go:** `httptest.Server` làm nhà cung cấp giả, `crypto/hmac`, `crypto/subtle`, `crypto/rand`. So với Passport trong NestJS: ở đây thấy từng bước của luồng, thư viện chỉ lo chữ ký.

**Xong khi:** tắt container danh tính, đăng nhập bằng tài khoản khẩn cấp được, và có một thông báo.

### 3A.3 Kiểm toán

**Việc:** Mỗi thao tác đổi trạng thái, mỗi câu tìm kiếm, mỗi lần đăng nhập ra hoặc vào ghi một dòng. Mỗi dòng mang băm của dòng trước, nên sửa hay xoá một dòng ở giữa làm chuỗi gãy. Một bản sao đi ra ngoài.

**Chỗ chạm:** mới `internal/audit`, việc xuất trong `jobs`, `siemctl audit`; sửa mọi lệnh `siemctl` đổi trạng thái để cũng ghi một dòng (người làm là `cli:` cộng tên người dùng của hệ điều hành).

**Hợp đồng:**

```sql
CREATE TABLE siem.audit_log (
    seq bigint PRIMARY KEY,                -- không dùng identity: ROLLBACK làm nó thủng lỗ
    at timestamptz NOT NULL, actor text NOT NULL, action text NOT NULL,
    object text NOT NULL, result text NOT NULL, client_ip inet, request_id text NOT NULL,
    detail text NOT NULL,                  -- JSON để dạng chữ: jsonb xếp lại khoá, băm sẽ lệch
    prev_hash bytea NOT NULL, hash bytea NOT NULL
);
REVOKE UPDATE, DELETE, TRUNCATE ON siem.audit_log FROM siem_app;
```

```go
// Append ghi một dòng vào giao dịch đang mở. Gọi CUỐI CÙNG, ngay trước Commit:
// từ đây tới Commit, mọi giao dịch kiểm toán khác phải đứng chờ.
func Append(ctx context.Context, tx pgx.Tx, e Entry) error
```

**Nhiều bản `api` cùng ghi:** `Append` lấy `pg_advisory_xact_lock`, đọc dòng cuối, tính `seq` và băm, rồi chèn. Khoá tự nhả khi giao dịch xong. Giao dịch phải ở mức `READ COMMITTED`: ở mức cao hơn, câu đọc dòng cuối vẫn thấy ảnh cũ. Lỡ có hai dòng cùng `seq` thì khoá chính chặn. Trần tốc độ là số lần commit nối đuôi nhau mỗi giây, đo ở mục 8. ADR-0027 không dùng khoá advisory cho quyền chạy vì khoá đó sống theo kết nối; ở đây nó sống theo một giao dịch ngắn nên lý do ấy không áp dụng.

- Không ghi được kiểm toán thì thao tác **không** xảy ra, vì hai thứ ở chung giao dịch.
- Đăng nhập sai: ghi từng lần tới 5 lần mỗi 10 phút cho một cặp (tên, địa chỉ), sau đó một dòng tổng. Không gộp thì người lạ làm phình được một bảng không ai xoá được.
- Dòng kiểm toán giữ câu truy vấn, không giữ kết quả. Mật khẩu, token, khoá không bao giờ vào `detail`.

**Ra ngoài** (G3A-11): một việc trong `jobs` đọc `seq` lớn hơn mốc, ghi vào `events.norm` với nguồn `audit`, chờ Kafka xác nhận rồi mới dời mốc. Từ đó nó đi như mọi log: ClickHouse, Parquet, kho đối tượng mà `jobs` chỉ có quyền thêm. Đăng nhập là lớp OCSF 3002, nên luật dò mật khẩu bắt được cả việc dò mật khẩu của chính siem-go. `siemctl audit verify` tính lại chuỗi và so băm với bản sao.

Từ lát này `events.norm` có **hai** bên ghi, `normalizer` và `jobs`, mà mỗi bên chỉ đếm byte của mình khi mất số đo hàng đợi (TD-37). Trả ngay ở đây theo cách ADR-0042 đã chọn: mỗi bên nhân phần mình ghi với số bên đang ghi, hôm nay là 2. `jobs` cũng dừng ở 90% như `normalizer`. 3C.2 thay số 2 bằng số bản đang sống.

Nguồn `audit` và `findings` không có dòng trong bảng nguồn, nên không có lớp thời hạn. Cả hai dùng lớp 0 (90 ngày, đổi được bằng `siemctl retention set`) cho tới khi có người cần khác; bản lưu ngoài máy vẫn giữ 12 tháng.

Chuỗi băm một mình **không** chặn được người có quyền cao nhất trên PostgreSQL: họ tính lại cả chuỗi được. Thứ bắt được họ là bản sao ngoài. Bản sao rời máy theo nhịp gửi bản lưu: **khoảng 2 giờ** ở bản cài hằng ngày (`archive.every: 2h`). Trong khoảng đó, kẻ có root sửa được dấu vết. Trang sức khoẻ hiện "bản sao đang ở cùng máy" khi kho đối tượng là chính máy này.

**Khi hỏng:** Kafka chết: mốc đứng yên, dòng vẫn nằm đủ trong PostgreSQL, trang sức khoẻ ghi "bản sao trễ". Chuỗi gãy: báo động, việc xuất dừng ở dòng gãy.

**Test:**

- `TestAudit_NoUpdateDelete_T07`: `siem_app` bị PostgreSQL từ chối cả ba lệnh.
- `TestAudit_TamperedRow_T07`: superuser sửa một dòng giữa, `verify` chỉ đúng dòng đó; superuser tính lại cả chuỗi, `verify` vẫn đỏ nhờ bản sao.
- `TestAudit_ConcurrentAppend`: 50 goroutine, hai kết nối `api`; `seq` liền, chuỗi liền.
- `TestAudit_EveryMutatingRoute`: gọi từng `Route` có `Action`, mỗi lần thêm đúng một dòng.
- `TestFill_TwoWriters_TD37`: mất số đo, hai bên cùng ghi; tổng không vượt 90%.
- `TestAudit_ExportKilled_INV11`: giết `jobs` giữa ghi Kafka và dời mốc; bản sao không có dòng nào đếm hai lần.

**Bài học Go:** `crypto/sha256` và cách ghép trường theo độ dài; `time.Time` có nano giây còn PostgreSQL giữ micro giây, nên phải cắt **trước** khi băm.

**Xong khi:** sửa tay một dòng bằng superuser, `siemctl audit verify` thoát mã 1 và in đúng `seq`.

### 3A.4 Tìm kiếm

**Việc:** 14 lệnh thêm cho đủ 16, mọi phép so và hàm của [ADR-0033](../adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md) dành cho giai đoạn 3. Câu tìm chạy nền: thấy tiến độ, huỷ được, mở lại được.

**Chỗ chạm:** sửa `internal/query`, `internal/storage`; mới `internal/search`; sửa `internal/api`, `siemctl query`.

`siemctl query` của 1.6 nói thẳng với ClickHouse. Từ đây nó gọi REST bằng khoá API, nếu không nó là đường tìm kiếm không quyền và không kiểm toán.

**Hợp đồng, chạy nền:**

| Yêu cầu | Trả |
|---|---|
| `POST /v1/searches` `{"query","earliest","latest"}` | 202 và `search_id`. Câu sai: 400 kèm vị trí byte |
| `GET /v1/searches/{id}` | `state`, dòng đã đọc, tổng ước tính, đường tính, cờ "chưa đủ" |
| `GET /v1/searches/{id}/results?cursor=` | 500 dòng một trang |
| `GET /v1/searches/{id}/events` | SSE: máy chủ đẩy tiến độ qua một kết nối mở |
| `DELETE /v1/searches/{id}` | Huỷ. Không phải của mình: 404, trừ khi có `searches.cancel_any` |
| `GET`, `POST`, `DELETE /v1/saved-searches` | Câu đã lưu; chỉ lưu câu, không lưu kết quả |

```text
queued → running → done | failed | canceled        done → expired (sau 24 giờ)
running, api chết → quyền chạy hết hạn sau 30 giây → queued, tối đa 2 lần, rồi failed
```

`api` nhận yêu cầu thì tự chạy, dưới một semaphore. Trạng thái ở bảng `searches`, nên `api` nào cũng trả lời được. Huỷ là đặt cờ trong bảng; bản đang chạy thấy cờ ở lần ghi tiến độ kế tiếp (mỗi giây), huỷ `context`, và thư viện gửi lệnh huỷ tới ClickHouse. Tìm kiếm có tài khoản ClickHouse riêng, `siem_search`. `siem_reader` của luật cho mỗi câu tới 4 GB, còn ClickHouse của bản cài một máy chỉ có 3 GB cho mọi việc: dùng chung thì một câu tìm nặng làm luật trễ và làm chậm cả đường ghi. Trần riêng ở mục 6. **Cái mất:** ở bản một máy, câu gom lớn tràn ra đĩa sớm hơn nên chậm hơn, và chỉ hai câu chạy cùng lúc.

`now` trong `earliest=-24h` tính một lần lúc tạo, nên chạy lại ra đúng khoảng cũ. Kết quả nằm ở bảng mới `search_results`, loại `UNLOGGED` (G3A-9), kèm phạm vi nguồn lúc chạy: người xem bị thu bớt nguồn thì kết quả cũ cũng thành 404.

**Hợp đồng, ngôn ngữ.** Bộ tính bằng Go là chuẩn. Phần đầu của chuỗi lệnh được giao cho ClickHouse khi mọi thứ trong đó đã qua test so hai đường; phần còn lại chạy ở Go.

| Lệnh | ClickHouse làm | Go làm |
|---|---|---|
| `fields`, `table`, `rename` | Chỉ đọc cột cần | Tên, thứ tự cột |
| `bin`, `timechart`, `chart`, `top`, `rare` | Gom, như `stats` ở 1.6 | Xoay bảng, gộp phần "khác" |
| `sort`, `head`, `tail` | `ORDER BY … LIMIT` khi khoá là cột của kho | Giữ K dòng đầu bằng heap |
| `dedup` | Chưa | Giữ dòng đầu của mỗi khoá |
| `eval` | Phép so, số học, `if`, `case`, `coalesce`, `isnull`, `round`, `floor` | Mọi hàm khác |
| `rex` | Chưa | Tách bằng RE2 |

`rex` và hàm chữ đứng trước `stats` thì mọi dòng phải về Go, nên chạm trần 1.000.000 dòng và ra **lỗi**, không ra số thiếu (ADR-0036 mục 3). Ở 1.000 sự kiện mỗi giây, trần đó là khoảng 17 phút log không lọc. Đây là chỗ yếu hơn việc giao hết cho kho; đổi lại không có con số nào sai lặng lẽ.

Chỗ hai đường dễ lệch, mỗi chỗ một nhóm ca:

| Chỗ lệch | Chốt |
|---|---|
| Dấu `.` trong RE2 khớp cả xuống dòng ở [`match()`](https://clickhouse.com/docs/sql-reference/functions/string-search-functions), không khớp ở Go | Thêm `(?-s)` khi dịch |
| Byte không phải UTF-8: `match()` không hứa gì | Dòng đó để Go xét |
| Cộng số thực theo thứ tự khác nhau | So với sai số tương đối 1e-9; đếm, `dc`, phân vị thì phải bằng hẳn |
| `dc`, `count(f)` với trường thiếu | Không đếm |
| Boolean, mảng, khoá có dấu chấm trong `unmapped` | So theo kiểu JSON; trường danh sách theo ADR-0033 |
| Hai dòng cùng khoá sắp xếp | Phân thắng bằng `event_id`, để lật trang không sót |
| `hour`, `weekday`, `strftime`, `span` từ một ngày trở lên | Theo múi giờ của bản cài, ở cả hai đường ([ADR-0048](../adr/0048-mot-mui-gio-cho-ban-cai.md)) |

**Đếm nhanh (3A.4e, G3A-15).** Đếm theo `event_id` khác nhau luôn đúng, nhưng ở 86 triệu sự kiện mất 9,7 giây với 2,1 GiB; đếm dòng chỉ mất 0,3 giây ([số đo](../nghien-cuu/2026-12-24-do-truoc-giai-doan-1.md)). ADR-0024 cho đếm dòng ở khoảng đã chứng minh là không trùng, nhưng chưa ai chứng minh: đối soát chỉ đếm offset, và một sự kiện gửi hai lần nằm ở hai offset khác nhau.

```text
việc nền, mỗi giờ của time đã qua   → count() = uniqExact(event_id)?   3,6 triệu dòng: 0,2 giây, 0,3 GiB
  bằng nhau                         → ghi "09:00–10:00 không trùng, xét lúc 10:20"
câu tìm 24 giờ                      → 23 giờ không trùng: đếm dòng
                                      giờ đang chạy, giờ có trùng, giờ có dòng tới sau lúc xét: đếm theo event_id
```

Hai chỗ dễ sai, LLD phải giải được rồi mới làm:

- Dòng tới muộn sau lúc xét có thể là bản trùng. Câu tìm phải biết giờ đó đã cũ.
- Dòng không ghi giờ lấy giờ nhận (TD-30), nên hai bản của nó có thể nằm ở hai giờ khác nhau, và xét từng giờ riêng thì không thấy.

Lát này đứng cuối đợt 2, sau khi tìm kiếm đã chạy: bản cài hằng ngày có 0,7 triệu sự kiện trong hai ngày, và đường đang có gom hết trong khoảng 0,2 giây.

**Khi hỏng:** ClickHouse chết giữa chừng: `failed`, kèm lý do; không bao giờ ra bảng rỗng (INV-06). `api` chết: bản khác, hoặc chính nó khi sống lại, chạy lại từ đầu; tìm kiếm chỉ đọc nên lặp vô hại. PostgreSQL chết giữa lúc chạy: câu bị huỷ sau 30 giây vì không gia hạn được quyền chạy.

**Test:**

- `TestTwoPaths_AllCommands_INV08`: sinh câu ngẫu nhiên trên 16 lệnh và mọi hàm; dữ liệu có trường thiếu, mảng, boolean, chữ có dấu, byte hỏng.
- `TestSearch_SortHeadWholeRange_Nano10` (ca nano số 10): dòng lớn nhất nằm ở khối đọc cuối vẫn ra đầu; `dc` bỏ giá trị thiếu; so được boolean và mảng trong `unmapped`.
- `TestCount_FastEqualsExact_INV11`: kho có trùng trong một giờ, trùng vắt hai giờ, và dòng trùng tới sau lúc xét; hai cách đếm ra cùng số.
- `TestSearch_DoesNotStarveRules`: bốn câu nặng cùng lúc; luật vẫn đúng hạn (NFR-17).
- `TestSearch_CancelOwnerOnly_Nano17` (ca nano số 17): huỷ câu người khác ra 404 và câu đó vẫn chạy.
- `TestSearch_CancelReachesClickHouse_T08`: 3 giây sau khi huỷ, `system.processes` không còn truy vấn.
- `TestSearch_ScopeInPlan_Nano16`: đọc câu SQL gửi đi, phải có điều kiện nguồn; kết quả lưu không xem được sau khi thu quyền.
- `TestSearch_APIKilled`: giết `api` khi đang chạy; câu xong ở bản khác.
- `TestSearch_StatsOverLimit_INV10`: `rex` rồi `stats` trên 2 triệu dòng ra lỗi có tên trần, không ra số.
- `TestQueryDocs_MatchCode`: danh sách lệnh và hàm trong tài liệu bằng danh sách trong mã. `FuzzCompile` thêm lệnh mới.

**Bài học Go:** máy trạng thái bằng kiểu: `Queued`, `Running`, `Done` là ba kiểu, chỉ `Running` có hàm `Finish`, nên "xong rồi lại chạy" không biên dịch được. `container/heap`, semaphore bằng channel, `context.WithCancelCause`.

**Xong khi:** `bin/siemctl query 'status_id=2 | timechart span=1h count by src_endpoint.ip'` ra bảng, và ghi "đường tính: clickhouse".

### 3A.5 Vòng đời của luật

**Việc:** Luật chuyển từ tệp vào PostgreSQL, có phiên bản và bốn chế độ của [ADR-0034](../adr/0034-hanh-vi-va-tep-luat.md). Mỗi lần khớp ra tín hiệu; tín hiệu qua ngoại lệ và thời gian nguội mới thành cảnh báo. Trả TD-15 bằng cửa sổ gối nhau, TD-30 bằng thời gian nguội; nhận loại luật "ít hơn N" bằng cách chờ cửa sổ đóng.

**Chỗ chạm:** sửa `internal/detect`, `internal/alert`, `internal/api`, `internal/app`.

**Chuyển luật vào PostgreSQL:** `siemctl migrate up` chèn mọi luật trong `jobs.rules_dir` mà bảng chưa có `id` đó; `jobs` không tự chèn, vì tài khoản của nó không ghi được bảng luật (ADR-0046). Giữ nguyên `id`, nên mốc và cảnh báo cũ còn nguyên, và luật tự viết đặt ở thư mục đó cũng vào theo. Từ đó PostgreSQL là sự thật; tệp chỉ là hạt giống. Tệp khác bản đang chạy thì lệnh đó in ra, để không ai sửa tệp rồi tưởng luật đã đổi. 3B.7 thêm đường Git và ghi "do Git quản" cho luật nào web chỉ được xem.

**Hợp đồng:**

```sql
CREATE TABLE siem.rules (
    rule_id text PRIMARY KEY,
    mode text NOT NULL CHECK (mode IN ('draft', 'record', 'alert', 'paused')),
    mode_since timestamptz NOT NULL, version integer NOT NULL
);
CREATE TABLE siem.rule_versions (          -- chỉ thêm
    rule_id text REFERENCES siem.rules, version integer,
    source text NOT NULL,                  -- YAML nguyên văn, cùng khuôn với tệp
    author text NOT NULL, created_at timestamptz NOT NULL, PRIMARY KEY (rule_id, version)
);
CREATE TABLE siem.exceptions (
    exception_id uuid PRIMARY KEY,
    rule_id text REFERENCES siem.rules,    -- NULL: mọi luật
    condition text NOT NULL, reason text NOT NULL, author text NOT NULL,
    expires_at timestamptz NOT NULL, hits bigint NOT NULL DEFAULT 0, last_hit_at timestamptz,
    disabled_at timestamptz
);
ALTER TABLE siem.alerts ADD entity_hash bytea, ADD quiet_until timestamptz;
CREATE INDEX ON siem.alerts (rule_id, entity_hash, window_start);
```

Ba khoá mới của tệp luật, khoá cũ giữ nghĩa:

```yaml
step: 1m           # bước của cửa sổ; mặc định nửa window (G3A-6)
cooldown: 60m      # nguội; mặc định 60m, 0 là tắt
wait: 5m           # chỉ cho luật "ít hơn N": chờ sau khi cửa sổ đóng rồi mới tính
```

Khoá `cooldown`, `author`, `technique`, `tests` đang bị từ chối "chưa hỗ trợ"; lát này nhận chúng. `step` và `wait` là khoá mới, hôm nay là "khoá lạ". Luật đi kèm `do-mat-khau` khai `step: 1m`, nên bắt mọi đợt dài tới 4 phút; luật khác dùng mặc định. Khoảng nghỉ khi tạm dừng dùng loại `event_window` đang có của `rule_gaps`, với lý do `paused`.

**Luật không đọc tín hiệu.** Câu của luật theo lịch hôm nay đọc mọi nguồn. Từ lát 3A.5b, bộ biên dịch thêm điều kiện bỏ nguồn `findings`, nếu không một luật rộng sẽ khớp chính tín hiệu của nó (ADR-0036 mục 5). Nguồn `audit` thì vẫn đọc.

**Một lần chạy**, nối vào bốn bước của ADR-0027:

1. Tính trọn từng cửa sổ bị chạm, theo thứ tự thời gian.
2. Xét ngoại lệ trên cột mà luật trả ra. Điều kiện nhắc cột luật không có thì bị từ chối **lúc lưu**. Ngoại lệ cho mọi luật chỉ nhắc được trường thực thể; luật không có trường đó thì nó không chặn.
3. Ghi tín hiệu vào `events.norm`, chờ xác nhận. Tín hiệu bị ngoại lệ chặn mang cờ và `exception_id`.
4. Một giao dịch: nguội, upsert cảnh báo, outbox, số lần ngoại lệ chặn, mốc.

ADR-0036 mục 5 đã theo thứ tự này. Còn một điều nó để lại cho giai đoạn này chốt:

- Một cửa sổ đang mở được tính nhiều lần, số đếm lớn dần, mà `signal_id` không đổi. Ghi lại mỗi lần đổi thì luật cửa sổ 24 giờ ra hàng nghìn dòng cho một tín hiệu. Đề nghị: ghi lần đầu, rồi chỉ ghi lại khi số đếm đã **gấp đôi** lần ghi trước; người đọc lấy dòng mới nhất. Cái mất: số trên tín hiệu có thể thấp tới một nửa số thật. Số đúng nằm trên cảnh báo.

**Nguội tính theo giờ sự kiện, nhìn cả hai phía.** Tín hiệu của cửa sổ W nhập vào cảnh báo C cùng luật, cùng thực thể khi `[C.window_start, C.quiet_until)` giao với `[W.start, W.end + nguội)`. Chỉ nhìn về phía trước thì log tới muộn mở ra một cửa sổ sớm hơn C, và một đợt tấn công thành hai cảnh báo. `quiet_until` chốt lúc tạo cảnh báo và không dài thêm: tấn công kéo dài thì mỗi 65 phút vẫn có một cảnh báo mới.

**Khi cảnh báo đã có người xử lý** ([ADR-0047](../adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md)):

- Đóng "đúng là tấn công" thì hết nguội: cửa sổ bắt đầu từ lúc đóng trở đi ra cảnh báo mới. Hai kết luận kia thì im tới hết nguội (G3A-7).
- Đã nhận mà thêm nguồn thì quay về "mới" và gửi một tin, vì người nhận có thể không xem được nguồn đó (G3A-16).

- **Số sự kiện của cảnh báo đã nhập** không phải tổng số của các cửa sổ, vì cửa sổ gối nhau đếm trùng (INV-11). Mỗi lần chạy hỏi kho thêm một câu gom: số `event_id` khác nhau của các thực thể vừa nhập, từ đầu cảnh báo tới giờ.
- Tra bằng `entity_hash`, SHA-256 của tên trường và giá trị ghép theo độ dài, nên giá trị 32 KB cũng được. Thực thể rỗng: vẫn ra cảnh báo, không áp nguội (ADR-0036 mục 2).
- Chuyển từ "chỉ ghi nhận" sang "cảnh báo": chỉ cửa sổ kết thúc sau `mode_since` mới ra cảnh báo. Bật lại sau "tạm dừng" thì không chạy bù; khoảng nghỉ thành khoảng hở `paused` (INV-06).

**Cửa sổ gối nhau.** Bước `h`, cửa sổ `w`: mọi đợt dài không quá `w − h` nằm trọn trong ít nhất một cửa sổ. Giá là mỗi sự kiện được tính `w / h` lần. Trang luật ghi rõ "chắc chắn bắt đợt dài tới `w − h`".

**Luật "ít hơn N".** Bộ biên dịch tự nhận ra điều kiện sau `stats` mà thêm dữ liệu có thể làm nó hết đúng (`<`, `<=`, `=`, `!=`, hay so trên `avg`, phân vị). Luật đó chỉ tính cửa sổ đã đóng cộng `wait`. Log tới muộn hơn nữa làm con số vượt ngưỡng thì cảnh báo giữ nguyên và ghi thêm "tính lại ra 12". `stats by` không thấy được máy có 0 sự kiện, vì không có dòng nào để gom; muốn bắt máy im hẳn thì cần danh sách máy (`inputlookup`, 3B.5). Trang luật nói rõ điều này khi lưu.

**REST:** `GET`, `POST /v1/rules`; `PUT /v1/rules/{id}` thêm một phiên bản; `POST /v1/rules/{id}/mode`; `GET`, `POST`, `DELETE /v1/exceptions`.

**Thử trên dữ liệu cũ:** `POST /v1/rules/{id}/test` chạy qua `internal/search`, tối đa 30 ngày, dùng đúng hàm tính của `jobs`, trong phạm vi nguồn của người bấm. Trả: mỗi ngày bao nhiêu tín hiệu, bao nhiêu thực thể, sẽ ra bao nhiêu cảnh báo sau nguội và ngoại lệ. Bảng trước khi bật dùng chính số này, và nhắc khi luật mới ghi nhận dưới 7 ngày. Luật mới vẫn bắt đầu từ lúc bật như câu G1-9; muốn nhìn lại thì bấm "thử".

**Sức khoẻ luật** thêm vào `rule_state`: lần khớp cuối, hỏng từ lúc nào, lần chạy "một phần", tỉ lệ thực thể rỗng kèm cỡ mẫu. "Chưa từng chạy" và "30 ngày không khớp" là hai trạng thái có tên.

**Khi hỏng:** Kafka chết hoặc `events.norm` đầy 90%: tín hiệu không ghi được, luật giữ mốc, chưa ra cảnh báo; sống lại thì chạy bù. Chết giữa bước 3 và 4: chạy lại, tín hiệu cùng khoá. Câu trong bảng không biên dịch được (nâng rồi lùi phiên bản): riêng luật đó đỏ, luật khác chạy. `jobs` chết khi luật đang chạy dở: đã chốt và đã có mã ở ADR-0041.

**Test:**

- `TestRule_BurstAcrossBoundary_TD15`: ví dụ ở mục 4 ra đúng một cảnh báo; tắt gối nhau thì ra 0.
- `TestRule_OverlapStillOneAlert_INV05_F07`: đợt 20 phút ra một cảnh báo, số đếm bằng số sự kiện trong kho.
- `TestCooldown_Entity32KB_Nano15` (ca nano số 15): dòng lệnh 32 KB làm thực thể; lần hai bị nguội chặn, không lỗi chỉ mục.
- `TestCooldown_ClosedTruePositive_NewAlert`, `TestAlert_NewSourceReturnsToNew_Nano16`: hai quy tắc của ADR-0047, cả khi chạy lại cùng cửa sổ.
- `TestCooldown_LateEarlierWindow`: cửa sổ sớm hơn tới sau; vẫn một cảnh báo. `TestCooldown_EmptyEntity`: mười máy cùng thiếu trường, không máy nào làm máy khác im.
- `TestRule_IgnoresFindings_INV05`: luật khớp mọi thứ chạy mười lượt; số cảnh báo không tăng theo tín hiệu của chính nó. `TestRule_ResentUntimedLine_TD30`: dòng không giờ gửi lại ở cửa sổ sau; một cảnh báo.
- `TestRuleSave_Rejected_Nano11` (ca nano số 11): trường lạ, thiếu `every`, thiếu `window`, ngoại lệ nhắc cột lạ; tất cả 400, kèm dòng sai.
- `TestRule_LessThan_ClosedOnly`: cửa sổ đang mở không báo; đóng và chờ xong mới báo. `TestException_SuppressedSignalVisible`; `TestException_Expires` với đồng hồ giả.
- `TestRule_KillBetweenSignalAndCommit_INV05`; `TestBacktest_SameAsLive`: thử trên dữ liệu cũ ra cùng tập cảnh báo với chạy thật.
- `TestRules_OnePoisonedRule_T16`: luật panic và luật quá nặng bị ngắt, có báo động; luật khác vẫn đúng hạn (NFR-17).

**Bài học Go:** `Mode` là kiểu riêng với một bảng chuyển trạng thái, `exhaustive` bắt `switch` thiếu nhánh. Hàm thuần `evaluate` dùng chung cho chạy thật và thử lại, nhờ vậy một test khoá được cả hai.

**Xong khi:** `loggen` phát đợt vắt qua ranh giới, web hiện đúng một cảnh báo; tạo ngoại lệ từ cảnh báo đó, phát lại, chỉ thấy tín hiệu có cờ.

### 3A.6 Web và TLS

**Việc:** Trang do máy chủ dựng bằng `html/template`, nhúng trong binary, gọi cùng gói Go với REST. Lát cuối thêm TLS để máy khác mở được.

**Chỗ chạm:** mới `internal/web` (bảng gói của [kien-truc.md](../kien-truc.md) chưa có, phải thêm vì F-10 canh), mới `internal/platform/tlsconf`; sửa `internal/api`, `internal/ingest`, `scripts/certs.sh`, `deploy/single/setup.sh`, `.golangci.yml`.

**Hợp đồng, trang:**

| Lát | Trang | Có gì |
|---|---|---|
| a | `/login`, `/me` | Đăng nhập, phiên của tôi, đổi mật khẩu |
| a | `/alerts`, `/alerts/{id}` | Lọc, nhận, đóng kèm kết luận; câu "vì sao"; nút xem sự kiện |
| b | `/search`, `/search/{id}` | Ô câu, tiến độ, huỷ, bảng, câu đã lưu |
| b | `/events/{event_id}` | Trường đã chuẩn hoá cạnh log gốc, bấm một giá trị để lọc tiếp |
| c | `/rules`, `/rules/{id}`, `/exceptions` | Sửa, thử, đổi chế độ, phiên bản, sức khoẻ, ngoại lệ sắp hết hạn |
| c | `/sources` | Tạo nguồn, token hiện một lần, mẫu cấu hình; nhãn **danh tính yếu**; "gửi không có mã lô" |
| c | `/health` | Kiểu cài; sự cố đang mở của 2.6; hàng đợi, đối soát, khoảng hở, đĩa, hạn chứng chỉ, bản sao kiểm toán |
| c | `/admin` | Người, vai trò, khoá API, kênh thông báo của 2.8 (thêm Teams, dời từ G2-7), tin đã gửi, kiểm toán |

- Câu **"vì sao có cảnh báo này"** (ý 9 của báo cáo AiSOC) lấy trường `reason` của 1.7, ghép từ khuôn và số liệu, không dùng AI. Web thêm ba thứ: ngưỡng của đúng phiên bản luật lúc đó, "đã nhập thêm N lần trong thời gian nguội", và liên kết mở đúng câu truy vấn với đúng khoảng giờ.
- `/health` ở kiểu `single` hiện "bản cài này không chịu được mất máy" (ADR-0030). Trang chỉ đọc PostgreSQL, nên độ đầy hàng đợi (2.2) và dự báo đĩa (2.6) phải có số mới nhất trong `job_state.detail`.
- Hộp thư chờ có trần (TD-40): `siemctl migrate up` xoá tin cũ hơn 90 ngày mà sự cố hay cảnh báo của nó đã đóng. Dọn bằng tài khoản quản trị, vì `siem_app` cố ý không xoá được.
- Luật sửa bằng ô YAML, cùng khuôn với tệp trong Git (3B.7), kiểm ngay và có nút "thử". Ngoại lệ có form riêng, điền sẵn từ cảnh báo. Cái mất: người chưa quen YAML thấy khó hơn một form từng ô.
- **Chữ trên trang là tiếng Việt** (G3A-19), như thư và câu "vì sao". Tên trường, lệnh truy vấn, mã lỗi giữ tiếng Anh. Lỗi của API là tiếng Anh, nên web dịch theo **mã** lỗi, không chép câu.
- Giờ trên trang theo múi giờ của bản cài, luôn kèm độ lệch (ADR-0048).
- Mọi trang chạy được khi tắt JavaScript, trừ thanh tiến độ. Đổi trạng thái chỉ bằng form `POST`, xong thì chuyển hướng.

**Hợp đồng, an toàn:**

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
```

- Giá trị từ log không bao giờ thành liên kết tự động, và ký tự điều khiển hay đảo chiều (U+202E) hiện thành dấu thấy được.
- `forbidigo` cấm `template.HTML`, `template.JS`, `template.URL` trong `internal/web`.
- Nút đăng nhập OIDC là liên kết, không phải form: trình duyệt xử lý `form-action` khi bị chuyển hướng [không giống nhau](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/form-action).
- SSE chỉ mở khi một câu tìm đang chạy. Không có HTTP/2 thì trình duyệt giữ tối đa [6 kết nối](https://developer.mozilla.org/en-US/docs/Web/API/EventSource) cho một tên miền, nên giữ SSE ở mọi trang là treo ở thẻ thứ bảy. Trang cảnh báo hỏi lại mỗi 15 giây. Mỗi luồng tự đóng sau 5 phút để kiểm lại phiên (INV-09).

**Hợp đồng, TLS** (G3A-1): thêm `api.tls_cert`, `api.tls_key`, cùng nghĩa với `ingest.tls_cert`, `ingest.tls_key` đang có. Trống thì `api.listen_addr` chỉ được là loopback, như T-21; có thì nghe được địa chỉ khác, tối thiểu TLS 1.2. `setup.sh` nhận thêm tên hoặc IP của máy và cấp chứng chỉ có tên đó, ký bằng CA của bản cài; hôm nay chứng chỉ chỉ có `localhost`.

**CA mới, chỉ ký được cho bản cài.** CA mà `setup.sh` sinh hôm nay ký được mọi tên miền, và `ca.key` nằm trên máy: ai lấy được nó thì giả được mọi trang web với các máy đã tin CA. Vì vậy 3A.6d sinh CA mới mang giới hạn tên (name constraints), gồm **cả** tên lẫn IP: khai tên mà quên IP thì nó vẫn ký được cho IP bất kỳ. Go 1.27, Chrome 159 và Firefox 162 đều chặn chứng chỉ ngoài giới hạn, [đã thử ngày 27/12/2026](../nghien-cuu/2026-12-27-do-truoc-giai-doan-3.md#5-giới-hạn-tên-của-ca). Safari và Edge chưa thử. Hôm nay chỉ Vector, `loggen` và `smoke` trên cùng máy tin CA cũ, nên thay một lần là xong. Thêm một tên ngoài giới hạn về sau thì phải làm lại CA và cài lại lên từng máy.

Đổi chứng chỉ khi đang chạy, cho cả 8086, 8444 và 6514 (TD-28): gói `tlsconf` xem tệp mỗi 30 giây. Khoá và chứng chỉ nằm ở hai tệp, nên có lúc đọc phải khoá mới với chứng chỉ cũ: hai thứ không khớp thì giữ bản đang dùng và thử lại lượt sau, quá 5 phút thì mở sự cố. Còn dưới 21 ngày là hết hạn thì cũng mở sự cố. 5.1 mở rộng gói này cho phía client và CA nội bộ.

**Khi hỏng:** ClickHouse chết: trang cảnh báo vẫn dùng được, trang tìm kiếm nói rõ kho đang chết. PostgreSQL chết: mọi trang ra một trang 503 tĩnh, không chuyển về đăng nhập. Mẫu trang lỗi giữa chừng: dựng vào bộ đệm trước, nên không bao giờ gửi nửa trang.

**Test:**

- `TestWeb_EvilStrings_T04`: `<script>`, phá dấu nháy của thuộc tính, `javascript:`, U+2028, U+202E, ở **mọi** trang có giá trị từ log; đọc lại bằng `golang.org/x/net/html`, không có thẻ hay thuộc tính sự kiện nào lạ.
- `TestWeb_CSPOnEveryRoute_T04`; `TestWeb_CrossSitePost`: `Sec-Fetch-Site: cross-site` ra 403, trạng thái không đổi.
- `TestWeb_WorksWithoutScript`: đăng nhập, đóng cảnh báo bằng `http.Client`. `TestSSE_SlowReader`: trình duyệt không đọc thì luồng bị cắt, goroutine không rò.
- `TestReason_NamesTheRuleVersion`: sửa ngưỡng sau khi có cảnh báo, câu "vì sao" vẫn nói ngưỡng cũ.
- `TestListen_NonLoopbackNeedsTLS_T21`; `TestTLS_BadNewFileKeepsOld`; `TestCA_CannotSignOtherNames`: CA của `setup.sh` ký cho tên và IP lạ, `crypto/x509` từ chối cả hai.
- `TestE2E_BrowserPath`: một trình duyệt thật đi hết dòng "Thoát khi" đầu của mục 7.

**Bài học Go:** `html/template` hiểu ngữ cảnh (HTML, thuộc tính, URL), khác `text/template` và khác Handlebars; `embed`; `http.ResponseController` để gỡ hạn ghi cho riêng SSE; `tls.Config.GetConfigForClient`.

**Xong khi:** mở web từ một máy khác trong mạng, đóng một cảnh báo, và `/admin` hiện đúng dòng kiểm toán đó.

### 3A.7 Cửa nhận còn lại

**Việc:** HEC (giao thức HTTP của Splunk), OTLP/HTTP (của OpenTelemetry), syslog UDP và TCP. Mọi cửa đổ vào **một** hàm nhận của 1.3, nên "200 nghĩa là đã bền" chỉ được viết một lần.

**Chỗ chạm:** sửa `internal/ingest`, `internal/source`, `internal/normalize`, `ingest.proto` (kênh `CHANNEL_SPLUNK_HEC`, trường `attributes`); mới `deploy/collectors/`.

**Hợp đồng, chung cho HTTP:**

- **Nhận gzip.** Hôm nay cửa trả 415 cho mọi `Content-Encoding` (T-23), nhưng [OTLP](https://opentelemetry.io/docs/specs/otlp/) bắt máy chủ phải hiểu gzip, và [bộ gửi của Collector](https://github.com/open-telemetry/opentelemetry-collector/tree/main/exporter/otlphttpexporter) bật gzip sẵn. Cách làm: giữ chỗ đủ 4 MiB trong trần của tiến trình **trước** khi giải nén, đọc tối đa 4 MiB cộng một byte, vượt thì 413; giải nén xong thì trả lại phần thừa ngay. Như vậy vừa đúng ADR-0029 (trần tính trước khi giải nén) vừa đúng T-23 (cỡ sau giải nén). Kiểu nén khác: 415. Áp cho cả `/ingest`. Cái mất: trần 64 MiB của tiến trình chỉ cho 16 lô nén được **giải** cùng lúc; lô thứ 17 nhận 503.
- `host`, `source`, `sourcetype`, `index`, thuộc tính OTLP vào `unmapped["envelope.…"]`. Không cái nào đổi được nguồn (INV-03, T-01).
- `event_id` theo ADR-0036: công thức HTTP, băm trên **cả** bản ghi kể cả phần vỏ. Không có `Idempotency-Key` thì cổng tự sinh mã lô, và trang nguồn đếm.
- Mọi lỗi phía mình là 503 kèm `Retry-After`. OTLP nói rõ client chỉ gửi lại khi gặp 408, 429, 502, 503, 504; gặp 500 là bỏ lô.

**HEC:** `/services/collector`, `/event`, `/event/1.0`, `/raw`, `/raw/1.0`, `/health`, `/health/1.0`. Token là token nguồn `sgo_…`, gửi bằng `Authorization: Splunk …` hoặc Basic. Lô là các đối tượng JSON nối nhau hoặc một mảng ([định dạng](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.4/get-data-with-http-event-collector/format-events-for-http-event-collector)). Mã theo [bảng của Splunk](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.4/get-data-with-http-event-collector/troubleshoot-http-event-collector):

| Chuyện | HTTP | `code` |
|---|---|---|
| Kafka đã xác nhận cả lô | 200 | 0 |
| Thiếu token; header sai dạng | 401 | 2; 3 |
| Token lạ, bản chụp còn mới | 403 | 4 |
| Token lạ, bản chụp cũ quá 60 giây; Kafka nghẽn; không rõ đã ghi chưa | 503 | 9 |
| Thân rỗng; JSON hỏng | 400 | 5; 6 |
| Hỏi `/ack` | 400 | 14 |
| `/health` khi nhận được; khi Kafka nghẽn | 200; 503 | 17; 18 |

- **Không làm ack.** Ack của Splunk tồn tại vì 200 của họ mới chỉ là "đã nhận" ([tài liệu](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.4/get-data-with-http-event-collector/about-http-event-collector-indexer-acknowledgment)). 200 của siem-go đã là bền. Vì vậy cũng không đòi `channel`.
- Đối tượng JSON thiếu `event` thì vẫn giữ cả đối tượng làm bản gốc, gắn `parse_error` (INV-04). Trả 400 thì client bỏ cả lô vì một dòng hỏng.
- `time` của HEC chỉ dùng khi parser không tìm ra giờ trong log.

**OTLP:** `POST /v1/logs`, `application/x-protobuf` và `application/json`. Kiểu dữ liệu lấy từ `go.opentelemetry.io/proto/slim/otlp`, bản không kéo theo gRPC. JSON phải tự giải: OTLP viết `traceId` bằng hex, còn `protojson` hiểu là base64 và **không báo lỗi**. Băm trên dạng đã xếp lại của bản ghi, vì thứ tự byte của protobuf không được hứa. Nhận đủ thì trả phản hồi rỗng, không đặt `partial_success`.

**Syslog UDP và TCP, cổng 5514.** Danh tính là (cổng nghe, dải địa chỉ đã khai), nên `source_auth = address`, tức danh tính yếu:

```sql
CREATE TABLE siem.source_addresses (
    channel text NOT NULL CHECK (channel IN ('syslog_udp', 'syslog_tcp')),
    cidr cidr NOT NULL, source_id text NOT NULL REFERENCES siem.sources, PRIMARY KEY (channel, cidr)
);
```

- Tắt sẵn; bật bằng `ingest.syslog_udp_addr`, `ingest.syslog_tcp_addr`. Hai cửa này không mã hoá được, nên T-21 phải ghi chúng là ngoại lệ có khai.
- Bảng này vào cùng bản chụp nguồn của 1.2. Dải hẹp nhất thắng. Địa chỉ chưa khai: bỏ, đếm, và hiện ở trang nguồn "10.0.0.9 đang gửi mà chưa được khai" (T-35).
- UDP: một gói một bản ghi ([RFC 5426](https://www.rfc-editor.org/rfc/rfc5426.txt)). Kafka nghẽn thì bộ đệm đầy và gói bị bỏ, **có đếm**; đếm cả gói nhân Linux đã bỏ trước khi tới Go. TCP thì ngừng đọc để bên gửi tự chậm lại.
- Mọi nơi hiện nguồn này đều có nhãn "danh tính yếu". Tài liệu nói thẳng: UDP không nằm trong lời hứa "không mất".

**Mẫu cấu hình** cho rsyslog, Vector, Fluent Bit, OpenTelemetry Collector. Mỗi mẫu bật đệm đĩa và gửi lại không giới hạn, vì mặc định của họ không đủ: Collector để [đệm trong RAM và lô không trần](https://github.com/open-telemetry/opentelemetry-collector/tree/main/exporter/exporterhelper), nên lô có thể vượt 4 MiB, bị 413 và mất; Fluent Bit [gửi lại một lần rồi bỏ](https://docs.fluentbit.io/manual/administration/scheduling-and-retries).

**Khi hỏng:** PostgreSQL chết: cả bốn cửa vẫn nhận bằng bản chụp (INV-15). Chứng chỉ hết hạn: người gửi thấy lỗi bắt tay, nhật ký và trang sức khoẻ báo trước 21 ngày. SIGTERM: UDP mất gói trong lúc cổng đóng, TCP đóng êm.

**Test:**

- `TestHEC_200OnlyAfterDurable_INV01`, `TestOTLP_200OnlyAfterDurable_INV01`: giết broker giữa lô; đếm đủ mọi dòng đã nhận 200.
- `TestHEC_OursIs503_Nano4`, `TestOTLP_OursIs503_Nano4` (ca nano số 4): Kafka nghẽn, chưa có bản chụp, bản chụp cũ; luôn 503 kèm `Retry-After`, không 500, không 401 hay 403.
- `TestGzip_Bomb_T23`: 4 KB nén bung ra 4 GB; RAM tăng không quá trần, trả 413.
- `TestHEC_HostDoesNotChooseSource_INV03_T01`; `TestHEC_MissingEventKept_INV04`; `TestOTLP_JSONEqualsProtobuf`: cùng lô, hai cách mã hoá, cùng `event_id`.
- `TestUDP_UndeclaredAddress_T35`; `TestUDP_NarrowestWins`; `TestSource_WeakIdentityShown`; `FuzzHEC`, `FuzzOTLPJSON`, `FuzzUDP`.
- `TestE2E_Collectors`: bốn collector thật với đúng tệp mẫu; dừng Kafka 5 phút rồi bật lại; 0 dòng mất (trừ UDP).

**Bài học Go:** `net.PacketConn` không có "kết nối": một goroutine đọc, một vùng đệm dùng lại, và phải chép byte ra trước khi đọc gói kế. `io.LimitReader` với mẹo "trần cộng một" để phân biệt vừa đủ với vượt.

**Xong khi:** `TestE2E_Collectors` xanh, và một thiết bị khai ở 5514 hiện trên trang nguồn với nhãn "danh tính yếu".

## 6. Trần

| Trần | Giá trị | Chạm thì sao | Số này từ đâu |
|---|---|---|---|
| Phiên: không dùng; tổng | 60 phút; 12 giờ | Đăng nhập lại | NIST cho tới 24 giờ; 12 là người viết chọn |
| Mật khẩu ngắn nhất; băm cùng lúc | 15 ký tự; 4, chờ 2 giây | Từ chối; 503 | NIST khi chỉ có mật khẩu; đoán (4 × 19 MiB) |
| Đăng nhập sai | Từ lần 5 chậm dần, tối đa 60 giây | 429 | Đoán; NIST cho tối đa 100 lần liền |
| Hạn khoá API; ngoại lệ | 1 năm; 1 năm | Từ chối lúc tạo | Người viết chọn; ADR-0034 |
| Tìm kiếm cùng lúc: mỗi `api`; mỗi người | 4; 3. Kiểu một máy: 2; 2 | Xếp hàng; 429 khi quá 20 câu chờ | Đoán, đo cùng NFR-21 |
| Một câu tìm: thời gian; bộ nhớ ClickHouse | 30 giây; 4 GB. Kiểu một máy: 800 MB, tràn ra đĩa từ 400 MB | `failed`, nói tên trần | Giai đoạn 1; kiểu một máy là đoán, vì ClickHouse ở đó có 3 GB cho mọi việc |
| Dòng về Go; số nhóm | 1.000.000; 100.000 | Số tính từ dữ liệu chưa đọc hết: lỗi. Quá số nhóm, hoặc danh sách bị cắt: cờ | Giai đoạn 1, ADR-0036 |
| `sort` ở Go; `values`; đường trong `timechart … by` | 10.000 dòng; 100; 12, còn lại gộp "khác" | Cờ "chưa đủ" | Người viết chọn; ADR-0033; người viết chọn |
| Kết quả lưu: một câu; giữ; tổng | 10.000 dòng hoặc 16 MiB; 24 giờ; 2 GB | Cờ; xoá; xoá cái cũ nhất | Đoán; đĩa hẹp |
| Luồng SSE: mỗi `api`; mỗi luồng | 200; 5 phút | 503; tự nối lại | Đoán |
| Tin giữ trong hộp thư chờ | 90 ngày | Xoá lúc `migrate up` | Người viết chọn |
| Bước cửa sổ | Từ một phần mười tới trọn `window` | Từ chối lúc lưu | Người viết chọn |
| Khớp mỗi lần chạy, luật không có `stats` | 2.000, ít nhất một mỗi thực thể | "Một phần"; báo động | ADR-0034 |
| Thử trên dữ liệu cũ | 30 ngày, 5 phút | Báo phần đã chạy tới đâu | Đoán |
| Thân HTTP **sau** giải nén; số bản ghi | 4 MiB; 10.000 | 413 | T-23 |
| Bộ đệm nhận UDP | 8 MiB ở Go, thêm bộ đệm của nhân | Bỏ gói, đếm | Đoán, đo ở mục 8 |

## 7. Bài thử để thoát giai đoạn

Dòng 1 và 2 là hai dòng "Thoát khi" của kế hoạch cũ thuộc 3A. Các dòng còn lại của giai đoạn 3 thuộc 3B và 3C.

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | Trên trình duyệt: thấy cảnh báo, xem sự kiện, đóng kèm kết luận | `TestE2E_BrowserPath`, rồi bạn tự làm một lần | Mọi thao tác có dòng kiểm toán | F-07, T-07 |
| 2 | Bộ 20 câu tìm trên 86 triệu sự kiện, đang nhận 1.000 sự kiện mỗi giây | `make bench-search`, mỗi câu 20 lần, bỏ lần đầu | 95% dưới 3 giây, 99% dưới 10 giây. Chạy ở lab, không ở bản cài hằng ngày | NFR-21 |
| 3 | So hai đường tính, 16 lệnh, 10.000 câu ngẫu nhiên | CI | 0 lệch | INV-08 |
| 4 | Chuỗi độc ở mọi trang | CI | Không có gì chạy được | T-04 |
| 5 | Sửa một dòng kiểm toán bằng superuser | `siemctl audit verify` | Chỉ đúng dòng đó | T-07 |
| 6 | Từng đường của `api` với người không có quyền | CI | 0 đường mở nhầm | ca nano 16, 17 |
| 7 | Đợt tấn công vắt ranh giới; đợt dài 20 phút; giết `jobs` giữa chừng | E2E | Mỗi đợt đúng một cảnh báo | F-07, INV-05, TD-15 |
| 8 | Bốn collector thật, Kafka dừng 5 phút | `TestE2E_Collectors` | 0 mất, trừ UDP có đếm | INV-01, ca nano 4 |
| 9 | Khoá một người đang mở trang | Tay | Yêu cầu kế tiếp bị từ chối | INV-09 |
| 10 | Tắt nhà cung cấp danh tính | Tay | Vào được bằng tài khoản khẩn cấp, có thông báo | ADR-0020 |
| 11 | Đăng nhập, gán vai trò, khoá người qua Keycloak thật, rồi tắt nó đi | Tay, có biên bản | Kết quả như Dex, hoặc chỗ khác đã ghi vào tài liệu | G3A-4 |

Bộ 20 câu nằm trong repo: 6 câu lọc rồi lấy 100 dòng, 3 câu tìm chữ trong log gốc, 6 câu `stats` hoặc `top`, 3 câu `timechart`, 2 câu có `rex` trên khoảng đã lọc hẹp. Câu không lọc trên cả 24 giờ có mặt trong bộ; bỏ nó ra là tự làm đẹp số.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

| # | Câu hỏi | Cách thử | Kết quả nào đổi thiết kế |
|---|---|---|---|
| 3 | Hai đường RE2 và chữ có dấu lệch ở đâu? | 1.000 mẫu, 10.000 chuỗi có byte hỏng, trên ClickHouse 26.8 | Lệch nhiều: `=~` luôn tính ở Go |
| 5 | Dex và Keycloak có trả `amr` (cho biết đã dùng mã hai lớp chưa) và nhóm không? Khoá một người rồi thì refresh token của họ có bị từ chối không? [Chuẩn](https://openid.net/specs/openid-connect-core-1_0.html) ghi `amr` là tuỳ chọn | Đăng nhập, in token; khoá người đó, hỏi lại | Không có `amr`: ở câu G3A-12, A cho kết quả như C. Refresh token vẫn chạy: lời hứa ở G3A-13 không đúng với bên đó |
| 6 | Bốn collector phản ứng ra sao với 503, 413 và phản hồi HEC không có `ackId`? | Máy chủ giả trả từng mã | Bên nào bỏ lô khi gặp 503 thì mẫu cấu hình phải khác, hoặc không khuyên dùng |
| 8 | UDP mất bao nhiêu gói ở 1.000 và 3.000 gói mỗi giây? | `loggen` gửi UDP, so số đếm, xem cột `drops` của nhân | Trên 0,1% ở 1.000: tăng bộ đệm của nhân, ghi vào `siemctl doctor` |
| 9 | Kiểm toán nối đuôi được bao nhiêu dòng mỗi giây? | 50 giao dịch song song | Dưới 100 dòng mỗi giây: câu tìm kiếm phải ghi theo cụm |
| 10 | RAM của ClickHouse khi 4 câu nặng chạy cùng lúc với nhận log | Bộ 20 câu, 4 luồng ở lab và 2 luồng với ClickHouse 3 GB, `docker stats` | Lab quá 10 GB, hay kiểu một máy làm luật trễ: hạ trần bộ nhớ mỗi câu |

Năm câu đã có câu trả lời, nên không còn trong bảng:

| Câu hỏi cũ | Trả lời |
|---|---|
| 1. Đếm theo `event_id` trên 86 triệu dòng có dưới 3 giây không? | Không: 9,7 giây với 2,1 GiB, đo 24/12/2026. Sinh ra lát 3A.4e và câu G3A-15 |
| 2. 86 triệu sự kiện nặng bao nhiêu? | Khoảng 9 GB nếu giống log của bản cài hằng ngày, 102,6 byte mỗi dòng, đo 27/12/2026. Log ít lặp hơn thì nặng hơn; ADR-0030 đoán 12–36 GB |
| 4. Cookie `__Host-` trên `http://localhost`? | Không cần biết nữa: chưa có TLS thì dùng tên cookie thường, có TLS mới dùng `__Host-` |
| 7. `ingest` trong container có thấy đúng địa chỉ gửi không? | Có: kiểu một máy chạy `siem-go` thẳng ở mạng của máy, không qua NAT của Docker. Test ở 3A.7c vẫn phải gửi UDP từ một máy khác |
| Trình duyệt có tuân giới hạn tên của một CA tự cài không? | Có, với Chrome 159 và Firefox 162; Go 1.27 cũng vậy |

Rủi ro khác:

- **Khối 3A.4 là chỗ dễ trễ nhất.** 16 lệnh và khoảng 45 hàm, mỗi thứ hai đường tính. Lối thoát: hàm nào chưa so được thì để Go tính, không chặn đợt 2.
- **Bốn mối đe doạ chưa có mã** trong [mô hình đe doạ](../mo-hinh-de-doa.md): yêu cầu giả từ trang khác, đoán mật khẩu và làm cạn RAM ở trang đăng nhập, tự nâng quyền qua vai trò hay khoá API, cướp phiên. Phải thêm trước ticket đầu của 3A.1, từ mã T-49.
- **Khoá bản cài giờ giữ thêm nhiều thứ:** bí mật mã hai lớp, refresh token, khoá ký con trỏ. Mất nó thì mọi người phải đăng ký lại mã hai lớp. Bản lưu của nó **không** được để cạnh bản lưu PostgreSQL.

## 9. Câu cần chốt khi grill

Đợt 1 chỉ phụ thuộc G3A-14, đã chốt, nên viết LLD của đợt 1 được ngay khi vòng 2 xong và ddevtk xác nhận hết câu hỏi.

### Vòng 1: đã chốt (ddevtk, 27/12/2026)

| Câu | Chốt | Đã loại | Cái mất |
|---|---|---|---|
| **G3A-14.** Web ghi PostgreSQL bằng tài khoản nào | Role riêng `siem_api`, chỉ `api` dùng: [ADR-0046](../adr/0046-tai-khoan-rieng-cho-api.md) | Web chỉ xem: thêm nguồn phải vào dòng lệnh. `siem_app` ghi hết: chiếm `ingest` là thành quản trị | Kiểu một máy chạy chung tiến trình nên chưa an toàn hơn |
| **G3A-15.** Câu gom cả ngày ở 1.000 EPS mất 9,7 giây | Đường đếm nhanh 3A.4e, cuối đợt 2 | Nới NFR-21 lên 15 giây: yếu hơn tiêu chí đã duyệt. Ước lượng: trái INV-08 | Hai ticket; sai chỗ này là ra số sai |
| **G3A-9.** Tìm kiếm chạy ở đâu, kết quả để đâu | `api` chạy; kết quả 24 giờ trong bảng `UNLOGGED` | `jobs` và kho đối tượng: tranh CPU với luật. Không lưu: trang hai có thể khác trang một | PostgreSQL [sập là mất kết quả](https://www.postgresql.org/docs/18/sql-createtable.html); câu truy vấn thì còn |
| **G3A-1.** Chứng chỉ TLS | CA riêng của bản cài hoặc tệp có sẵn; **sinh CA mới chỉ ký được cho tên và IP của bản cài** | Let's Encrypt: [phải mở cổng ra internet](https://pkg.go.dev/golang.org/x/crypto/acme/autocert). Proxy đứng trước: thêm một thứ phải dựng | Cài CA lên từng máy; thêm tên ngoài giới hạn thì làm lại CA |
| **G3A-2.** Lớp thứ hai cho quản trị | TOTP; khoá bảo mật sau 1.0 | Cả hai ngay: thêm hai ticket. Chỉ khoá bảo mật: [không dùng được với địa chỉ IP](https://web.dev/articles/webauthn-rp-id) | **Yếu hơn:** trang đăng nhập giả vẫn lừa được mã. Tài liệu phải ghi |
| **G3A-3.** Bật OIDC rồi thì ai dùng mật khẩu | Chỉ tài khoản khẩn cấp | Song song: người bị khoá ở nhà cung cấp vẫn vào bằng mật khẩu cũ | Nhà cung cấp chết thì chỉ một người vào được |
| **G3A-4.** Thử OIDC với bên nào | Dex hằng ngày và trong CI; Keycloak thử tay một lần trước khi đóng 3A | Chỉ Dex: ít tổ chức dùng. Chỉ Keycloak: hơn 1 GB RAM cho mỗi lần chạy CI | Entra và Google chưa được thử, và tài liệu phải nói vậy |
| **G3A-5.** Người xem vài nguồn có bật luật được không | Viết nháp và thử thì được; bật luật và tạo ngoại lệ phải xem được mọi nguồn | Luật mang phạm vi người viết: người đó đổi vai trò thì không biết luật theo ai | Nhóm nhỏ phải nhờ người khác bật |
| **G3A-6.** Bước của cửa sổ | Mặc định nửa cửa sổ; `do-mat-khau` khai 1 phút | Một phần năm cho mọi luật: tính năm lần. Trượt theo sự kiện: chỉ làm được với luật đếm | Luật khác vẫn lọt đợt sát ngưỡng dài hơn nửa cửa sổ |
| **G3A-7.** Đóng rồi mà tấn công còn tiếp | Đóng "đúng là tấn công" thì hết nguội; hai kết luận kia im tới hết: [ADR-0047](../adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md) | Luôn im: số tăng trên cảnh báo đã đóng, không ai nhìn. Mở lại: kết luận mất nghĩa | Đợt ngắn hơn một bước ngay sau lúc đóng vẫn nhập vào cảnh báo cũ |
| **G3A-11.** Bản sao kiểm toán ra ngoài | Đi chung đường với log | Thêm webhook từng dòng: câu truy vấn của người trực đi ra ngoài | Khoảng 2 giờ ở bản cài hằng ngày để sửa dấu vết. Bản cũ của tệp này ghi 35 phút, sai |
| **G3A-16** (mới). Cảnh báo nhận thêm nguồn | Đã nhận mà thêm nguồn thì quay về "mới": [ADR-0047](../adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md) | Mở cảnh báo riêng: trái NFR-13. Vẫn cho xem: lộ nguồn bị cấm | Người xem được mọi nguồn cũng thấy nó quay về "mới" |
| **G3A-18** (mới). Giờ theo múi nào | Một múi giờ cho cả bản cài: [ADR-0048](../adr/0048-mot-mui-gio-cho-ban-cai.md) | UTC: luật "ngoài giờ" lọt trong im lặng. Theo từng người: một câu ra hai số | Đổi múi giờ là đổi nghĩa luật cũ |
| **G3A-19** (mới). Web viết tiếng gì | Tiếng Việt; tên trường, lệnh, mã lỗi giữ tiếng Anh | Tiếng Anh, hoặc cả hai ngay từ đầu | Người không đọc tiếng Việt không dùng được web; thêm tiếng Anh sau thì sửa mọi trang |

Hai câu không phải hỏi: **G3A-8** đã chốt ở ADR-0041; **G3A-10** đã có số, 86 triệu sự kiện khoảng 9 GB. Dữ liệu đo sinh thẳng trong ClickHouse của lab, ở database riêng, đo xong xoá; nạp 5 triệu trước, quá 0,3 GB mỗi triệu thì dừng và hỏi lại.

### Vòng 2: đang hỏi

**G3A-12. Quản trị vào bằng OIDC thì ai lo lớp thứ hai?**

- **A.** Tin nhà cung cấp khi token có `amr` nói đã dùng hai lớp ([`mfa`, hoặc `pwd` cùng `otp` hay `hwk`](https://www.rfc-editor.org/rfc/rfc8176.txt)); không có thì siem-go hỏi TOTP của mình.
- **B.** Luôn tin nhà cung cấp. Họ quên bật thì không có lớp nào, trái ADR-0020.
- **C.** Luôn hỏi TOTP của siem-go.

➡️ **Đề nghị: A.** **Cái mất:** nhiều bên không gửi `amr`, và ở đó quản trị phải gõ hai mã. Entra phải [khai thêm claim này](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference); Google chỉ gửi [khi được xin, và không hứa](https://developers.googleblog.com/enhance-security-and-trust-new-session-metadata-in-sign-in-with-google/).

**G3A-13. Người bị khoá ở nhà cung cấp thì bao lâu mất quyền ở đây?** Khoá ngay trong siem-go thì hết quyền ở yêu cầu kế tiếp; câu này hỏi khi chỉ khoá ở phía kia.

- **A.** Tới khi phiên hết hạn, tối đa 12 giờ.
- **B.** Mỗi 15 phút hỏi lại nhà cung cấp bằng refresh token; bị từ chối thì đóng phiên. Bên nào không cấp refresh token thì phiên chỉ dài 1 giờ rồi đi vòng qua họ.
- **C.** Chờ nhà cung cấp gọi vào siem-go báo đăng xuất. Họ phải gọi vào được, và không phải bên nào cũng báo khi khoá người.

➡️ **Đề nghị: B.** **Cái mất:** một ticket; phải giữ refresh token, mã hoá bằng khoá bản cài; nhà cung cấp chết thì phiên chạy tiếp tới 12 giờ. Tài liệu của Entra tả khoá người và [thu hồi refresh token](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access) là hai bước riêng, nên con số 15 phút ở đó chưa chắc cho tới khi thử.

**G3A-17 (mới). Khoá API của người vào bằng OIDC thì sao?** Phiên đóng rồi thì không còn gì để hỏi nhà cung cấp, mà khoá API sống tới một năm. `truc-1` nghỉ việc, bị khoá ở Keycloak: script cầm khoá của họ vẫn đọc log.

- **A.** Khoá chỉ chạy khi chủ đã đăng nhập qua nhà cung cấp trong 30 ngày gần nhất. Còn 7 ngày thì nhắc; đăng nhập lại là khoá sống lại.
- **B.** Giữ refresh token dài hạn riêng cho khoá, hỏi lại mỗi ngày. Nhanh hơn, nhưng cần quyền `offline_access` mà nhiều tổ chức không cấp, và thêm một bí mật sống lâu.
- **C.** Người vào bằng OIDC không có khoá API; máy dùng tài khoản riêng do quản trị tạo. Sạch nhất, nhưng thêm một loại tài khoản, và không ai chịu trách nhiệm cho nó.

➡️ **Đề nghị: A.** **Cái mất:** tối đa 30 ngày, trừ khi quản trị khoá người đó trong siem-go; và script dừng khi chủ nghỉ phép quá 30 ngày.

**G3A-20 (mới). Người chỉ xem `bastion` đóng "báo nhầm", rồi IP đó đánh sang `web`?** Đóng "báo nhầm" làm im tới hết nguội, nên người không xem được `web` vừa làm im cảnh báo của `web`. G3A-5 đã chốt là không ai được tạo điểm mù như vậy.

- **A.** Kết luận chỉ làm im những nguồn cảnh báo có lúc đóng. Thêm nguồn mới thì ra cảnh báo mới.
- **B.** Im hết, như G3A-7 đang ghi.
- **C.** Chỉ người xem được mọi nguồn mới đóng "báo nhầm" được. Người trực một nhóm máy sẽ không đóng nổi phần lớn cảnh báo của mình.

➡️ **Đề nghị: A**, thành quy tắc 3 của ADR-0047. **Cái mất:** một IP bị báo nhầm mà chạm năm nguồn thì có thể ra thêm bốn cảnh báo; muốn im hẳn thì tạo ngoại lệ.

**G3A-21 (mới). Bật OIDC khi đã có người dùng mật khẩu thì nối họ thế nào?** Đợt 1 tạo `admin-1`, `truc-1` bằng mật khẩu. Đợt 4 bật OIDC, và người vào từ đó được nhận ra bằng mã của nhà cung cấp, nên `truc-1` thành **người thứ hai** trùng tên, mất lịch sử và khoá API.

- **A.** Quản trị nối tay: `siemctl user link truc-1 -subject <mã>`. Chưa nối mà trùng tên thì bị từ chối, và kiểm toán ghi sẵn mã để chép.
- **B.** Tự nối theo tên hay email. Ai đổi được tên ở nhà cung cấp thành `admin-1` là thành quản trị ở đây.
- **C.** Tạo người mới, khoá người cũ. Một người nằm ở hai tên trong kiểm toán.

➡️ **Đề nghị: A**, và `role_map` để trống thì vai trò đặt tay trong siem-go; có khai thì nhóm quyết, token thiếu nhóm là từ chối. Nhờ vậy Google dùng được, dù họ không gửi nhóm. **Cái mất:** mỗi người một lệnh lúc bật OIDC; và `role_map` trống thì đổi nhóm ở phía kia không đổi quyền ở đây.

**G3A-22 (mới). Duyệt văn bản ba ADR.** Mỗi ADR có vài điều lúc hỏi vòng 1 chưa nói:

- [ADR-0046](../adr/0046-tai-khoan-rieng-cho-api.md): bỏ quyền mặc định của `siem_app` trên bảng mới; từ nay mỗi migration phải tự cấp quyền. Thử luật trên dữ liệu cũ dùng tài khoản tìm kiếm, nên không làm luật thật trễ.
- [ADR-0047](../adr/0047-chuyen-moi-tren-canh-bao-da-xu-ly.md): cảnh báo quay về "mới" thì gửi thêm một tin.
- [ADR-0048](../adr/0048-mot-mui-gio-cho-ban-cai.md): thư và câu "vì sao" cũng đổi từ UTC sang giờ của bản cài; REST và webhook vẫn UTC; `span` dưới một ngày vẫn canh theo UTC; múi giờ nằm trong PostgreSQL chứ không ở tệp cấu hình.

## 10. Được phép nói

3A không thêm câu nào. Kế hoạch cũ thêm một câu cho cả giai đoạn 3, "Nâng cấp phần ứng dụng khi đang chạy, không mất log.", và câu đó chỉ dùng được **sau 3C**. Bảng ở [ADR-0030](../adr/0030-ba-mien-loi-hai-kieu-cai.md) không có dòng cho giai đoạn 3.

Vẫn dùng câu của giai đoạn trước:

- "Log đã nhận không mất khi một tiến trình bị giết."
- "Khôi phục được từ bản lưu ngoài cụm; thử lại hằng tuần." Đã đạt một lượt ngày 27/12/2026, đủ để dùng theo G2-10; nói kèm số lượt đã đạt.

Chưa được nói sau 3A: "HA", "sẵn sàng", "không mất log qua syslog UDP", "chống lừa đảo khi đăng nhập", hay con số tìm kiếm nào chưa có biên bản đo.
