# 06-13. Migration kho và `chquery`

**HLD cha:** [03 mục 8.3, 12, 18](../03-kien-truc-backend.md#18-tổ-chức-mã-go); [06-1 mục 6.1, 6.2, 6.4, 7, 8](06-1-luoc-do-su-kien.md#6-ddl-clickhouse); [ADR-0010](../adr/0010-mot-cum-postgresql-schema-theo-dich-vu.md); [quy-tac-code.md](../quy-tac-code.md) mục 8, 9.

**Trạng thái:** Đã duyệt (ddevtk, 22/12/2026), gồm mục 7 và các seam ở mục 8.1.

**Thay đổi 22/12/2026 (2):** ticket 07 thêm `chquery.Inserter`, `chquery.Error` (mục 3) trước mã; mục 1.2 bỏ dòng "không có Inserter". Gói `chquery/chtest` (chỉ cho test) dựng database ngẫu nhiên bằng chính migration thật cho test `integration` của Event Sink và Detection, nên luật `chmigrate` không phải nới. Sửa theo: ticket `.scratch/phase-1/issues/07-event-sink-va-watermark.md`.

**Thay đổi 22/12/2026:** ddevtk duyệt; chốt bộ chạy migration ClickHouse viết tay, `chquery` từ chối SQL thiếu `{tenant:String}` (tự chèn vị từ dời sang Phase 4, việc mở 2), khuôn một tệp của `goose` cho PostgreSQL. Sửa theo: ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`.

**Thay đổi 13/12/2026 (2):** khớp mã: `chmigrate` là kiểu `Migrator` (`New`, `Up`, `Down`, `Version`); `pgmigrate` trả phiên bản từng schema; gói `chquery/internal/chconn` giữ kết nối thô; luật depguard `chmigrate`; `make migrate`, `make migrate-check`; `lab-check` kiểm cấu hình mục 6.1; khoá log `logging.KeyFile`. Sửa theo: ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`.

**Thay đổi 13/12/2026:** bản đầu, trước mã của ticket `.scratch/phase-1/issues/06-migration-kho-va-chquery.md`. DDL lấy nguyên từ 06-1 mục 6.2, 6.4; đã chạy trên ClickHouse 26.8.62.8 có cấu hình mục 6.1 (container tạm, 13/12/2026): chạy hai lần không lỗi, gỡ rồi áp lại được, `siem_search` với `SQL_siem_tenants='acme'` chỉ thấy `acme`, không đặt thấy 0 dòng, tài khoản mới không có policy thấy 0 dòng, đổi `readonly` hay `serialize_query_plan` bị từ chối. Sửa theo: quy-trinh-ky-thuat mục 3.1 (tệp migration PostgreSQL theo khuôn một tệp của `goose`, mục 4.2 dưới đây).

## Tiêu chí đủ thiết kế

- [x] 1. Vấn đề, mục tiêu, không phải mục tiêu; NFR bị ảnh hưởng (mục 1)
- [x] 2. Phương án đã cân nhắc (mục 1.3)
- [x] 3. DDL chạy được trên ClickHouse 26.8 và PostgreSQL 18 thật (mục 4)
- [x] 4. Trình tự có nhánh lỗi; khi ClickHouse, PostgreSQL chết (mục 2, 5)
- [x] 5. Tenant lấy từ đâu, kiểm ở đâu: `chquery` nhận `tenant.ID`, không nhận chuỗi; T-02, T-15 (mục 2.2, 3)
- [x] 6. Rollout và rollback (mục 7)
- [x] 7. Quan sát (mục 6)
- [x] 8. Kế hoạch test (mục 8)
- [x] 9. Dung lượng: không nằm trên đường nóng (mục 7)
- [x] 10. Câu hỏi còn mở không chặn mã (mục 9)
- [x] 11. Người duyệt thiết kế đã ký; người duyệt vận hành đã ký mục 7 (ddevtk, 22/12/2026)

## 1. Mục tiêu và ranh giới

### 1.1 Làm gì

- **Một lệnh** `siemctl migrate up` áp lược đồ Phase 1 lên ClickHouse và PostgreSQL: bảng, tài khoản, settings profile, quyền, row policy (06-1 mục 6.2, 6.4 bản một node), schema và role PostgreSQL (ADR-0010). Chạy lại bao nhiêu lần cũng được.
- **Cấu hình máy chủ** ClickHouse mục 6.1 ở `deploy/clickhouse/config.d/siem.xml`, lab gắn vào container (`deploy/lab/compose.yaml`).
- **`chquery`** là cửa duy nhất tới ClickHouse: hàm đọc nhận `tenant.ID` ngay sau `ctx`, tự đặt `SQL_siem_tenants` của phiên, chỉ nhận SQL có tham số `{name:Type}`.
- **`testkit`** dựng database ClickHouse và database PostgreSQL tên ngẫu nhiên cho test.

### 1.2 Không làm

- Không có hàm `CrossTenant…` (Phase 7, Archiver).
- Không có bảng nghiệp vụ PostgreSQL: `detection.*` thuộc ticket 08, `alertcase.*` thuộc ticket 09, mỗi bảng là một tệp migration mới trong thư mục schema của nó.
- Không có bảng `pipeline_counts`, `ioc`, `events_restored`, `signals` (Phase 2, 5, 7) và quyền trên chúng.
- Không có tài khoản `siem_ddl` riêng: Phase 1 chạy migration ClickHouse bằng tài khoản quản trị của lab (TD-11).
- Không có khoá chống hai lệnh migrate ClickHouse chạy cùng lúc: một người vận hành chạy một lần; PostgreSQL có khoá của `goose`.

NFR, mối đe doạ: T-02 (đọc chéo tenant, lớp một `chquery`, lớp hai row policy), T-15 (tài khoản không policy thấy 0 dòng, nay kiểm từ Phase 1), T-11 (mật khẩu không nằm trong repo hay trong SQL gửi đi).

### 1.3 Phương án đã cân nhắc

| Chỗ | Chọn | Đã loại | Vì sao loại |
|---|---|---|---|
| Công cụ migration PostgreSQL | `goose` v3 dùng như thư viện **(tạm)**, khoá phiên advisory | golang-migrate | 06-1 mục 8 đã chọn `goose`; thư viện thì lệnh `siemctl` tự chứa migration (embed), không cần cài CLI |
| Công cụ migration ClickHouse | Bộ chạy nhỏ viết tay trong `chquery/chmigrate` | `goose` dialect ClickHouse | `goose` đọc biến cho tên database từ biến môi trường của tiến trình, nên test song song không dùng được database tên ngẫu nhiên; bộ chạy viết tay dưới 200 dòng |
| Tên database trong DDL | Chỗ giữ `${db}` thay khi chạy | Viết cứng `siem` | Test integration cần database ngẫu nhiên (spec, Testing Decisions); mọi thứ khác của DDL giữ nguyên chữ của 06-1 |
| Tài khoản ClickHouse, role PostgreSQL | Bước "tài khoản" không phiên bản, chạy lại mỗi lần (`CREATE … IF NOT EXISTS` rồi `ALTER`) | Một tệp migration có phiên bản | Tài khoản thuộc cả máy chủ, không thuộc database: test trên database ngẫu nhiên dùng chung chúng, và `down` của một database không được xoá tài khoản mà database khác đang dùng |
| Mật khẩu ClickHouse | `sha256_hash` do `siemctl` tính | `sha256_password BY '<rõ>'` | Mật khẩu rõ không nằm trong SQL gửi đi, nên lỗi cú pháp hay `system.query_log` không lộ nó |
| Chống quên điều kiện tenant | `chquery` từ chối SQL không có `{tenant:String}` và tự gắn tham số đó | Phân tích SQL rồi chèn `tenant_id IN {tenants:Array(String)}` (HLD mục 12) | Cần parser SQL ClickHouse; Phase 1 chỉ có một luật viết tay (TD-05). Chèn tự động làm khi có bộ dựng truy vấn của Event Search (Phase 4, việc mở 2) |

## 2. Trình tự

### 2.1 `siemctl migrate up`

```mermaid
sequenceDiagram
    participant O as Người vận hành
    participant S as siemctl
    participant CH as ClickHouse
    participant PG as PostgreSQL
    O->>S: migrate up (biến môi trường)
    S->>S: Đọc cấu hình, kiểm đủ mật khẩu
    S->>CH: accounts.sql
    S->>CH: CREATE DATABASE, bảng phiên bản
    S->>CH: NNNN_*.up.sql chưa áp
    S->>PG: bootstrap.sql, mật khẩu role
    S->>PG: goose up từng schema (SET ROLE siem_migrate)
    S-->>O: in phiên bản đã áp, mã 0
```

| # | Bước | Lỗi thì |
|---|---|---|
| 1 | Đọc biến môi trường (mục 4.3), kiểm đủ mật khẩu của mọi tài khoản dịch vụ | Thiếu: liệt kê mọi biến thiếu, mã 2, chưa kết nối gì |
| 2 | ClickHouse: chạy `accounts.sql` với `${<tài khoản>_sha256}` thay bằng SHA-256 hex của mật khẩu | Lỗi: dừng, mã 1; lỗi chỉ nêu tệp và số thứ tự lệnh, không in câu SQL |
| 3 | `CREATE DATABASE IF NOT EXISTS ${db}`; tạo bảng `${db}.schema_migrations` nếu chưa có | Như trên |
| 4 | Áp từng `NNNN_*.up.sql` có phiên bản lớn hơn bản đã áp, theo thứ tự; xong mỗi tệp ghi một dòng phiên bản | Hỏng giữa tệp: dừng, không ghi phiên bản; mọi lệnh có `IF NOT EXISTS` nên chạy lại từ đầu tệp được |
| 5 | PostgreSQL: chạy `bootstrap.sql` bằng tài khoản quản trị (role, schema thuộc `siem_migrate`), rồi `ALTER ROLE … PASSWORD` cho từng role dịch vụ | Dừng, mã 1 |
| 6 | Với mỗi thư mục `migrations/postgres/<schema>/`: `goose up` trên kết nối đã `SET ROLE siem_migrate`, bảng phiên bản `<schema>.goose_db_version` | Tệp lỗi được `goose` chạy trong giao dịch nên lùi sạch; dừng, mã 1 |
| 7 | In phiên bản hiện tại của từng kho | |

`siemctl migrate down` gỡ đúng một phiên bản mới nhất của mỗi kho (ClickHouse, từng schema PostgreSQL), theo thứ tự ngược bước 4, 6; không gỡ tài khoản, role. Chỉ dùng cho kiểm lên, xuống, lên và hạ cấp; `down` của `0001` ClickHouse xoá dữ liệu sự kiện.

### 2.2 Đọc qua `chquery`

| # | Bước | Lỗi thì |
|---|---|---|
| 1 | Target gọi `c.Query(ctx, t, sql, params)` với `t` lấy từ `tenant.FromJob` hay `FromClaims` | |
| 2 | `t.IsZero()` | `ErrNoTenant`, không gửi gì |
| 3 | SQL không chứa `{tenant:String}` | `ErrNoTenantParam`, không gửi gì |
| 4 | `params` có khoá `tenant` | `ErrReservedParam`: người gọi không ghi đè được tenant |
| 5 | Gửi với tham số phía máy chủ `tenant = t` và setting `SQL_siem_tenants = t`; row policy trên bảng local lọc thêm một lớp | Lỗi của ClickHouse trả nguyên, bọc tên thao tác |

## 3. Module Go

```text
cmd/siemctl/                      # main: tín hiệu, gọi siemctl.Run, chọn mã thoát
internal/siemctl/                 # lệnh con, hiện có migrate up|down
migrations/                       # tệp SQL và embed.FS (gói migrations)
internal/storage/chquery/         # Client, Query, Rows; gói duy nhất import clickhouse-go (F-02)
internal/storage/chquery/chmigrate/  # bộ chạy migration ClickHouse
internal/storage/chquery/chtest/     # chỉ cho test: database ngẫu nhiên đã áp migration
internal/storage/chquery/internal/chconn/  # mở kết nối clickhouse-go thô; chỉ cây chquery gọi được
internal/platform/pgdb/pgmigrate/    # bootstrap PostgreSQL và goose
internal/platform/testkit/        # thêm ClickHouseDatabase, PostgresDatabase
```

```go
// chquery
func Open(ctx context.Context, cfg Config) (*Client, error)
func (c *Client) Query(ctx context.Context, t tenant.ID, sql string, p Params) (Rows, error)
func (c *Client) Close() error
type Params map[string]string        // giá trị dạng văn bản ClickHouse của từng {name:Type}
type Rows interface{ Next() bool; Scan(dest ...any) error; Err() error; Close() error }

// Ghi (Event Sink, 06-5 mục 3)
func OpenInserter(cfg Config) (*Inserter, error)   // chưa kết nối: kho dừng thì target vẫn khởi động
func (i *Inserter) Insert(ctx context.Context, table, dedupToken string, cols []Column) error
func (i *Inserter) Close() error
type Column struct{ Name string; Values any }      // Values là slice, một phần tử mỗi dòng
type Error struct{ … }                             // Code, Name, Class() errclass.Class

// chmigrate: cfg.Database là database đích; kết nối không chọn database vì nó có thể chưa có.
func New(ctx context.Context, cfg chquery.Config, fsys fs.FS, passwords map[string]logging.Secret, log *slog.Logger) (*Migrator, error)
func (m *Migrator) Up(ctx context.Context) ([]int, error)   // phiên bản vừa áp
func (m *Migrator) Down(ctx context.Context) (int, error)   // phiên bản vừa gỡ, 0 khi không còn
func (m *Migrator) Version(ctx context.Context) ([]int, error)

// pgmigrate: trả phiên bản cuối của từng schema.
func Up(ctx context.Context, adminDSN logging.Secret, fsys fs.FS, passwords map[string]logging.Secret, log *slog.Logger) (map[string]int64, error)
func Down(ctx context.Context, adminDSN logging.Secret, fsys fs.FS, log *slog.Logger) (map[string]int64, error)
```

- `Rows` là interface của `chquery`, nên gói gọi không phải import `clickhouse-go` (depguard F-02 đỏ nếu import).
- `Inserter` ghi theo cột: một lần `Insert` là đúng một câu `INSERT` với `insert_deduplication_token` đặt cho riêng câu đó; mọi setting khác do profile của tài khoản quyết (06-1 mục 6.4). Không nhận `tenant.ID` vì một lô chứa nhiều tenant: tenant là một cột, và Event Sink đã đối chiếu nó với khoá Kafka (06-5 mục 3.2). Tên bảng, tên cột chỉ nhận `[a-z0-9_]`.
- `Error` mang mã và tên lỗi ClickHouse (`TOO_MANY_PARTS`), tự khai nhóm cho `errclass.Of` theo bảng ở 06-5 mục 3.2, và **không** mang thông điệp của máy chủ: thông điệp loại `VIOLATED_CONSTRAINT` chứa giá trị của dòng (T-17). Chỉ `Insert` dùng kiểu này; `Query` giữ nguyên.
- Kết nối thô (`driver.Conn`) chỉ mở được qua `chquery/internal/chconn`: quy tắc `internal/` của Go chặn gói ngoài cây `chquery` cầm một kết nối chạy được SQL không qua kiểm tenant.
- `chmigrate` nằm dưới `chquery/` vì chỉ cây đó được import driver; depguard (luật `chmigrate`) chỉ cho `internal/siemctl` import nó, vì nó chạy DDL bằng tài khoản quản trị. `internal/siemctl` import `chmigrate`, `pgmigrate`, `migrations`.
- `forbidigo` cấm `fmt.Sprintf` khắp repo; tên database, mật khẩu băm thay vào DDL bằng `strings.Replacer` trên chỗ giữ đã biết, chỗ giữ lạ là lỗi.

## 4. Dữ liệu

### 4.1 ClickHouse (`migrations/clickhouse/`)

| Tệp | Nội dung | Phiên bản |
|---|---|---|
| `accounts.sql` | Profile `siem_reader`, `siem_sink`; năm tài khoản `siem_sink`, `siem_search`, `siem_detect`, `siem_archive`, `siem_monitor` (06-1 mục 6.4) | Không; chạy mỗi lần `up` |
| `0001_events.{up,down}.sql` | `events_raw_local`, `events_local`, `mv_events`, `events` (06-1 mục 6.2) | 1 |
| `0002_access.{up,down}.sql` | `GRANT` trên bảng của 0001, row policy `tenant_scope`, `archive_all` | 2 |

Bảng phiên bản `${db}.schema_migrations (version UInt32, applied UInt8, at DateTime64(3, 'UTC'))`, engine `ReplacingMergeTree(at)`, đọc bằng `FINAL`: `down` ghi dòng `applied = 0` thay vì xoá, vì ClickHouse không có giao dịch. Chỗ giữ: `${db}` (database), `${<tài khoản>_sha256}`.

Lệnh tách theo dấu `;` cuối dòng ngoài chuỗi và comment; mỗi lệnh một lần gọi `Exec`.

### 4.2 PostgreSQL (`migrations/postgres/`)

- `bootstrap.sql` (quản trị, không phiên bản): role `siem_migrate` (NOLOGIN), `svc_detection`, `svc_alertcase` (LOGIN); schema `detection`, `alertcase` thuộc `siem_migrate`. Tạo role bằng khối `DO` bắt `duplicate_object`, để chạy lại và chạy song song không lỗi.
- `<schema>/NNNNN_ten.sql` theo khuôn một tệp của `goose` (`-- +goose Up`, `-- +goose Down`), khác khuôn `{up,down}.sql` mà quy-trinh-ky-thuat mục 3.1 ghi vì `goose` không đọc tệp tách. `00001_quyen.sql` của mỗi schema: `USAGE` trên schema và `ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate` cấp DML trên bảng, sequence cho `svc_<schema>`. Mọi lệnh chạy lại được.
- Role dịch vụ không có quyền gì ngoài schema của mình (ADR-0010); `INSERT` trên `audit.audit_log` thêm khi có schema `audit` (Phase 4).

### 4.3 Cấu hình `siemctl migrate`

| Biến môi trường | Ý nghĩa |
|---|---|
| `SIEM_CLICKHOUSE_ADDR` | Danh sách `host:port` native, ngăn bởi dấu phẩy |
| `SIEM_CLICKHOUSE_DATABASE` | Mặc định `siem` |
| `SIEM_CLICKHOUSE_ADMIN_USER`, `SIEM_CLICKHOUSE_ADMIN_PASSWORD` | Tài khoản chạy DDL (TD-11) |
| `SIEM_POSTGRES_ADMIN_DSN` | DSN quản trị tới database `siem` |
| `SIEM_PASSWORD_<TÀI KHOẢN>` | Một biến cho mỗi tài khoản: `SIEM_SINK`, `SIEM_SEARCH`, `SIEM_DETECT`, `SIEM_ARCHIVE`, `SIEM_MONITOR`, `SVC_DETECTION`, `SVC_ALERTCASE` |

`make migrate` đặt sẵn giá trị lab (mật khẩu công khai trong `config/known-public-secrets.txt`). `make migrate-check` chạy test lên, chạy lại, xuống, lên của `chmigrate`, `pgmigrate` trên database ngẫu nhiên (quy-trinh-ky-thuat mục 3.2). `scripts/lab-check.sh` kiểm thêm cụm `siem` và storage policy `siem_tiered` (cấu hình mục 6.1 đã nạp).

### 4.4 Cấu hình `chquery`

`Config{Addr []string; Database, Username string; Password logging.Secret}`. Kết nối native, `DialTimeout` 5 s, ping khi `Open`.

## 5. Hành vi khi lỗi

| Tình huống | Hành vi | Phát hiện bằng |
|---|---|---|
| Thiếu biến mật khẩu | Mã 2, liệt kê biến thiếu, chưa kết nối | stderr |
| ClickHouse hay PostgreSQL không tới được | Lỗi sau hạn kết nối (5 s), mã 1 | stderr |
| Tệp ClickHouse hỏng giữa chừng | Dừng, chưa ghi phiên bản; sửa nguyên nhân rồi chạy lại cả tệp | stderr nêu tệp, số lệnh |
| Máy chủ ClickHouse thiếu cấu hình mục 6.1 | Migration vẫn chạy (cụm `siem` thiếu thì `CREATE TABLE … Distributed` lỗi); thiếu `access_control_improvements` thì không lỗi nhưng tài khoản không policy đọc hết | Test `TestNoPolicyUserSeesNothing_T15`; `scripts/lab-check.sh` kiểm cấu hình |
| Hai `siemctl migrate` PostgreSQL cùng lúc | Khoá advisory của `goose`: bản sau chờ | |
| `chquery.Query` thiếu tenant | Lỗi trước khi gửi | Test đơn vị |

## 6. Vận hành

- `siemctl` in một dòng cho mỗi tệp đã áp (tên tệp, không có SQL) và phiên bản cuối của mỗi kho.
- `chquery` chưa có metric; Event Sink và Detection đo thời lượng truy vấn ở ticket của chúng.

## 7. Sẵn sàng vận hành

| Câu hỏi | Trả lời |
|---|---|
| Bật, tắt, rollback thế nào? | `siemctl migrate up` trước khi thay image; rollback lược đồ bằng `down` một bước. Thay đổi sau này theo expand → migrate → contract nên bản N−1 chạy được trên lược đồ N, không cần `down` |
| Metric nào báo phải rollback? | Không có; lỗi migrate là mã thoát khác 0 |
| SLI và SLO bị ảnh hưởng? | Không trực tiếp; row policy sai làm F-03 đỏ |
| Khi ClickHouse, PostgreSQL chết hoặc chậm? | Mục 5 |
| Tài nguyên nào cạn trước ở 50k EPS? | Không nằm trên đường nóng; `chquery` thêm một map tham số mỗi truy vấn |
| Bản N và N−1 chạy cùng lúc? | Migration chỉ thêm (expand); tài khoản, profile đưa về đúng tệp mỗi lần chạy |
| Ai bị cảnh báo, runbook nào? | Chưa có ở Phase 1 |

## 8. Tiêu chí xem xét trước khi viết mã

| Tiêu chí | Đạt khi |
|---|---|
| Migration | Lên, chạy lại, xuống, lên trên database rỗng ngẫu nhiên không lỗi (ClickHouse và PostgreSQL) |
| Row policy (F-03, T-15) | Phiên `acme` chỉ thấy `acme` qua `chquery` dù SQL không lọc tenant; `siem_search` không đặt tenant thấy 0 dòng; tài khoản mới không policy thấy 0 dòng |
| Quyền PostgreSQL (ADR-0010) | `svc_alertcase` đọc bảng `detection` bị từ chối (SQLSTATE 42501); `svc_detection` đọc được |
| F-02 | Gói ngoài `chquery` import `clickhouse-go` thì `make lint-go` đỏ (thử bằng tệp cài sẵn, ghi vào ticket) |
| `chquery` | Thiếu tenant, thiếu `{tenant:String}`, ghi đè `tenant` đều trả lỗi trước khi gửi (test đơn vị) |

### 8.1 Seam test

| Seam | Bắt được | Bỏ sót |
|---|---|---|
| `chquery.Query` không I/O | Ba lỗi của mục 2.2 bước 2–4 | |
| `chmigrate` trên ClickHouse lab (`integration`) | DDL chạy được, chạy lại, xuống, lên; tài khoản, quyền, row policy đúng | Cụm nhiều shard (VM-5) |
| `chquery` trên ClickHouse lab (`integration`) | Tham số và setting tới máy chủ; row policy qua bảng `Distributed`; `Insert` cùng token hai lần chỉ ghi một; lỗi thật của máy chủ ra đúng nhóm và không lộ giá trị dòng | |
| `pgmigrate` trên PostgreSQL lab (`integration`) | Bootstrap, `goose` lên, chạy lại, xuống, lên; quyền giữa schema | |
| Quét `migrations/postgres/<schema>/` (đơn vị) | Tệp tham chiếu schema khác (ADR-0010 mục Xác nhận) | |

## 9. Việc còn mở

1. Tài khoản `siem_ddl` cho DDL ClickHouse và tách quyền quản trị PostgreSQL khỏi superuser của lab (TD-11, Phase 7 cùng installer).
2. `chquery` tự chèn vị từ tenant bằng parser SQL (HLD mục 12 lớp một): Phase 4 cùng Event Search (ddevtk chốt 22/12/2026).
3. Từ chối mật khẩu trong `config/known-public-secrets.txt` khi chạy ngoài lab (T-11): làm cùng việc kiểm bí mật mẫu khi khởi động.
