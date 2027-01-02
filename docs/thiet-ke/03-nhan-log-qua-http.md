# LLD 03. Nguồn, token và cửa HTTP

**Trạng thái:** Chấp nhận (ddevtk, 24/12/2026), gồm cả bảy chỗ có cái mất ở mục 12. Mã bắt đầu ngày 24/12/2026.

**Thuộc giai đoạn:** [giai đoạn 1](../ke-hoach/giai-doan-1.md), nửa đầu: khối 1.1, 1.2, 1.9a, 1.3, 1.4. **Spec:** [.scratch/giai-doan-1/spec.md](../../.scratch/giai-doan-1/spec.md). **Ticket:** [.scratch/giai-doan-1/issues/](../../.scratch/giai-doan-1/issues/), 14 ticket; ddevtk duyệt cách chia ngày 24/12/2026.

**Thay đổi 24/12/2026:** bản đầu. Số đo lấy từ [báo cáo trước khi grill](../nghien-cuu/2026-12-24-do-truoc-giai-doan-1.md) và [báo cáo khi viết LLD này](../nghien-cuu/2026-12-24-do-khi-viet-lld-03.md).

Đọc [kế hoạch giai đoạn 1](../ke-hoach/giai-doan-1.md) trước, nhất là ví dụ ở mục 4. Kế hoạch nói **làm gì và vì sao**; tài liệu này nói **làm thế nào**. Nửa sau của giai đoạn (truy vấn, cảnh báo, luật, bộ giết tiến trình) là LLD 04.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại, kèm lý do (mục 10)
- [x] 3. Hợp đồng đã chạy thử: DDL ở mục 4 chạy trên PostgreSQL 18.7 và ClickHouse 26.8.62.8; hành vi `net/http` và Kafka đã đo
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao (mục 3.3, 3.8, 6)
- [x] 5. Danh tính lấy từ đâu (mục 3.2, 3.4). Không có `T-xx` mới; T-05, T-21, T-22, T-23, T-31, T-33 được sửa cùng ticket mã
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. ddevtk đã duyệt

## 1. Phạm vi

**Mục tiêu.** Một máy gửi log qua HTTP bằng token và nhận 200 khi log đã bền. Nguồn, token và chứng chỉ nằm trong PostgreSQL, thu hồi được khi đang chạy, và cửa nhận vẫn chạy khi PostgreSQL chết.

**Liên quan.** INV-01, 03, 04, 09, 10, 11, 15; T-01, 03, 05, 21, 22, 23, 24, 28, 31, 32, 33; F-20; trả TD-01 và TD-26.

**Không làm ở đây.** Truy vấn, cảnh báo, luật, bộ giết ngẫu nhiên (LLD 04). HEC, OTLP, syslog UDP (3A.7). Hạn mức sự kiện mỗi giây (3C.2). Dừng nhận khi Kafka đầy 90% (2.2). Quản lý nguồn trên web (3A).

**Chỗ LLD này thêm hoặc khác kế hoạch.** Mục 12 nói cái mất.

| Chỗ | Vì sao |
|---|---|
| Đổi tên target làm **đầu tiên** | Chưa ai chạm vào các khoá đó; mọi ticket sau dùng luôn tên mới. Phần `alertcase.*` đổi ở 1.7, cùng lúc target đó bị thay |
| `ingest` và `normalizer` không import `snapshot` | Cả hai chỉ cần một interface nhỏ; `app` nối vào. Khớp luật F-20 của ADR-0023. Sơ đồ ở `kien-truc.md` sửa theo |
| Một tiến trình giữ **một** bản chụp nguồn, hai target dùng chung | `-target=all` khỏi hỏi PostgreSQL hai lần, và hai target không bao giờ thấy hai bảng khác nhau |
| Chứng chỉ đã thu hồi: kiểm ở **mỗi bản ghi**, không quét kết nối khi có bản chụp mới | Một lần tra 12 nano giây; không cần cơ chế báo tin giữa hai gói |
| Một cặp `ingest.tls_cert`, `ingest.tls_key` cho cả hai cửa | Cùng một máy, cùng một tên. Bớt hai khoá |
| Khoá lạ trong tệp cấu hình thành lỗi khởi động | Hôm nay bị bỏ qua im lặng; đổi tên khoá mà không báo là bẫy |
| Thêm `siemctl source update` và `source cert block --local` | Đổi parser của nguồn mà không phải sửa tay trong `psql`; chứng chỉ lộ cũng cần chặn khẩn như token |
| Giờ gốc của sự kiện lệch giờ nằm ở `metadata.original_time` | OCSF đã có trường này, khỏi thêm cột |
| 14 ticket thay vì 12 | Tách phần giữ chỗ trong producer, và bài thử Kafka đứng cùng ba tiến trình |

## 2. Chạy thử khi xong

```sh
make lab-up && make migrate && make build
eval "$(make -s lab-env)"                                 # mật khẩu lab cho siemctl
bin/siemctl source create bastion -parser sshd
bin/siemctl token create bastion > /tmp/bastion.token
make run                                                  # cửa sổ khác

printf '%s\n' 'Dec 24 09:01:12 bastion sshd[811]: Failed password for root from 45.9.1.2 port 4022 ssh2' > /tmp/lo.ndjson
curl -s -H "Authorization: Bearer $(cat /tmp/bastion.token)" -H 'Idempotency-Key: b-1' \
  --cacert deploy/lab/certs/ca.crt --data-binary @/tmp/lo.ndjson https://127.0.0.1:8444/ingest
# {"batch":"b-1","accepted":1}

bin/loggen -url https://127.0.0.1:8444/ingest -ca-file deploy/lab/certs/ca.crt \
  -token-file /tmp/bastion.token -resend 3 -seed 7         # Ctrl+C để dừng
docker compose -f deploy/lab/compose.yaml stop postgres   # rồi khởi động lại siem-go: curl ở trên vẫn 200
```

`make run` khai chứng chỉ lab (cửa syslog cần), và một cặp dùng cho cả hai cửa, nên cổng 8444 ở đây chạy TLS. Đã chạy ngày 24/12/2026 trên một bản cài có database riêng: hai `curl` ra 200, kể cả sau khi tắt PostgreSQL và khởi động lại (`/readyz` ghi `postgres: down`). Dòng ví dụ không có `<PRI>`, từ ticket 12 được hiểu là đăng nhập hỏng. `make lab-env` là lệnh mới của ticket 02: in các dòng `export` mà `make migrate` đang dùng, trong đó có `SIEM_POSTGRES_ADMIN_DSN`.

## 3. Thiết kế

### 3.1 Đổi tên target

`ingest-gateway` thành `ingest`, `detection-scheduler` thành `jobs` (vẫn rỗng). Khoá `ingest.listen_addr` thành `ingest.syslog_tls_addr`, biến môi trường đổi theo. Tên nhóm Kafka là hằng trong gói và **không đổi**: `normalizer`, `event-sink`, `alert-case`. Đổi tên nhóm là đọc lại 72 giờ log từ đầu.

**Khoá lạ trong tệp cấu hình thành lỗi**, mã 2, nêu tên khoá. Hôm nay nó bị bỏ qua im lặng (đã thử: `ingest.tls_crt` và một khoá bịa đều không ai báo). Không sửa thì người giữ tệp cũ có `ingest.listen_addr` sẽ thấy cổng quay về mặc định, và gõ sai `tls_cert` thì mất TLS mà không biết.

Biến môi trường `SIEM_*` lạ thì chỉ cảnh báo trong log: Kubernetes tự đặt biến kiểu `SIEM_API_SERVICE_HOST`, coi là lỗi thì tiến trình không khởi động được. Cả `siem-go` và `siemctl` cảnh báo, chỉ nêu tên biến; biến chỉ `siemctl` đọc không bị kể.

Khoá lạ do chính bộ giải mã báo (`mapstructure.Metadata.Unused`), không giữ danh sách khoá thứ hai. Kéo theo: thời lượng chỉ theo cú pháp của Go (`30s`, `5m`); hậu tố ngày của koanf (`1d`) không còn nhận và báo lỗi.

### 3.2 `source`: nguồn, token, chứng chỉ

Gói mới `internal/source`. Nó là nơi duy nhất viết SQL cho bốn bảng ở mục 4.1. `siemctl` dùng nó để ghi, bản chụp dùng nó để đọc. Parser nào có trong binary thì người tạo `Store` đưa vào: `siemctl` hỏi `normalize.ParserNames()`, cùng danh sách mà Normalizer đăng ký, nên `source` không phải import `normalize`.

```go
// Kind là loại danh tính mạnh: token của HTTP, chứng chỉ client của syslog TLS.
type Kind string // KindToken = "token", KindCert = "cert"

// NewToken sinh token mới: "sgo_" và 32 byte ngẫu nhiên viết bằng base64url, 47 ký tự.
func NewToken() string

// Sum băm token hay chứng chỉ (DER). Kho chỉ giữ giá trị này. ShortID là 12 ký tự hex đầu của nó.
func Sum(b []byte) [32]byte
func ShortID(sum [32]byte) string

func NewStore(db DB, parsers []string) *Store                                          // DB: *pgx.Conn hoặc *pgxpool.Pool
func (s *Store) CreateSource(ctx context.Context, src Source) error                     // ErrExists, ErrTooMany, và bốn lỗi giá trị ở dưới
func (s *Store) UpdateSource(ctx context.Context, id string, c Change) error            // ErrUnchanged, ErrUnknownSource, ErrUnknownParser, ErrBadTimezone, ErrUnknownClass
func (s *Store) Sources(ctx context.Context) ([]Source, error)                          // xếp theo tên
func (s *Store) AddIdentity(ctx context.Context, k Kind, sum [32]byte, id string) error // ErrUnknownSource, ErrExists, ErrTooMany
func (s *Store) Identities(ctx context.Context, k Kind) ([]Identity, error)             // cả dòng đã thu hồi; xếp theo nguồn, lúc tạo
func (s *Store) Revoke(ctx context.Context, k Kind, shortID string) (Identity, error)   // ErrBadID, ErrNotFound, ErrAmbiguous
func (s *Store) Confirm(ctx context.Context) (Counts, error)                            // phiên bản và số dòng được xác nhận

// Table là thứ bản chụp giữ: nguồn theo tên, danh tính (cả đã thu hồi) theo mã băm, lớp thời hạn → số ngày.
type Table struct {
	StorageClasses map[int]int
	Sources        map[string]Source
	Identities     map[Hash]Identity // Hash là [32]byte, ghi JSON bằng hex
}

func NewLoader(db LoaderDB, log *slog.Logger) *Loader // hiện thực snapshot.Loader[Table], dùng role siem_app
```

Lỗi giá trị bị từ chối là `ErrBadName`, `ErrUnknownParser`, `ErrBadTimezone`, `ErrUnknownClass`, và `ErrBadID` (mã danh tính không phải 12 tới 64 ký tự hex). Múi giờ `Local` và `localtime` cũng bị từ chối: chúng đổi theo máy đang chạy. Mọi hàm ghi trả thêm `ErrCommitUnknown` khi mất liên lạc đúng lúc `COMMIT`: không chắc đã ghi hay chưa. "Chắc chưa ghi" chỉ khi PostgreSQL trả lỗi mức `ERROR`, đổi `COMMIT` thành `ROLLBACK`, hay câu lệnh chưa rời máy.

Mỗi hàm ghi là một giao dịch, và **câu đầu tiên** của giao dịch là tăng số phiên bản. Câu đó khoá dòng `config_versions`, nên hai lệnh chạy cùng lúc xếp hàng: không mất số nào, và lệnh đếm trần rồi mới chèn không bị chen ngang. Thiếu dòng `config_versions` thì không ghi gì.

```text
siemctl token create bastion
1. NewToken                                      → sgo_mF3…Qk (47 ký tự)
2. Sum                                           → 9f2c31ab04de77…  (32 byte)
3. BEGIN
   UPDATE config_versions SET version = version + 1 WHERE kind = 'sources'     → 812
   INSERT source_identities (9f2c…, token, bastion)
   COMMIT
4. stdout: sgo_mF3…Qk
   stderr: token 9f2c31ab04de of source bastion created; usable within 10 seconds
```

| Lệnh | Ghi chú |
|---|---|
| `source create <id> -parser <tên> [-tz <múi giờ>] [-class <lớp>]` | Không gõ `-tz` là UTC, không gõ `-class` là lớp 0. Tên sai dạng hay dành riêng, parser không có trong binary, múi giờ lạ, lớp chưa khai: thoát mã 2, chưa ghi gì. Tên đã có: mã 1 |
| `source update <id> [-parser …] [-tz …] [-class …]` | Không đổi được tên nguồn: tên nằm trong `event_id` |
| `source list`, `token list`, `source cert list` | `token list` hiện mã 12 ký tự, nguồn, ngày tạo, ngày thu hồi |
| `source cert add <nguồn> -file <PEM>` | Lấy chứng chỉ đầu tiên của tệp. Tệp chứa khoá riêng thì từ chối, kèm lời nhắc đưa nhầm tệp |
| `token create <nguồn>` | Token ra stdout đúng một lần |
| `token revoke <mã>`, `source cert revoke <mã>` | Đặt `revoked_at`, không xoá dòng; thu hồi lần nữa giữ thời điểm đầu. Mã nhận 12 tới 64 ký tự hex, chỉ khớp đúng loại. Hai danh tính trùng 12 ký tự đầu: lỗi, in cả hai mã đầy đủ và nhận mã dài hơn |
| `source confirm` | Mục 3.3 |
| `token block --local <mã>`, `unblock --local`, và cặp tương tự ở `source cert` | Sửa tệp chặn khẩn trong `state_dir`, không cần PostgreSQL. Mục 3.6 |

- Lệnh ghi và `source list` dùng `SIEM_POSTGRES_ADMIN_DSN`, như `migrate`. Tài khoản `siem_app` của tiến trình **chỉ đọc** bốn bảng này: chiếm được tiến trình cũng không tự cấp token được.
- PostgreSQL chết trước `COMMIT`: mã 1, không in token. Mất kết nối đúng lúc `COMMIT`: in token kèm câu "token này có thể chưa dùng được, kiểm bằng `token list`", mã 1.
- `siemctl.Run` thêm tham số `errOut` để tách stderr khỏi stdout: dữ liệu người dùng hỏi ra stdout; lời báo, cảnh báo và log (kể cả log của `migrate`) ra stderr.

### 3.3 `snapshot`: bản chụp có phiên bản

Gói mới `internal/snapshot`. Nó không biết gì về nguồn, SQL hay PostgreSQL; 3B.1 dùng lại cho parser, 3B.4 cho luật.

```go
// Meta đọc trong cùng giao dịch với bảng.
type Meta struct {
	Install            uuid.UUID
	Version, Confirmed int64
}

// Loader lấy dữ liệu từ nơi bền. source.Loader là hiện thực đầu tiên.
type Loader[T any] interface {
	Meta(ctx context.Context) (Meta, error)    // một câu SELECT, chạy mỗi 5 giây
	Load(ctx context.Context) (T, Meta, error) // cả bảng, một giao dịch REPEATABLE READ chỉ đọc
}

// Config: Sizes trả số dòng và trần của từng phần, để canh rỗng, vượt trần, mất quá nửa. T ghi được
// bằng encoding/json.
type Config[T any] struct {
	Name    string // "sources": tên tệp và nhãn metric
	Dir     string // state_dir
	Install uuid.UUID
	Loader  Loader[T]
	Sizes   func(T) []Size // [{sources 40 10000} {identities 55 50000}]
}

func New[T any](cfg Config[T], log *slog.Logger, reg prometheus.Registerer) (*Holder[T], error)

func (h *Holder[T]) Get() (value *T, age time.Duration, ok bool) // không khoá, gọi từ nhiều goroutine
func (h *Holder[T]) Refresh(ctx context.Context) error           // chờ một lượt đọc trọn bắt đầu SAU lời gọi
func (h *Holder[T]) Run(ctx context.Context) error               // chặn tới khi ctx huỷ
func (h *Holder[T]) Ready() bool                                 // đã có bản, và lần ghi đĩa gần nhất không lỗi
```

Một lượt, mỗi 5 giây, cả lượt có hạn 4 giây. Ví dụ: đang giữ bản 811 (40 nguồn, 56 danh tính), vừa có người thu hồi một token.

```text
1. Meta                                  → install đúng, version 812, confirmed 0
2. 812 khác 811, hoặc lần đọc trọn gần nhất quá 60 giây?     → khác: đọc
   (giống nhau và chưa tới 60 giây: chỉ ghi "đã xác nhận lúc này", hết lượt)
3. Load                                  → 40 nguồn, 56 danh tính (dòng thu hồi vẫn đếm), version 812
4. kiểm:
   mã bản cài khác?                      → không
   vượt trần 10.000 nguồn, 50.000 danh tính?   → không
   nguồn hoặc danh tính rỗng?            → không
   phần nào còn dưới một nửa bản cũ?     → 40/40, 56/56: không
      (có: chỉ nhận khi confirmed = version; nếu không thì từ chối)
5. đổi con trỏ nguyên tử                 → yêu cầu kế tiếp thấy bản 812
6. ghi đĩa: tệp tạm tên riêng, fsync, đổi tên, fsync thư mục
```

Thu hồi có hiệu lực chậm nhất 5 + 4 = 9 giây khi PostgreSQL trả lời, dưới hạn 10 giây của ADR-0023.

- **Tuổi** của bản chụp tính từ lần cuối PostgreSQL xác nhận nó (bước 2 hoặc 5). Bản bị **từ chối** không làm mới tuổi: bảng hỏng thì sau 60 giây token lạ nhận 503 chứ không phải 401.
- **Tệp trên đĩa:** `state_dir/sources.snapshot`, quyền 0600. Dòng đầu là `siem-snapshot 1 <sha256 của phần sau>`, phần sau là JSON gồm mã bản cài, phiên bản, `checked_at` và cả bảng. Chỉ có mã băm. Ghi lại ở mỗi lần đọc trọn, tức ít nhất mỗi 60 giây, nên đĩa hỏng lộ ra trong một phút chứ không phải lúc khởi động lại.
- **Lúc khởi động:** đọc tệp trước, rồi mới hỏi PostgreSQL. Tệp thiếu là bình thường. Tệp hỏng: bỏ qua, báo động, chờ PostgreSQL. `checked_at` nằm ở tương lai thì coi như rất cũ.
- **Mã bản cài lệch** ở tệp, hoặc ở câu trả lời đầu tiên của PostgreSQL: tiến trình thoát, lỗi nêu hai mã. Lệch về sau: giữ bản cũ, báo động.
- **Chưa có nguồn nào, hay chưa có token hoặc chứng chỉ nào:** `Get` trả `ok = false`, `/readyz` 503, mọi yêu cầu nhận 503.
- **Tệp đọc lúc khởi động** cũng qua phép kiểm rỗng và vượt trần; không qua thì bỏ qua như tệp hỏng.
- **`siemctl source confirm`** đặt `confirmed = version`. Bảng **rỗng** không bao giờ được nhận, kể cả khi đã xác nhận: không lệnh nào xoá nguồn, nên rỗng luôn là hỏng.
- **Dòng sai do sửa tay** (múi giờ lạ): nguồn đó dùng UTC, báo động; không chặn cả bản chụp. Parser lạ thì đã có đường `no_parser`.
- `Refresh` gộp mọi người đang chờ vào một lượt đọc.

### 3.4 Nối vào tiến trình

`app` tạo một `Holder[source.Table]` khi tiến trình chạy `ingest` hoặc `normalizer`, chạy nó cạnh `Guard`, với pool PostgreSQL riêng **một** kết nối. PostgreSQL chết lúc khởi động không làm tiến trình thoát. `app` cũng viết cầu nối:

```go
// ingest/identity. Giá trị zero của Verdict là Unsure: quên gán thì thành "không biết", không thành "cho qua".
type Kind uint8    // KindToken = 1, KindCert = 2
type Verdict uint8 // Unsure → 503; Known → nhận; Unknown, Revoked, Blocked → 401

// Directory là thứ duy nhất ingest biết về nguồn. Không chặn: cửa syslog gọi ở mỗi bản ghi.
type Directory interface {
	Lookup(k Kind, sum [32]byte) (sourceID string, v Verdict)
}
```

Ba cách từ chối tách riêng để nhãn `reason` của metric và log nói được vì sao; người gọi chỉ cần phân biệt `Known`, `Unsure` và phần còn lại. Bảng quyết định viết ở `app`, trên bản chụp và tệp chặn (`source.Blocklist`).

| Bản chụp nói | Kết quả |
|---|---|
| Mã nằm trong tệp chặn khẩn | `Blocked` |
| Chưa có bản nào | `Unsure` |
| Có danh tính, đúng loại, chưa thu hồi | `Known`, kể cả khi bản chụp rất cũ |
| Có danh tính nhưng đã thu hồi, hoặc sai loại | `Revoked`, kể cả khi bản chụp rất cũ |
| Không có, bản chụp từ 60 giây trở xuống | `Unknown` |
| Không có, bản chụp cũ hơn | `Unsure` |

`/readyz` có thêm phần `snapshot`: chưa `Ready` thì trả 503 và `"waiting":["snapshot"]`; log nói rõ vì sao (chưa có nguồn, hay đĩa không ghi được).

### 3.5 `normalizer` dùng bản chụp

```go
// Sources là thứ duy nhất Process biết về nguồn. Có thể chặn tới 10 giây khi gặp nguồn chưa thấy.
type Sources interface {
	Lookup(ctx context.Context, sourceID string) (src Source, ok bool, err error)
}

// Table là bảng đang giữ; app viết nó trên snapshot.Holder, chỉ đổi kiểu, không quyết gì.
type Table interface {
	Find(sourceID string) (Source, bool)      // không chặn
	Fallback() retention.Policy               // lớp 0, cho nguồn không tra được
	Refresh(ctx context.Context) error        // chờ một lượt đọc trọn bắt đầu SAU lời gọi
	Loaded() <-chan struct{}                  // đóng khi có bản đầu tiên
}
```

`normalize.NewSources(table)` là hiện thực của `Sources`: chính sách chờ, nhớ "lạ" 60 giây nằm ở `normalize`, nên thử được bằng `testing/synctest` mà không cần PostgreSQL.

```text
bản ghi của nguồn "web-09", vừa tạo; bản chụp của normalizer chưa có
1. tra bản chụp                      → không có
2. "web-09" vừa bị kết luận là lạ trong 60 giây qua?      → chưa
3. Refresh, chờ tối đa 10 giây       → có bản 813, có web-09 → parser sshd, đi tiếp
   (Refresh hỏng thì nghỉ 1 giây rồi gọi lại; đọc được mà vẫn không có thì kết luận ngay)
   (hết 10 giây mà vẫn không có      → Base Event: parse_error = unknown_source, lớp thời hạn 0, giữ nguyên dòng gốc;
                                       ghi nhớ "lạ" 60 giây để bản ghi kế tiếp không phải chờ)
```

**Chưa có bản chụp nào thì chưa đọc Kafka.** Nếu cứ đọc, mọi nguồn đều là "lạ" và cả hàng đợi thành Base Event không parser. Lúc này `/readyz` 503, log nằm yên trong Kafka.

Lúc chờ một nguồn lạ thì `normalizer` này đứng, vì `ingest.raw` không có khoá (G1-1 đã chấp nhận). Lý do `source not in registry` của topic lỗi bỏ đi; envelope không có tên nguồn thì vào topic lỗi với `missing source id`, vì cửa nhận luôn đặt tên nguồn. Lớp thời hạn không có trong bảng thì dùng 90 ngày. Tắt tiến trình giữa lúc chờ thì lô đó không commit.

Khoá `normalizer.registry_file` và gói `normalize/catalog` bị xoá.

### 3.6 Cửa syslog, và tệp chặn khẩn

```text
bắt tay TLS, kiểm chuỗi chứng chỉ với client_ca    → như cũ
Lookup(cert, băm của chứng chỉ)
   Known      → vào vòng đọc
   Unknown, Revoked, Blocked → đóng, đếm, log WARN mã 12 ký tự
   Unsure     → đóng, đếm, log DEBUG; bên gửi tự nối lại
mỗi bản ghi: Lookup lần nữa rồi mới nhận
   không còn Known → đóng; bản ghi đó KHÔNG được nhận
   ra nguồn khác    → như trên, đếm là revoked
```

- Cửa syslog mở khi khai đủ `tls_cert`, `tls_key`, `client_ca`. Không có `client_ca` thì không mở, log INFO nói vậy, `ingest` vẫn chạy. Có chứng chỉ mà thiếu khoá thì lỗi cấu hình, mã 2.
- **Tệp chặn khẩn** là `state_dir/blocked`, mỗi dòng `token <mã>` hay `cert <mã>` (12 tới 64 ký tự hex), dòng `#` là chú thích. `ingest` đọc lúc khởi động rồi mỗi 5 giây. Không có tệp là không chặn ai. Tệp hỏng, **rỗng** (coi là bị cắt) hay đọc không được thì giữ mọi mã đang chặn, thêm các dòng đọc được, và báo động: hỏng tệp không bao giờ tự bỏ chặn.
- Ghi bằng `siemctl token|source cert block|unblock <mã> --local [-config tệp]`. `--local` bắt buộc, để người gõ biết lệnh chỉ đụng một máy. `state_dir` phải có sẵn, để gõ nhầm đường dẫn không thành "đã chặn". Tệp được ghi bằng tệp tạm rồi đổi tên (gói `platform/atomicfile`), quyền 0644 để lệnh chạy bằng root thì tiến trình vẫn đọc được, và có khoá `flock` trên `blocked.lock` để hai lệnh cùng lúc không mất dòng. Trên tệp đang hỏng, `block` vẫn ghi (giữ nguyên dòng hỏng) còn `unblock` từ chối.
- Chặn khẩn chỉ có hiệu lực trên máy đó. Ba máy `ingest` thì gõ ba lần.
- `internal/ingest/identity/yaml.go` và khoá `ingest.registry_file` bị xoá. `scripts/lab-certs.sh` thôi ghi `registry.yaml`, in ra các lệnh `siemctl source` cần gõ. **Trả TD-01.**

### 3.7 Giữ chỗ và gửi cả lô

```go
// TryProduce như Produce nhưng đầy bộ đệm thì gọi done với ErrBufferFull, không đứng chờ.
func (p *Producer) TryProduce(rec *kgo.Record, done func(*kgo.Record, error))

// Admit giữ chỗ cho một yêu cầu TRƯỚC khi đọc thân. Không chặn.
// ErrSourceBusy: nguồn này giữ quá phần của nó (429). ErrProcessFull: cả tiến trình hết chỗ (503).
func (p *Publisher) Admit(source string, bytes int64) (*Batch, error)

func (b *Batch) Grow(bytes int64) error                       // xin thêm khi đã biết số dòng; cùng hai lỗi trên
func (b *Batch) Send(recs []*ingestv1.RawRecord) <-chan error // đúng một giá trị, sau bản ghi CUỐI
func (b *Batch) Close()                                       // handler gọi bằng defer
```

Hai phần đếm, trả ở hai lúc:

| Phần | Trần | Trả khi | Vì sao |
|---|---|---|---|
| Của nguồn | 8 MiB | `Close`, tức khi handler thoát | Kafka đứng không phải lỗi của nguồn, nên không được thành 429 |
| Của tiến trình | 64 MiB | Kafka trả lời bản ghi cuối **và** handler đã `Close` | Handler thoát thì producer vẫn cầm bộ nhớ |

- Một dòng tính là cỡ của nó cộng 512 byte. Đo ở ba cỡ dòng, RAM thật không quá 1,05 lần số này. Cửa syslog tính cùng cách.
- Phần đang rỗng luôn nhận **một** lô dù lớn hơn trần. Lô 4 MiB với 10.000 dòng cần 8,9 MiB, hơn trần của nguồn; không có luật này thì nó bị 429 mãi mãi.
- Lúc dựng bản ghi, thân và bản mã hoá cùng nằm trong bộ nhớ, nên đỉnh thật cao hơn 64 MiB. Đo ở ticket 14, Kafka đứng và trần đầy: heap Go của `ingest` cao nhất 155 MiB, RSS 186 MiB (bản không `-race`). `TestIngest_KafkaStalled60s_INV10` đỏ khi heap quá 256 MiB.
- `TryProduce` nhận `context.Background()`. Đưa `ctx` của yêu cầu vào thì một client bỏ đi có thể làm hỏng khối của người khác.
- Bộ đệm của producer đặt bằng trần chung, không dưới 16 MiB: `publish` đếm mỗi dòng nhiều hơn franz-go đếm nên nó không phải chặn, còn lô duy nhất to hơn trần chung (khi `total_queue_bytes` đặt nhỏ) không bị nó từ chối.
- "Kafka không trả lời" (`/readyz` ghi `down`) tính theo bản ghi **đã giao**, không theo chỗ đã giữ: một thân đang đọc chậm không nói gì về Kafka.
- `Publish` và `PublishWait` của cửa syslog giữ nguyên hành vi.

### 3.8 `POST /ingest`

Ví dụ: lô `b-7` của `bastion`, 12 dòng, 1.638 byte.

```text
1. đúng một header Authorization, dạng "Bearer sgo_…"?   → có; băm → 9f2c31ab04de…
2. Lookup(token, băm)                                    → Known, "bastion"
3. Content-Encoding là gì?                               → không có (gzip thì giải ở sau bước 7)
4. Idempotency-Key                                       → "b-7" (không có thì sinh UUIDv7 và đếm)
5. Content-Length quá 4 MiB?                             → không
6. Admit("bastion", 1638)                                → được     (không khai độ dài thì xin 4 MiB)
7. đọc thân, tối đa 4 MiB                                → 1.638 byte
8. tách                                                  → 12 dòng, số 0 tới 11
9. Grow(12 × 512)                                        → được, đang giữ 7.782 byte
10. dựng 12 RawRecord: event_id = HTTPEventID(install, "bastion", "b-7", số dòng, nội dung), kênh HTTP, source_auth TOKEN
11. tra token lần nữa                                    → còn Known, vẫn "bastion"
12. Send
13. chờ cái nào tới trước: kết quả | 10 giây | client bỏ đi     → kết quả: nil
14. 200 {"batch":"b-7","accepted":12}
```

Từ ticket 54 của giai đoạn 3A, thân gzip được nhận và cửa tách thành lõi và giao thức ([LLD 10 mục 3.8](10-dang-nhap-va-cua-nhan.md)); thân gzip hỏng là 400 `unreadable-body`.

Xác thực đứng đầu: người không có token không làm máy chủ cấp bộ nhớ cho thân. Trả lời sớm mà không đọc thân thì client vẫn thấy mã (đã thử tới 50 MiB).

Bước 11 có vì thân được gửi chậm tới 30 giây: câu trả lời ở bước 2 đã cũ, và token có thể vừa bị thu hồi (INV-09). Cửa syslog cũng tra lại ở mỗi bản ghi.

**Client đi khi đang chờ Kafka.** `net/http` huỷ context của yêu cầu cả khi client chỉ đóng chiều gửi mà vẫn đọc. Handler vẫn phải ghi 503: trả về mà không ghi gì thì `net/http` tự gửi `200 OK` rỗng cho một lô chưa bền (INV-01, đã thử). Log và metric ghi 499.

Trần 10.000 chỉ đếm dòng có nội dung; dòng trống không tính, dù vẫn chiếm một số.

**Tách dòng.** Cắt ở `\n`, bỏ một `\r` đứng cuối. Dòng chỉ có khoảng trắng thì bỏ qua, nhưng vẫn chiếm một số: số dòng là vị trí trong thân, nên gửi lại cùng thân ra cùng `event_id`. Dòng cuối không cần `\n`.

**Mảng JSON.** Khi `Content-Type` là `application/json` **và** ký tự khác trống đầu tiên là `[`: mỗi phần tử là một bản ghi, giữ nguyên từng byte, số dòng là vị trí trong mảng. Phải tách hết mảng rồi mới gửi. Mảng hỏng, lồng quá 10.000 mức, hoặc còn chữ sau dấu `]`: 400 `bad-json-array`, không dòng nào vào Kafka. Mảng rỗng là 400 `empty-body`. Trần 10.000 phần tử, quá thì 413 và thôi đọc. Mọi trường hợp khác đi theo đường tách dòng, không xét `Content-Type`.

**Lỗi.** `application/problem+json`, `type` là `urn:siem:problem:` cộng tên dưới đây. Không bao giờ chép nội dung log hay token vào câu trả lời.

| Mã | `type` | Khi |
|---|---|---|
| 400 | `empty-body`, `bad-idempotency-key`, `bad-json-array`, `unreadable-body` | Không có dòng nào; mã lô quá 128 ký tự hoặc có ký tự không in được; mảng hỏng; thân đứt giữa chừng hoặc sai khung chunked |
| 401 | `unauthenticated` | `Rejected`, thiếu header, hai header. Một câu trả lời cho mọi ca. Đóng luôn kết nối |
| 404, 405 | `not-found`, `method-not-allowed` | Đường dẫn khác; không phải `POST` |
| 408 | `request-timeout` | Thân gửi quá chậm |
| 413 | `body-too-large`, `too-many-records` | Trên 4 MiB; trên 10.000 dòng |
| 415 | `unsupported-encoding` | Bước 3: kiểu nén khác gzip, hay hai tầng nén |
| 429 | `source-busy` | `ErrSourceBusy`. `Retry-After: 1` |
| 503 | `unavailable` | `Unsure`; `ErrProcessFull`; quá 10 giây; bản ghi bị producer từ chối; đang tắt. `Retry-After` ngẫu nhiên 1 tới 5 giây. Hàng đợi gần đầy, hay chưa đo được lần nào: `Retry-After: 30` ([LLD 05 mục 3.7](05-doi-soat-va-ban-luu.md)) |

Câu của 503 sau khi lô đã giao cho Kafka (quá 10 giây, bản ghi bị từ chối, client đi) nói rõ: lô có thể đã hoặc chưa được ghi, gửi lại với **cùng** `Idempotency-Key`.

**Máy chủ.** Chỉ HTTP/1.1. Header 5 giây và 16 KiB; đọc cả yêu cầu 30 giây; trả lời 45 giây tính từ khi đọc xong header; kết nối rảnh 60 giây; tối đa 1.024 kết nối, quá thì chờ ở hàng đợi của hệ điều hành.

**TLS.** Khai `tls_cert`, `tls_key` thì cổng 8444 chạy TLS, cùng phiên bản tối thiểu với cửa syslog. Không khai mà `ingest.http_addr` không phải `localhost` hay địa chỉ loopback: lỗi cấu hình, mã 2, trước khi mở cổng nào (T-21). Trong container cổng phải nghe `:8444`, nên container **phải** có chứng chỉ. Cổng này chỉ nói HTTP/1.1 và không đòi chứng chỉ client. Bắt tay hỏng, kể cả gửi HTTP thường vào đây, được đếm ở `siem_ingest_rejected_total{reason="tls_handshake"}` và ghi DEBUG như ở cửa syslog. Khai thiếu một trong hai tệp, hay khai `client_ca` mà không có cặp chứng chỉ, là lỗi cấu hình.

**Tắt êm.** SIGTERM:

```text
/readyz thành 503, thôi nhận kết nối mới
yêu cầu đang đọc dở thân     → còn 3 giây để tới đủ → đi tiếp, hoặc 503
yêu cầu đang chờ Kafka       → chờ tiếp, tối đa phần còn lại của 10 giây → 200 hoặc 503
cửa syslog                   → như cũ
đẩy hết producer             → tổng cộng dưới 30 giây
```

Từ giai đoạn 3C, ở kiểu cài nhiều bản, `/readyz` thành 503 rồi cổng **vẫn nhận thêm 8 giây** trước các bước trên: [LLD 15c mục 3.5](15c-dia-chi-nguoi-gui-va-cach-tat.md).

### 3.9 Dòng dài, sự kiện to

Một hằng `MaxRecordBytes = 256 KiB` cho mọi cửa. Khoá `max_record_bytes` đã mất cùng tệp YAML. **Trả TD-26.**

```text
dòng 400.000 byte trong lô b-7
ingest      event_id băm trên cả 400.000 byte; payload = 262.144 byte đầu; truncated = true; original_size = 400000
            → 200 {"batch":"b-7","accepted":500,"truncated":1}
normalizer  chép hai trường sang NormalizedEvent (số 30 và 31)
event-sink  cột truncated = 1, original_size = 400000
```

`original_size` có ở **mọi** sự kiện, bằng cỡ dòng khi không bị cắt.

Hằng nằm ở `framing.MaxRecordBytes`, gói thấp nhất hai cửa cùng thấy; `envelope.MaxRecordBytes` trỏ tới nó. Bộ đệm khung của một kết nối syslog lớn hơn 64 KiB được nhả ở lần đọc kế tiếp, trước khi chặn chờ byte mới: không nhả thì mỗi kết nối từng gửi một dòng dài giữ 256 KiB cho tới khi đóng.

**Sự kiện phình to.** `raw_data` là byte nên tự nó không phình. Phình là do chữ parser **chép** từ dòng vào `ocsf_json`, `unmapped_json` và cột: một byte điều khiển thành sáu ký tự `\u00XX`, và tên đăng nhập 256 KiB byte `0x01` ra sự kiện khoảng 2,1 MB. `normalizer` đo bản đã dựng (`proto.Size`); quá 900.000 byte thì dựng lại thành Base Event: `parse_error = too_big`, bỏ mọi phần đã phân tích (kể cả giờ trong log), giữ dòng gốc. Dòng gốc tối đa 256 KiB nên bản này luôn vừa. Đường "thư lỗi không nội dung" của LLD 02 mục 3.8 giữ lại làm lưới cuối, cho bản ghi `ingest.raw` mang payload lớn hơn trần này.

### 3.10 Vỏ JSON

`parsers.Parser` thêm một hàm `Format() Format`, trả `Text` hoặc `JSON`. Ba parser hiện có đều là `Text`. Chỉ xét vỏ khi bản ghi tới qua HTTP (`POST /ingest`, HEC và OTLP, LLD 10 mục 3.9), parser là `Text`, và dòng là một đối tượng JSON.

```text
raw_data:  {"message":"Failed password for root from 45.9.1.2 port 4022 ssh2\n","host":"bastion","k8s":{"pod":"a"}}
1. giải mã lớp ngoài, giữ nguyên phần bên trong         → 3 khoá
2. "message" là chuỗi?                                  → có (không thì xét "log"; không nữa thì parser nhận cả dòng)
3. bỏ đúng một \n ở cuối, đưa cho parser                → Failed password for root from 45.9.1.2 port 4022 ssh2
4. khoá còn lại vào unmapped                            → envelope.host = bastion
                                                          envelope.k8s  = {"pod":"a"}      (chữ JSON, không bung ra)
5. raw_data vẫn là cả dòng, từng byte
```

Không bung khoá lồng nhau, nên dòng có cả `"a.b"` và `"a":{"b":…}` không bao giờ đụng khoá (ca nano số 3). Khoá ngoài tên `siem.source_id` thành `envelope.siem.source_id`: chỉ là chữ để đọc, không đổi được nguồn.

Dòng bọc dài quá 256 KiB bị cắt giữa đối tượng JSON nên không bóc được: parser nhận cả dòng, sự kiện là Base Event lỗi cú pháp có cờ `truncated`.

**Thứ parser `sshd` phải đọc được**, vì đó là những gì nằm trong `message`:

| Bộ chuyển đọc từ | `message` | Cách đọc |
|---|---|---|
| Tệp do rsyslog ghi, Ubuntu 24.04 mặc định | `2026-12-24T09:01:12.324702+07:00 bastion sshd[811]: Failed …` | Họ RFC 3164, giờ RFC 3339, không `<PRI>` |
| Tệp do rsyslog ghi, kiểu cũ | `Dec 24 09:01:12 bastion sshd[811]: Failed …` | Như trên, giờ BSD |
| journald | `Failed password for root from …` | Không header: khớp đúng cả dòng với dạng xác thực; sự kiện không có giờ và máy |

Hai dạng đầu cũng được parser `syslog3164` nhận. Hai parser lên `1.1.0`.

**Năm của giờ BSD** (không có năm): lấy năm trước, năm nay hay năm sau, cái nào cho ra giờ gần lúc nhận nhất. Luật cũ (lùi một năm khi giờ đi trước hơn một ngày) ghi máy chạy nhanh hai ngày thành năm ngoái mà không cờ nào, tức đúng thứ T-28 cấm. Cái mất: dòng cũ hơn sáu tháng bị đọc thành giờ tương lai, và bị gắn cờ.

### 3.11 Thời gian sai

| Giờ trong log, so với lúc nhận | `time` | Thêm |
|---|---|---|
| Không có | `received_at` | |
| Từ −365 ngày tới +15 phút | Giờ trong log | |
| Ngoài khoảng đó | `received_at` | `time_suspect = 1`; giờ gốc ở `metadata.original_time` |

Hai mốc tính cả chính nó. `metadata.original_time` là giờ đã đọc từ log, viết lại theo RFC 3339 UTC; chữ gốc nguyên văn vẫn ở `raw_data`.

Luật cũ (+1 giờ, và số ngày giữ của nguồn) bỏ đi. Log 60 ngày tuổi của nguồn giữ 30 ngày thôi bị gắn cờ: hạn xoá tính từ lúc nhận nên nó không mất sớm.

### 3.12 `loggen` gửi HTTP

```text
gom lô (đủ -batch dòng, hoặc 200 ms sau dòng đầu) → mã lô UUID mới → gửi
  200, đúng số dòng     → ghi đáp án; -resend N thì gửi lại đúng lô đó cho đủ N lần
  200, sai số dòng      → dừng, mã 1: máy chủ đó không phải cửa nhận
  429, 5xx              → chờ Retry-After, gửi lại CÙNG mã lô, CÙNG byte
  mất kết nối, quá hạn  → chờ 1, 2, 4… tối đa 30 giây, gửi lại như trên
  chứng chỉ không kiểm được, url https trỏ vào cổng không TLS → dừng, mã 1
  mọi mã khác (kể cả 3xx, 4xx) → dừng, mã 1, in mã và type của lỗi
quá 15 phút một lô chưa được 200 → dừng, mã 1, in số lô còn lại
```

Cờ: `-url`, `-token-file`, `-ca-file` (khi cổng chạy TLS), `-scenario-once`, `-scenario-start`, `-resend` (tổng số lần gửi), `-batch` (mặc định 100 dòng), `-clients` (mặc định 8, vì một client gửi nối đuôi chỉ được 37 lô mỗi giây). `-write-timeout` là hạn của một lần gửi, mặc định 30 giây.

- `http://` chỉ được tới máy cục bộ, cùng luật với cửa nhận (T-21): token đi trong header. Không đi theo chuyển hướng, vì 301 đổi `POST` thành `GET`.
- Kết nối được giữ lại, tối đa `-clients` cái. Cửa nhận chỉ nói HTTP/1.1.
- `-scenario-once <tên>` phát đúng một kịch bản, không nhiễu nền, gửi ngay. `-scenario-start` mặc định là đầu phút hiện tại theo UTC. Cùng tên, giờ và `-seed` cho cùng log.
- Tệp đáp án (JSONL) có hai loại dòng, đều ghi **sau** khi lô được 200: một dòng cho mỗi bản ghi tấn công (`time`, `host`, `kind`, `scenario`, `src_ip`) và một dòng `{"batch":…,"accepted_lines":…}` cho mỗi lô. `src_ip` vắng mặt ở kịch bản PowerShell, nơi kẻ tấn công là đích.
- Ctrl+C lần đầu ngừng sinh và gửi nốt lô đã sinh, để đáp án khớp kho. Lần hai thoát ngay.

## 4. Dữ liệu

### 4.1 PostgreSQL, migration `siem/00003_nguon.sql`

Đã chạy trên 18.7, thử đủ các dòng sai và quyền của `siem_app`.

```sql
CREATE TABLE IF NOT EXISTS siem.storage_classes (
    class          smallint PRIMARY KEY CHECK (class BETWEEN 0 AND 7),
    retention_days integer  NOT NULL CHECK (retention_days BETWEEN 7 AND 10000)
);
INSERT INTO siem.storage_classes (class, retention_days) VALUES (0, 90) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS siem.sources (
    source_id     text        PRIMARY KEY
                  CHECK (source_id ~ '^[a-z][a-z0-9-]{1,31}$' AND source_id NOT IN ('audit', 'findings', 'smoke')),
    parser        text        NOT NULL CHECK (parser <> ''),
    timezone      text        NOT NULL DEFAULT 'UTC' CHECK (timezone <> ''),
    storage_class smallint    NOT NULL DEFAULT 0 REFERENCES siem.storage_classes,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS siem.source_identities (
    sha256     bytea       PRIMARY KEY CHECK (octet_length(sha256) = 32),
    kind       text        NOT NULL CHECK (kind IN ('token', 'cert')),
    source_id  text        NOT NULL REFERENCES siem.sources,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE TABLE IF NOT EXISTS siem.config_versions (
    kind      text   PRIMARY KEY,
    version   bigint NOT NULL DEFAULT 0,
    confirmed bigint NOT NULL DEFAULT 0
);
INSERT INTO siem.config_versions (kind) VALUES ('sources') ON CONFLICT DO NOTHING;

REVOKE INSERT, UPDATE, DELETE
    ON siem.storage_classes, siem.sources, siem.source_identities, siem.config_versions FROM siem_app;
```

### 4.2 ClickHouse, migration `0005_event_size`

```sql
ALTER TABLE ${db}.events
    ADD COLUMN IF NOT EXISTS truncated UInt8 AFTER unmapped_json,
    ADD COLUMN IF NOT EXISTS original_size UInt32 AFTER truncated;
```

Dòng cũ đọc ra 0 ở cả hai cột; `original_size = 0` nghĩa là "ghi trước migration này".

Nâng cấp một bản cài: `siemctl migrate up` **trước** khi chạy `event-sink` mới. Làm ngược thì INSERT bị từ chối bằng lỗi nhóm Bug, `event-sink` dừng và offset đứng yên, không dòng nào vào topic lỗi. `event-sink` cũ chạy trên lược đồ mới thì được: nó không nêu hai cột, chúng nhận 0.

### 4.3 Protobuf

`NormalizedEvent` thêm `bool truncated = 30` và `uint32 original_size = 31`. `RawRecord` không đổi: các trường cần dùng đã có từ giai đoạn 0.

### 4.4 Cấu hình

| Khoá | Mặc định | Ghi chú |
|---|---|---|
| `state_dir` | không có | Bắt buộc với `ingest`, `normalizer`, `all`. Lab dùng `tmp/state`, đã nằm trong `.gitignore`. Mỗi máy một thư mục, không để trên ổ mạng dùng chung |
| `ingest.http_addr` | `127.0.0.1:8444` | |
| `ingest.syslog_tls_addr` | `127.0.0.1:6514` | Tên cũ `ingest.listen_addr` |
| `ingest.tls_cert`, `ingest.tls_key` | không có | Dùng cho cả hai cửa |
| `ingest.client_ca` | không có | Có thì mở cửa syslog TLS |
| `postgres.dsn` | không có | Từ nay `ingest` và `normalizer` cũng cần, để làm mới bản chụp |

Bỏ: `ingest.registry_file`, `normalizer.registry_file`, `ingest.listen_addr`.

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Số nguồn; số danh tính, kể cả đã thu hồi | 10.000; 50.000 | `siemctl` từ chối tạo thêm; bản chụp vượt trần bị từ chối |
| Một lượt làm mới bản chụp | 4 giây | Coi như lượt hỏng, giữ bản cũ |
| Kết nối PostgreSQL cho bản chụp | 1 mỗi tiến trình | Hai lượt không bao giờ chồng nhau |
| Chờ nguồn chưa thấy ở `normalizer` | 10 giây, một lần mỗi phút cho mỗi nguồn | Base Event `unknown_source` |
| Thân; số dòng; một dòng | 4 MiB; 10.000; 256 KiB | 413; 413; cắt và gắn cờ |
| `Idempotency-Key` | 128 ký tự ASCII in được | 400 |
| Đang giữ: mỗi nguồn; cả tiến trình | 8 MiB; 64 MiB, mỗi dòng cộng 512 byte | 429; 503. Syslog: ngừng đọc socket |
| Chờ Kafka xác nhận | 10 giây | 503 |
| Kết nối HTTP | 1.024 | Kết nối mới chờ |
| Header; cả yêu cầu; trả lời; rảnh | 5 giây và 16 KiB; 30 giây; 45 giây; 60 giây | 431 hoặc cắt; 408; cắt; đóng |
| Sự kiện đã mã hoá | 900.000 byte | Base Event `too_big` |

Số đo ngày 24/12/2026 trên máy của ddevtk (i7-12700H), mọi thứ chạy chung một máy. Đây là mốc để so, không phải cỡ máy cần mua:

| Đo | Số |
|---|---|
| Heap, RSS của `ingest` khi Kafka đứng và trần 64 MiB đầy | 155 MiB, 186 MiB |
| 1.024 kết nối TLS gửi dở header | heap 22 MiB, RSS 72 MiB |
| Qua Kafka thật, `loggen` 8 luồng, dòng sshd, lô 100 dòng | khoảng 25.000 sự kiện mỗi giây (31 lô mỗi giây mỗi luồng) |
| Như trên, lô 1.000 dòng | khoảng 197.000 sự kiện mỗi giây |
| `BenchmarkIngest` (không TLS, không Kafka, một goroutine, dòng 310 byte): lô 1; 100; 1.000 dòng | 7,5 µs; 185 µs; 2,0 ms |

## 6. Khi lỗi

| Tình huống | Người gọi thấy | Bên trong |
|---|---|---|
| Kafka chết hoặc đứng | 503 sau tối đa 10 giây; khi 64 MiB đã đầy thì 503 ngay | `/readyz` vẫn 200; chết ngay từ lúc khởi động thì 503, vì chưa đo được hàng đợi (LLD 05 mục 3.7). Bản ghi đang giữ được gửi nốt khi Kafka tỉnh; bên gửi gửi lại thì trùng `event_id` |
| PostgreSQL chết khi đang chạy | Không gì cả | Tuổi bản chụp tăng; quá 60 giây thì token lạ nhận 503; quá 15 phút thì báo động |
| PostgreSQL chết, `ingest` khởi động lại | Không gì cả | Đọc tệp trong `state_dir` |
| PostgreSQL chết, tệp cũng hỏng hoặc chưa có | 503 | `/readyz` 503, chờ PostgreSQL. `normalizer` không đọc Kafka |
| Token lộ, PostgreSQL chết | 401 sau tối đa 5 giây kể từ `token block --local` | Phải gõ trên từng máy |
| Bảng nguồn bị xoá sạch hoặc mất quá nửa | Không gì cả với token cũ | Giữ bản cũ, báo động |
| `state_dir` không ghi được | Vẫn 200 | `/readyz` 503, báo động |
| Một dòng trong lô dài 400 KB | 200 kèm `truncated` | Mục 3.9 |
| Mảng JSON đứt giữa chừng | 400 | Không dòng nào vào Kafka |
| Client gửi thân nhỏ giọt | 408 hoặc cắt sau 30 giây | Chỗ đã giữ được trả |
| Client bỏ đi khi đang chờ | 503 nếu còn đọc được; không bao giờ 200 rỗng | Bản ghi vẫn đi tới Kafka; log và metric ghi 499, đếm riêng |
| Topic `ingest.raw` bị tạo lại | 503 rồi mất kết nối | Tiến trình thoát, như LLD 02 |
| Panic trong handler | 503 | Chặn ở lớp ngoài cùng; log stack, không log giá trị panic |

**Còn mất log ở đâu.** Không ở đường 200. Vẫn mất phần đuôi quá 256 KiB (đã nói ra). Và khi kho chết lâu hơn thời gian Kafka giữ log, tới 2.2.

## 7. Quan sát

| Metric | Nhãn | Ý nghĩa |
|---|---|---|
| `siem_ingest_http_requests_total` | `code`, `protocol` | Mọi câu trả lời; client đã đi ghi 499 |
| `siem_ingest_http_request_seconds` | | Từ header tới câu trả lời |
| `siem_ingest_auth_rejected_total` | `door`, `reason` | `unknown`, `revoked`, `blocked`, `malformed`, `unsure`. Không có nhãn nguồn cho mã lạ |
| `siem_ingest_batches_without_key_total` | `source` | Bên gửi không có mã lô: gửi lại là nhân đôi |
| `siem_ingest_truncated_records_total` | `source`, `door` | Dòng bị cắt |
| `siem_ingest_rejected_total` | `reason` | `tls_handshake` (cả hai cửa), `unverified` |
| `siem_ingest_client_gone_total` | | Client bỏ đi khi đang chờ Kafka |
| `siem_snapshot_age_seconds`, `siem_snapshot_version` | `name` | Tuổi và phiên bản đang giữ |
| `siem_snapshot_rejected_total` | `name`, `reason` | `empty`, `shrunk`, `too_large`, `install` |
| `siem_snapshot_refresh_errors_total`, `siem_snapshot_disk_errors_total` | `name` | |
| `siem_normalizer_unknown_source_total` | | |

"Báo động" ở giai đoạn này là một dòng log ERROR, lặp lại tối đa mỗi phút, cộng metric ở trên. Gửi tới người là 2.8.

Log: mỗi lô một dòng INFO gồm mã lô, nguồn, số dòng, mã trả lời, thời gian; đủ để tính lại `event_id` (T-24). Yêu cầu 401 ở mức DEBUG, để kẻ dò token không làm đầy đĩa. Không bao giờ ghi token, thân, hay header `Authorization`; danh tính ghi bằng mã 12 ký tự.

## 8. Chuyển đổi từ mã hiện có

Mỗi ticket là một commit xanh, kèm bài học của nó.

| # | Ticket | Bị chặn bởi | Khối | Trả nợ |
|---|---|---|---|---|
| 01 | Đổi tên target và khoá cấu hình; khoá lạ thành lỗi | | 1.9a | |
| 02 | Bốn bảng, `siemctl source create`, `update`, `list`; `make lab-env` | | 1.1 | |
| 03 | `siemctl token` và `source cert`: tạo, xem, thu hồi | 02 | 1.1 | |
| 04 | `snapshot`: vòng làm mới, phép kiểm, tệp trên đĩa; `source confirm` | 02 | 1.2 | |
| 05 | `normalizer` tra nguồn trong bản chụp; nguồn lạ thành Base Event | 01, 04 | 1.2 | |
| 06 | Cửa syslog tra chứng chỉ trong bản chụp; tệp chặn khẩn; xoá hai bộ đọc YAML | 03, 05 | 1.2 | TD-01 |
| 07 | Producer "đầy thì lỗi ngay"; giữ chỗ và gửi cả lô | 01 | 1.3 | |
| 08 | `POST /ingest` tách theo dòng, mọi mã lỗi, tắt êm; `make run` | 06, 07 | 1.3 | |
| 09 | Nhận cả lô là một mảng JSON | 08 | 1.3 | |
| 10 | TLS cho 8444; cửa syslog thành tuỳ chọn | 08 | 1.3 | |
| 11 | Trần 256 KiB cho mọi cửa, cờ tới tận kho; sự kiện quá to giữ dòng gốc | 08 | 1.3 | TD-26 |
| 12 | Bóc vỏ JSON; thời gian sai | 08 | 1.3 | |
| 13 | `loggen` gửi HTTP | 10 | 1.4 | |
| 14 | Kafka đứng 60 giây, ba tiến trình `ingest`, mốc tốc độ; soát lại tài liệu | 09, 11, 12, 13 | 1.3 | |

- Sau ticket 06, lab cũ không chạy được với tệp YAML nữa. Lab dựng lại từ đầu; không có đường chuyển tự động, vì chưa ai cài.
- Ticket 08 đã cắt ở 256 KiB và trả `truncated` cho HTTP. Ticket 11 làm phần còn lại: cửa syslog (đang ở 64 KiB), cờ tới kho, sự kiện quá to. Giữa hai ticket, cờ dừng ở `ingest.raw` như hôm nay.
- Ticket 04 sửa sơ đồ phụ thuộc trong `kien-truc.md` và thêm luật `depguard`: `ingest`, `normalize` không import `pgx`, `source`, `snapshot`; `snapshot` không import `pgx`.
- Mỗi ticket chạm biên tin cậy (03, 04, 06, 08, 10) sửa `mo-hinh-de-doa.md` trong cùng commit.

## 9. Test

| Kiểm | Tên | Ticket |
|---|---|---|
| Tên target khớp tài liệu; tên nhóm Kafka không đổi | `TestTargets_MatchArchitectureDoc_F10`, `TestConsumerGroups_Frozen` | 01 |
| Khoá lạ, và khoá tên cũ, trong tệp cấu hình | `TestLoad_UnknownKeyRejected` | 01 |
| Tên nguồn dành riêng; parser, múi giờ, lớp sai | `TestSourceCreate_ReservedNames`, `TestSourceCreate_RejectsBadInput` | 02 |
| `siem_app` không ghi được bốn bảng | `TestAppRole_CannotIssueToken_T05` | 02 |
| Quét cả database không thấy token | `TestTokenCreate_OnlyHashStored_T05` | 03 |
| Hai mã trùng 12 ký tự đầu | `TestTokenRevoke_AmbiguousID` | 03 |
| Hai lệnh cùng lúc không mất số phiên bản | `TestStore_ConcurrentEditsBumpVersion` | 03 |
| Khởi động khi PostgreSQL chết | `TestSnapshot_StartWithPostgresDown_INV15` | 04 |
| Bảng rỗng; mất quá nửa; đã xác nhận | `TestSnapshot_EmptyTable_T33`, `TestSnapshot_ShrinkNeedsConfirm_T33` | 04 |
| Thu hồi token cuối cùng vẫn có hiệu lực | `TestSnapshot_RevokeLastToken_INV09` | 04 |
| Số phiên bản lùi; sửa tay không tăng số | `TestSnapshot_VersionGoesBack`, `TestSnapshot_FullReadEvery60s` | 04 |
| Tệp hỏng, tệp của bản cài khác, giờ ở tương lai | `TestSnapshot_CorruptFile_T33`, `TestSnapshot_OtherInstall`, `FuzzSnapshotFile` | 04 |
| Pool một kết nối rảnh giữa hai lượt | `TestSnapshot_ReleasesConnection_Nano19` | 04 |
| Chưa có bản chụp thì không đọc bản ghi nào | `TestNormalize_WaitsForFirstSnapshot_INV04` | 05 |
| Nguồn vừa tạo; nguồn lạ khi PostgreSQL chết chỉ chờ một lần | `TestNormalize_NewSourceWaitsForSnapshot`, `TestNormalize_UnknownSource_INV04` | 05 |
| Bảng ở mục 3.4, đủ sáu dòng | `TestDirectory_Verdict_INV09` | 06 |
| Chứng chỉ đã thu hồi: bản ghi kế tiếp không được nhận | `TestSyslog_RevokedCertClosesOpenConn_INV09` | 06 |
| Chặn khẩn khi PostgreSQL dừng; tệp chặn hỏng không bỏ chặn | `TestSnapshot_LocalBlock_T31`, `TestBlocklist_BadFileKeepsBlocks_T31` | 06 |
| Chỗ của tiến trình chỉ trả sau bản ghi cuối; lô lớn vào được khi rỗng | `TestBatch_ProcessQuotaHeldUntilKafkaAnswers_INV10`, `TestBatch_IdleSourceTakesOneBigBatch` | 07 |
| Bộ đệm đầy thì lỗi ngay | `TestProducer_TryProduceNeverBlocks` | 07 |
| 11 trên 12 xác nhận thì vẫn 503 | `TestIngest_200OnlyAfterAllAcks_INV01` | 08 |
| Client đóng chiều gửi khi đang chờ Kafka: không bao giờ 200 | `TestIngest_HalfClosedClientNeverGets200_INV01` | 08 |
| Mọi lỗi phía mình là 503 có `Retry-After` | `TestIngest_ErrorsAreOurs_Nano4` | 08 |
| Mỗi trần một ca; thân nhỏ giọt; nguồn ồn | `TestIngest_Limits_T23`, `TestIngest_SlowBody_T22`, `TestIngest_OneNoisySource_T03` | 08 |
| Thân tự khai nguồn khác; cùng mã lô khác nội dung | `TestIngest_BodyClaimsOtherSource_INV03_T01`, `TestIngest_SameKeyOtherContent_T32` | 08 |
| Tắt khi đang đọc dở, và khi đang chờ Kafka | `TestIngest_GracefulStop` | 08 |
| Tách dòng: nối lại ra đúng thân; mảng: phần tử giữ nguyên byte | `FuzzSplitLines`, `FuzzSplitArray` | 08, 09 |
| Mảng 500 phần tử; mảng đứt | `TestIngest_JSONArray_INV01` | 09 |
| Không chứng chỉ mà nghe ngoài loopback; có chứng chỉ | `TestIngest_PlainNonLoopbackRefused_T21`, `TestIngest_TLSNonLoopback_T21` | 10 |
| Dòng 400 KB, cả hai cửa, cờ tới kho (ở `internal/e2e`); chỉ khác byte cuối | `TestIngest_LongLineFlagReachesStore_INV10`, `TestIngest_LongLinesDifferOnlyInTail_INV11` | 11 |
| Dòng 256 KiB đầy byte 0x01 trong trường parser trích; partition vẫn chạy | `TestNormalize_OversizedEvent_INV04`, `TestNormalizer_OversizedEventKeepsPartitionGoing_INV04` | 11 |
| Bản cài có dữ liệu lên được `0005`; chạy sai thứ tự thì dừng, không mất | `TestUp_EventSizeOnInstallWithData` | 11 |
| Vỏ JSON với hai loại parser; vỏ tự khai nguồn; khoá có dấu chấm | `TestNormalize_Envelope_INV04`, `TestNormalize_EnvelopeCannotSetSource_INV03`, `TestNormalize_DottedKeyClash_Nano3` | 12 |
| Sáu mốc quanh +15 phút và −365 ngày | `TestNormalize_WrongClock_T28` | 12 |
| Gửi lại đúng từng byte; dừng ở 401 | `TestHTTPSender_RetriesSameBytes_INV11`, `TestHTTPSender_StopsOn401` | 13 |
| **Bài thoát 6:** Kafka đứng 60 giây | `TestIngest_KafkaStalled60s_INV10` | 14 |
| **Bài thoát 7:** ba tiến trình, thu hồi trong 10 giây | `TestSnapshot_RevokeWithin10s_INV09` | 14 |
| Mốc tốc độ cho F-05 | `BenchmarkIngest` | 14 |

Mã có thời gian (bản chụp, 10 giây chờ, 408) thử bằng `testing/synctest`. Bài 60 giây thật chạy song song với các gói khác để không làm CI dài thêm.

Hai bài thoát ở `internal/e2e` chạy `ingest` thành tiến trình con: bài Kafka đứng để đo bộ nhớ của riêng nó (nghẽn qua stdin), bài thu hồi để có ba tiến trình thật, mỗi cái một `state_dir`. Cả hai gửi một lô tới khi được 200 rồi mới bắt đầu, vì `/readyz` 200 chưa có nghĩa producer đã kiểm xong topic. Đo thu hồi: ba tiến trình trả 401 sau 0,7 tới 4,6 giây.

## 10. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| `LISTEN`/`NOTIFY` thay vì hỏi mỗi 5 giây | Chiếm một kết nối, và mất tin khi đứt: vẫn phải hỏi định kỳ. ADR-0023 chọn đọc cả bảng |
| Chỉ gửi phần thay đổi của bảng | Sót một thay đổi là lệch mãi. Đọc cả 60.000 dòng chỉ mất 16 mili giây |
| Kho nhỏ trên đĩa (SQLite, bbolt) | Một tệp ghi một lần, đọc một lần; không cần thêm phụ thuộc |
| Quét mọi kết nối syslog khi có bản chụp mới | Cần danh sách kết nối và tin báo giữa hai gói. Tra ở mỗi bản ghi đơn giản hơn và chặn sớm hơn |
| Trần của nguồn giữ tới khi Kafka trả lời | Kafka đứng thì nguồn nhận 429, tức bị đổ lỗi oan. Đổi lại: khi Kafka **chậm** hơn 10 giây mà chưa chết, một nguồn ồn chiếm được hết 64 MiB |
| Trả kết quả riêng cho từng dòng | Bên gửi phải biết gửi lại từng dòng; không bộ chuyển log nào làm vậy. ADR-0029: nhận hết hoặc không nhận gì |
| HTTP/2 | Bộ chuyển log dùng HTTP/1.1. HTTP/2 mở thêm một loạt kiểu tấn công làm cạn tài nguyên |
| Nhận gzip | Đã làm ở ticket 54 của giai đoạn 3A, trần theo cỡ sau giải nén (LLD 10 mục 3.8, T-23) |
| Bỏ khoảng gom 20 ms của producer | Một client gửi nối đuôi nhanh gấp ba, nhưng từ 32 client thì như nhau, và chưa đo cửa syslog. Xem lại ở 5.3 |
| Thêm cột cho giờ gốc | Hiếm dùng; OCSF có sẵn trường |

## 11. Nợ và việc còn mở

- **Nợ mới, ghi ở ticket 12:** dòng không có giờ mà bị gửi lại thì có hai `received_at`, có thể được đếm ở hai cửa sổ luật (TD-30).
- **Nợ mới, ghi ở ticket 10:** thay chứng chỉ phải khởi động lại `ingest`, và chưa có gì nhắc trước khi hết hạn.
- **Nợ mới, ghi ở ticket 11:** cửa syslog chưa có trần số kết nối (TD-29).
- Khôi phục PostgreSQL từ bản sao lưu cũ thì token tạo sau bản đó thành token lạ và nhận 401. Runbook khôi phục ở 2.5 phải nói điều này.
- Fluent Bit ở chế độ `json_stream` gửi các đối tượng dính liền; siem-go coi là một dòng. Tài liệu cho người gửi phải dặn dùng `json` hoặc `json_lines`.
- Ba con số 8 MiB, 64 MiB và 1.024 kết nối: đo ở ticket 14 (bảng ở mục 5) thì **giữ nguyên**. 64 MiB tốn khoảng 190 MiB RSS; 1.024 kết nối thêm khoảng 45 MiB; 8 MiB là khoảng 100 lô 100 dòng cùng lúc của một nguồn. Chưa đo trên máy nhỏ hơn và trên ba máy; xem lại ở 5.3.
- **Nợ mới, ghi ở ticket 14:** F-05 mới có mốc, chưa có gì tự so (TD-31).

## 12. Cần ddevtk xem

Các chỗ dưới đây không có trong ADR hay kế hoạch. ddevtk chấp nhận cả bảy ngày 24/12/2026.

| # | Chỗ | Được | Cái mất |
|---|---|---|---|
| A | Tiến trình chỉ **đọc** bảng nguồn và token; ghi phải qua `siemctl` với tài khoản quản trị | Chiếm được một tiến trình cũng không tự cấp token | Màn hình quản lý nguồn ở 3A phải mở quyền này ra, hoặc dùng tài khoản riêng |
| B | Chứng chỉ thu hồi được kiểm ở bản ghi kế tiếp | Đơn giản, và không bản ghi nào lọt sau khi bản chụp đổi | Kết nối đang im thì vẫn mở tới khi nó gửi gì đó. Không gửi thì không hại |
| C | Bản cài chưa có nguồn nào thì cả tiến trình `/readyz` 503, kể cả `api` khi chạy `-target=all` | Không bao giờ trả 401 nhầm lúc mới cài | Cân bằng tải không dẫn ai tới `api` cho tới khi có nguồn đầu tiên |
| D | Cửa syslog cũng tính thêm 512 byte mỗi dòng | Trần 64 MiB nói đúng RAM thật | Kafka đứng thì syslog dòng ngắn bị chặn sớm hơn trước: dòng 200 byte thì khoảng 12.000 dòng mỗi nguồn thay vì khoảng 25.000 |
| E | Tối đa 1.024 kết nối HTTP mỗi tiến trình, không có trần theo địa chỉ | Bộ nhớ có trần | Kẻ trong mạng mở đủ 1.024 kết nối thì người khác phải chờ. Kết nối không gửi gì bị cắt sau 5 giây, nhưng mở lại được |
| F | Mỗi lô một dòng log INFO | Truy được từ sự kiện về lô (T-24) | Khoảng 200 byte mỗi lô: 50 lô mỗi giây là gần 0,9 GB mỗi ngày |
| G | Không cờ nào cho log cũ hơn thời gian giữ của nguồn | Một luật thời gian cho mọi nguồn | Mất cờ `time_suspect` ở log cũ từ thời gian giữ tới 365 ngày |

**Cách làm, ddevtk đồng ý ngày 24/12/2026:** viết LLD 04 (truy vấn, cảnh báo, luật, bộ giết) khi nửa này gần xong, thay vì viết ngay. Được: thiết kế nửa sau dựa trên mã thật. Mất: tới lúc đó chưa biết chắc có gì ở nửa sau buộc phải sửa nửa đầu; chỗ dễ đụng nhất là các cột của kho, và ticket 11 đã thêm hai cột mà nửa sau cần.
