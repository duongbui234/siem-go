# LLD 15b: số bản đang sống, hạn mức theo nguồn, trần byte của `ingest`

**Trạng thái:** Đã duyệt theo uỷ quyền 27/12/2026. Ba chỗ ở mục 12 cần ddevtk xem; không chỗ nào chặn ticket 07.

**Thuộc giai đoạn:** 3C, đợt 1 ([kế hoạch](../ke-hoach/giai-doan-3c.md) mục 3C.2), theo [ADR-0068](../adr/0068-han-muc-va-dia-chi-udp.md) và [ADR-0069](../adr/0069-hai-phien-ban-chay-lan.md).

**Ticket:** 07 (số bản sống), 08 (hạn mức HTTP), 09 (hạn mức syslog), 11 (trần byte).

**Thay đổi 02/01/2027:** bản đầu. Sau ticket 07: nhịp đầu kiểm mã bản cài, và dòng ở tương lai không được đếm (mục 3.1). Sau ticket 08: những chỗ nào không trả lại token, và thân nào bị trừ (mục 3.5); `Check` cộng một nano giây (mục 3.4); nơi bài thử nằm và kết quả chạy thật (mục 3.11, 8, 9).

Hai tài liệu đi cùng: LLD 15 (compose, HAProxy, keepalived, drill) và LLD 15c (`trusted_proxies`, PROXY protocol, sổ kết nối, trần kết nối theo nguồn, cách tắt, đóng êm). Mọi migration và mọi trường REST, `siemctl`, web của đợt 1 nằm ở tài liệu này, kể cả công tắc đóng êm mà 15c dùng.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan: mục 1
- [x] 2. Phương án đã loại, kèm lý do: mục 10
- [x] 3. Hợp đồng đã chạy thử: mục 3.11 kể phần đã chạy và phần chưa; ví dụ JSON ở mục 3.5, 3.7
- [x] 4. Trình tự có nhánh lỗi: mục 3.2, 3.5, 3.6, 6
- [x] 5. Danh tính và mối đe doạ: mục 3.10
- [x] 6. Mọi trần có số và có hành vi khi chạm: mục 5
- [x] 7. Metric và log: mục 7
- [x] 8. Kế hoạch test, gồm ca hỏng: mục 9
- [x] 9. Chuyển đổi từ mã hiện có: mục 8
- [x] 10. Việc còn mở không chặn mã: mục 11
- [x] 11. Chỗ phải hỏi riêng ddevtk đã nêu ở mục 12; cho tới khi có câu trả lời, mã theo đúng ADR-0068

## 1. Phạm vi

Làm:

- Mỗi `ingest`, `normalizer`, `jobs` ghi nhịp vào PostgreSQL; ai cũng biết mỗi loại còn mấy bản.
- Con số đó chia hạn mức HTTP, và thay số bên ghi cố định khi mất số đo hàng đợi (TD-37).
- Mỗi nguồn có hạn mức byte mỗi giây ở cả sáu đường vào. Chạm thì mở sự cố.
- Bộ nhớ của đường đọc syslog có trần.

Không làm: trần số kết nối, đóng êm, cách tắt (15c); địa chỉ ảo, compose (15); hạn mức theo số sự kiện; đếm `api`, `event-sink` đang sống (chưa ai cần).

Phải giữ:

- INV-01: byte đã trả 200 thì đã bền. Hạn mức chỉ từ chối trước khi nhận.
- INV-10: mọi thứ có trần, chạm trần thì đếm và báo.
- INV-15, F-20: PostgreSQL chết thì vẫn nhận log. `internal/ingest` không import `pgx`.
- T-03, T-22, T-23, T-35.

## 2. Chạy thử khi xong

```sh
# ba ingest của lab nhiều bản (LLD 15)
curl -s localhost:<cổng quản trị>/metrics | grep siem_live_instances   # ingest 3, normalizer 2, jobs 2
docker kill <một ingest>                                               # 15 tới 20 giây sau: ingest 2

siemctl source limit fw-1 3000000        # 3 MB/giây, có hiệu lực trong 10 giây
loggen -url … -rate 20000                # khoảng 6 MB/giây; đợi 15 giây rồi đo: nhận 3 MB/giây
siemctl issues                           # quota:fw-1
make drill-one-ingest                    # 3.000 EPS vào một ingest, 10 phút
```

## 3. Thiết kế

### 3.1 Gói `internal/live`: nhịp sống

Gói mới, chỉ `internal/app` import. Nó viết mọi SQL của `siem.instances`, và chỉ import `internal/platform`, `pgx`.

```go
package live

// Target là loại tiến trình được đếm.
type Target string

const (
	Ingest     Target = "ingest"
	Normalizer Target = "normalizer"
	Jobs       Target = "jobs"
)

// Config: Install để không đọc nhầm tệp của bản cài khác; Dir là state_dir, rỗng thì không ghi tệp;
// ID sinh lại mỗi lần chạy (instanceID của app.Run); Name là lease.Owner(cfg.Instance);
// Targets là những target tiến trình này chạy.
type Config struct {
	Install uuid.UUID
	Dir     string
	ID      uuid.UUID
	Name    string
	Targets []Target
}

// New đọc tệp cũ (nếu có) ngay, nên Live đúng trước khi Run chạy. Không hỏi PostgreSQL.
func New(cfg Config, db *pgxpool.Pool, log *slog.Logger, reg prometheus.Registerer) (*Counter, error)

// Run ghi nhịp và đếm, mỗi 5 giây, tới khi ctx huỷ. PostgreSQL chết không phải lỗi của Run: nó luôn trả nil.
func (c *Counter) Run(ctx context.Context) error

// Live trả tổng số bản đang sống của các target, mỗi target ít nhất là 1. Chỉ đọc atomic: gọi được ở mỗi yêu cầu,
// và gọi được khi đang giữ khoá khác.
func (c *Counter) Live(targets ...Target) int

// Leave báo tiến trình bắt đầu tắt: vòng nhịp xoá dòng của mình rồi dừng. Không chặn, gọi nhiều lần được.
func (c *Counter) Leave()

// ReadIngests đếm ingest đang sống cho trang nguồn; chạy được bằng siem_api.
func ReadIngests(ctx context.Context, db DB) (int, error)
```

**Ai ghi.** Tiến trình có ít nhất một trong ba target trên. `api` và `event-sink` không ghi; `event-sink` không nối PostgreSQL. Một tiến trình `-target=all` ghi ba dòng cùng `instance_id`, nên mỗi target đếm đúng 1 và kiểu `single` chạy như trước.

**Kết nối.** Một pool riêng, `MaxConns = 1`, vai `siem_app`. Không mượn pool của bản chụp nguồn hay của vòng ghi số đếm: một lượt đọc trọn bảng nguồn có hạn 4 giây, đủ làm trễ một nhịp, và trễ nhịp là N sai. Giá là thêm một kết nối PostgreSQL cho mỗi tiến trình, tức bảy ở lab nhiều bản; kiểu một máy thành tối đa 30 trên 100.

**Một nhịp** là một giao dịch, hạn 4 giây:

1. Chỉ tới khi có nhịp **thành công đầu tiên**: kiểm database này đúng là của bản cài (`siem.install`), không thì nhịp hỏng và không ghi gì, vì dòng của ta làm bản cài kia đếm dư. Rồi xoá dòng cùng `name`, cùng target, khác `instance_id`. Đó là lần chạy trước của chính mình, bị giết rồi bật lại. Không có bước này thì bật lại nhanh làm N dư một trong 15 giây.
2. UPSERT các dòng của mình, `last_seen = now()`.
3. Xoá dòng cách hiện tại quá 1 giờ, về cả hai phía, của bất kỳ ai. Không cần việc nền nào dọn.
4. Đếm theo target các dòng có `last_seen` cách hiện tại không quá 15 giây, cũng về cả hai phía. Đồng hồ PostgreSQL lùi, hay bản sao lưu được khôi phục sang máy có giờ chậm hơn, để lại dòng ở tương lai; chỉ hỏi "mới hơn 15 giây trước" thì một bản đã chết được đếm tới khi giờ đuổi kịp dòng của nó.

Mọi giờ là `now()` của PostgreSQL. Đồng hồ của các máy lệch nhau không ảnh hưởng.

Bước 1 chỉ có tác dụng khi có đặt `SIEM_INSTANCE`; để trống thì tên là ngẫu nhiên và dòng cũ tự hết hạn. Lab nhiều bản để trống (LLD 15 mục 3.2): có tên cố định thì tiến trình không rời nhóm Kafka lúc tắt êm. Cái mất là bản bị giết rồi bật lại ngay được đếm dư một trong tối đa 15 giây. Hai tiến trình lỡ trùng tên thì dòng bị xoá tự trở lại ở nhịp sau của chủ nó, trong 5 giây.

### 3.2 Thuật toán N

Trạng thái: số đang dùng của từng target, và một **chuỗi đọc liền mạch** chung, đo bằng giờ PostgreSQL.

```go
const (
	beatEvery  = 5 * time.Second
	expiry     = 15 * time.Second // trong câu đếm
	shrinkWait = 15 * time.Second // đọc liền mạch chừng này mới được giảm
	maxGap     = 12 * time.Second // hai lần đọc cách nhau quá mức này thì chuỗi đứt
)

// fail: một nhịp hỏng. Số đang dùng giữ nguyên, chuỗi đứt.
func (t *tally) fail() { t.since = time.Time{} }

// observe nhận now() của PostgreSQL và số đếm được.
func (t *tally) observe(now time.Time, counts [3]int) {
	if gap := now.Sub(t.last); t.since.IsZero() || gap < 0 || gap > maxGap {
		t.since = now
	}
	t.last = now
	steady := now.Sub(t.since) >= shrinkWait
	for i, c := range counts {
		c = max(c, 1)
		if c > t.n[i] || steady { // tăng thì nhận ngay, giảm thì phải đọc đủ lâu
			t.n[i] = c
		}
	}
}
```

Vì sao đo bằng giờ PostgreSQL: cả ba chuyện làm mọi nhịp trông như cũ đều hiện ra thành một khoảng hở, và khoảng hở làm đứt chuỗi.

| Chuyện | `gap` | Kết quả |
|---|---|---|
| PostgreSQL chết rồi sống lại | `fail` đã gọi | 15 giây sau mới được giảm; ba bản kịp ghi nhịp mới |
| Máy bị ngủ, tiến trình đứng hình | Lớn hơn 12 giây | Như trên, dù không nhịp nào báo lỗi |
| Đồng hồ PostgreSQL nhảy tới hay lùi | Lớn hơn 12 giây, hay âm | Như trên |

Ví dụ, ba `ingest`, PostgreSQL nghỉ 60 giây, giờ thật của lượt thử ở mục 3.11:

```text
  0 s   ingest-1 đọc 1           → N = 1
  5 s   đọc 3                    → tăng ngay, N = 3
 20 s   PostgreSQL bị cắt        → mọi nhịp fail; N = 3 suốt 60 giây
 80 s   thông lại; nhịp đầu đọc ra 1, vì hai bản kia chưa kịp ghi
        1 < 3, chuỗi mới 0 giây  → không được giảm, N = 3     ← nhánh cần có
 85 s   đọc 3                    → N = 3
105 s   ingest-3 bị kill -9
120 s   đọc 2, chuỗi đã 40 giây  → N = 2
```

| Chuyện gì | N đổi | Chậm nhất |
|---|---|---|
| Thêm một bản | Tăng | 5 giây |
| Một bản tắt êm | Giảm | 5 giây, từ lúc dòng bị xoá |
| Một bản bị giết | Giảm | 20 giây, cộng thời gian của một nhịp |
| PostgreSQL chết | Không đổi | – |
| PostgreSQL chết và một bản chết cùng lúc | Giảm sau khi PostgreSQL sống lại | 20 giây từ lúc sống lại |
| PostgreSQL chỉ đọc được, không ghi được | Không đổi | Cả nhịp hỏng, coi như chết |

**Tệp.** `state_dir/live.json`, ghi bằng `atomicfile`, quyền 0600, mỗi khi một số đổi:

```json
{"version":1,"install":"0193…","counts":{"ingest":3,"normalizer":2,"jobs":2},"saved_at":"2027-01-02T09:01:05Z"}
```

Lúc khởi động `New` đọc tệp. Tệp vắng, hỏng, khác `version`, khác `install`, hay có số ngoài 1 tới 1.000 thì bỏ cả tệp và mọi N là 1; tệp hỏng thì log WARN. Không xét tuổi của tệp: số cũ vẫn gần sự thật hơn số 1, và sai thì 15 giây đọc được là sửa. Ghi tệp hỏng thì log WARN một lần, không dừng gì.

**Số đầu tiên.** Chuỗi bắt đầu từ nhịp thành công đầu tiên, nên số đọc từ tệp chỉ giảm sau 15 giây. `/readyz` không nhìn N ở bất kỳ nhánh nào.

**Tắt.** `app` gọi `Leave()` ngay sau `checker.ShuttingDown()`. Vòng nhịp chạy `DELETE` với hạn 1 giây, rồi dừng; `Live` trả số cuối cùng cho tới khi tiến trình thoát. `DELETE` hỏng thì thôi: dòng hết hạn sau 15 giây. `ctx` huỷ mà chưa ai gọi `Leave` thì `Run` tự làm việc đó trước khi trả.

Trong 8 giây chờ của 15c, bản đang tắt vẫn cho `hạn mức / 3` còn hai bản kia đã cho `hạn mức / 2`. Nguồn được nhận dư tới một phần ba trong vài giây. Chấp nhận: chiều kia là từ chối oan.

### 3.3 Mức đầy hàng đợi dùng N (trả TD-37)

`kafkax.FillConfig.Writers` đổi kiểu từ `int` thành `func() int`; nil là 1. `app` nối:

| Topic | `Writers` |
|---|---|
| `ingest.raw` | `counter.Live(live.Ingest)` |
| `events.norm` | `counter.Live(live.Normalizer, live.Jobs)`; không bao giờ dưới 2, đúng bằng số cố định hôm nay |

`standing()` gọi hàm này khi đang giữ khoá của `Fill`, nên hàm không được chặn. `Live` chỉ đọc atomic.

**Nhân với N lớn nhất kể từ lần đo cuối, không phải N hiện tại.** Mỗi `part` thêm một trường `writers int`:

```go
p.writers = max(p.writers, f.writers())                               // trong standing()
own := int64(p.writers) * (p.written - p.base + buffered)
```

`record()` đặt `p.writers = 0` cho partition vừa đo được, cùng chỗ đặt `p.base`.

Lý do: lúc mù số đo mà một bản chết, phần nó đã ghi vẫn nằm trong Kafka, nhưng N giảm làm hai bản kia quên phần đó. Đã tính bằng chương trình nhỏ, ba bản ghi, bản thứ ba ghi hết phần nó được phép rồi chết:

| Cách nhân | Tổng xấu nhất so với mức dừng |
|---|---|
| N hiện tại | 133% |
| Nhân ngay lúc ghi, N của lúc đó | 133% |
| N lớn nhất từ lần đo cuối | 100% |

Vì sao 100% là đủ dù các bản ghi không đều: mỗi bản dừng khi `N × phần mình` chạm chỗ còn lại, nên phần mỗi bản không quá `chỗ còn lại / N`, và N phần cộng lại không quá chỗ còn lại. Bản bật lại giữa lúc mù thì `Open` là false tới lần đo đầu, nên nó không ghi gì.

### 3.4 Gói `internal/ingest/quota`: thùng token

```go
package quota

// Door là họ cửa: HTTP chia cho số ingest, syslog được trọn số (ADR-0068).
type Door uint8

const (
	HTTP   Door = iota + 1 // /ingest, HEC, OTLP
	Syslog                 // TLS, TCP, UDP chung một thùng
)

// Table giữ một thùng cho mỗi cặp (nguồn, họ cửa). Dùng đồng thời được.
func New(limit func(sourceID string) int64, live func() int) *Table

// Check trả 0 khi được nhận, hay thời gian tới lúc thùng dương lại. Không lấy gì ra khỏi thùng.
func (t *Table) Check(sourceID string, d Door) time.Duration

// Take lấy n byte; thùng được phép âm. n âm là trả lại.
func (t *Table) Take(sourceID string, d Door, n int)

// Wait chặn tới khi thùng Syslog dương hay ctx huỷ (trả lỗi của ctx). paused là có phải chờ không. Thùng đang dương thì
// trả ngay và không nhìn ctx, như Fill.Wait.
func (t *Table) Wait(ctx context.Context, sourceID string) (paused bool, err error)
```

**Công thức**, tính lúc có người hỏi, không goroutine nào bơm:

```text
rate = hạn mức / max(N, 1)      cho HTTP
     = hạn mức                   cho syslog
cap  = max(10 × rate, 4 MiB)

mỗi lần Check hay Take, khi đang giữ khoá:
  tokens = min(tokens + (giây đã trôi × rate CŨ), cap MỚI)
  rate   = rate MỚI
```

- Thùng mới thì đầy.
- Phần thời gian đã trôi tính theo tốc độ cũ, nên đổi hạn mức hay đổi N không đổi quá khứ. Hạn mức giảm thì phần thừa trên `cap` mới bị cắt.
- `tokens > 0` là nhận cả lô, dù lô to hơn số token còn lại. Trừ sau. Nợ của HTTP không quá phần đang giữ của nguồn (8 MiB) cộng một lô; nợ của syslog không quá một bản ghi mỗi kết nối.
- Trả lại thì không vượt `cap`: phần thừa bị cắt ở lần hỏi kế, không cắt riêng trong `Take`.
- `Check` trả thêm một nano giây, vì nợ đúng 0 byte vẫn chưa được nhận, và trả nhiều nhất một giờ.
- `float64` cho token. Thùng nằm trong một `map` với một `sync.Mutex`. Thùng không bị xoá: nhiều nhất hai thùng mỗi nguồn, 10.000 nguồn là 20.000 thùng, dưới 3 MB.

Ví dụ, hạn mức 3 MB/giây, N = 3, lô 200 KB, người gửi cố 6 MB/giây:

```text
thùng HTTP của fw-1: rate = 1 MB/s, cap = 10 MB, tokens = 10 MB
giây 0–2    tokens từ 10 về 0        → nhận hết, 6 MB/giây
            tokens = -0,04 MB        → 429, Retry-After: 1
giây 2–50                            → trung bình 1,000 MB/giây
một ingest chết, N = 2               → rate = 1,5, cap = 15 MB, tokens giữ nguyên
30 giây kế                           → trung bình 1,500 MB/giây
```

Một trần 10 giây nghĩa là phép đo "3 MB/giây, sai số 10%" phải bắt đầu **sau khi thùng đầu cạn**: với người gửi gấp đôi hạn mức là sau 10 giây, kịch bản thử chờ 15. Một `ingest` vừa bật cũng có thùng đầy, nên bật lại một bản cho nguồn thêm một đợt tới 10 giây.

**Cửa nhận nhận chính sách từ `app`:**

```go
package ingest

// Policy là những gì cửa nhận biết về cách đối xử với nguồn. Trường nil có nghĩa ở dưới; quên nối thì chặt hơn, không
// bao giờ thành vô hạn.
type Policy struct {
	Live      func() int                 // nil: 1
	ByteLimit func(sourceID string) int64 // nil, hay trả ≤ 0: DefaultByteLimit
	Recycle   func(sourceID string) bool  // nil: true. Của 15c, mục 3.8
}

const DefaultByteLimit = 2_000_000
```

`ingest.New` nhận thêm `policy Policy` ngay sau `dir`. `app.sourceDirectory` có thêm hai phương thức `ByteLimit`, `Recycle`, đọc `table.Sources[id]` của bản chụp đang giữ. Nguồn không có trong bản chụp thì trả mặc định.

### 3.5 Cửa HTTP (ticket 08)

Thứ tự trong `httpDoor.handle`, chỗ mới in đậm:

1. Sức khoẻ, token, `identify`, kiểm của giao thức, `Content-Encoding`, mã lô, `Content-Length` quá 4 MiB. Giữ nguyên.
2. **`quota.Check(source, HTTP)`. Khác 0 thì trả `kindOverQuota`, chưa đọc byte nào của thân.**
3. `pub.Admit`, `queue.Open`. Giữ nguyên.
4. Đọc thân, giải nén. **`quota.Take` với số byte sau giải nén.** Thân bị từ chối vì quá to, nén hay không, thì trừ 4 MiB: máy đã làm chừng ấy việc. Thân gzip hỏng thì trừ số byte trên dây. Thân tới dở, hay không giữ được chỗ, thì không trừ.
5. Tách dòng, giao Kafka, chờ.
6. **Trả lời là 503 thì `Take` với số âm: trả lại.** `kindSourceBusy` (429 ở `/ingest`, 503 ở HEC và OTLP) cũng được trả lại, vì lô không được nhận. Lỗi 4xx khác thì không. **Người gửi bỏ đi khi Kafka chưa trả lời thì không trả lại**: lô đã giao cho Kafka, và trả lại thì nguồn nào cũng đóng kết nối sớm sẽ gửi được vô hạn. Hạn mức là byte được nhận; Kafka nghẽn mà vẫn trừ thì lúc nó sống lại người gửi đúng luật nhận 429.

Kiểu từ chối mới là `kindOverQuota`, **khác** `kindSourceBusy` đang có. `kindSourceBusy` là nguồn có quá nhiều byte đang chờ Kafka, và HEC, OTLP vẫn trả nó là 503; `TestHEC_OursIs503_Nano4`, `TestOTLP_OursIs503_Nano4` giữ nguyên.

| Giao thức | Mã | Thân |
|---|---|---|
| `/ingest` | 429 | `application/problem+json`, `type` mới `urn:siem:problem:over-quota` (`contract.ProblemOverQuota`) |
| HEC | 429 | `{"text":"Source is over its quota","code":9}`, cùng mã 9 với "Server is busy" |
| OTLP | 429 | `google.rpc.Status` mã 8 (`RESOURCE_EXHAUSTED`), cùng kiểu nội dung với yêu cầu |

`Retry-After` là thời gian tới lúc thùng dương, làm tròn lên giây, kẹp trong 1 tới 60. Không rải ngẫu nhiên: chỉ một nguồn nhận nó. Người gửi gửi lại cùng mã lô, và có thể rơi vào `ingest` khác còn token.

```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/problem+json
Retry-After: 3

{"type":"urn:siem:problem:over-quota","title":"Too Many Requests","status":429,"detail":"This source sends faster than its limit. The batch was not read; send it again later."}
```

**Bên gửi nào bỏ log khi gặp 429.** Đọc mã nguồn công khai ngày 02/01/2027:

| Bên gửi | Gặp 429 |
|---|---|
| Fluent Bit, đầu ra `opentelemetry` 5.2.2 (mẫu đi kèm dùng) | Gửi lại |
| Fluent Bit, đầu ra `splunk` từ 3.2.0 | Gửi lại |
| Fluent Bit, đầu ra `splunk` **3.0.0 và 3.1.0** | **Bỏ lô**: coi mọi 4xx là hỏng hẳn |
| Vector 0.64 (lớp HTTP chung) | Gửi lại |
| rsyslog `omhttp`, theo mẫu đi kèm | Gửi lại: 429 có trong `httpretrycodes` |
| OpenTelemetry Collector | Gửi lại (đã ghi ở bài học 56) |

`deploy/collectors/README.md` ghi dòng in đậm: gửi HEC bằng Fluent Bit thì cần 3.2 trở lên.

### 3.6 Cửa syslog và UDP (ticket 09)

**TCP và TLS**, trong `readStream`:

```go
paused, err := g.quota.Wait(ctx, s.conn.SourceID) // MỚI, trước Fill.Wait: chờ hạn mức có thể lâu, số đo hàng đợi phải mới
if err != nil { return }                          // khung kế tiếp chưa được đọc nên không bỏ gì
if paused { g.hits.add(s.conn.SourceID, hitSyslog, 1, 0) }
if g.fill.Wait(ctx) != nil { return }
f, err := r.Next()
…
if !s.recheck() { return }
g.quota.Take(s.conn.SourceID, quota.Syslog, f.OriginalSize) // MỚI
```

- `Wait` ngủ từng khúc `min(thời gian còn lại, 1 giây)`, ít nhất 5 mili giây, rồi hỏi lại. Nhờ vậy hạn mức vừa nâng có tác dụng trong một giây, không đợi hết món nợ cũ.
- `ctx` phải là ngữ cảnh **của riêng kết nối**. 15c huỷ nó khi thu hồi chứng chỉ hay hết hạn đóng êm; không huỷ thì một kết nối đang chờ hạn mức không thức dậy.
- **Kết nối đang đóng êm thì bỏ qua `Wait`, vẫn `Take`.** Hạn 5 giây lúc tắt không đủ để chờ hạn mức, và phần còn trong bộ đệm TCP chỉ vài trăm KB. 15c giữ cờ này.
- Kết nối của nguồn khác không bị chậm: không ai giữ khoá khi ngủ.

**UDP**, trong `udpDoor.handle`, sau khi loại địa chỉ lạ và gói rỗng, trước `open()`:

```go
if u.quota.Check(source, quota.Syslog) > 0 {
	u.result("over_quota"); u.hits.add(source, hitUDP, 1, 1)
	return // gói mất: không có ai để bảo gửi chậm lại
}
u.quota.Take(source, quota.Syslog, len(data))
```

Gói này không tính vào `queue_dropped` của `siem.udp_counts`: việc `udp-check` nói về hàng đợi và nhân, còn đây là luật người khai đặt ra, và có sự cố riêng. `received` vẫn gồm nó, nên "nhận + nhân bỏ = đã tới máy" còn đúng.

TLS, TCP và UDP của một nguồn dùng chung một thùng ở mỗi `ingest`, đúng với câu "tới N lần, thêm một lần nếu cũng gửi HTTP" của ADR-0068.

### 3.7 Hạn mức đi từ đâu tới

```text
siemctl source limit fw-1 3000000       hay form ở trang nguồn
  → UPDATE siem.sources, tăng config_versions, một dòng kiểm toán source.update (một giao dịch, như mọi lần sửa nguồn)
  → bản chụp nguồn của từng ingest thấy phiên bản mới: nhịp 5 giây, hạn đọc 4 giây → dưới 10 giây
  → sourceDirectory.ByteLimit("fw-1") = 3000000 → thùng đổi rate ở lần hỏi kế
```

**Trong Go.** `source.Source` thêm hai trường:

```go
// MaxBytesPerSecond bằng 0 là bản chụp ghi bởi bản cũ chưa biết cột này. Đọc qua ByteLimit, không đọc thẳng.
MaxBytesPerSecond int64 `json:"max_bytes_per_second,omitempty"`
// NoRecycle: không đóng êm kết nối syslog của nguồn khi tới tuổi. Viết ngược để giá trị zero là có đóng, như NoMask.
NoRecycle bool `json:"no_recycle,omitempty"`

// ByteLimit trả hạn mức; 0 hay âm thành DefaultMaxBytesPerSecond (2.000.000).
func (s Source) ByteLimit() int64
```

**Tệp bản chụp cũ.** Thiếu trường thì JSON giải ra 0, và `ByteLimit` trả 2 MB/giây: không cấm, cũng không vô hạn. Chiều ngược lại, bản cũ đọc tệp mới thì bỏ qua trường lạ (ADR-0069). Còn một ca: lùi về bản cũ, bản cũ ghi lại tệp không có trường, rồi lên lại bản mới đúng lúc PostgreSQL chết. Nguồn đã nâng quá 2 MB/giây bị kẹp về 2 MB/giây tới khi PostgreSQL sống lại.

`source.Change` thêm `MaxBytesPerSecond *int64`, `Recycle *bool`. `readSources`, `CreateSource`, `UpdateSource`, `CreateDetail`, `ChangeDetail` thêm hai cột. Số ngoài khoảng cho là `source.ErrBadLimit`, kiểm ở Go trước và ở ràng buộc `sources_max_bytes_per_second_check` sau.

**`siemctl`:**

```text
siemctl source limit <name> <bytes-per-second>
  source fw-1: limit 3000000 bytes per second, in effect within 10 seconds
siemctl source update <name> -syslog-recycle=true|false
siemctl source list          thêm cột LIMIT (byte mỗi giây) và RECYCLE, ở cuối
```

`limit` chỉ nhận số nguyên từ 100.000 tới 1.000.000.000; sai là mã thoát 2. Trùng số đang có thì in `unchanged` và không ghi kiểm toán. Chi tiết kiểm toán: `{"max_bytes_per_second":3000000}`.

**REST**, chỉ thêm, không thêm đường nào:

| Trường | Ở đâu | Nghĩa |
|---|---|---|
| `max_bytes_per_second` | `GET`, `POST /v1/sources` | Số nguyên; `POST` bỏ trống là 2.000.000 |
| `approx_eps` | `GET` | Hạn mức đổi ra sự kiện mỗi giây, ước chừng |
| `quota_hits_24h`, `quota_dropped_24h` | `GET` | Số lần chạm; số gói UDP đã mất |
| `syslog_recycle` | `GET`, `POST` | Mặc định `true`; viết mã ở ticket 13 |

```json
{"id":"fw-1","parser":"fortigate","max_bytes_per_second":3000000,"approx_eps":10000,"quota_hits_24h":17,"quota_dropped_24h":0}
```

Sửa hạn mức qua REST chưa có: hôm nay REST không sửa được trường nào của nguồn.

**EPS ước chừng** là `hạn mức / cỡ dòng trung bình`, làm tròn hai chữ số có nghĩa. Cỡ dòng lấy từ câu `sourceErrors` đang chạy cho trang nguồn, thêm một cột:

```sql
toUInt32(ifNotFinite(avgIf(original_size, original_size > 0), 0))
```

Nguồn chưa có sự kiện nào trong 24 giờ thì dùng `install.design_log_bytes`. Kho không trả lời cũng vậy.

`POST` có `max_bytes_per_second` bằng 0 là 400, khác với bỏ trống: người viết số 0 thường nghĩ là "không giới hạn".

**Trang nguồn** thêm một dòng và một ô trong form:

```text
Hạn mức   3 MB mỗi giây, khoảng 10.000 sự kiện mỗi giây
          Gửi HTTP: 3 MB là tổng của mọi bản ingest. Gửi syslog: mỗi bản ingest cho trọn 3 MB, nên với 3 bản đang chạy
          nguồn này gửi được tới 9 MB, và 12 MB nếu gửi cả HTTP.
Chạm hạn mức, 24 giờ   17 lần; 240 gói UDP đã mất
```

Ở ticket 08 trang chỉ có dòng đầu, câu về HTTP và số lần chạm. Câu về syslog viết cùng ticket 09, vì trước đó syslog chưa có hạn mức.

Câu thứ hai hiện đúng số `ingest` đang sống (`live.ReadIngests`, vai `siem_api`). Chỉ có một bản thì câu rút còn "nguồn gửi cả syslog lẫn HTTP được tới 6 MB". Ô trong form nhập số byte, có `was_max_bytes_per_second` như các ô khác.

### 3.8 Công tắc đóng êm theo nguồn (G3C-10)

Cột `syslog_recycle` và trường Go `NoRecycle` vào cùng migration của ticket 08, để đợt 1 chỉ đổi bảng nguồn một lần. Cờ `siemctl`, trường REST, ô trên web viết ở **ticket 13**: một công tắc hiện ra mà chưa làm gì là nói sai. 15c chỉ đọc `Policy.Recycle(sourceID)`.

### 3.9 Sự cố chạm hạn mức

```text
cửa nhận      hits.add(nguồn, cửa, 1, số gói mất)            trong bộ nhớ
app, 15 giây  Gateway.TakeQuotaHits() → source.Store.AddQuotaHits; hỏng thì ReturnQuotaHits
jobs, 30 giây việc quota-check: có lần chạm nào trong 10 phút gần nhất → sự cố quota:<nguồn>
việc issues   mở, gửi tin, đóng: cơ chế đang có
```

```go
package ingest

type QuotaHit struct {
	Source, Door  string // Door: "http", "syslog", "udp"
	Hits, Dropped int64
}

func (g *Gateway) TakeQuotaHits() []QuotaHit
func (g *Gateway) ReturnQuotaHits([]QuotaHit)
```

- Bộ đếm không giữ giờ. Phút do PostgreSQL đặt lúc ghi. Nhờ vậy bộ nhớ không lớn lên khi PostgreSQL chết lâu (nhiều nhất ba mục mỗi nguồn), và lần chạm lúc đó vẫn được báo khi nó sống lại.
- Vòng ghi chỉ mở giao dịch khi có gì để ghi. Lúc tắt ghi nốt trong `statsDrain` như các số đếm khác.
- **Mở** khi có ít nhất một lần chạm trong 10 phút gần nhất. **Đóng** khi 10 phút không chạm. Các đợt cách nhau dưới 10 phút là một sự cố.
- **Gấp** khi cửa sổ có gói UDP mất. Không gấp thì vẫn gửi tin một lần lúc mở.
- Từ lần chạm tới lúc sự cố mở: tối đa khoảng 75 giây (15 + 30 + 30).

`monitor.QuotaJob(read func(ctx) ([]QuotaSeen, error)) lease.Job`, tên `quota-check`, nối ở `jobs.go` cạnh `UDPJob`. Lời báo:

```text
quota:fw-1 (gấp)
  nguồn fw-1 gửi quá hạn mức 2 MB mỗi giây: 240 gói syslog UDP đã bị bỏ trong 10 phút qua và KHÔNG lấy lại được.
  Nâng hạn mức bằng `siemctl source limit fw-1 <byte mỗi giây>` nếu lượng log này là bình thường
quota:web-01
  nguồn web-01 gửi quá hạn mức 2 MB mỗi giây; người gửi đang bị bảo chậm lại (HTTP 429 hay ngừng đọc syslog), chưa có
  log nào bị bỏ ở phía siem-go. Nâng hạn mức bằng …
```

Câu "chưa có log nào bị bỏ ở phía siem-go" là hết mức có thể nói: bên gửi có hàng đợi đầy thì tự nó bỏ.

### 3.10 Mối đe doạ

- **T-03**: thêm hạn mức theo nguồn. Hết câu "thêm sau".
- **T-23**: thêm trần của bộ đệm dòng dài.
- **T-35**: địa chỉ UDP giả được, nên kẻ trong mạng gửi gói mang địa chỉ của `fw-1` làm cạn thùng của nó, và **syslog TLS, TCP của chính `fw-1` ở `ingest` đó ngừng được đọc** vì chung thùng. Nguồn không khai địa chỉ UDP thì không dính. Xem mục 12, câu 1.
- Người có token gửi đúng dưới hạn mức bằng các dòng rất ngắn vẫn tốn CPU (đã nêu ở G3C-5).

Ba dòng này vào `docs/mo-hinh-de-doa.md` cùng commit với mã.

### 3.11 Trần byte (ticket 11)

**Đã có, không viết lại.** Bản ghi chờ Kafka của mọi cửa, thân HTTP và phần giải nén đều giữ chỗ trong `publish`: 64 MiB cả tiến trình, 8 MiB mỗi nguồn.

**Phần hở, theo mã.** `framing.NewReader` cấp 64 KiB cho mỗi kết nối, và bộ đệm dòng dài tới 256 KiB, giữ lại tới 64 KiB giữa hai khung. Hai cửa syslog đếm kết nối **riêng**, mỗi cửa 1.024. Vậy trần thật là 2.048 kết nối: 128 MiB khi rảnh, tới 640 MiB khi mọi kết nối gửi dòng dài. Ticket và kế hoạch chỉ tính một cửa. Cả hai số đều vượt được `GOMEMLIMIT` 256 MB.

**Cách giữ trần:**

1. Bộ đệm đọc còn **4 KiB**. Bộ đệm dòng của riêng kết nối tối đa **8 KiB**, đủ cho phần lớn log.
2. Dòng dài hơn 8 KiB mượn một bộ đệm 256 KiB từ kho chung: **64 cái, 16 MiB** cho cả tiến trình, mỗi nguồn tối đa **16**. Hết thì kết nối đó ngừng đọc tới khi có cái trả lại.

```go
package framing

// Lender cho mượn bộ đệm MaxRecordBytes. Borrow chặn tới khi có; lỗi thì Next trả lỗi đó.
type Lender interface {
	Borrow() ([]byte, error)
	Return([]byte)
}

// NewReader: lender nil thì tự cấp bộ đệm, như hôm nay (test, fuzz).
func NewReader(r io.Reader, maxRecordBytes int, lender Lender) *Reader

// Close trả bộ đệm đang mượn. Gọi khi bỏ Reader.
func (r *Reader) Close()
```

`Reader` mượn khi khung vượt 8 KiB và trả ở đầu lần `Next` kế, trước khi chặn chờ byte mới. Kho là `ingest.longLines`; mỗi kết nối bọc nó cùng `ctx` và mã nguồn của mình. Bộ đệm được dùng lại, nên dòng dài không còn cấp phát mỗi lần.

**Vì sao kho riêng chứ không xin ở `publish`.** Kết nối đang cầm chỗ cho dòng dài còn phải xin thêm chỗ cho bản ghi ở `PublishWait`. Cùng một ngân sách thì đủ nhiều kết nối như vậy giữ hết chỗ và chờ nhau mãi. Hai ngân sách thì không có vòng: kho `publish` vơi nhờ Kafka, không nhờ kho kia.

**Đo** (1.024 kết nối mỗi loại, bắt tay xong, đã nhận một dòng 300 byte; một kết nối đọc 400 MB qua loopback):

| Bộ đệm đọc | Heap mỗi kết nối TCP | TLS | Đọc TCP | TLS |
|---|---|---|---|---|
| 64 KiB (hôm nay) | 64,8 KiB | 71,2 KiB | 8.828 MB/giây | 2.434 MB/giây |
| 16 KiB | 16,8 | 23,1 | 5.365 | 3.342 |
| 8 KiB | 8,8 | 15,2 | 4.476 | 3.143 |
| **4 KiB** | **4,8** | **11,2** | 3.964 | 2.791 |

Mỗi kết nối còn 4 tới 8 KiB stack. 4 KiB vẫn nhanh gấp hàng trăm lần thứ một nguồn được phép gửi.

**Cộng lại**, chưa đo trên mã thật:

| Phần | Trần |
|---|---|
| `publish` | 64 MiB |
| Kho dòng dài | 16 MiB |
| 2.048 kết nối syslog: đọc 16 MiB, bộ đệm dòng 16, bản ghi TLS đang giải tối đa 16, stack 12 | 60 MiB |
| Cộng | 140 MiB, so với tối đa hơn 700 MiB hôm nay |

Phần còn lại tới 256 MB dành cho kết nối HTTP, bản chụp nguồn, producer và rác chưa thu. Heap từng đo được 155 MiB khi 64 MiB của `publish` đầy, nên chỗ dư không nhiều. `TestIngest_MemoryUnderLimit_INV10` đo bằng `runtime/metrics` (`/memory/classes/total:bytes` trừ `/memory/classes/heap/released:bytes`) với mọi trần cùng đầy. Vượt 256 MB thì hạ trần của `publish`, không nâng `GOMEMLIMIT`.

**Chạm trần thì:** HTTP 503 ngay; syslog ngừng đọc; UDP bỏ gói và đếm `queue_full`. Ba hành vi này đã có.

**`make drill-one-ingest`**: một `ingest`, `GOMEMLIMIT=256MiB`, 3.000 EPS dòng 310 byte trong 10 phút, chia cho bốn nguồn (hai HTTP, một TLS, một UDP). Đạt khi không 503, không 429, số trong kho bằng số đã gửi trừ số gói UDP đã đếm mất. In CPU và RSS cao nhất vào `tmp/drill-one-ingest.md`.

**Đã chạy và chưa chạy, cho cả tài liệu:**

| Việc | Kết quả |
|---|---|
| DDL mục 4: lên, lên lần hai, xuống, lên lại, trên PostgreSQL 18.7 của lab, trong database tạm đã xoá, sau đủ 60 migration đang có | Chạy được; nguồn có từ trước nhận 2.000.000 và `true` |
| Mọi câu SQL mục 4, dưới vai `siem_app` và `siem_api`; các việc ghi không được phép | Đúng; việc không được phép bị từ chối |
| Ba tiến trình `ingest` thật trên lab: giết một bản; tắt êm một bản | Hai bản kia xuống 2 sau 18,9 giây; sau 3,9 giây |
| Thuật toán N với ba vòng nhịp thật nối PostgreSQL qua một cầu nối cắt được: cắt 60 giây, thông lại, giết một vòng | N giữ 3 suốt lúc cắt và sau khi thông; 15 giây sau khi giết thì còn 2 |
| Thùng token trong `testing/synctest` | 1,000 → 1,500 MB/giây khi N 3 → 2; syslog bốn kết nối 3,000 MB/giây; lô 4 MiB với phần 0,1 MB/giây: 0,101 |
| Giá của `Check` cộng `Take` | 153 ns, 215 ns khi bốn nhân tranh nhau, 0 lần cấp phát |
| Cột cỡ dòng trung bình | Chạy trên ClickHouse của lab, một dòng 200 byte, một dòng 400 và sáu dòng không biết cỡ ra 300 |
| Ba tiến trình `ingest` thật trên lab, một nguồn hạn mức 300.000 byte/giây gửi gấp 23,4 lần (`TestIngest_NoisySourceThreeIngest_T03`) | Nhận 299.870 byte/giây, mỗi bản 99.957. Giết một bản: hai bản kia đếm 2 sau 18 giây rồi nhận 299.871, mỗi bản 149.936. Năm nguồn khác gửi cùng lúc: toàn 200, chậm nhất 35 mili giây |
| `siemctl source limit` với ba `ingest` thật | Có hiệu lực sau 3,7, 4,3 và 4,9 giây |
| PostgreSQL bị cắt 1 phút, một `ingest` bị giết rồi bật lại trong lúc đó | `/readyz` 200; mỗi bản vẫn nhận 33.000 tới 33.500 byte/giây của hạn mức 100.000; sau khi thông, bảng có 8.571 lần chạm, người gửi thấy 8.569 |
| Bản 10 phút của bài đó | **Chưa chạy**; lượt đêm |
| Benchmark cửa HTTP trước và sau khi có hạn mức | Không thấy chậm đi: chênh từ -13% tới +1,3%, nằm trong nhiễu của máy; số lần cấp phát không đổi |
| Bộ nhớ mỗi kết nối theo cỡ bộ đệm | Bảng trên |
| Kho dòng dài, tổng bộ nhớ dưới 256 MB, `drill-one-ingest` | **Chưa** |
| 429 với bên gửi thật | **Chưa**; chỉ đọc mã nguồn của họ |
| Lab ba `ingest` qua HAProxy | **Chưa**; chờ LLD 15 |

## 4. Dữ liệu

`migrations/postgres/siem/00061_ban_dang_song.sql` (ticket 07):

```sql
-- +goose Up
CREATE TABLE IF NOT EXISTS siem.instances (
    instance_id uuid        NOT NULL,
    target      text        NOT NULL CHECK (target IN ('ingest', 'normalizer', 'jobs')),
    name        text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 255),
    started_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (instance_id, target)
);
GRANT SELECT, INSERT, DELETE ON siem.instances TO siem_app;
GRANT UPDATE (last_seen) ON siem.instances TO siem_app;
GRANT SELECT ON siem.instances TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.instances;
```

Khoá là `(instance_id, target)` vì `-target=all` có ba dòng. `name`, `started_at` để người vận hành đọc ra máy nào; bước 1 của nhịp dùng `name`.

`migrations/postgres/siem/00062_han_muc_nguon.sql` (ticket 08):

```sql
-- +goose Up
ALTER TABLE siem.sources
    ADD COLUMN IF NOT EXISTS max_bytes_per_second bigint  NOT NULL DEFAULT 2000000
        CONSTRAINT sources_max_bytes_per_second_check CHECK (max_bytes_per_second BETWEEN 100000 AND 1000000000),
    ADD COLUMN IF NOT EXISTS syslog_recycle       boolean NOT NULL DEFAULT true;
GRANT UPDATE (max_bytes_per_second, syslog_recycle) ON siem.sources TO siem_api;

CREATE TABLE IF NOT EXISTS siem.quota_hits (
    instance  text        NOT NULL CHECK (octet_length(instance) BETWEEN 1 AND 255),
    source_id text        NOT NULL,
    door      text        NOT NULL CHECK (door IN ('http', 'syslog', 'udp')),
    minute    timestamptz NOT NULL,
    hits      bigint      NOT NULL CHECK (hits >= 0),
    dropped   bigint      NOT NULL DEFAULT 0 CHECK (dropped >= 0),
    PRIMARY KEY (source_id, minute, door, instance)
);
CREATE INDEX IF NOT EXISTS quota_hits_minute ON siem.quota_hits (minute);
GRANT SELECT, INSERT, DELETE ON siem.quota_hits TO siem_app;
GRANT UPDATE (hits, dropped) ON siem.quota_hits TO siem_app;
GRANT SELECT ON siem.quota_hits TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.quota_hits;
ALTER TABLE siem.sources
    DROP COLUMN IF EXISTS max_bytes_per_second,
    DROP COLUMN IF EXISTS syslog_recycle;
```

`siem.quota_hits` không có khoá ngoại tới `siem.sources`, như `siem.source_stats`: khôi phục một bản sao lưu cũ làm mất một nguồn thì cả lượt ghi số đếm sẽ hỏng mãi. Cả hai migration chỉ thêm, nên bản trước chạy được trên lược đồ này (ADR-0069).

Một nhịp, `$1` mã, `$2` tên, `$3` danh sách target:

```sql
-- chỉ nhịp thành công đầu tiên
DELETE FROM siem.instances WHERE name = $2 AND target = ANY($3::text[]) AND instance_id <> $1;

INSERT INTO siem.instances (instance_id, target, name)
  SELECT $1, t, $2 FROM unnest($3::text[]) AS t
  ON CONFLICT (instance_id, target) DO UPDATE SET last_seen = excluded.last_seen;

DELETE FROM siem.instances WHERE last_seen < now() - interval '1 hour';

SELECT now(),
       count(*) FILTER (WHERE target = 'ingest'),
       count(*) FILTER (WHERE target = 'normalizer'),
       count(*) FILTER (WHERE target = 'jobs')
  FROM siem.instances WHERE last_seen > now() - interval '15 seconds';

-- lúc tắt
DELETE FROM siem.instances WHERE instance_id = $1;
```

Số lần chạm: ghi (rồi xoá dòng quá 24 giờ trong cùng giao dịch), và đọc cho `quota-check`:

```sql
INSERT INTO siem.quota_hits AS q (instance, source_id, door, minute, hits, dropped)
  SELECT $1, s, d, date_trunc('minute', now()), h, x
    FROM unnest($2::text[], $3::text[], $4::bigint[], $5::bigint[]) AS t(s, d, h, x) ORDER BY s, d
  ON CONFLICT (source_id, minute, door, instance)
  DO UPDATE SET hits = q.hits + excluded.hits, dropped = q.dropped + excluded.dropped;

DELETE FROM siem.quota_hits WHERE minute < now() - interval '24 hours';

SELECT h.source_id, s.max_bytes_per_second,
       sum(hits) FILTER (WHERE door = 'http')::bigint,
       sum(hits) FILTER (WHERE door = 'syslog')::bigint,
       sum(dropped)::bigint
  FROM siem.quota_hits h JOIN siem.sources s USING (source_id)
 WHERE minute >= now() - interval '10 minutes'
 GROUP BY h.source_id, s.max_bytes_per_second ORDER BY h.source_id;
```

Hai cột `FILTER` là NULL khi cửa đó không có dòng nào: đọc vào `*int64`.

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Nhịp sống | 5 giây, hết hạn 15, mỗi nhịp hạn 4 giây | N giảm; nhịp quá hạn là nhịp hỏng, giữ N |
| Số bản mỗi target đọc từ tệp | 1 tới 1.000 | Bỏ tệp, N = 1 |
| Dòng cũ trong `siem.instances` | 1 giờ | Xoá ở nhịp của bất kỳ bản nào |
| Hạn mức một nguồn | 100.000 tới 1.000.000.000 byte mỗi giây, mặc định 2.000.000 | 429; ngừng đọc; bỏ gói UDP |
| Thùng | 10 giây của phần được chia, ít nhất 4 MiB | Như trên |
| Số thùng | 2 mỗi nguồn, 10.000 nguồn | Không chạm được: nguồn có trần riêng |
| `Retry-After` | 1 tới 60 giây | – |
| Số đếm chạm hạn mức | 3 mục mỗi nguồn trong bộ nhớ; 24 giờ trong PostgreSQL | Cộng dồn vào mục đang có; xoá dòng cũ |
| Bộ đệm đọc của một kết nối syslog | 4 KiB, cộng 8 KiB cho dòng | Dòng dài hơn thì mượn |
| Kho dòng dài | 64 × 256 KiB, mỗi nguồn 16 | Kết nối đó ngừng đọc, đếm |
| Byte chờ Kafka | 64 MiB, mỗi nguồn 8 MiB | 503 (phần của nguồn: 429 hay 503 như hôm nay), ngừng đọc, bỏ gói |

Mức dưới 100.000 là số chọn: thấp hơn thì một lô 4 MiB mất hơn nửa phút mới trả hết nợ dù chỉ có một `ingest`, và người khai gần như chắc gõ nhầm đơn vị.

## 6. Khi lỗi

| Tình huống | Người gọi thấy | Bên trong |
|---|---|---|
| PostgreSQL chết lúc đang chạy | Không đổi gì | N, hạn mức giữ số cũ; lần chạm dồn trong bộ nhớ; log WARN một lần lúc bắt đầu, INFO một lần lúc hết |
| PostgreSQL vừa sống lại | Không đổi gì | N không giảm trong 15 giây |
| `ingest` bật khi PostgreSQL chết | Nhận bình thường | N và hạn mức từ hai tệp ở `state_dir`. Không có tệp N thì N = 1: nhận dư. Không có bản chụp nguồn thì 503 như trước |
| PostgreSQL và một `ingest` chết cùng lúc | HTTP của nguồn chỉ được hai phần ba hạn mức | Tới 20 giây sau khi PostgreSQL sống lại. Cái mất đã nêu ở G3C-3 |
| `state_dir` không ghi được | Không | WARN; lần bật sau thiếu số cũ |
| Nguồn gửi quá hạn mức | 429 + `Retry-After`; syslog đứng; UDP mất gói | Sự cố sau tối đa khoảng 75 giây |
| `jobs` chết | Không | Không mở được sự cố mới; số đếm vẫn vào bảng, `jobs` sống lại trong 10 phút thì vẫn báo |
| Kafka nghẽn khi nguồn đang ở sát hạn mức | 503, không phải 429 | Token đã trừ được trả lại |
| Kho dòng dài đầy | Kết nối đang gửi dòng dài đứng yên | `siem_ingest_long_line_waits_total` tăng; dòng ngắn không ảnh hưởng |
| Kết nối gửi nửa dòng dài rồi im | Không | Giữ một bộ đệm tới khi kết nối đóng; một nguồn giữ nhiều nhất 16 trên 64. 15c đóng kết nối sau 48 tới 72 phút |

## 7. Quan sát

| Metric | Nghĩa |
|---|---|
| `siem_live_instances{target}` | N đang dùng, đúng số mà hạn mức và mức đầy nhìn |
| `siem_live_read_age_seconds` | Từ nhịp thành công cuối; lớn dần là PostgreSQL không trả lời |
| `siem_ingest_quota_limited_total{source,door}` | Số lần chạm: yêu cầu 429, lần kết nối phải dừng, gói UDP. `door`: `http`, `syslog`, `udp` |
| `siem_ingest_udp_packets_total{result="over_quota"}` | Gói UDP bỏ vì hạn mức, mọi nguồn |
| `siem_ingest_long_line_buffers` | Số bộ đệm dòng dài đang cho mượn |
| `siem_ingest_long_line_waits_total{source}` | Số lần phải chờ bộ đệm |

Log: N đổi là một dòng INFO (`target`, số cũ, số mới). Chạm hạn mức **không** ghi log mỗi lần; gói UDP dùng `logGate` đang có, một dòng mỗi 10 giây. Không dòng nào mang nội dung log.

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| `migrations/postgres/siem/00061…` | Mới | 07 |
| `internal/live/` | Mới: `live.go` (vòng nhịp), `postgres.go` (SQL), `tally.go` (thuật toán, hàm thuần), `file.go` | 07 |
| `internal/platform/kafkax/fill.go` | `Writers` thành hàm; `part.writers` | 07 |
| `internal/app/app.go`, `live.go` (mới) | Pool, `Counter.Run` là một watcher, `Leave()` ngay sau `ShuttingDown()` | 07 |
| `internal/app/targets.go`, `jobs.go` | Nối `Writers`; bỏ `Writers: 2` | 07 |
| `.golangci.yml`, `docs/kien-truc.md` | Gói `live`: chỉ `app` import; bảng gói | 07 |
| `migrations/postgres/siem/00062…` | Mới | 08 |
| `internal/ingest/quota/` | Mới | 08 |
| `internal/ingest/policy.go`, `quotahits.go` | Mới | 08 |
| `internal/ingest/gateway.go` | `New` nhận `Policy`; tạo `quota.Table` và bộ đếm | 08 |
| `internal/ingest/http.go`, `protocol.go`, `linesproto.go`, `hec.go`, `otlpproto.go` | `kindOverQuota`, chỗ kiểm, chỗ trừ | 08 |
| `internal/contract` | `ProblemOverQuota` | 08 |
| `internal/source/` | Hai trường; `quotahits.go` | 08 |
| `internal/app/directory.go`, `sourcestats.go`, `sourceadmin.go` | `ByteLimit`, `Recycle`; vòng ghi; trường mới | 08 |
| `internal/monitor/quota.go`, `internal/app/jobs.go` | Việc `quota-check` | 08 |
| `internal/storage/sources.go`, `internal/api`, `internal/web`, `internal/siemctl/source.go` | Mục 3.7; tệp vàng `sources.golden.json` | 08 |
| `internal/ingest/conn.go` | `Wait`, `Take` | 09 |
| `internal/ingest/udp.go` | `over_quota` | 09 |
| `internal/monitor/quota.go`, trang nguồn | Câu về UDP; câu "tới N lần" | 09 |
| `internal/ingest/framing/framing.go` | Bộ đệm nhỏ, `Lender`, `Close` | 11 |
| `internal/ingest/longlines.go` | Mới: kho bộ đệm | 11 |
| `Makefile`, `test/` | `drill-one-ingest` | 11 |
| `internal/siemctl/source.go`, `internal/api`, `internal/web` | Công tắc đóng êm | 13 (15c) |

**Làm song song.** Thứ tự chặn của ticket là 07, 08, 09, 11. Muốn làm gối nhau thì cần đúng ba thứ có trước:

1. Chữ ký `live.Counter.Live` và `FillConfig.Writers func() int`: commit đầu của 07.
2. Gói `quota` và `ingest.Policy`, kèm tham số mới của `ingest.New`: commit đầu của 08, chưa nối vào cửa nào. 08 viết được khi 07 chưa xong, vì `Live` nil là 1.
3. `NewReader(r, max, lender)`: commit đầu của 11, `conn.go` truyền nil.

Sau đó 08 (HTTP, quản trị), 09 (`conn.go`, `udp.go`) và phần `framing` của 11 không chung tệp nào ngoài `gateway.go`, `conn.go`. Ticket 10 và 13 cũng sửa `conn.go`; 09 vào trước. Phần đo của 11 phải sau cùng.

### Bài thử cũ gửi nhanh hơn hạn mức

Cách tìm: đọc mã mọi bài gửi lô lớn hay lặp vào một nguồn, so với đợt đầu 20 MB (N = 1) rồi 2 MB/giây. Mọi hàng dưới đã sửa ở ticket 08, trừ `BenchmarkUDP`: ticket 09 khai khi nối hạn mức vào cửa UDP. Hai bài `TestQueue_StopsBothWriters_INV01` và `TestGateway_KafkaDownStopsReading` đã chạy lại và đạt; hai bài collector cũng vậy, với Kafka cắt 30 giây thay vì 5 phút, mất 0 dòng.

| Bài | Gửi | Sửa |
|---|---|---|
| `TestQueue_StopsBothWriters_INV01` (`internal/app`) | Một nguồn làm đầy `ingest.raw` rồi `events.norm`, hết tốc lực | Chắc chắn hỏng. `seedSource` khai 1.000.000.000 |
| `TestGateway_KafkaDownStopsReading` (`internal/ingest`) | 10.000 dòng 4 KiB, 40 MB, một kết nối | Chắc chắn chậm thêm 10 giây, và "ngừng đọc" có thể vì lý do khác. Khai 1.000.000.000 trong `Policy` của bài |
| `BenchmarkIngest`, `BenchmarkIngestGzip`, `BenchmarkIngestHEC`, `BenchmarkIngestOTLP`, `BenchmarkUDP` | Hết tốc lực | Chắc chắn hỏng (bài HTTP dừng ở mã khác 200). Khai 1 << 60 |
| `TestE2E_Collectors_INV01`, `TestE2E_Collectors_RsyslogKill_INV01` | Dồn 100.000 dòng mỗi nguồn sau khi Kafka thông | Gần 20 MB, có thể nhận 429 rồi gửi lại. Khai 50.000.000 để bài vẫn thử đúng thứ nó định thử |

Đã xem và **không** chạm: `TestQueue_ResumeBelow80` (dưới 8 MB), `TestIngest_OneConnectionSpreads` (4 MB), `TestIngest_NoisySourceDoesNotBlockOthers_INV10` (400 KB mỗi nguồn), `TestIngest_KafkaStalled60s_INV10` (2 MiB mỗi 10 giây, và 503 được trả lại token), `TestIngest_HTTPReachesKafka_INV01`, các bài T-23 của gzip và `/ingest` (mỗi ca một cửa mới), ca `udp-loss:` của `TestDrill_EveryAlarmSendsAMessage_INV06` (0,2 MB/giây), `test/benchsearch`, `test/powercut`.

## 9. Test

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| PostgreSQL nghỉ 60 giây, N giữ nguyên | `TestLiveCount_PostgresOutageKeepsLast` (`testing/synctest`, kho giả) | 07 |
| Vừa sống lại, N không lúc nào xuống 1 | `TestLiveCount_NoDropRightAfterRecovery`, gồm ca giờ PostgreSQL nhảy và tiến trình đứng hình | 07 |
| Tăng ngay; giảm sau khi giết, sau khi tắt êm | `TestLiveCount_GrowsAtOnceShrinksLate` | 07 |
| Từng nhịp của thuật toán, gồm đúng một nhịp hỏng | `TestTally_ShrinksOnlyAfterUnbrokenReads` | 07 |
| Ba tiến trình `ingest` thật: giết một, cắt PostgreSQL, bật lại khi PostgreSQL chết, tắt êm | `TestE2E_LiveInstances_INV15` (integration) | 07 |
| Tệp: vắng, hỏng, của bản cài khác, số vô lý | `TestLiveFile_BadFileMeansOne` | 07 |
| SQL thật, hai vai, `-target=all` đếm mỗi target 1, bật lại cùng tên | `TestLive_Postgres` (integration) | 07 |
| Ba bản mù số đo, một bản chết giữa chừng, tổng không quá 90% | `TestFill_LiveWriters_TD37`, và 100 kịch bản ngẫu nhiên trong `TestFill_LiveWritersRandom_TD37`; giữ `TestFill_TwoWriters_TD37` | 07 |
| Bật khi PostgreSQL chết: `/readyz` 200 | Một ca trong bài e2e của ticket 08 | 08 |
| N 3 xuống 2, mỗi máy 1 lên 1,5 MB/giây | `TestQuota_RedistributesWhenInstanceDies` | 08 |
| Đổi hạn mức giữa chừng; lô to hơn thùng; trả lại; 0 cấp phát | `TestQuota_Bucket` | 08 |
| Nguồn ồn gấp 20 lần, ba `ingest`, nguồn khác không 429, 503 | `TestIngest_NoisySourceThreeIngest_T03` (integration) | 08 |
| PostgreSQL cắt, bật lại một `ingest`, vẫn nhận và vẫn chặn đúng mức | `TestE2E_RestartIngestPostgresDown_INV15` (tag `e2e`, `make e2e`): 1 phút ở CI, 10 phút lượt đêm. Cắt bằng cách thay hàm quay số trong tiến trình con, không dừng container | 08 |
| Số lần chạm: ghi, cộng dồn, đọc, xoá sau 24 giờ, đúng quyền từng vai | `TestStore_QuotaHits_INV10`, `TestStore_ByteLimit_T03`, `TestQuotaHits_FlushAndRead_INV15` (integration) | 08 |
| Ba giao thức trả 429, đúng thân, `Retry-After`, thân chưa bị đọc | `TestIngest_OverQuota429`, `TestHEC_OverQuota429`, `TestOTLP_OverQuota429`, dùng thân `untouched` | 08 |
| 503 của Kafka trả lại token | `TestIngest_UnavailableRefundsQuota` | 08 |
| Tệp bản chụp thiếu trường | `TestSnapshot_OldFileGetsDefaultLimit_INV15` | 08 |
| Đổi hạn mức có hiệu lực trong 10 giây, một dòng kiểm toán | `TestSourceLimit_TakesEffect` (integration) | 08 |
| Một đợt một sự cố, tự đóng, chữ của câu báo | `TestQuotaCheck_OneIssuePerBurst` | 08 |
| Một kết nối được trọn số dù N = 3 | `TestQuota_SyslogGetsWholeQuota` | 09 |
| TCP, TLS không mất dòng; nguồn khác không chậm; hai họ cửa đếm riêng | `TestSyslog_OverQuotaPausesWithoutLoss` (integration) | 09 |
| Kết nối đang chờ hạn mức dừng ngay khi `ctx` huỷ | `TestSyslog_QuotaWaitStops` | 09 |
| UDP: gửi = trong kho + bỏ | `TestUDP_OverQuotaCounted_INV10` | 09 |
| Bom nén trả hết chỗ | `TestIngest_BombReleasesReservation_T23` trỏ tới `TestGzip_Limits_T23` (đã kiểm `Held() == 0`): không viết trùng, sổ test ghi lại | 11 |
| 2.048 kết nối cùng gửi dòng dài: không quá 64 bộ đệm, không dòng nào mất, không kẹt | `TestSyslog_LongLinesBounded_INV10` | 11 |
| Kết nối đóng giữa dòng dài thì bộ đệm được trả | `TestReader_ReturnsBorrowedBuffer`; fuzz đang có chạy với `Lender` giả | 11 |
| Mọi trần cùng đầy, dưới 256 MB | `TestIngest_MemoryUnderLimit_INV10` | 11 |
| Một `ingest` gánh hết | `make drill-one-ingest` | 11 |

Test có thời gian dùng `testing/synctest`. Bẫy đã gặp khi thử: `Wait` không nhìn `ctx` lúc thùng đang dương, nên vòng gửi của bài thử phải tự xem `ctx.Err()`.

## 10. Phương án đã loại

| Câu | Loại | Vì sao |
|---|---|---|
| Chỗ đặt nhịp sống | `internal/source`, như kế hoạch viết | Nhịp của `normalizer`, `jobs` không dính gì tới nguồn. Gói nhỏ riêng dễ thử hơn; chiều phụ thuộc không đổi |
| Đường đi của N | Một bản chụp của `internal/snapshot`, như kế hoạch gợi ý | N đổi liên tục và không có phiên bản để so; `snapshot` không phải sửa gì |
| Khoá bảng | Chỉ `instance_id`, mỗi target một mã | `-target=all` phải sinh ba mã, và không nói được ba dòng là một tiến trình |
| Ai dọn dòng cũ | Một việc nền của `jobs` | Thêm một việc cho một câu `DELETE` trên bảng vài dòng |
| Giờ đo chuỗi đọc | Đồng hồ của tiến trình | Máy ngủ thì đồng hồ đơn điệu của Go không chạy, nên không thấy khoảng hở |
| N khi mù số đo | N hiện tại; nhân ngay lúc ghi | Vượt mức dừng tới 133% (mục 3.3) |
| Chỗ trừ | Trừ trước theo `Content-Length` | Thân nén thì số đó sai, và lô to hơn thùng không bao giờ qua |
| Bộ đếm | `golang.org/x/time/rate` | Không cho âm khi lô lớn hơn `burst`. Thùng token cũng là thứ nên tự viết (plan mục 8) |
| Khoá | Một mutex mỗi nguồn | 215 ns khi tranh nhau là đủ cho tải thiết kế. Đo thấy nghẽn thì chia |
| Sự cố | Mở thẳng từ `ingest` | `ingest` không nối PostgreSQL |
| Bảng đếm | Giữ trạng thái "đang chạm" trong một dòng | Ba `ingest` cùng ghi một dòng; không nói được đã mất bao nhiêu gói trong 10 phút |
| Trần đọc syslog | Hạ số kết nối còn 256 | Thiết bị thứ 257 không nối được, chỉ để tiết kiệm bộ đệm rỗng |
| | Xin mọi byte ở `publish` | Chờ vòng (mục 3.11) |
| | Nâng `GOMEMLIMIT` | Che phần hở chứ không đóng nó: 640 MiB vẫn không có trần theo nguồn |
| | Hạn thời gian cho dòng đang dở | Đụng với hạn đọc mà cách tắt và đóng êm của 15c đang đặt; trần theo nguồn đã đủ |

## 11. Nợ và việc còn mở

- TD-37 trả xong ở ticket 07.
- Phần `events.norm` do `jobs` ghi ít hơn `normalizer` nhiều: khi mù số đo, `normalizer` dừng sớm hơn cần thiết, còn `jobs` đoán thấp phần của `normalizer`. Tổng vẫn không quá mức dừng.
- Một nguồn HTTP giữ một kết nối tới đúng một `ingest`, không qua HAProxy, chỉ được `hạn mức / N`. HAProxy ở chế độ HTTP rải từng yêu cầu nên không gặp; LLD 15 phải giữ chế độ đó.
- Hàng nghìn nguồn cùng chạm là hàng nghìn sự cố, như nguồn im hôm nay. Chưa gom.
- Ngưỡng 64 bộ đệm, 8 KiB, 10 phút là số chọn; ticket 11 đo và sửa ở đây nếu sai.

**LLD 15 phải khớp:**

- `instance` để trống ở mọi tiến trình; `state_dir` là volume riêng của từng tiến trình, giữ qua lần tạo lại, cho cả `normalizer` và `jobs`.
- HAProxy chuyển nguyên 429 và `Retry-After`, không tự thử lại, không tính 429 là máy hỏng.
- Drill đọc `siem_live_instances{target="ingest"}`; phép đo tốc độ bắt đầu sau 15 giây.

**LLD 15c phải khớp:**

- `app` gọi `live.Counter.Leave()` ngay sau `ShuttingDown()`, trước khoảng chờ. Nó không chặn.
- Mỗi kết nối syslog có `ctx` riêng; đóng kết nối là huỷ `ctx` đó.
- Kết nối đang đóng êm bỏ qua `quota.Wait`, vẫn `Take`.
- Công tắc đọc bằng `Policy.Recycle(sourceID)`; cột `siem.sources.syslog_recycle`.
- `framing.Reader.Close()` được gọi ở mọi đường thoát của vòng đọc.

## 12. Cần ddevtk xem

1. **UDP giả địa chỉ làm đứng syslog TLS của cùng nguồn.** ADR-0068 đếm HTTP và syslog riêng, và trần xấu nhất N + 1 lần chỉ đúng khi TLS, TCP, UDP chung một thùng. Tách UDP ra thùng riêng thì địa chỉ giả chỉ hại được UDP, nhưng trần xấu nhất của một nguồn dùng cả ba thành N + 2. **Đề nghị tách.** Cần một ADR nhỏ vì đổi con số đã chốt. Mã của ticket 09 theo ADR-0068 cho tới khi có câu trả lời; đổi sau chỉ là thêm một `Door`.
2. **Hai trần byte thay vì một.** Kế hoạch viết "một trần chung cho mọi cửa". Ở đây bộ đệm dòng dài có kho riêng 16 MiB cạnh 64 MiB của `publish`, để không kẹt vòng. Cái mất: tổng là 80 MiB chứ không phải 64, và không bên nào mượn được chỗ trống của bên kia.
3. **Fluent Bit 3.0 và 3.1 gửi HEC thì mất lô khi gặp 429.** Trả 503 thì không mất, nhưng ADR-0029 và ADR-0068 chốt 429. Đề nghị giữ 429 và ghi phiên bản tối thiểu trong tài liệu.
