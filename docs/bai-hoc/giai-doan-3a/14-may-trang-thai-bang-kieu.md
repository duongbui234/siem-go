# Bài 3A-14. Câu tìm chạy nền: trạng thái viết thành kiểu, semaphore bằng channel, phạm vi trong câu SQL

> **Đã đổi ở ticket 21:** câu gom của một câu tìm giờ xếp `ORDER BY k0, …` thay cho `n DESC` ở đoạn SQL bên dưới; phạm vi nguồn vẫn nằm đúng chỗ đó.
>
> **Đã đổi ở ticket 37:** câu tìm có thêm loại (`kind`) và `params` cho lần thử luật. Phần giao dịch đặt câu trong `Create` giờ nằm ở hàm `enqueue`, dùng chung với `CreateBacktest`; `claim` trả thêm hai cột đó và `attempt` rẽ nhánh theo loại.

## 1. Ticket này làm gì

`POST /v1/searches` nhận một câu rồi trả mã ngay. Người gọi hỏi lại tới khi xong, rồi lấy kết quả từng trang ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.2). `siemctl query` thành một client của đường đó và không còn cầm mật khẩu kho. Mã mới: gói `internal/search`, `internal/api/search.go`, `internal/siemctl/query.go`, migration `00022`, tài khoản ClickHouse `siem_search`.

Chạy thử (kết quả dưới đây là của một lần chạy thật trên database thử của lab):

```sh
eval "$(make -s lab-env)"
make migrate
make run                      # ở một shell khác
bin/siemctl role create web-xem -like viewer -source web-01
printf 'mot mat khau du dai\n' | bin/siemctl user create hep-1 -role web-xem -password-stdin
export SIEM_API_KEY=$(bin/siemctl apikey create script-hep -user hep-1 -perm events.search -expires-in 1d)

bin/siemctl query -from -15m '* | stats count() by source_id'
# source_id	count
# web-01	30              ← db-01 cũng có 10 sự kiện trong 15 phút đó, nhưng hep-1 chỉ được web-01
# đường tính: clickhouse
```

## 2. Đi theo một đầu vào

`hep-1` có quyền của `viewer`, chỉ trên nguồn `web-01`, gửi:

```sh
curl -s -H "Authorization: Bearer $SIEM_API_KEY" http://127.0.0.1:8086/v1/searches \
  -d '{"query":"user.name=root | stats count() by source_id","earliest":"-15m"}'
# {"search_id":"01a2b985-afc1-…","state":"queued"}
```

**Đặt câu** (`search.go`, `Create`):

```go
plan, err := checkQuery(req.Query)         // chữ cất được, đúng cú pháp → cây câu; sai thì *SyntaxError, chưa ghi gì
now := s.now().Truncate(time.Millisecond)  // 22:01:15.969
parseTime("-15m", "-24h", now)             // earliest = 21:46:15.969
parseTime("", "now", now)                  // latest = 22:01:15.969. Tính MỘT lần: mọi trang nói về đúng khoảng này
plan.Range(…, now)                         // earliest= viết trong câu thì đè lên (ticket 18); câu này không có
audit.Do(ctx, s.cfg.DB, func(tx pgx.Tx) (audit.Entry, error) {
	tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", claimLock) // mọi bản api xếp hàng ở đây khi đếm
	tx.QueryRow(ctx, countWaiting, …)      // all = 0, mine = 0 → dưới trần 20 và 10
	tx.QueryRow(ctx, insertSearch, …)      // một dòng state = 'queued'
	return audit.Entry{Action: "events.search", …}, nil         // nguyên câu nằm trong detail
})                                         // không ghi được kiểm toán thì câu vừa thêm cũng bị huỷ
s.poke()                                   // đánh thức vòng nhận
```

**Vòng nhận** (`run.go`, `fill`):

```go
select {
case slots <- struct{}{}:   // còn chỗ → giữ một chỗ
default:                    // đầy → về, chờ lúc có chỗ trống
	return
}
r, ok, err := s.claim(ctx)  // UPDATE … SET state = 'running', lease = $1 … SKIP LOCKED … RETURNING
if !ok {                    // không có câu nào → trả chỗ vừa giữ
	<-slots
	return
}
wg.Go(func() {
	defer func() { <-slots; s.poke() }()  // trả chỗ, và gọi vòng nhận lấy câu kế
	s.execute(ctx, r)
})
```

**Chạy** (`run.go`, `attempt`; `execute` ghi kết cục):

```go
owner, err := s.cfg.Owners.Current(ctx, r.user, key) // quyền LÚC CHẠY: viewer, web-01
owner.Allows(auth.EventsSearch)                      // có → đi tiếp
sources, ids, readsAudit := scopeOf(owner)           // OnlySources(["web-01"]), ["web-01"], false
r.setScope(ctx, ids, readsAudit)                     // ghi source_ids = {web-01} TRƯỚC khi đọc kho
table, err := s.query(qctx, plan, range, sources)    // câu SQL ngay dưới
r.finish(ctx, table, read.Load(), total.Load())      // trong execute: ghi các trang và state = 'done'
```

Câu SQL ClickHouse nhận được, lấy từ `system.query_log` của lần chạy trên:

```sql
SELECT k0, count() AS n, … FROM (
  SELECT source_id AS k0, event_id, … FROM events
  WHERE (time >= …) AND (time < …)
    AND (source_id IN ['web-01'])            -- phạm vi: siem-go thêm
    AND (lower(user_name) = lower('root'))   -- câu của người dùng
  GROUP BY k0, event_id)
GROUP BY k0 ORDER BY n DESC, k0 ASC LIMIT 100001
```

`GET /v1/searches/{id}/results` trả `{"columns":["source_id","count"],"rows":[["web-01","10"]],…}`.

**Chốt thứ hai.** `query.Run` không tin kho: bảng gom về kèm nguồn của từng nhóm, và gặp một nguồn ngoài `sources` thì cả câu bị từ chối thay vì trả bảng.

**Quyền đổi sau khi đã có kết quả.** Quản trị chạy `siemctl role update web-xem -source db-01`, rồi `hep-1` hỏi lại đúng mã đó:

```go
// Get → visible(by, sources = ["web-01"], readsAudit = false)
case readsAudit && !by.Allows(auth.AuditRead):  // không vào
case sources == nil:                            // không vào
case len(sources) == 0:                         // không vào
return by.Scope.Covers(sources)                 // phạm vi giờ là {db-01} → false → ErrNotFound
```

Trả lời là 404, giống hệt một mã không tồn tại.

## 3. Khái niệm Go mới

### Trạng thái viết thành kiểu

```go
type running struct { s *Service; id, lease, user uuid.UUID; … }

func (r running) finish(ctx context.Context, t query.Table, read, total uint64) { … }
func (r running) fail(ctx context.Context, code, detail string, read, total uint64) { … }
func (r running) release(ctx context.Context) { … }
```

Chỉ `claim` dựng ra `running`. `Search`, thứ `Get` trả cho người đọc, không có hàm `finish`, nên viết `s.Get(…).finish(…)` không biên dịch được. TypeScript làm việc này bằng union `{ state: 'running' } | { state: 'done' }` rồi thu hẹp bằng `if`; Go không có union, nên mỗi trạng thái cần bảo vệ là một kiểu riêng.

Giới hạn: Go không có quyền sở hữu như Rust, nên gọi `r.finish` hai lần trên cùng một `r` vẫn biên dịch. Chốt thứ hai nằm trong SQL: `WHERE search_id = $1 AND lease = $2 AND state = 'running'`. Lần thứ hai, hay một tiến trình đã mất quyền, đổi 0 dòng và bị bỏ (`errLeaseLost`).

### Semaphore bằng channel

`make(chan struct{}, 4)` là bốn chỗ: gửi là giữ chỗ, nhận là trả chỗ. `struct{}` không chiếm byte nào; ta chỉ cần đếm. `select` có nhánh `default` biến phép gửi thành "thử giữ, không chờ": vòng nhận không bao giờ kẹt vì hết chỗ. Ở Node bạn sẽ dùng `p-limit`, và nó xếp việc trong bộ nhớ; ở đây câu chưa có chỗ vẫn nằm trong PostgreSQL, để bản `api` khác nhận được.

Cùng mẹo cho tín hiệu đánh thức:

```go
wake := make(chan struct{}, 1)
select {
case s.wake <- struct{}{}:  // đệm trống → để lại một lời nhắn
default:                    // đã có lời nhắn chưa đọc → thôi, một là đủ
}
```

Mười câu đặt liền nhau chỉ đánh thức một lần, và vòng nhận lấy hết câu đang chờ trong lần đó. Câu đặt ở bản `api` khác không chạm được kênh này, nên còn `time.Ticker` một giây.

`wg.Go(f)` (Go 1.25) là `wg.Add(1)`, `go f()`, `wg.Done()` gộp lại.

### Vì sao phạm vi nguồn phải nằm trong câu SQL

Lọc ở Go sau khi kho trả lời thì sai theo hai cách:

- **Phép gom.** `stats count by user.name` trả `root: 57`. Trong 57 đó bao nhiêu là của `db-01`? Không biết được nữa.
- **Trần.** Kho trả 10.000 dòng mới nhất, tất cả của `db-01`; lọc xong còn 0, trong khi `web-01` có dòng cũ hơn khớp câu. Người xem tưởng không có gì xảy ra.

Điều kiện đi bằng kiểu riêng `query.Sources`, không nối vào chuỗi câu của người dùng, nên không cách viết `OR` nào nới được nó. Giá trị zero của `Sources` là **không nguồn nào**: chỗ nào quên đặt thì thiếu dữ liệu, không lộ dữ liệu.

## 4. Vì sao không làm cách khác

- **Chạy luôn trong yêu cầu HTTP.** Câu 30 giây giữ một kết nối, bộ cân bằng tải hay trình duyệt có thể cắt, và `api` tắt là mất. Chạy nền thì hỏi lại ở bản nào cũng được.
- **Giữ kết quả trong bộ nhớ `api`.** Trang hai sang bản khác là mất, nên không chạy được hai bản sau bộ cân bằng tải.
- **Đưa câu tìm qua Kafka.** Thêm topic, thêm nhóm đọc, và vẫn cần bảng để giữ trạng thái. `FOR UPDATE SKIP LOCKED` (bài 1-23) đủ cho vài chục câu.
- **Xét quyền theo lúc đặt câu.** Người vừa bị thu quyền vẫn đọc được kết quả cũ (INV-09).

## 5. Thử phá

Cả bốn dòng đã chạy thử; sửa một chỗ, chạy bài, rồi trả lại như cũ.

| Đổi | Thấy gì |
|---|---|
| Trong `translator.sources` (`storage/filter.go`), trả `""` ngay đầu hàm | `TestSearch_ScopeInPlan_Nano16` đỏ: câu thành `failed` `internal`, vì chốt thứ hai thấy nguồn lạ và chặn cả bảng |
| Trong `Get`, bỏ điều kiện `visible(…)` | cùng bài đỏ: người bị thu quyền vẫn đọc được kết quả cũ |
| Trong `Page`, coi `pgx.ErrNoRows` là một trang rỗng | `TestSearch_ResultLost_INV06` đỏ |
| Trong `Create`, bỏ kiểm trần hàng chờ | `TestSearch_QueueCaps` đỏ |

## 6. Tự kiểm

1. Vì sao `now` được tính lúc đặt câu chứ không lúc chạy?
2. Bốn chỗ đã đầy. Câu thứ năm được chạy khi nào?
3. Vì sao `setScope` ghi trước khi đọc kho?
4. PostgreSQL sập rồi lên lại, bảng kết quả `UNLOGGED` rỗng. Câu đã `done` trả gì, và vì sao không trả bảng rỗng?

<details>
<summary>Đáp án</summary>

1. Câu có thể chờ trong hàng; tính lúc chạy thì "15 phút vừa qua" trượt đi so với lúc người ta hỏi, và lần chạy lại ra khoảng khác.
2. Khi một câu xong: goroutine của nó trả chỗ rồi `poke`, vòng nhận thức dậy và nhận câu chờ lâu nhất.
3. Người đọc kết quả được kiểm theo tập nguồn đã ghi. Ghi sau thì có lúc kết quả tồn tại mà chưa biết nó đọc gì.
4. 410 `result-lost`. Bảng rỗng sẽ bị đọc thành "không có sự kiện nào" (INV-06).

</details>
