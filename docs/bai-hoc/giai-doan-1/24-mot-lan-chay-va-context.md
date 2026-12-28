# Bài 24. Một lần chạy luật, `context.WithCancelCause` và một giao dịch nhiều việc ghi

> Token tĩnh trong bài này đã bỏ ở giai đoạn 3A: chỗ nào dùng `$SIEM_API_TOKEN` thì nay dùng khoá tạo bằng `siemctl apikey create` ([bài 13 giai đoạn 3A](../giai-doan-3a/13-khoa-api.md)).
>
> Mã đã đổi ở [ticket 02 của giai đoạn 2](../giai-doan-2/02-huy-kem-nguyen-nhan.md): `keepLease`, `backoff`, `ErrLeaseLost`, `ErrLeaseExpired` nay là `lease.Keep`, `lease.Backoff`, `lease.ErrLost`, `lease.ErrExpired`. Cách chạy không đổi.

## 1. Ticket này làm gì

`jobs` giờ tính thật. Mỗi lần chạy một luật nó hỏi ClickHouse những cửa sổ thời gian có sự kiện mới tới, chạy câu của luật trên từng cửa sổ, rồi ghi cảnh báo và dời mốc trong **một** giao dịch PostgreSQL.

```sh
make run
bin/loggen -url https://127.0.0.1:8444/ingest -ca-file deploy/lab/certs/ca.crt \
  -token-file /tmp/bastion.token -scenario-once ssh-bruteforce -seed 7 \
  -scenario-start "$(date -u +%Y-%m-%dT%H:%M:00Z)"
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" http://127.0.0.1:8086/v1/alerts
```

Trên lab ngày 25/12/2026, cảnh báo đọc được sau 62 giây (luật chạy mỗi phút): `src_endpoint.ip = 42.112.160.30`, `event_count = 38`, đúng một cảnh báo cho cửa sổ đó.

Cùng lần thử đó có một chuyện đáng xem. Một lô đã được nhận (200) nhưng tiến trình bị tắt trước khi `normalizer` đọc tới. Bật lại thì lô được đọc từ Kafka, và cảnh báo của cửa sổ cũ tăng từ 38 lên 76 sự kiện. Nó đã đóng từ trước, và vẫn đóng: không mở lại, không có cái thứ hai.

Kiểm nhanh:

```sh
go test -race -tags integration ./internal/detect/...
```

## 2. Đi theo một đầu vào

Đầu vào là bài `TestRule_Evaluate_INV07`. Mốc 09:01:05, giờ PostgreSQL 09:02:05, kho có các lần đăng nhập sau (`at` là giờ sự kiện, `ingest` là giờ kho nhận):

| Địa chỉ | at | ingest | Ghi chú |
|---|---|---|---|
| 45.9.1.2 (3 lần) | 09:01:00, :05, :12 | 09:01:30 | hỏng |
| 10.0.0.1 | 09:01:00 | 09:01:30 | hỏng, chỉ 1 lần |
| 10.0.0.2 | 09:01:20 | 09:01:30 | **thành công** |
| 7.7.7.7 (2 lần) | 08:41 | 08:41 | tới từ lâu |
| 1.2.3.4 (2 lần) | 08:54 | 09:00:00 | tới muộn 6 phút |
| 9.9.9.9 | 100 giờ trước | 09:01:40 | quá cũ |

Luật: `class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 2`, cửa sổ 5 phút, `step: 5m` (các cửa sổ sát nhau; cửa sổ gối nhau xem [bài 34](../giai-doan-3a/34-chia-khoang-va-buoc.md)).

Phần đọc, `windowEvaluator.Evaluate` (`internal/detect/evaluate.go`):

```go
clock, err := w.events.Now(ctx)                    // SELECT now64(3,'UTC') → 09:02:05
if skew := clock.Sub(now); skew.Abs() > maxClockSkew { // 0s, không quá 5s: đi tiếp
	return Result{}, fmt.Errorf("%w: difference %s", ErrClockSkew, ...) // nhánh này không chạy
}
ingest := query.TimeRange{From: mark.Add(-lookback), To: clock} // [08:59:05, 09:02:05)
oldest := clock.Add(-maxEventAge)                               // 96 giờ trước
windows, err := w.touched(ctx, r, ranges, oldest, &res) // hỏi kho TouchedWindows; step = cửa sổ nên mỗi bước là một cửa sổ
// 7.7.7.7 tới lúc 08:41, ngoài khoảng: không chạm cửa sổ nào
// 1.2.3.4 tới lúc 09:00 dù xảy ra 08:54: chạm cửa sổ 08:50
// → [08:50, 09:00]
tooOld, err := w.events.TooOld(ctx, r.Plan.Filter, ingest, oldest)
// → 1 sự kiện của 9.9.9.9
res := Result{CoveredUntil: clock} // mốc mới 09:02:05
if tooOld.Events > 0 {             // chạy: thêm một khoảng hở too_old
	res.Gaps = append(res.Gaps, Gap{...})
}
for _, start := range windows { // hai vòng
	t, err := query.Run(ctx, store, r.Plan, query.TimeRange{From: start, To: start.Add(r.Window)}, query.DefaultLimits())
	// vòng 08:50 → một dòng: [1.2.3.4, 2]   (7.7.7.7 không nằm trong [08:50, 08:55))
	// vòng 09:00 → một dòng: [45.9.1.2, 3]  (10.0.0.1 bị where bỏ, 10.0.0.2 không khớp status_id=2)
	res.Firings = append(res.Firings, firings(r, start, t)...)
}
```

Câu `TouchedWindows` trên ClickHouse (`internal/storage/windows.go`):

```sql
SELECT DISTINCT intDiv(toUnixTimestamp64Milli(time), {size:Int64}) * {size:Int64} AS w
FROM events
WHERE ingest_time >= {from:DateTime64(3, 'UTC')} AND ingest_time < {to:DateTime64(3, 'UTC')}
  AND (class_uid = {p0:Float64} AND status_id = {p1:Float64}) AND time >= {oldest:DateTime64(3, 'UTC')} AND toStartOfHour(time) >= toStartOfHour({oldest:DateTime64(3, 'UTC')})
ORDER BY w
```

Lọc theo `ingest_time` (kho nhận lúc nào) nhưng gom cửa sổ theo `time` (chuyện xảy ra lúc nào). Đó là toàn bộ cách sự kiện tới muộn không bị sót.

Phần ghi, `PostgresState.Commit` (`internal/detect/state.go`):

```go
tx, err := s.db.Begin(ctx)
defer func() { ... _ = tx.Rollback(rctx) }() // sau Commit thì không làm gì

tag, err := tx.Exec(ctx, commitMark, l.RuleID, l.Epoch, l.Mark, res.CoveredUntil, next)
// UPDATE rule_state SET covered_until = 09:02:05, ... WHERE lease_epoch = 3 AND covered_until = 09:01:05
if tag.RowsAffected() != 1 { // 1 dòng: còn là chủ, đi tiếp
	return Written{}, false, nil // chủ cũ tỉnh muộn vào đây: không ghi gì
}
written, err := s.write(ctx, tx, l.RuleID, res)
// Record(1.2.3.4) → Created; Record(45.9.1.2) → Created; insertGap(too_old) → dòng mới
if err := tx.Commit(ctx); err != nil { // nil: xong
	if s.committed(ctx, l, res.CoveredUntil) { ... } // chỉ khi đường đứt lúc chờ hồi đáp
}
```

Cuối cùng `Scheduler.announce` đếm `siem_alerts_total{outcome="created"}` hai lần và log hai dòng `alert created` chỉ với `rule_id` và `alert_id`.

Nếu `jobs` chết ngay trước `tx.Commit`: không có gì được ghi, mốc vẫn 09:01:05, bản khác tính lại đúng khoảng đó. Nếu chết ngay sau: mọi thứ đã ghi. Không có trạng thái ở giữa.

## 3. Khái niệm Go mới

**`context.WithCancelCause`.** `context.WithCancel` chỉ nói "bị huỷ". Lần chạy luật bị huỷ vì ba lý do rất khác nhau (mất quyền, không gia hạn được, đang tắt), và mỗi lý do cần một cách xử lý.

```go
leaseCtx, cancel := context.WithCancelCause(ctx)
cancel(ErrLeaseLost)          // ở goroutine gia hạn
leaseCtx.Err()                // context.Canceled: như mọi lần huỷ
context.Cause(leaseCtx)       // ErrLeaseLost: lý do thật
```

Với TypeScript, đây là `controller.abort(reason)` và `signal.reason`. Chỗ dễ sai: hàm ở dưới (driver, `query.Run`) chỉ trả `context.Canceled`, nên phải hỏi `context.Cause` ở nơi tạo context, không trông vào lỗi trả lên (`Scheduler.attempt`). Lần `cancel` đầu tiên giữ lý do; `defer cancel(nil)` về sau không ghi đè.

**Giao dịch nhiều việc ghi.** `pool.Begin` mượn một kết nối và giữ nó tới `Commit` hay `Rollback`. `defer tx.Rollback(...)` đặt ngay sau `Begin` là thói quen: mọi đường `return` sớm đều trả kết nối, còn sau `Commit` thì `Rollback` không làm gì. So với `queryRunner` của TypeORM, ở đây không có `finally` và cũng không có decorator `@Transactional`: cái gì nằm trong giao dịch là cái gọi trên `tx`.

`alert.NewStore` nhận cả pool lẫn `pgx.Tx` vì cả hai có `Query` và `QueryRow`. Đó là interface ngầm: `pgx.Tx` không khai nó thoả `alert.DB`. Đổi lại rất dễ viết nhầm `alert.NewStore(s.db)` trong `write`: biên dịch được, nhưng cảnh báo ghi ngoài giao dịch.

**Nhúng kiểu để đổi một phương thức.** `closing` (`internal/app/targets.go`) và `lostTx` (`commit_integration_test.go`) nhúng một interface vào struct rồi chỉ viết lại một phương thức:

```go
type closing struct {
	Service          // Run và Close có sẵn từ đây
	client io.Closer
}
func (c closing) Close(ctx context.Context) error { ... } // che Close của Service
```

Trông giống `extends`, nhưng không phải kế thừa: phương thức bên trong `Service` gọi `Close` vẫn gọi `Close` của chính nó, không phải của `closing`.

## 4. Vì sao không làm cách khác

- **Chỉ đếm sự kiện mới rồi cộng vào cảnh báo cũ.** Chạy lại một khoảng sau khi sập thì cộng hai lần. Tính lại trọn cửa sổ và lấy `greatest` thì chạy mấy lần cũng ra một số.
- **Lấy cửa sổ theo giờ sự kiện từ mốc tới giờ.** Sự kiện tới muộn hơn mốc sẽ không bao giờ được xét, không có gì báo. Đi từ `ingest_time` thì chúng tự chạm cửa sổ của mình.
- **Ghi cảnh báo trước, dời mốc sau, mỗi thứ một câu.** Chết ở giữa thì chạy lại (vô hại), nhưng làm ngược thứ tự là mất cảnh báo. Một giao dịch thì không có thứ tự nào để làm sai.
- **Mỗi cửa sổ một giao dịch.** Mốc chỉ dời được khi mọi cửa sổ xong, nên chia nhỏ không tiết kiệm gì mà thêm trạng thái dở.
- **Ping ClickHouse lúc khởi động `jobs`.** Kho đang chết thì tiến trình không lên, và với `-target=all` thì cả cửa nhận cũng không. `chquery.OpenLazy` để lỗi hiện ở lần chạy đầu, mốc đứng yên.
- **Để `detect` import `storage`.** Interface `EventStore` khai ở `detect` làm test chạy được không cần ClickHouse (đồng hồ lệch, kho chết), và `depguard` giữ chiều đó.

## 5. Thử phá

Đã thử từng thay đổi rồi chạy test:

| Phá | Bài đỏ |
|---|---|
| Bỏ `lease_epoch` khỏi `commitMark` | `TestRule_FrozenWorker_INV14` |
| `alert.NewStore(s.db)` thay vì `tx` | `TestStateStore_CommitIsAtomic`, và `TestQuery_OneConnection_Nano24` treo vì đòi kết nối thứ hai |
| Bỏ đọc lại sau `COMMIT` lỗi | `TestStateStore_UnclearCommit/đã_ghi` |
| `lookback = 0` | `TestRule_Evaluate_INV07`, `TestRule_LateEvents_INV07` |
| Nới ngưỡng lệch giờ lên 500 giây | `TestRule_Evaluate_Errors`, `TestRule_ClockSkew10s` |
| Bỏ cảnh báo có thực thể rỗng | `TestRule_EmptyEntityStillAlerts` |
| Không `Close` kết quả trong `Events.each` | **Không bài nào** |

Dòng cuối đáng nhớ: bài một kết nối không bắt được lỗi giữ kết nối ClickHouse, vì kết quả nhỏ thì driver đã đọc hết và trả kết nối trước khi ta duyệt. Nó chỉ canh chắc phía PostgreSQL.

## 6. Tự kiểm

1. Sự kiện xảy ra 25 giờ trước, kho nhận bây giờ. Nó có vào cảnh báo không?

<details><summary>Trả lời</summary>

Có. `ingest_time` là bây giờ nên nằm trong `[M − 2 phút, C)`; giờ của nó chưa quá 96 giờ nên cửa sổ của nó được tính lại.
</details>

2. Đồng hồ máy ClickHouse chạy nhanh 10 giây. Người trực thấy gì, và chỉnh giờ xong mất gì?

<details><summary>Trả lời</summary>

Log ERROR `rule run skipped: fix the clock`, `siem_detect_runs_total{result="clock_skew"}` tăng, `rule status` ghi `clock_skew`, tuổi mốc tăng. Chỉnh xong không mất gì: mốc đứng yên nên lần chạy kế xét đủ khoảng đã bỏ.
</details>

3. Vì sao câu dời mốc đứng đầu giao dịch chứ không cuối?

<details><summary>Trả lời</summary>

Để chủ cũ (sai thế hệ) dừng trước khi chạm bảng cảnh báo, và để dòng luật bị khoá trong lúc ghi nên không bản nào nhận chen vào. Đúng sai thì như nhau vì cùng một giao dịch.
</details>

4. `err` trả về từ `query.Run` là `context.Canceled`. Vì sao chưa đủ để quyết định làm gì?

<details><summary>Trả lời</summary>

Nó không phân biệt mất quyền với đang tắt. `attempt` hỏi `context.Cause(leaseCtx)`: `ErrLeaseLost` thì không trả quyền (dòng là của chủ mới), còn tắt thì trả quyền để bản khác chạy ngay.
</details>
