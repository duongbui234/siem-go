# Bài 23. `FOR UPDATE SKIP LOCKED`, gia hạn bằng goroutine, và `testing/synctest`

> Mã đã đổi ở [ticket 02 của giai đoạn 2](../giai-doan-2/02-huy-kem-nguyen-nhan.md): `keepLease`, `backoff`, `ErrLeaseLost`, `ErrLeaseExpired` nay là `lease.Keep`, `lease.Backoff`, `lease.ErrLost`, `lease.ErrExpired`. Cách chạy không đổi.

## 1. Ticket này làm gì

Target `jobs` hết là thân rỗng. Nó đăng ký luật vào `siem.rule_state`, nhận **quyền chạy** từng luật, gia hạn trong lúc chạy, dời **mốc** rồi nhả quyền. Chưa tính cảnh báo: lần "tính" chỉ dời mốc tới giờ hiện tại. Nhiều bản `jobs` cùng chạy thì mỗi luật vẫn chỉ một chủ.

```sh
make run                                   # hay: bin/siem-go -target=jobs -config deploy/lab/siem.yaml
SIEM_POSTGRES_ADMIN_DSN=… bin/siemctl rule status
```

Trên lab:

```text
RULE         VERSION  COVERED_UNTIL         AGE  LAST_OK               ERROR  DISABLED_AT  OWNER
do-mat-khau  1        2026-12-24T18:42:22Z  8s   2026-12-24T18:42:22Z  -      -            -
```

Kiểm nhanh:

```sh
go test -race -tags integration ./internal/detect/...
```

## 2. Đi theo một đầu vào

Một nhịp với một luật `do-mat-khau` (`every: 1m`), bản `jobs` tên `may-1-4242-9f3a…`.

`Scheduler.tick` (`internal/detect/scheduler.go`):

```go
if !s.verified { … s.cfg.Verify(vctx) … }       // nhịp đầu: database đúng bản cài? đúng, đi tiếp
for _, step := range … {s.releasePending,       // không nợ quyền nào
                        s.register,             // INSERT … ON CONFLICT: chèn dòng, mốc = now()
                        s.observe} { … }        // metric tuổi mốc
s.acquire(ctx, done)
    // free = 4 - 0
    // SuspectDue → false                       không luật nào sập dở
    // Acquire → [{RuleID: "do-mat-khau", Epoch: 1, Mark: 09:00:00}]
    // s.start(…)                               running = 1, một goroutine mới
```

Câu nhận quyền (`acquireHealthy` trong `internal/detect/state.go`):

```sql
UPDATE siem.rule_state AS s
SET lease_owner = $4, lease_until = now() + interval '30 seconds', lease_epoch = s.lease_epoch + 1
FROM (SELECT rule_id FROM siem.rule_state
      WHERE … next_run_at <= now() … AND (lease_until IS NULL OR lease_until < now()) AND started_at IS NULL
      ORDER BY next_run_at LIMIT $5
      FOR UPDATE SKIP LOCKED) AS d
WHERE s.rule_id = d.rule_id
RETURNING s.rule_id, s.lease_epoch, s.covered_until
```

Trong goroutine, `Scheduler.attempt`:

```go
leaseCtx, cancel := context.WithCancelCause(ctx)    // huỷ kèm lý do
stop := s.keepLease(leaseCtx, cancel, l, acquired)  // goroutine gia hạn + timer 25 giây
now, held, err := s.cfg.Store.Start(sctx, l)        // started_at = now(); now = 09:01:05
res, err = s.cfg.Evaluator.Evaluate(leaseCtx, …)    // hiện: {CoveredUntil: 09:01:05}
stop()                                              // dừng gia hạn TRƯỚC câu ghi
held, err = s.cfg.Store.Commit(cctx, l, res, rule.Every)
    // … WHERE rule_id AND lease_epoch = 1 AND covered_until = 09:00:00
    // một dòng: mốc 09:01:05, next_run_at = now + 1m, lease_owner NULL
```

**Nhánh không chạy.** Nếu bản này đứng hình quá 30 giây và bản khác đã nhận luật, `lease_epoch` là 2. Mọi câu của bản cũ mang `lease_epoch = 1` trúng 0 dòng: `held = false`, thành `ErrLeaseLost`, và không gì được ghi (INV-14).

## 3. Khái niệm Go và PostgreSQL mới

### `FOR UPDATE SKIP LOCKED`

`FOR UPDATE` khoá các dòng mà câu con chọn. `SKIP LOCKED` bỏ qua dòng người khác đang khoá thay vì đứng chờ. Hai tác dụng khác nhau, đã thử:

| Câu con | 8 bản hỏi cùng lúc |
|---|---|
| không `FOR UPDATE` | một luật vào tay **8** bản |
| `FOR UPDATE` | đúng, nhưng các bản xếp hàng chờ nhau |
| `FOR UPDATE SKIP LOCKED` | đúng, mỗi bản lấy phần không ai khoá |

Đây là cách làm hàng đợi công việc trong PostgreSQL mà không cần thêm Redis hay BullMQ như bên NestJS.

### Gia hạn bằng goroutine, hạn bằng `time.AfterFunc`

```go
expiry := time.AfterFunc(25*time.Second, func() { cancel(ErrLeaseExpired) })
…
case !held: cancel(ErrLeaseLost)
default:    expiry.Reset(leaseValid - time.Since(sent))
```

- Hạn 25 giây là timer **riêng**. Nếu chỉ kiểm trong vòng gia hạn thì câu `UPDATE` treo sẽ treo luôn việc kiểm.
- `context.WithCancelCause` cho `cancel(lý do)`, đọc lại bằng `context.Cause(ctx)`. `ctx.Err()` vẫn chỉ là `context.Canceled`. Giống `AbortController.abort(reason)`.
- **Bẫy:** tính hạn từ lúc **gửi** câu gia hạn, không phải lúc nhận trả lời. Kho đã đặt `lease_until` ở đâu đó giữa hai lúc; lấy lúc sớm hơn thì sai về phía an toàn.

### Một goroutine giữ trạng thái

`running`, `suspectBusy`, `pending` chỉ goroutine của `Run` đụng tới. Goroutine chạy luật báo về qua `done := make(chan finished, maxRuns)`, đệm đủ để không bao giờ chặn. Không cần `sync.Mutex`.

### `testing/synctest`

```go
synctest.Test(t, func(t *testing.T) {
    startScheduler(t, …)
    time.Sleep(40 * time.Second)   // đồng hồ giả: trả về ngay
    synctest.Wait()                // chờ mọi goroutine trong "bong bóng" đứng yên
})
```

Đồng hồ trong bong bóng chỉ chạy khi mọi goroutine đang chờ, nên bài "25 giây không gia hạn được" đo được đúng 25 giây và chạy trong vài mili giây. Gần với `jest.useFakeTimers()`, nhưng không phải tự đẩy từng timer. **Bẫy:** goroutine nào còn sống khi bài xong làm `synctest.Test` panic, nên `startScheduler` tắt và chờ trong `t.Cleanup`.

Bản giả `fakeState` làm đúng nghĩa từng câu SQL. Nó chỉ chứng minh **vòng lập lịch**; SQL được chứng minh riêng trên PostgreSQL thật ở `state_integration_test.go`.

## 4. Vì sao không làm cách khác

- **Khoá advisory của PostgreSQL** giữ suốt lần chạy: mỗi luật đang chạy chiếm một kết nối, và kết nối đứt là mất khoá mà tiến trình không biết. Quyền có hạn với số thế hệ thì câu ghi muộn tự bị từ chối.
- **Bầu một bản làm chủ chạy mọi luật:** bản đó chết thì mọi luật dừng tới khi bầu lại, và thêm bản không san được việc.
- **Để `Commit` không cần `covered_until` trong `WHERE`:** thế hệ đã chặn chủ cũ, nhưng điều kiện trên mốc còn chặn ghi lặp của chính chủ (commit mất phản hồi rồi gửi lại).

## 5. Thử phá

Đều đã thử, rồi trả mã về:

1. Trong `keepLease`, bỏ `expiry.Reset(…)`. Bài "chạy lâu hơn 30 giây vẫn giữ được quyền" đỏ.
2. Trong `acquire`, bỏ nhánh `if s.running > 0 { return nil }`. Bài "luật nghi đến hạn giữa lúc đang chạy thì chờ cạn" đỏ.
3. Trong `tick`, bỏ `s.releasePending`. Bài "trả quyền hỏng thì thử lại" đỏ.
4. Trong `renewLease`, đổi `lease_epoch = $2` thành `lease_epoch >= $2`, bỏ so chủ. `TestStateStore_Epoch_INV14` đỏ (cần `-tags integration`).
5. Trong `acquireHealthy`, bỏ cả `FOR UPDATE SKIP LOCKED`. `TestStateStore_ConcurrentAcquire` đỏ: "luật r39 được cấp cho 8 bản". Chỉ bỏ `SKIP LOCKED` thì vẫn xanh.

Một điều học được khi làm bài: `TestLease_TwoInstances` **không** bắt được đột biến 5, vì hai bản của nó không hỏi đúng cùng lúc. Bài tranh chấp phải ép cho trùng.

## 6. Tự kiểm

1. Vì sao lần chạy tự dừng ở giây 25 trong khi quyền ở kho sống tới giây 30?

<details><summary>Đáp án</summary>

Để dừng **trước** khi bản khác được nhận. Năm giây đó che độ trễ mạng và việc huỷ câu hỏi kho đang chạy. Nếu vẫn lọt, số thế hệ chặn câu ghi.
</details>

2. Sao gia hạn phải dừng trước câu `Commit`?

<details><summary>Đáp án</summary>

`Commit` đặt `lease_owner = NULL`. Một câu gia hạn chen vào ngay sau đó trúng 0 dòng và huỷ context, có thể làm chính câu ghi đang chờ phản hồi báo lỗi dù đã ghi xong.
</details>

3. PostgreSQL chết giữa lần chạy, trả quyền cũng hỏng. Không có `pending` thì sao?

<details><summary>Đáp án</summary>

`started_at` còn đó. Khi quyền hết hạn, lần nhận sau coi luật là "dừng giữa chừng" và cộng `crashes`; hai lần mạng chập như vậy là luật bị lùi 5 phút dù nó không làm sập gì.
</details>

4. Hai bản `jobs` cầm hai bộ tệp khác nhau, một bản còn `version: 1`, bảng đã là 2. Chuyện gì?

<details><summary>Đáp án</summary>

Bản cũ không nhận được luật đó (câu chọn so cả `rule_version`), và log một dòng WARN lúc đăng ký.
</details>
