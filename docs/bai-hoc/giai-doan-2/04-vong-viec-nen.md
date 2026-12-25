# Bài 04. Vòng việc nền

## 1. Ticket này làm gì

`jobs` có thêm một vòng việc nền. Muốn thêm một việc chạy lặp lại thì khai tên, chu kỳ và một hàm; vòng này lo phần còn lại: hai bản `jobs` thì chỉ một bản làm, chết giữa chừng thì bản khác nhận tiếp, sập liên tục thì lùi dần, và mọi kết quả nằm ở bảng `siem.job_state`. Việc đầu tiên là `retention-check`: mỗi ngày so số ngày giữ log đã khai với số ngày mà kho thật sự áp dụng.

```sh
eval "$(make -s lab-env)"
bin/siemctl retention show -config deploy/lab/siem.yaml
# LỚP   KHAI      LOG MỚI NHẤT GIỮ   TTL CỦA BẢNG
# 0     90 ngày   chưa có log        có
#
# Kiểm hằng ngày: lần cuối 2026-12-25T07:07:46Z, không thấy sự cố
```

## 2. Đi theo một đầu vào

Đầu vào: dòng `retention-check` mà một tiến trình vừa chết để lại. Đây là số thật khi chạy trên lab ngày 25/12/2026.

```text
lease_epoch = 2   lease_owner = 'ma'   started_at = 07:07:50   crashes = 0
```

Tiến trình mới tên `lab` khởi động. `Runner.Run` gọi `prepare`, rồi mỗi việc một goroutine chạy `loop`:

```go
g, sent, ok := r.acquire(ctx, log, job)
// nhịp 1: quyền của 'ma' còn hạn 2 giây   → 0 dòng → ok = false → chờ 5 giây
// nhịp 2: quyền đã hết hạn                → 1 dòng → ok = true
```

Nhịp 2, câu `acquireJob` làm bốn thứ trong một `UPDATE`:

```sql
lease_epoch = j.lease_epoch + 1                      -- 2 → 3
crashes = j.crashes + (j.started_at IS NOT NULL)::int -- 0 → 1: dấu "đang chạy" còn đó, tức lần trước chết giữa chừng
started_at = now()                                    -- đóng dấu cho lần này
RETURNING …, old.started_at IS NOT NULL               -- true → g.crashed
```

```text
WARN background job stopped mid-run last time, running it again  job=retention-check crashes=1
```

Rồi `run`:

```go
held, stop := Keep(ctx, sent, …)     // gia hạn mỗi 10 giây (bài 02)
out, err := job.Run(held, h)         // 20 ms → out.Problems rỗng, err = nil
stop()                               // thôi gia hạn; held huỷ
end.detail, err = json.Marshal(…)    // "{}"
result, end.ok, end.next = "ok", true, job.Period // 24 giờ
```

Nhánh `ErrLost`, nhánh `ctx.Err() != nil` và nhánh lỗi **không** chạy. Cuối cùng `settle` ghi:

```sql
UPDATE siem.job_state SET last_ok_at = now(), crashes = 0, started_at = NULL, next_run_at = now() + '24 h' …
WHERE job = 'retention-check' AND lease_epoch = 3   -- 1 dòng
```

```text
lease_epoch = 3   crashes = 0   started_at = NULL   last_ok_at = 07:07:57
siem_job_runs_total{job="retention-check",result="ok"} 1
```

Lúc tắt bằng SIGTERM, `r.wait` trả `false`, goroutine thoát, `wg.Wait()` về, mã thoát 0.

## 3. Khái niệm Go mới

**Tắt êm một nhóm goroutine: `WaitGroup.Go`.**

```go
var wg sync.WaitGroup
for _, j := range r.cfg.Jobs {
	wg.Go(func() { r.loop(ctx, j) })
}
wg.Wait()
```

`wg.Go` có từ Go 1.25, gộp `Add(1)`, `go` và `defer Done()`. `Run` chỉ về khi mọi goroutine đã về; nhờ vậy `Close` đóng pool mà không ai còn dùng. Trong NestJS, `onModuleDestroy` chạy khi có tín hiệu, còn `setInterval` của bạn dừng hay chưa thì tự lo.

**Dọn dẹp bằng context không bị huỷ theo.** Lúc tắt, `ctx` đã huỷ, mà chính lúc đó cần một câu SQL để nhả quyền:

```go
sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
```

`WithoutCancel` giữ giá trị của `ctx`, bỏ việc huỷ; `WithTimeout` đặt lại một hạn, để PostgreSQL chết không giữ tiến trình mãi. [Bài 05 của giai đoạn 0](../giai-doan-0/05-tat-em.md) nói kỹ hơn.

**`recover` có kết quả đặt tên.** Panic trong `job.Run` đi thẳng qua phần còn lại của `run`, chỉ các `defer` còn chạy. Hàm khai `(end *ending)`, nên `defer` sửa được thứ sẽ trả về:

```go
defer func() {
	if p := recover(); p != nil {
		result, end.crash, end.kind = kindPanic, true, new(kindPanic)
	}
}()
```

`recover` chỉ có tác dụng khi gọi **trực tiếp** trong hàm được `defer`, và chỉ với panic của cùng goroutine. Vì vậy một việc tự mở goroutine mà panic trong đó thì vẫn giết cả tiến trình. `try/catch` của TypeScript cũng không bắt được lỗi ném ra từ một callback đã lên lịch riêng.

**Giao dịch có kiểm thế hệ.** `Held.Tx` nhận một hàm và gói nó trong giao dịch:

```go
return pgx.BeginFunc(ctx, h.db, func(tx pgx.Tx) error {
	tag, err := tx.Exec(ctx, holdJob, h.job, h.epoch) // SELECT … AND lease_epoch = $2 … FOR UPDATE
	// …
	if tag.RowsAffected() == 0 {
		return ErrLost // trả lỗi thì BeginFunc ROLLBACK
	}
	return f(tx)
})
```

Kiểu `Held` để ba trường `db`, `job`, `epoch` ở chữ thường: gói khác không có cách nào ghi mà quên kiểm thế hệ. `FOR UPDATE` giữ dòng tới `COMMIT`, nên giữa lúc kiểm và lúc ghi không ai nhận được quyền.

**`TestMain`** là hàm chạy thay cho phần khởi động của tệp test. Bài kill -9 cần một tiến trình thật để giết: nó chạy lại chính tệp test (`os.Args[0]`) với một biến môi trường, và `TestMain` thấy biến đó thì đóng vai `jobs` thay vì chạy test.

## 4. Vì sao không làm cách khác

- **Cron của máy, hay `time.Ticker` trong mỗi việc.** Hai bản `jobs` thì chạy hai lần, và không ai biết lần cuối tốt là khi nào.
- **Advisory lock của PostgreSQL.** Nhả tự động khi mất kết nối, nghe tiện; nhưng kết nối đứt mà tiến trình vẫn đang làm thì hai bản cùng làm, và không có số thế hệ để chặn câu ghi muộn.
- **Một goroutine chạy lần lượt mọi việc.** Ít mã hơn. Xuất bù cả ngày log mất hàng chục phút, và suốt lúc đó không ai đối soát.
- **Để panic giết tiến trình** như Go vẫn làm. Một việc phụ hỏng sẽ kéo theo mọi luật, 5 phút một lần, cho tới khi có người sửa.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Bỏ `lease_epoch = $2` trong `holdJob` | `TestHeld_StaleEpochWritesNothing_INV14`: `Tx của chủ cũ = <nil>, muốn ErrLost`, và dòng "a mất quyền" vẫn được ghi |
| `finishJob` luôn đặt `request = NULL` | `TestAsk_DuringRun`: yêu cầu đặt giữa lượt biến mất, không bao giờ chạy |
| `settle` dùng `ctx` thay cho `WithoutCancel(ctx)` | `TestRunner_ShutdownReleases`: tắt xong quyền vẫn bị giữ, lần sau bị đếm là sập |
| `crashJob` xoá `started_at` | `TestRunner_PanicCountsAsCrash_T17`: việc panic chạy 8 lần trong lúc chờ, muốn 2 |

## 6. Tự kiểm

1. Tiến trình bị `kill -9` lúc giữ quyền. Ai nhả quyền?
   <details><summary>Đáp</summary>Không ai. Quyền tự hết hạn sau 30 giây. Bản có tên cố định (<code>instance</code>) khởi động lại thì tự bỏ hạn quyền mang tên mình, khỏi chờ.</details>
2. Vì sao `started_at` được giữ lại sau panic nhưng bị xoá sau một lỗi thường?
   <details><summary>Đáp</summary>Nó là dấu "dừng giữa chừng". Lỗi thường là việc đã tự báo lỗi, thử lại theo <code>Retry</code>. Panic thì chưa biết nó làm tới đâu, nên lùi như một lần sập: ngay, 5 phút, 30 phút, 6 giờ.</details>
3. PostgreSQL chết đúng lúc việc vừa xong. Kết quả đi đâu?
   <details><summary>Đáp</summary><code>settle</code> trả lại <code>end</code>, <code>loop</code> giữ trong <code>owed</code> và ghi lại ở nhịp sau. Nếu trong lúc đó bản khác đã nhận quyền thì câu ghi trúng 0 dòng và bị bỏ, đúng như phải thế.</details>
4. Hạn khai sửa tay bằng `psql` thì bị báo ngay, còn đổi bằng `siemctl retention set` thì một giờ sau mới xét. Vì sao?
   <details><summary>Đáp</summary><code>set</code> đặt <code>changed_at</code>. Log nhận trước mốc đó cộng một giờ giữ hạn cũ là đúng. Sửa tay không đặt mốc, nên dòng mới nhất bị so ngay với số mới.</details>
