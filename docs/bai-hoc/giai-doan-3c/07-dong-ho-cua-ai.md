# Bài 07: Đồng hồ của ai

Ticket [07](../../../.scratch/giai-doan-3c/issues/07-ban-dang-song.md). Mã: `internal/live/`, `internal/app/live.go`, và `standing` trong `internal/platform/kafkax/fill.go`. Thiết kế: [LLD 15b](../../thiet-ke/15b-nhip-song-va-han-muc.md) mục 3.1 tới 3.3.

## 1. Ticket này làm gì

Mỗi tiến trình `ingest`, `normalizer`, `jobs` ghi một dòng nhịp vào PostgreSQL mỗi 5 giây rồi đếm các dòng còn mới hơn 15 giây. Nhờ vậy ai cũng biết loại nào đang có mấy bản. Con số đó hiện có một người dùng: khi Kafka không trả lời câu hỏi "hàng đợi đầy bao nhiêu", mỗi bên ghi nhân phần mình với số bên đang cùng ghi. Ticket 08 sẽ dùng nó để chia hạn mức.

```sh
make lab-up
go test -race -count=1 -v -tags integration -run TestE2E_LiveInstances_INV15 ./internal/e2e
#     live_test.go:48: giết một ingest: hai bản kia đếm 2 sau 18.9s
#     live_test.go:78: tắt êm một ingest: hai bản kia đếm 2 sau 3.9s
curl -s 127.0.0.1:9464/metrics | grep siem_live_
```

Đếm thì dễ. Phần khó là lúc **không** nên tin số vừa đếm.

## 2. Đi theo một đầu vào

Ba `ingest` đang chạy, N = 3. Giây 0 PostgreSQL chết. Giây 60 nó sống lại, và đúng lúc đó một `ingest` bị giết. Các số dưới đây là của bản thứ nhất, in ra từ bài chạy bằng đồng hồ giả.

```go
// internal/live/live.go, beat
now, counts, err := c.board.beat(beatCtx, c.me, !c.joined) // giây 2, 7, … 57: err = "postgres is down"
if ctx.Err() != nil {                                      // không: tiến trình không đang tắt
	return
}
if err != nil {                                            // vào đây cả 12 nhịp
	c.tally.fail()                                         // N vẫn 3; chuỗi đọc đứt
	if !c.failing {                                        // chỉ nhịp đầu: một dòng WARN, không phải mười hai
		// …
	}
	c.failing = true
	return
}
```

Giây 62, nhịp đầu tiên thành công. Bản này vừa ghi dòng của mình, còn dòng của bản kia đã 65 giây tuổi:

```go
// internal/live/tally.go, observe            now = giây 62, counts[0] = 1
if gap := now.Sub(t.last); t.since.IsZero() || gap < 0 || gap > maxGap { // since rỗng vì fail → vào
	t.since = now                             // chuỗi mới bắt đầu ở giây 62
}
t.last = now
steady := now.Sub(t.since) >= shrinkWait      // 0 giây >= 15 giây → false
for i, c := range counts {
	c = max(c, 1)                             // 1
	if c > t.n[i] || steady {                 // 1 > 3 sai, steady sai → KHÔNG vào
		t.n[i] = c                            // N vẫn 3: đúng, vì bản kia còn sống, chỉ chưa kịp ghi
	}
}
```

Các nhịp sau:

| Giây | Đếm được | Chuỗi đọc dài | N |
|---|---|---|---|
| 62 | 1 | 0 giây | 3 |
| 67 | 2 | 5 giây | 3 |
| 72 | 2 | 10 giây | 3 |
| 77 | 2 | 15 giây, `steady` đúng | **2** |

Tăng thì khác: một bản mới xuất hiện là `c > t.n[i]` đúng, N tăng ngay ở nhịp đó.

Con số đi tiếp vào `Fill`. Topic giữ 100 MB một partition, mất số đo, bản thứ ba ghi hết phần mình rồi chết:

```go
// internal/platform/kafkax/fill.go, standing (của bản thứ nhất, sau khi live đã nói N = 2)
writers = max(f.cfg.Writers(), 1)               // 2
p.writers = max(p.writers, writers)             // max(3, 2) = 3: nhớ N lớn nhất từ lần đo cuối
own := int64(p.writers) * (p.written - p.base + buffered) // 3 × 30 MB = 90 MB → chạm 90%, dừng
```

Ba phần 30 MB cộng lại là 90%. Nếu nhân với 2 thì hai bản còn lại mỗi bản ghi tới 45 MB, cộng 30 MB của bản đã chết: 120 MB vào một chỗ chỉ giữ 100.

## 3. Khái niệm Go mới

### Đồng hồ nào đo khoảng nào

`time.Now()` của Go mang hai số: giờ treo tường và một số đếm đơn điệu. `time.Since` dùng số đơn điệu, nên ai đó chỉnh giờ máy cũng không sai. Nhưng trên Linux số đó **đứng lại khi máy ngủ**: thức dậy, tiến trình thấy mới qua 5 giây, trong khi cả thế giới đã qua một giờ. `Date.now()` của JavaScript thì ngược lại: thấy một giờ, và cũng sai theo mỗi lần chỉnh giờ.

Vì vậy tuổi của nhịp và độ dài của chuỗi đọc đều đo bằng `now()` của PostgreSQL, lấy trong chính câu đếm. Ba chuyện khác nhau (PostgreSQL chết, máy ngủ, đồng hồ bị chỉnh) cùng hiện ra thành một thứ: một khoảng hở giữa hai lần đọc.

Ngược lại `siem_live_read_age_seconds` dùng `time.Since`, vì nó hỏi "tiến trình này chờ bao lâu rồi", và lúc đó PostgreSQL đang không trả lời để mà hỏi giờ.

### `testing/synctest` cho chuyện chỉ xảy ra sau 15 giây

Cơ chế đã có ở [bài 24 giai đoạn 0](../giai-doan-0/24-synctest.md). Ở đây nó đáng giá ở chỗ kiểm được câu "**không lúc nào**":

```go
// internal/live/live_internal_test.go, stays
for begin := time.Now(); time.Since(begin) < d; time.Sleep(100 * time.Millisecond) {
	synctest.Wait()   // mọi vòng nhịp đã làm xong phần việc của mốc giờ này
	// … đòi Live đúng bằng want
}
```

Ba phút, mỗi 100 ms một lần, cho bốn chuyện: cả bài xong trong chưa tới một giây. Bẫy: PostgreSQL thật không chạy trong `synctest` được, vì goroutine chờ mạng không bao giờ "đứng yên". Nên vòng nhịp chỉ biết interface `board`; bài này đưa một bảng giả vào, còn câu SQL thật có `TestLive_Postgres`, và tiến trình thật có bài e2e.

### `sync.OnceFunc`

```go
c.leave = sync.OnceFunc(func() { close(c.leaves) })
```

Đóng một kênh hai lần là panic. `OnceFunc` trả một hàm gọi bao nhiêu lần cũng chỉ chạy một lần, nên `Leave` không cần người gọi nhớ gì. `Run` nghe kênh đó trong một goroutine nhỏ và huỷ `context` của nhịp đang chạy: PostgreSQL treo thì việc xoá dòng không phải đợi nhịp hết hạn.

### Hàm làm tham số thay cho một gói

`kafkax.FillConfig.Writers` là `func() int`. `kafkax` không biết con số từ đâu ra, và `ingest` không kéo `pgx` vào (`depguard` sẽ đỏ). NestJS làm việc này bằng một provider có token; ở đây chỉ là một closure do `app` viết. Hàm được gọi khi `Fill` đang giữ khoá, nên nó không được chặn: `Live` chỉ đọc `atomic.Int64`, 2,6 ns, không cấp phát.

## 4. Vì sao không làm cách khác

- **Giảm ngay như tăng.** PostgreSQL vừa sống lại thì cả ba bản cùng thấy mình cô đơn trong vài giây, và cả ba cùng nhận đủ hạn mức: gấp ba, đúng lúc hệ vừa hồi phục.
- **N hiện tại khi mất số đo.** Phần của bản đã chết vẫn nằm trong Kafka mà không ai còn đếm. Phá mã như vậy thì hai ca của bài thử ra 102,5% và 107,5%, và đó là số còn lại sau khi Kafka đã xoá bớt log chưa đọc.
- **Mượn pool của bản chụp nguồn.** Một lượt đọc trọn bảng nguồn có hạn 4 giây. Nhịp xếp hàng sau nó thì trễ, và trễ nhịp nghĩa là các bản khác đếm thiếu mình.

## 5. Thử phá

Đã tự thử cả ba:

1. `internal/platform/kafkax/fill.go`, đổi `p.writers = max(p.writers, writers)` thành `p.writers = writers`. Đỏ: `TestFill_LiveWriters_TD37`, hai ca có bản chết sau khi đã ghi hết phần mình.
2. `internal/live/tally.go`, bỏ `|| gap > maxGap`. Đỏ: `TestLiveCount_NoDropRightAfterRecovery`, ca cả ba tiến trình đứng hình 60 giây và ca giờ PostgreSQL nhảy tới. Ca PostgreSQL chết vẫn xanh, vì `fail` đã làm đứt chuỗi.
3. `internal/live/live.go`, đổi `c.beat(beats)` thành `c.beat(ctx)`. Đỏ: `TestLiveCount_LeaveCutsHungBeat`.

## 6. Tự kiểm

1. Một bản bị `kill -9` thì vì sao mất tới 20 giây, không phải 15, các bản kia mới biết?

<details><summary>Đáp án</summary>Dòng của nó hết hạn sau 15 giây, nhưng các bản kia chỉ nhìn bảng mỗi 5 giây. Xấu nhất là vừa nhìn xong thì dòng hết hạn.</details>

2. Bật lại `ingest` khi PostgreSQL đang chết. N lấy ở đâu, và vì sao tệp cũ cả tuần vẫn được dùng?

<details><summary>Đáp án</summary>Từ <code>state_dir/live.json</code>. Không có tệp thì chỉ còn cách đoán là 1, tức coi như mình là bản duy nhất, và đó là hướng nhận dư. Số cũ gần sự thật hơn, và PostgreSQL trả lời được 15 giây là nó được sửa.</details>

3. Vì sao ghi nhịp và đếm nằm trong một giao dịch?

<details><summary>Đáp án</summary>PostgreSQL chỉ còn đọc được (bản dự phòng, hết đĩa) thì câu đếm vẫn chạy, trong khi không bản nào ghi được nhịp. Tách ra thì sau 15 giây mọi bản đếm được 0. Chung giao dịch thì cả nhịp hỏng, và N giữ nguyên.</details>

4. Vì sao `record` đặt lại `p.writers` về 0?

<details><summary>Đáp án</summary>Vừa đo được thì phần của mọi bên, kể cả bên đã chết, nằm trong số đo rồi. Giữ số 3 thì sau một lần mất bản, hai bên còn lại dừng sớm một phần ba ở mọi lần mất số đo về sau (<code>TestFill_WritersForgottenAfterMeasure</code>).</details>
