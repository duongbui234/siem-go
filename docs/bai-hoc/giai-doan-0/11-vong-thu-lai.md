# Bài 11. Vòng thử lại: `select`, `time.Timer` và giãn cách tăng dần

## 1. Ticket này làm gì

`event-sink` giờ hỏi kho trước khi đọc bản ghi nào: đúng database, đúng bản cài, bảng nhân bản và có đủ ba cấu hình fsync. Sai thì thoát và nói đang có gì, cần gì. Kho chưa trả lời thì chờ rồi hỏi lại, không thoát. Kèm theo là [runbook](../../van-hanh/keeper-mat-du-lieu.md) cho lúc Keeper của ClickHouse mất dữ liệu.

Thử trên lab bằng cách tắt một cấu hình fsync rồi chạy `event-sink` (nhớ đặt lại `= 1` sau đó):

```bash
docker compose -p siem-go-lab -f deploy/lab/compose.yaml exec clickhouse clickhouse-client -u siem_lab --password lab-only-clickhouse \
  -q "ALTER TABLE siem.events MODIFY SETTING fsync_after_insert = 0"
SIEM_SINK_CLICKHOUSE_PASSWORD=lab-only-clickhouse go run ./cmd/siem-go -config deploy/lab/siem.yaml -target event-sink
```

```text
siem-go: target event-sink: table siem.events lacks fsync_after_insert = 1, it has: ReplicatedMergeTree(…) … SETTINGS storage_policy = 'siem_hot', ttl_only_drop_parts = 1, fsync_after_insert = 0, fsync_part_directory = 1, …
```

## 2. Đi theo một đầu vào

Đầu vào: bảng lab ở trên, kho đang chạy. `Run` trong `internal/sink/service.go` gọi `checkStore` trước `consume`:

```go
// internal/sink/check.go, checkStore
for backoff := checkMinBackoff; ; backoff = min(backoff*2, checkMaxBackoff) { // backoff = 1s
	qctx, cancel := context.WithTimeout(ctx, checkTimeout) // một lần hỏi tối đa 10s
	info, err := inspect(qctx, row.Table)                  // info.Engine = "ReplicatedMergeTree(…) … fsync_after_insert = 0, …"
	cancel()                                               // info.Installs = [7a1e4c52-…], err = nil
	if ctx.Err() != nil {                                  // chưa ai tắt → không vào
		return nil
	}
	if err == nil {                                        // vào nhánh này
		s.deps.succeeded(ctx, writer.ClickHouse)           // chưa có sự cố nào → không log gì
		return verifyStore(info, s.cfg.ClickHouse.Database, uuid.UUID(s.cfg.Gate.ID()))
	}
	// … phần thử lại, lần này không chạy
}
```

`inspect` là `chquery.(*Inserter).Inspect`: một câu đọc `engine_full` trong `system.tables`, một câu đọc `install`. Sau đó `verifyStore`, một hàm thuần:

```go
switch {
case info.Engine == "":                                        // có bảng → không
case len(info.Installs) == 0:                                  // có 1 mã → không
case len(info.Installs) > 1 || info.Installs[0] != own:        // trùng mã bản cài → không
}
var missing []string
if !strings.HasPrefix(info.Engine, "Replicated") {             // "ReplicatedMergeTree…" → không vào
	missing = append(missing, "a Replicated engine")
}
for _, name := range fsyncSettings {                           // 3 tên
	if !regexp.MustCompile(`\b` + name + ` = 1\b`).MatchString(info.Engine) {
		missing = append(missing, name+" = 1")                 // chỉ fsync_after_insert vào đây
	}
}
if len(missing) > 0 {                                          // missing = ["fsync_after_insert = 1"]
	return fmt.Errorf("table %s.%s lacks %s, it has: %s", …)   // Run trả lỗi này, chương trình thoát mã 1
}
```

`consume` không được gọi, nên chưa bản ghi nào được đọc hay commit.

Đầu vào thứ hai: kho đang khởi động lại. `inspect` trả `connection refused`, `errclass.Of` xếp nó là `Transient`, và vòng lặp chờ:

```go
s.deps.failed(ctx, writer.ClickHouse, err, backoff) // log WARN, /readyz vẫn 200, thân ghi clickhouse "down" (bài 23)
t := time.NewTimer(backoff)
select {
case <-ctx.Done(): // có lệnh tắt → trả ngay
	t.Stop()
	return nil
case <-t.C:        // hết giờ chờ → sang vòng sau, backoff gấp đôi
}
```

Các lần hỏi rơi vào giây 0, 1, 3, 7, 15, 31, 61, 91: khoảng cách 1, 2, 4, 8, 16, rồi đều 30 giây. Đúng dãy này được kiểm trong `TestCheckStore_BacksOffAndStops`.

## 3. Khái niệm Go mới

### `select` chờ nhiều thứ một lúc

`select` đứng chờ tới khi **một** trong các kênh có giá trị. `ctx.Done()` là một kênh bị đóng khi có lệnh huỷ, nên đặt nó cạnh bất kỳ việc chờ nào là có đường thoát khi tắt.

So với TypeScript: gần với `await Promise.race([sleep(ms), aborted(signal)])`. Khác ở chỗ `select` không tạo promise nào và không để lại việc chạy dở phía sau.

Bẫy: nhiều nhánh cùng sẵn sàng thì Go **chọn ngẫu nhiên**, không theo thứ tự viết. Vì vậy `checkStore` còn hỏi `ctx.Err()` ngay sau lần hỏi kho: lỗi do chính việc tắt gây ra (câu hỏi bị huỷ) không được coi là lỗi kho.

### `time.Timer` thay cho `time.Sleep`

`time.Sleep(d)` không huỷ được: goroutine ngủ đủ `d` rồi mới làm gì khác. `time.NewTimer(d)` cho một kênh `t.C` nhận giá trị sau `d`, nên đưa được vào `select`. `t.Stop()` hẹn giờ lại khi không cần nữa. Từ Go 1.23, timer không còn ai giữ thì được dọn dù chưa `Stop`, nên đây là nói rõ ý hơn là chống rò.

### Giãn cách tăng dần

`backoff = min(backoff*2, checkMaxBackoff)` nằm ở phần sau của `for`. Kho vừa khởi động lại thì thấy sau một hai giây; kho chết cả giờ thì chỉ bị hỏi 2 lần mỗi phút. Trần quan trọng: không có nó, sau mười phút chết, lần hỏi kế cách lần trước tám phút, và kho sống lại mà `event-sink` vẫn ngủ.

Vòng ghi ở `internal/sink/writer/writer.go` còn thêm `jitter` (chờ ngẫu nhiên trong khoảng nửa tới đủ) để nhiều bản `event-sink` không thử lại cùng một lúc. Câu kiểm lúc khởi động chỉ là hai câu đọc nhỏ nên không cần.

### Một hạn cho mỗi lần thử

`context.WithTimeout` tạo lại trong từng vòng, và `cancel()` gọi ngay sau câu hỏi. Đừng viết `defer cancel()` trong vòng lặp: `defer` chạy khi **hàm** trả về, không phải khi hết vòng, nên chúng dồn lại.

### Đồng hồ giả để test một phút trong một phần nghìn giây

`synctest.Test` chạy hàm trong một "bong bóng" có đồng hồ riêng: khi mọi goroutine trong đó đang chờ, đồng hồ nhảy tới hẹn giờ gần nhất. `time.Sleep(100 * time.Second)` trong test tốn gần như không thời gian thật. Vì thế `checkStore` nhận câu hỏi kho qua tham số `inspect`: test đưa vào một hàm giả, không cần ClickHouse.

## 4. Vì sao không làm cách khác

**Kho chưa trả lời thì thoát, để Compose hay systemd khởi động lại.** Ít mã hơn. Nhưng sau mất điện, mọi thứ cùng khởi động và ClickHouse thường sẵn sàng sau cùng: `event-sink` sẽ chết đi sống lại liên tục, log đầy lỗi giả, và mỗi lần lại rời rồi vào nhóm Kafka. Chỉ lỗi **không** tạm thời (câu hỏi sai, lược đồ lạ) mới đáng thoát, vì chờ không sửa được nó. Sai mật khẩu kho từng bị xếp vào loại này; từ ticket 17 của giai đoạn 1 nó là tạm thời, vì người trực sửa được ở máy chủ mà không phải khởi động lại gì.

**Không kiểm gì, để INSERT đầu tiên tự lỗi.** Nhầm database thì INSERT đúng là lỗi. Nhưng gắn nhầm ổ của bản cài khác thì INSERT **thành công**, dữ liệu hai tổ chức trộn vào nhau. Thiếu fsync cũng thành công, cho tới lần mất điện đầu tiên.

## 5. Thử phá

Đã chạy thử, rồi trả mã về như cũ.

1. Trong `checkStore`, thay cả khối `select` bằng `time.Sleep(backoff)`. `TestCheckStore_BacksOffAndStops` đỏ: `tắt phải chờ 21s, muốn trả ngay`.
2. Đổi `min(backoff*2, checkMaxBackoff)` thành `backoff *= 2`. Cùng test đỏ: `hỏi kho lúc [0s 1s 3s 7s 15s 31s 1m3s]`.
3. Bỏ nhánh `errclass.Of(err) != errclass.Transient`. `TestCheckStore_PermanentErrorExits` không bao giờ kết thúc: chạy với `-timeout 20s` thì `panic: test timed out`.

## 6. Tự kiểm

1. Vì sao phải kiểm `ctx.Err()` sau `inspect`, khi `select` phía dưới đã có `ctx.Done()`?

<details><summary>Đáp án</summary>Huỷ <code>ctx</code> giữa lúc đang hỏi làm <code>inspect</code> trả lỗi <code>context canceled</code>. Lỗi đó không thuộc nhóm <code>Transient</code>, nên thiếu câu kiểm thì một lần tắt bình thường bị báo là lỗi kho và thoát mã 1.</details>

2. Vì sao `verifyStore` tách khỏi `checkStore`?

<details><summary>Đáp án</summary>Phần quyết không chạm mạng nên test được bằng một bảng ca (<code>TestVerifyStore</code>), gồm cả những ca khó dựng thật như bảng install có hai mã.</details>

3. Keeper mất dữ liệu rồi được khôi phục theo runbook. Vì sao có thể có dòng trùng?

<details><summary>Đáp án</summary>Trí nhớ token khối ghi nằm trong Keeper. Khối đã ghi nhưng chưa commit offset được gửi lại, máy chủ không còn nhớ token nên ghi lần nữa. Hai dòng cùng <code>event_id</code>.</details>
