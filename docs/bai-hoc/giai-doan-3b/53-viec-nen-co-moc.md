# Bài 53: Việc nền chia bước, mốc đi cùng kết quả

## 1. Ticket này làm gì

Danh sách IP xấu có mục mới thì `jobs` tìm mục đó trong 30 ngày sự kiện đã lưu và mở cảnh báo "phát hiện muộn" (**dò lùi**). Nó không phải đường phát hiện thứ hai: nó chạy lại đúng những luật tức thời đang tra danh sách đó ([ADR-0062](../../adr/0062-do-lui-khi-danh-sach-co-muc-moi.md), [LLD 14](../../thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.6).

```console
$ go test -tags integration -run 'TestRetro_ThreeDaysAgo' ./internal/app/
ok  	github.com/duongbui234/siem-go/internal/app
```

Cần lab đang chạy. Bài đó làm đúng câu kiểm của ticket: log có địa chỉ từ ba ngày trước, rồi danh sách mới có thêm địa chỉ ấy.

## 2. Đi theo một đầu vào

150 lần đăng nhập từ `45.9.1.2`, ba ngày trước. Luật `ket-noi-ip-xau` ở chế độ cảnh báo. `ip_xau` bản 1 vừa có `45.9.1.2`.

`Retro.Run` (`internal/detect/retro.go`) chạy mỗi phút, mỗi bảng danh sách một lần gọi `Retro.table`:

```go
st, now, err := r.state(ctx, commit, list.Table) // chưa có dòng → tạo: scanned 0, target 0
if st.target == 0 {
	if list.Version <= st.scanned {              // 1 <= 0 → không vào
		return nil, false, nil
	}
	if st, now, err = r.retarget(ctx, commit, list); err != nil || st.target == 0 { // target = 1, ready_at = now
		return nil, false, err
	}
}
progress = &RetroProgress{Table: list.Table, Version: st.target, /* … */}
if st.rangeEnd.IsZero() && now.Before(st.readyAt.Add(retroWait)) { // chưa đủ 10 phút → VÀO
	progress.Waiting = RetroWaitVersion
	return progress, false, nil                  // lượt 1: {ip_xau 1 0 0 "version"}
}
```

Mười phút sau (bài thử lùi mốc 11 phút cho khỏi chờ), lượt đó đi tiếp: `eligible` trả `["ket-noi-ip-xau"]`, `retroBegin` chốt danh sách luật và `range_end = target_ready_at + 10 phút`. Từ đây là 1 luật × 30 ngày = 30 bước:

```go
for st.steps < len(st.rules)*RetroDays {      // 0 < 30
	if time.Since(started) >= r.budget {      // 50 giây một lượt; ở đây cả 30 bước mất dưới 1 giây
		return progress, true, nil            // true = Again: trả quyền, gọi lại ngay
	}
	late, err := r.overdue(ctx)               // có luật theo lịch trễ quá 30 giây? không
	// …
	if err := r.step(ctx, commit, st, lists, rules); err != nil {
		return nil, false, err                // bước này không được chốt, lượt sau làm lại
	}
	st.steps++
}
```

Bước số `i` là luật `i / 30`, ngày `i % 30`, mới nhất trước:

```go
id, day := st.rules[st.steps/RetroDays], st.steps%RetroDays // steps 2 → luật 0, day 2
end := st.rangeEnd.Add(-time.Duration(day) * 24 * time.Hour)
span := query.TimeRange{From: end.Add(-24 * time.Hour), To: end} // [end−72h, end−48h): chứa sự kiện ba ngày trước
```

Trong bước, câu của luật được gắn **hai lần**: `planV` với bản đang dò (1), `planW` với bản đã dò (0, một bảng rỗng cùng cột). `query.MatchesExcept` đọc kho bằng `planV` rồi bỏ dòng nào `planW` cũng khớp. Ở đây `planW` không khớp dòng nào, nên còn cả 150. Sau đó `fold` bỏ sự kiện đã có tín hiệu (không có), gom theo thực thể: `count` 150, `signals` 100 cái mới nhất.

Trạng thái sau từng giao dịch, ghi ra lúc chạy:

```text
commit 1   retroBegin    steps_done=0  alerts=0 events=0    tín hiệu trong Kafka: 0
commit 2   bước 0        steps_done=1  alerts=0 events=0    0
commit 3   bước 1        steps_done=2  alerts=0 events=0    0
commit 4   bước 2        steps_done=3  alerts=1 events=150  100   ← cảnh báo ra ở đây
…
commit 32  retroFinish   scanned_version=1, target trống
```

Câu "vì sao" của cảnh báo đó:

```text
… thấy 150 sự kiện có src_endpoint.ip = 45.9.1.2, từ 2026-12-28T14:44:12Z tới 2026-12-28T14:44:13Z,
phát hiện muộn khi dò lại log đã lưu theo danh sách cập nhật lúc 2026-12-31T14:33:13Z, từ nguồn bastion. …
```

Lần sau danh sách lên bản 2 với một địa chỉ nữa, `planW` là bản 1: `45.9.1.2` khớp cả hai nên bị bỏ, chỉ địa chỉ mới còn lại.

## 3. Khái niệm Go mới

### Đưa ranh giới giao dịch vào dưới dạng một hàm

Cả bài này đứng trên một điều: "bước 2 đã xong" và "cảnh báo của bước 2" phải cùng có hoặc cùng không. `detect` không tự mở giao dịch cho việc này mà nhận một hàm:

```go
type Commit func(ctx context.Context, f func(pgx.Tx) error) error
```

`jobs` đưa vào `h.Tx` của [việc nền](../giai-doan-2/04-vong-viec-nen.md): nó khoá dòng quyền chạy trước, nên một bản đã mất quyền không commit được. Bài thử đưa vào một hàm khác, và nhờ đó "giết" được tiến trình ở đúng giây cuối:

```go
return pgx.BeginFunc(ctx, w.app, func(tx pgx.Tx) error {
	if err := f(tx); err != nil {   // việc của bước chạy trọn, kể cả INSERT cảnh báo
		return err
	}
	if w.die != nil {
		return w.die(ctx, tx)       // trả lỗi → BeginFunc ROLLBACK, như chết ngay trước COMMIT
	}
	return nil                      // nil → COMMIT
})
```

So với NestJS: giống việc nhận `dataSource.transaction` làm tham số thay vì gọi nó bên trong service. Kiểu hàm thay được một interface một phương thức, khỏi phải khai thêm lớp.

Trong `commitStep`, việc đầu tiên trong giao dịch là khoá dòng mốc và so lại:

```go
if err := tx.QueryRow(ctx, retroLock, st.table).Scan(&steps, &target); err != nil { /* … */ } // … FOR UPDATE
if steps != st.steps || target != st.target {
	return errStale // ai đó đã làm bước này giữa lúc ta đọc kho và lúc ta chốt
}
```

Đọc kho ClickHouse mất lâu nên nằm **ngoài** giao dịch; câu so này là giá của việc đó.

Tín hiệu thì đã vào Kafka **trước** giao dịch, không rút lại được. Làm lại bước thì ghi lại đúng những mã cũ (`InstantSignalID` tính từ bản cài, luật, sự kiện), và kho giữ một. `TestRetro_Once_INV05` đếm được 4 mã trên 8 lần ghi.

### `errors.AsType`: `errors.As` không cần biến khai trước

Một ngày quá lớn làm kho báo chạm trần. Lỗi đó phải nhận ra được giữa mọi lỗi khác:

```go
if limit, limited := errors.AsType[*query.LimitError](err); limited { // Go 1.26
	if limit.Limit != query.LimitRows {                                // "time" hay "memory"
		if r.strikes[key]++; r.strikes[key] < retroStrikes {           // lần 1, 2: trả lỗi, làm lại
			return err
		}
	}
	return skip(retroLimited, rule, gap(reasonLimit))                  // lần 3: ghi khoảng hở, đi tiếp
}
```

Cách cũ là `var limit *query.LimitError; if errors.As(err, &limit)` ([bài 09](../giai-doan-0/09-protobuf-va-zero-value.md)). Kiểu nằm trong `[…]` thay cho con trỏ tới biến, nên không truyền nhầm được thứ không phải con trỏ. Giống `catch (e) { if (e instanceof LimitError) }`, nhưng đi xuyên được lỗi đã bọc bằng `%w`.

`r.strikes` là một map trong bộ nhớ, khoá là struct `stepAt{table, target, step}`: struct gồm các trường so sánh được thì làm khoá map được.

### `pgx.Batch`: nhiều câu, một lượt đi về

Một bước dò lùi có thể ghi tới hàng trăm nghìn dấu tín hiệu (2.000 cảnh báo × 100). `saveSignals` (`internal/detect/signal.go`) trước đây gửi từng câu; nay xếp cả lô:

```go
batch := &pgx.Batch{}
for _, sig := range signals {
	// …
	batch.Queue(saveSignal, sig.ID[:], sig.RuleID, /* … */).QueryRow(func(row pgx.Row) error {
		// chạy khi kết quả của câu này về, theo đúng thứ tự đã xếp
	})
}
if err := tx.SendBatch(ctx, batch).Close(); err != nil { // gửi một lần; Close chạy các hàm trên
	return nil, 0, fmt.Errorf("record rule signals: %w", err)
}
```

Khác `Promise.all`: các câu vẫn chạy **lần lượt** trên một kết nối, chỉ bỏ được thời gian chờ đi về giữa chúng. Lô rỗng thì hàm trả về sớm.

### Một bẫy khi viết bài thử

Lần chạy đầu, địa chỉ thứ hai không ra cảnh báo. Không phải lỗi dò lùi: bài ghi sự kiện làm hai đợt, mà cả hai dùng chung một token gộp trùng, nên ClickHouse bỏ đợt sau. Đó chính là cơ chế giữ INV-05 cho `event-sink`, quay lại cắn bài thử. `insert` (`internal/app/lookups_integration_test.go`) nay lấy token từ sự kiện đầu của đợt.

## 4. Vì sao không làm cách khác

- **Quét đủ 30 ngày rồi ghi cảnh báo một lần.** Đúng một giao dịch cuối, nhưng kết quả dở phải nằm ở một bảng tạm, và người trực không thấy gì cho tới khi ngày thứ 30 xong. Ở đây ngày mới nhất ra cảnh báo trước; ngày cũ hơn cộng thêm vào đúng cảnh báo đó.
- **Đẩy điều kiện "không khớp bản cũ" xuống ClickHouse.** Một câu phải gắn hai bản của cùng một bảng. Lọc ở Go đủ rẻ vì chỉ còn những dòng đã khớp bản mới.
- **Coi "chưa dò lần nào" là "bản cũ không khớp gì" mà không dựng bảng.** Với luật phủ định (`where NOT x.nguon=*`, "không nằm trong danh sách"), "không khớp gì" và "bảng rỗng" ra hai kết quả ngược nhau: bảng rỗng thì mọi địa chỉ đều "không nằm trong danh sách", cả cũ lẫn mới, nên không có gì mới. `TestMatchesExcept` có ca này.

## 5. Thử phá

1. Trong `Retro.fold` (`internal/detect/retro.go`), đổi `if known[s.ID] {` thành `if false && known[s.ID] {`. `TestRetro_SkipsSignalled` đỏ: `5 tín hiệu được ghi, muốn 2`.
2. Trong câu `candidates` (`internal/alert/alert.go`), xoá `run_kind = 'live' AND`. `TestRetro_NotMergedWithLive` đỏ: `lần khớp thường sau cảnh báo muộn: 2, muốn Created`, tức lần khớp đang diễn ra bị nhét vào cảnh báo muộn.
3. Trong `Retro.commitStep`, đổi `Additive: true` thành `Additive: false`. `TestRetro_Once_INV05` đỏ: `chết 1 lần, muốn 2`, vì bước thứ hai không còn cộng thêm vào số đếm của cảnh báo.

## 6. Tự kiểm

1. `jobs` chết sau khi 100 tín hiệu đã vào Kafka, trước `COMMIT`. Lượt sau có gì khác?
2. Vì sao phải chờ 10 phút sau khi danh sách đổi mới dò?
3. Bản 2 của danh sách tới khi lượt dò bản 1 mới xong 12 trên 30 bước. Chuyện gì xảy ra?
4. Vì sao bản đã dò không được dọn khỏi `siem.lookup_versions`?

<details>
<summary>Đáp án</summary>

1. Không gì khác: `steps_done` chưa tăng nên làm lại đúng bước đó; tín hiệu ghi lại cùng mã; cảnh báo chưa từng được ghi nên giờ mới ghi.
2. Để `matcher` đã dùng bản mới (sự kiện tới sau đó là phần của đường thường), và để người vừa bật danh sách kịp chuyển luật sang chế độ cảnh báo.
3. Lượt bản 1 chạy nốt. Xong thì `scanned_version = 1`, lượt kế đặt đích là bản 2 và chỉ tìm phần bản 2 thêm so với bản 1.
4. Nó là `planW` của lượt kế. Mất nó thì không biết mục nào là mới.

</details>
