# Bài 54: Bảng tự gộp `min`, `max`, và mốc không được tự dựng lại

## 1. Ticket này làm gì

`jobs` có thêm việc `first-seen`: mỗi phút gom phần sự kiện mới vào kho thành bảng `siem.first_seen`, ghi mỗi tên miền, IP đích, băm tệp và cặp người với địa chỉ được thấy sớm nhất và muộn nhất lúc nào ([ADR-0061](../../adr/0061-lan-dau-thay-bang-va-lenh-lookup.md), [LLD 14](../../thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.1 tới 3.3). Sự kiện cũ hơn lúc bắt đầu được **gom bù** từ mới về cũ. Lệnh `lookup first_seen_*` để luật đọc bảng này là ticket 55.

```console
$ go test -tags integration ./internal/detect/ -run 'TestFirstSeen'
ok  	github.com/duongbui234/siem-go/internal/detect
```

Cần lab đang chạy. Trên bản cài thật, đọc bảng bằng:

```sql
SELECT kind, key, min(first_seen), max(last_seen) FROM siem.first_seen GROUP BY kind, key
```

## 2. Đi theo một đầu vào

Bốn sự kiện đã nằm trong `events` trước khi việc gom chạy lần đầu, lúc 15:41:13 (các số dưới đây lấy từ một lần chạy thật trên lab):

| Giờ nhận | Trường |
|---|---|
| `12:41:13.002` (gọi là `a`) | `dns_query = "Evil.Example."` |
| `13:41:13.002` (gọi là `b`) | `dns_query = "evil.example"` |
| `13:41:13.002` | `user_name = "Root"`, `src_ip = 10.1.1.1` |
| `13:41:13.002` | `user_name = "root"`, không có địa chỉ |

**Lượt đầu**, trong `FirstSeen.run` (`internal/detect/seen.go`):

```go
st, have, err := f.state(ctx)                  // siem.seen_state chưa có dòng → have = false
now, marked, err := f.store.Status(ctx)        // now = 15:41:13.123 (giờ ClickHouse); marked = false
if !have || !marked {                          // VÀO
	st, err = f.restart(ctx, commit, now, have)  // PostgreSQL: started = live = before = 15:41:13.123; rồi ghi _since/_init
}
// …
upper := st.live.Add(seenStep)                 // 15:51:13.123
if upper.After(now) {                          // VÀO
	upper = now                                  // 15:41:13.123, bằng live
}
if upper.After(st.live) {                      // KHÔNG vào: chưa có gì mới để gom theo giờ vào kho
}
caughtUp := !st.live.Before(now)               // true
if caughtUp && !st.done {                      // VÀO: gom bù
	err = f.backfillSome(ctx, commit, &st, kinds)
}
```

`backfillSome` đi lùi từng lát một giờ theo **giờ nhận**, đáy là sự kiện sớm nhất đang giữ (`a`):

```text
[14:41:13.123, 15:41:13.123)   không có sự kiện
[13:41:13.123, 14:41:13.123)   không có: b = 13:41:13.002 nằm ngay dưới đầu lát
[12:41:13.123, 13:41:13.123)   ba sự kiện giờ b
[12:41:13.002, 12:41:13.123)   sự kiện giờ a; tới đáy → done = true
```

Mỗi lát là hai câu `INSERT … SELECT`. Câu thứ nhất (`GatherKeys`, `internal/storage/seen.go`) tính khoá bằng `seenKey`:

```text
"evil.example"                  → kind domain,  key "evil.example"           (bỏ chấm cuối, viết thường)
"Evil.Example."                 → kind domain,  key "evil.example"           (cùng khoá)
"Root" + 10.1.1.1               → kind user_ip, key "root\x1f::ffff:10.1.1.1"
"root", src_ip = ::             → key "" → bị WHERE kv.2 != '' bỏ
```

Câu thứ hai (`GatherSince`) ghi `_since/<loại>`: lịch sử của loại đó bắt đầu từ sự kiện nào. Nó chạy **sau**: chết giữa hai câu thì `_since` chưa lùi, tức chỉ "chưa biết" lâu hơn, không bao giờ "đã biết" khi khoá chưa vào bảng.

Bảng sau lượt đầu, **trước khi ClickHouse gộp** (mỗi lát ghi một phần riêng):

```text
kind     key                     first_seen          last_seen
domain   evil.example            13:41:13.002        13:41:13.002    ← lát thứ ba
domain   evil.example            12:41:13.002        12:41:13.002    ← lát thứ tư
user_ip  root␟::ffff:10.1.1.1    13:41:13.002        13:41:13.002
_since   domain                  13:41:13.002        …
_since   domain                  12:41:13.002        …
…
```

Hai dòng cho một khoá là bình thường. `AggregatingMergeTree` gộp chúng **lúc nào đó** ở nền, thành một dòng giữ `min(first_seen)` và `max(last_seen)` (kiểu cột `SimpleAggregateFunction(min, …)` nói cách gộp). Vì không biết lúc nào, câu đọc **luôn** `GROUP BY kind, key` với `min`, `max`.

**Lượt thứ hai**: có mốc, nên gom theo giờ vào kho từ `live − 2 phút`. Bốn sự kiện vừa vào kho trong hai phút đó nên được gom **lần nữa**. Kết quả đọc ra không đổi:

```text
kind     key                     rows   min(first_seen)   max(last_seen)
domain   evil.example            2      12:41:13.002      13:41:13.002
user_ip  root␟::ffff:10.1.1.1    2      13:41:13.002      13:41:13.002
```

Đó là cả lý do chọn bảng này: gom trùng, gom lại, chết giữa chừng đều không đổi số (INV-08), nên việc gom không cần "đúng một lần".

Cuối lượt, `Mark` ghi lại `_init` (và `_ready` khi gom bù xong) để TTL không bỏ chúng. Câu này **có điều kiện**:

```sql
INSERT INTO first_seen SELECT … WHERE (SELECT count() FROM first_seen WHERE kind = '_since' AND key = '_init') > 0
```

`_init` là thứ duy nhất nói "bảng này còn nguyên". Nếu bảng bị xoá khi một lượt đang chạy mà câu cuối lượt vẫn ghi vô điều kiện, `_init` sống lại trong bảng rỗng: lượt sau tin lịch sử còn, không gom lại, và mọi giá trị cũ thành "mới". Lỗi này lộ ra khi người viết bài thử phá phần 5: bỏ phép kiểm `marked` mà bài thử cũ vẫn xanh. Nay chỉ `Start` (lúc đặt lại mốc) tạo ra `_init`.

## 3. Khái niệm Go mới

### Gán một struct là chép nó

Lát quá to thì `gather` chia đôi:

```go
first, second := slice, slice                 // hai BẢN CHÉP của struct query.SeenSlice
middle := slice.Range.From.Add(width / 2).Truncate(time.Millisecond)
first.Range.To, second.Range.From = middle, middle
if err := f.gather(ctx, first); err != nil {
	return err
}
return f.gather(ctx, second)
```

Sửa `first.Range.To` không đụng `slice` hay `second`: `Range` là struct nằm **trong** `SeenSlice`, nên được chép theo. TypeScript thì `const first = slice` chỉ chép tham chiếu, phải viết `{...slice, range: {...slice.range}}`.

Bẫy: `slice.Kinds` là một slice Go, và bản chép **dùng chung mảng bên dưới** ([bài 07 giai đoạn 0](../giai-doan-0/07-kieu-rieng.md)). Ở đây không sao vì không ai sửa phần tử.

Đệ quy dừng nhờ sàn: `width <= seenFloor` (10 giây) thì không chia nữa.

### Hỏi context xem ai đã cắt

Một câu gom có hạn 60 giây. Lỗi trả về của thư viện không nói chắc là vì hạn đó hay vì tiến trình đang tắt, nên hỏi chính context:

```go
bounded, cancel := context.WithTimeout(ctx, seenSliceTimeout)
written, err := f.store.GatherKeys(bounded, slice)
timedOut := errors.Is(bounded.Err(), context.DeadlineExceeded) // hạn CỦA CÂU NÀY đã hết
cancel()
// …
switch {
case ctx.Err() != nil:                        // context CHA bị huỷ: đang tắt, đừng chia đôi
	return fmt.Errorf("gather first-seen keys: %w", ctx.Err())
case err != nil:
	if !(timedOut || limited) || width <= seenFloor {
		return err                                // lỗi khác (mất kho, sai quyền): chia đôi không giúp
	}
	split = true
```

Thứ tự hai `case` là quan trọng: tắt tiến trình cũng làm câu lỗi, mà chia đôi lúc đó chỉ kéo dài việc tắt. Giống `AbortSignal.timeout()` của Node, nhưng context con biết cả hạn riêng lẫn việc cha bị huỷ. `limited` là `errors.AsType[*query.LimitError](err)`, bản generic của `errors.As` ([bài 07 giai đoạn 2](../giai-doan-2/07-loi-mang-du-lieu.md)).

### Nhúng con trỏ struct để thay đúng một phương thức trong test

Muốn xoá bảng **giữa** một lượt đang chạy mà không chạm mã thật:

```go
type wipeAfterKeys struct {
	*storage.SeenTable        // nhúng: có sẵn Status, Start, Mark, Counts, …
	wipe func()
}

// GatherKeys ở đây che GatherKeys của SeenTable.
func (w *wipeAfterKeys) GatherKeys(ctx context.Context, slice query.SeenSlice) (uint64, error) {
	written, err := w.SeenTable.GatherKeys(ctx, slice) // gọi bản thật
	// … rồi xoá bảng một lần
}
```

`wipeAfterKeys` thoả `detect.SeenStore` mà chỉ viết một phương thức. Nó **không** phải kế thừa như `extends` của TypeScript: nếu một phương thức của `SeenTable` gọi `GatherKeys` bên trong, nó gọi bản của `SeenTable`, không bao giờ bản che.

## 4. Vì sao không làm cách khác

- **Materialized view trên `events`**: ClickHouse tự ghi `first_seen` trong lúc `event-sink` ghi sự kiện. Không cần việc gom, không trễ. Nhưng view lỗi hay chậm thì **đường ghi sự kiện** lỗi hay chậm theo, và ADR-0061 cấm. `TestSeen_NoMaterializedView` giữ điều đó.
- **`ReplacingMergeTree`**: gộp bằng cách giữ **một** dòng (bản mới nhất). Đúng thứ cần giữ, giờ thấy đầu tiên, sẽ mất.
- **Ghi dòng mốc vô điều kiện**: ít một câu con, nhưng mất bảng giữa lượt thì không bao giờ được phát hiện.

## 5. Thử phá

1. Trong `seenKey` (`internal/storage/seen.go`), bỏ `lower(` của loại `domain`. `TestSeenTable_Keys` đỏ: `số dòng ghi = 5, muốn 4`.
2. Trong `gather` (`internal/detect/seen.go`), đổi `written >= uint64(slice.Limit)` thành `>`. Cả hai ca của `TestFirstSeen_SplitsLargeSlice` đỏ: ghi đúng trần mà không chia là mất khoá.
3. Trong `Mark` (`internal/storage/seen.go`), bỏ điều kiện (truyền `""`). `TestFirstSeen_LostMidRun` đỏ: `lượt đang chạy dựng lại _init … trong bảng vừa mất`.

## 6. Tự kiểm

1. Câu đọc bảng mà quên `GROUP BY` thì sai thế nào?
2. Vì sao lúc đặt lại mốc ghi PostgreSQL **trước** ClickHouse?
3. Vì sao mốc tính theo giờ nhận mà không theo giờ ghi trong log?
4. `live` đứng yên khi một lát lỗi. Lượt sau có ghi trùng không, và có sao không?

<details>
<summary>Đáp án</summary>

1. Một khoá có thể còn vài dòng chưa gộp, mỗi dòng một `first_seen`. Đọc một dòng bất kỳ cho ra giờ muộn hơn thật, và kết quả đổi theo lúc ClickHouse gộp.
2. Chết giữa hai lần ghi thì ClickHouse còn chưa có `_init`, lượt sau đặt lại lần nữa: vô hại. Ngược lại thì có bảng mang `_init` cạnh mốc cũ ở PostgreSQL, và phần lịch sử đã mất không bao giờ được gom lại.
3. Giờ trong log do người gửi viết. Kẻ tấn công khai giờ năm ngoái là tên miền của họ thành "đã thấy từ lâu".
4. Có: khoá đã ghi trước khi lỗi được ghi lại. Không sao, vì bảng gộp `min`, `max`, nên ghi lại cùng sự kiện không đổi số.

</details>
