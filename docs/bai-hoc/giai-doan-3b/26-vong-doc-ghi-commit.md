# 26. Đọc, khớp, ghi, chờ xác nhận, rồi mới commit

## Ticket này làm gì

Thêm target `matcher`. Nó đọc `events.norm`, thử mỗi sự kiện qua các luật `kind: realtime` đang bật, ghi một tín hiệu vào topic `alert` cho mỗi lần khớp, và chỉ commit offset sau khi Kafka đã xác nhận mọi tín hiệu. Cảnh báo chưa có: `jobs` đọc `alert` ở ticket 27.

```bash
make lab-up
rtk proxy go test -race -count=1 -tags integration ./internal/match/ ./internal/app/ -run 'TestMatch'
```

Bài `TestMatcher_SignalsFromRuleTable` chạy đúng `-target=matcher`: tạo một luật trong bảng, ghi một sự kiện vào `events.norm`, và đọc được tín hiệu ở `alert`.

Một điều chưa có ở ticket này: một luật panic làm **cả tiến trình** tắt, và một luật chậm làm mọi luật chậm theo. Ticket 28 cách ly từng luật ([bài 28](28-recover-quanh-tung-luat.md)).

## Đi theo một đầu vào

Sự kiện của một máy Windows, và ba luật đang bật:

```text
sự kiện: source_id "win-dc01", class_uid 1003, device.hostname "DC-01", src_endpoint.ip 10.0.0.7 (16 byte), src_port 0
luật:    xoa-nhat-ky  class_uid=1003 device.hostname=dc-01
         ssh          class_uid=3002 user.name=root
         moi-lop      process.name=*.exe
```

**Vòng đọc** (`Service.Run` và `Service.handle` trong `internal/match/service.go`):

```go
recs, err := s.cons.PollMax(pctx, batchRecords) // tới 500 bản ghi, chờ tối đa pollWait; rebalance bị giữ từ đây
// …
for i, r := range recs {
	ev, err := s.decode(r)        // đúng phép kiểm của event-sink; sự kiện này qua
	if errors.As(err, &foreign) { // bản cài khác? không
		return …
	}
	events[i] = ev
}
set := s.rules.Current()          // một tập luật cho cả lô
s.guard.use(set)                  // bộ ngắt chuyển theo tập (bài 28)
```

**Sự kiện thành một dòng** (`EventRow` trong `row.go`), đúng dạng chữ mà kho sẽ trả khi tìm:

```go
number(query.FieldClassUID, …)    // "1003"
number(query.FieldSrcPort, 0)     // ""   cổng 0 là "không có", không phải "0"
number(query.FieldSeverityID, 0)  // "0"  mức độ 0 là một giá trị
v[query.FieldSrcIP] = address(…)  // "10.0.0.7": IPv4 bọc trong IPv6 được gỡ
v[query.FieldEventID] = …         // "6576742d303030302d3030302d303031"
```

**Chọn luật rồi khớp** (`Set.match` trong `match.go`):

```go
source := row.Values[query.FieldSourceID]     // "win-dc01"
if source == query.FindingsSource { … }       // không phải tín hiệu do siem-go ghi: đi tiếp
for _, rules := range [2][]*Rule{s.byClass[1003], s.anyClass} {
	// byClass[1003] = [xoa-nhat-ky]; anyClass = [moi-lop]. Luật ssh nằm ở byClass[3002], không được thử.
	for _, r := range rules {
		if (!audit || r.Audit) && eval(r, row) {         // eval gọi r.Plan.MatchRow; xoa-nhat-ky: đúng ("DC-01" = "dc-01", gập A–Z)
			out = append(out, r)                          // moi-lop: sai, không có process.name
		}
	}
}
```

`eval` là tham số để `Service` chen bộ ngắt luật vào ([bài 28](28-recover-quanh-tung-luat.md)); `Set.Match` công khai truyền phép khớp trần.

**Ghi rồi mới commit:**

```go
id := ids.InstantSignalID(s.install, "xoa-nhat-ky", eventID) // 83b571b032a5d6e34bf364d8283c669b
// bản ghi: khoá = id, header kind=signal, thân = Signal{install_id, rule_id, rule_version, event: nguyên văn}
durable, err := s.flush(ctx, p, &out) // chờ Kafka xác nhận; hỏng thì thử lại, không đi tiếp
if !durable { … return nil }          // đang tắt mà chưa bền: bỏ lô, KHÔNG commit
return s.commitBatch(ctx, p, recs)    // giờ mới commit
```

`signal_id` không có giờ hiện tại hay số ngẫu nhiên nào: chỉ mã bản cài, mã luật và mã sự kiện. Chết ngay trước `commitBatch` thì lần sau đọc lại lô, ra đúng `83b5…` lần nữa. Đó là cách `jobs` biết tín hiệu này đã ghi rồi.

**Vị trí commit** (`kafkax.Processed`): với các bản ghi ở partition 3 offset 40, 41 và partition 0 offset 7, nó trả `{partition 3, offset 42}` và `{partition 0, offset 8}`, mỗi cái kèm metadata là giờ (mili giây Unix) của bản cao nhất. Ticket 28 đọc giờ đó để biết khoảng nào bị Kafka xoá trước khi đọc.

## Khái niệm Go mới

### Dùng lại slice bằng `x[:0]`

```go
var hit []*Rule
for i, ev := range events {
	hit = set.match(ev.GetClassUid(), &row, hit[:0], s.eval) // dài về 0, mảng bên dưới giữ nguyên
```

`hit[:0]` là slice dài 0 nhưng cùng mảng, nên `append` ghi đè lên chỗ cũ thay vì xin mảng mới. 500 sự kiện dùng chung một mảng. Trong TypeScript gần giống `hit.length = 0`. Bẫy: nếu ai đó còn giữ `hit` của sự kiện trước, họ sẽ thấy nó bị ghi đè. Ở đây `hit` được dùng hết ngay trong vòng.

`match` nhận slice và trả slice, giống `strconv.AppendInt` của thư viện chuẩn: `append` có thể đổi mảng, nên người gọi phải giữ giá trị trả về.

### Gán cả struct để xoá trường riêng của gói khác

```go
*dst = query.Row{Time: …}
```

`query.Row` có các trường viết thường (`extra`, `fold`, `obj`): bộ nhớ đệm của gói `query` cho đúng một dòng. Gói `match` không nhìn thấy chúng, nhưng gán một giá trị mới cho `*dst` đặt lại tất cả. Nếu chỉ gán `dst.Values[...]`, luật trên sự kiện mới sẽ đọc bản hạ chữ của sự kiện cũ. Người quen TypeScript: không có cách nào làm điều này với `private` từ ngoài lớp.

### Bọc một phương thức để làm hỏng đúng một chỗ

```go
s.produce = o.wrapProduce(s.prod.ProduceEach) // s.prod.ProduceEach là một giá trị hàm, đã gắn s.prod
s.commit = o.wrapCommit(s.cons.CommitPositions)
```

Test truyền `match.WithCommit(...)` trả về một hàm chỉ báo lỗi: đúng cảnh "chết sau khi ghi, trước khi commit", mà không phải giết tiến trình. Giá trị phương thức đã dạy ở [bài 38 của giai đoạn 2](../giai-doan-2/38-bang-cac-chang.md). Sản phẩm không truyền tuỳ chọn nào, nên hàm bọc là hàm đồng nhất.

## Vì sao không làm cách khác

**Matcher ghi cảnh báo thẳng vào PostgreSQL.** Bớt một topic, nhưng PostgreSQL chậm hay chết là việc khớp đứng theo, và tiến trình đọc log của người lạ phải cầm quyền ghi PostgreSQL. Ở đây matcher chỉ có một kết nối **chỉ đọc** (`pgdb.ReadOnly`) để lấy luật, giữ bản chụp trên đĩa, và khớp tiếp được khi PostgreSQL chết.

**Gom hết tín hiệu của lô rồi ghi một lần.** Đơn giản hơn, nhưng 500 sự kiện qua 2.000 luật cùng khớp là một triệu bản ghi, mỗi cái mang cả sự kiện. `flush` ghi đi mỗi khi đủ 1.000 bản hay 8 MiB; offset vẫn chỉ commit ở cuối lô.

**Viết một bộ khớp riêng cho matcher.** Nhanh hơn được, nhưng khi đó "khớp lúc tới" và "tìm lại trong kho" là hai chương trình, và sớm muộn chúng lệch nhau. Matcher dùng chính `match` và `eval` của `query`. Cái phải trả là đo rồi tối ưu trong `query`: 1.000 luật kiểu `*.exe` từng tốn 554 µs mỗi sự kiện; đường tắt cho mẫu `*` và nhớ bản hạ chữ theo dòng đưa về 59 µs (`BenchmarkSet_Match`).

## Thử phá

1. Trong `Service.handle`, gọi `s.commitBatch` **trước** `s.flush` cuối. `TestMatch_NotDurable_INV02` đỏ: "đã commit tới 1 trong lúc alert chưa bền".
2. Trong `address` của `row.go`, đổi `a.Unmap().String()` thành `a.String()`. `TestMatch_SameAsStore_INV08` đỏ ở ba câu (`src_endpoint.ip=45.9.1.2`, `src_endpoint.ip=::ffff:45.9.1.2`, `ioc=45.9.1.2`): kho tìm ra các sự kiện, matcher không khớp sự kiện nào, vì nó giữ địa chỉ ở dạng `::ffff:45.9.1.2`.
3. Trong `Set.match`, bỏ nhánh `FindingsSource`. `TestSet_Match` đỏ ở ca "nguồn findings". Trên bản cài thật đó là vòng lặp: tín hiệu quay lại `events.norm`, khớp luật, sinh tín hiệu mới.

## Tự kiểm

1. Kafka ghi được `alert` nhưng commit hỏng. Có mất tín hiệu không, có hai cảnh báo không?

<details><summary>Đáp án</summary>

Không mất: tín hiệu đã bền. Lô được đọc lại (hoặc lần commit sau phủ luôn). Đọc lại thì ra bản ghi thứ hai cùng `signal_id`, và `jobs` chỉ cộng tín hiệu chưa có, nên một cảnh báo.
</details>

2. Vì sao `matcher` giải cả lô trước rồi mới khớp, thay vì giải từng bản rồi khớp luôn?

<details><summary>Đáp án</summary>

Một bản ghi của bản cài khác ở giữa lô làm target dừng. Nếu đã ghi nửa lô thì mỗi lần khởi động lại ghi thêm nửa đó một lần nữa.
</details>

3. Chưa có bản chụp luật nào thì sao `matcher` không đọc Kafka luôn cho đỡ tồn?

<details><summary>Đáp án</summary>

Đọc và commit khi chưa có luật là bỏ những sự kiện đó qua mà không thử luật nào, và offset đã commit thì không quay lại.
</details>
