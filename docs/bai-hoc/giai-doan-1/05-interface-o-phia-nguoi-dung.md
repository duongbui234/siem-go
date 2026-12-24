# Bài 05. Interface khai ở phía dùng, và chặn có hạn bằng `context`

## 1. Ticket này làm gì

`normalizer` thôi đọc `registry.yaml`, chuyển sang tra nguồn trong bản chụp của [bài 04](04-con-tro-nguyen-tu-va-generics.md). Thêm nguồn bằng `siemctl` là tiến trình đang chạy dùng được sau tối đa một lượt đọc, không phải khởi động lại. Nguồn không tra được thành Base Event còn nguyên dòng gốc, không vào topic lỗi. Gói `normalize/catalog` và khoá `normalizer.registry_file` bị xoá; thêm khoá `state_dir`.

Chạy thử trên lab lúc làm ticket này (cửa syslog khi đó còn đọc `registry.yaml`; từ [bài 06](06-zero-value-an-toan.md) nó đọc cùng bản chụp): cửa syslog nhận log của `web-01`, trong khi PostgreSQL chưa có nguồn `web-01`. Ba dòng gửi: dòng 1 trước khi khai nguồn, dòng 2 ngay sau `siemctl source create web-01`, dòng 3 hai mươi giây sau nữa.

```console
$ # source_id, class_uid, parse_error, storage_class, received_at
web-01	0	unknown_source	0	2026-12-24 12:49:44.007
web-01	0	unknown_source	0	2026-12-24 12:50:08.592
web-01	3002		0	2026-12-24 12:50:33.469
```

Dòng 2 vẫn `unknown_source`: `web-01` vừa bị kết luận là lạ 24 giây trước, và bản chụp chưa tới lượt đọc kế tiếp. Nhớ "lạ" 60 giây chỉ chặn việc **chờ**; bản chụp có nguồn rồi (chậm nhất 5 giây) thì tra được ngay.

## 2. Đi theo một đầu vào

Đầu vào: một bản ghi của nguồn `web-09`, vừa tạo, bản chụp của `normalizer` chưa có. PostgreSQL đang trục trặc hai giây. Đó là ca "trục trặc hai lần rồi đọc được" trong `sources_test.go`.

`Normalizer.Process` (`internal/normalize/normalize.go`):

```go
src, known, err := n.sources.Lookup(ctx, env.GetSourceId()) // "web-09"; chặn ở đây 2 giây
```

`waitingSources.Lookup` (`internal/normalize/sources.go`):

```go
if src, ok := s.table.Find(sourceID); ok {      // bản đang giữ chưa có web-09 → không vào
	return src, true, nil
}
if s.recentlyUnknown(sourceID) {                // chưa ai kết luận web-09 là lạ → không vào
	return Source{Policy: s.table.Fallback()}, false, nil
}

wait, cancel := context.WithTimeout(ctx, unknownWait) // ctx con, tự huỷ sau 10 s
defer cancel()
for wait.Err() == nil {
	err := s.table.Refresh(wait)                 // giây 0: lỗi; giây 1: lỗi; giây 2: nil
	if src, ok := s.table.Find(sourceID); ok {   // giây 2: có rồi → thoát hàm ở đây
		return src, true, nil
	}
	if err == nil {                              // đọc được mà vẫn không có: lạ thật, thôi chờ
		break
	}
	select {
	case <-wait.Done():                          // hết 10 s (hoặc tiến trình tắt)
	case <-time.After(retryPause):               // giây 0 → 1, rồi 1 → 2
	}
}
```

Ba lối ra còn lại, không chạy trong ví dụ này:

```go
if err := ctx.Err(); err != nil {   // ctx CHA bị huỷ: đang tắt. Trả lỗi, lô không được commit
	return Source{}, false, err
}
s.remember(sourceID)                // nhớ "lạ" 60 s
return Source{Policy: s.table.Fallback()}, false, nil   // lớp thời hạn 0
```

Về lại `Process`, `known = true`, nên dòng log đi qua parser `sshd` như mọi nguồn khác và ra `class_uid 3002`. Nếu `known = false`:

```go
if !known {
	parseErr = ParseErrorUnknownSource   // Base Event: không parser, không đoán
	n.m.unknownSource.Inc()
}
```

`Table` trong chạy thật là `sourceTable` (`internal/app/sources.go`):

```go
table, _, ok := t.holder.Get()          // con trỏ tới cả bảng, không khoá
src, ok := table.Sources[sourceID]      // source.Source{Parser:"sshd", Timezone:"Asia/Ho_Chi_Minh", StorageClass:2}
return normalize.Source{
	Parser:   src.Parser,                       // "sshd"
	Location: t.location(src.Timezone),         // *time.Location +07, nạp một lần rồi nhớ
	Policy:   policyOf(table, src.StorageClass), // {2, 365} từ siem.storage_classes
}, true
```

Cuối cùng, `Service.Run` không đọc Kafka trước khi có bản đầu tiên:

```go
p.SetReady(true)        // target đã chạy; /readyz còn chờ phần "snapshot"
select {
case <-s.loaded:        // kênh đã đóng → đi tiếp ngay
default:                // chưa: ghi một dòng log rồi chờ
	// …
}
```

## 3. Khái niệm Go mới

### Interface do bên dùng khai

```go
// trong package normalize
type Table interface {
	Find(sourceID string) (Source, bool)
	Fallback() retention.Policy
	Refresh(ctx context.Context) error
	Loaded() <-chan struct{}
}
```

`normalize` nói **nó cần gì**, không nói ai cung cấp. `sourceTable` trong `app` không viết chữ `implements` nào: có đủ bốn method là thoả, trình biên dịch kiểm ở chỗ `app` truyền nó vào (`Table: &sourceTable{…}`).

TypeScript cũng so theo cấu trúc, nhưng thói quen NestJS thường là bên cung cấp khai `class X implements XRepository` và đăng ký token. Ở Go, interface thường nằm cạnh **bên gọi** và chỉ có đúng những method bên đó dùng. Nhờ vậy `normalize` không import `source`, `snapshot` hay `pgx` (luật `depguard` chặn), và bài test đưa vào một `fakeTable` vài chục dòng.

Bẫy: khai interface to sẵn ở bên cung cấp "cho sau này". Bài test giả khi đó phải viết cả những method không ai gọi.

### `app` là chỗ nối

`app` là gói duy nhất import cả `normalize`, `source` và `snapshot`. Nó đổi kiểu, không quyết gì. Người quen NestJS: nó đóng vai module gốc, nhưng "tiêm phụ thuộc" chỉ là truyền tham số cho `New`.

### Hai `ctx`, hai ý nghĩa

`context.WithTimeout(ctx, 10*time.Second)` tạo một ctx **con**. Con huỷ khi hết giờ **hoặc** khi cha huỷ. Vì vậy sau vòng lặp mã hỏi `ctx.Err()` (cha), không hỏi `wait.Err()` (con): con hết giờ nghĩa là "nguồn này lạ", cha huỷ nghĩa là "đang tắt, đừng kết luận". Lẫn hai cái thì mỗi lần tắt tiến trình lại có vài bản ghi thành Base Event oan.

TypeScript gần nhất là `AbortSignal.any([parent, AbortSignal.timeout(10_000)])`, và cũng phải tự hỏi tín hiệu nào đã bắn.

`defer cancel()` không phải cho đẹp: nó giải phóng bộ đếm giờ khi hàm về sớm ở giây thứ 2.

## 4. Vì sao không làm cách khác

**Cho `normalize` import thẳng `snapshot.Holder[source.Table]`.** Bớt được `sourceTable`. Nhưng `normalize` khi đó kéo theo `pgx`, mọi bài test phải dựng bản chụp thật, và ticket sau đổi bảng nguồn là đổi cả đường chuẩn hoá.

**Đặt việc chờ 10 giây vào `sourceTable` trong `app`.** `Table` còn một method, nhưng chính sách "chờ, nhớ lạ, thôi khi tắt" nằm ở gói không nên có nghiệp vụ, và muốn thử phải dựng cả `app`. Đặt ở `normalize`, ba bài `synctest` thử được 10 giây và 60 giây trong vài mili giây.

## 5. Thử phá

1. Trong `waitingSources.Lookup`, đổi `if err == nil {` thành `if err == nil && false {`. `TestNormalize_NewSourceWaitsForSnapshot/đọc_được_mà_không_có_nguồn` đỏ: một nguồn lạ thật bắt cả `normalizer` đứng đủ 10 giây.
2. Xoá ba dòng `if err := ctx.Err(); …`. `TestNormalize_ShutdownWhileWaiting` đỏ: tắt tiến trình sinh Base Event.
3. Trong `Service.Run`, xoá `select` chờ `s.loaded` thứ hai. `go test -tags integration -run WaitsForFirstSnapshot ./internal/normalize/` đỏ: ba bản ghi ra `events.norm` trước khi có bảng.

## 6. Tự kiểm

1. PostgreSQL chết một giờ, nguồn `web-01` đã có trong bản chụp. Log của nó có phải chờ 10 giây không?

<details><summary>Đáp án</summary>
Không. `Find` thấy nó ngay, dù bản chụp đã cũ. Chỉ nguồn **không** có trong bản đang giữ mới đi vào nhánh chờ.
</details>

2. Vì sao đọc được bảng mà không thấy nguồn thì kết luận ngay được?

<details><summary>Đáp án</summary>
`Refresh` chờ một lượt đọc **bắt đầu sau** lời gọi, tức sau khi bản ghi đã tới. Nguồn nào được tạo trước bản ghi đó đều đã nằm trong lượt đọc.
</details>

3. Một nguồn lạ gửi 1.000 dòng mỗi giây. `normalizer` đứng bao lâu?

<details><summary>Đáp án</summary>
10 giây cho dòng đầu (khi PostgreSQL không trả lời), rồi 999 dòng kế đi ngay. Một phút sau lại một lần 10 giây.
</details>

4. `sourceTable` khai `implements normalize.Table` ở đâu?

<details><summary>Đáp án</summary>
Không ở đâu cả. Đủ method là thoả; lỗi biên dịch xuất hiện ở dòng `Table: &sourceTable{…}` nếu thiếu.
</details>
