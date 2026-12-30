# Bài 39: năm bộ đọc, và một dòng thành nhiều sự kiện

## 1. Ticket này làm gì

Trước ticket này tệp parser đọc được hai thứ: header syslog và XML sự kiện Windows. Giờ có thêm `json`, `kv`, `csv`, `cef`, `leef`, nối được tối đa ba bộ (`read: [syslog, cef]`), một khoá `split_array` tách mảng JSON thành nhiều sự kiện, và hai parser đi kèm mới: `cef`, `leef` (ADR-0057, LLD 13 mục 3.1).

```sh
go test ./internal/normalize/parsers/... ./internal/normalize/decl/ ./content/
siemctl parser list                                   # cef và leef: 6/6
```

Hai parser mới **chưa thử với thiết bị thật**: tệp và mẫu viết theo tài liệu định dạng, mẫu tự viết. Dòng CEF của `loggen` thì đọc được.

## 2. Đi theo một đầu vào

Tường lửa gửi (parser `cef`, `read: [syslog, cef]`):

```text
<132>1 2026-12-03T08:00:05Z acme-fw-01 vfw - - - CEF:0|SiemGo|vFW|1.0|100|traffic allowed|0|rt=1796284805000 src=10.0.0.15 spt=40000 dst=198.51.100.10 dpt=443 proto=TCP act=allow
```

`Program.readChain` (`internal/normalize/decl/chain.go`):

```go
l, err := p.readHeader(in)                  // host = "acme-fw-01", app = "vfw", Msg = "CEF:0|SiemGo|…"
if p.readers[0].kind == readSyslog {        // đúng → thêm host, app, msg vào bảng trường rồi Hide cả ba
	err := addHeader(dst, …)
}
for i, r := range p.readers {
	if r.kind == readSyslog { continue }    // bộ đầu đã chạy ở readHeader
	switch {
	case i == 0:                            // không: cef đứng thứ hai
	case r.wholeLine():                     // đúng: cef không khai from
		dst.Consume("msg")                  // msg không thành unmapped.msg; data vẫn là CẢ DÒNG
	default:                                // không chạy
	}
	err = cef.Read(data, dst)
}
```

Vì sao cả dòng mà không phải `msg`? Thiết bị hay gửi header RFC 3164 **không kèm tên máy**: `<134>Dec  3 08:01:05 CEF:0|…`. Bộ đọc syslog không biết, nên nó nuốt `CEF` làm tên ứng dụng và `msg` mất đầu. `cef.Read` tự tìm chữ `CEF:<số>|`.

`cef.Read` thêm trường theo thứ tự:

```text
deviceVendor=SiemGo  deviceProduct=vFW  deviceVersion=1.0  signatureId=100  name=traffic allowed  severity=0
rt=1796284805000  src=10.0.0.15  spt=40000  dst=198.51.100.10  dpt=443  proto=TCP  act=allow
```

`finish` chọn ca: ca `luu-luong` có `when: {field: dst, exists: true}` → đúng, nên lớp 4001; ca `chua-co-lop` không được xét. `set` đổi `rt` (mili giây epoch) thành giờ, `dpt` thành cổng, `proto` thành `tcp`. Trường ca không đọc thì vào `unmapped`:

```json
{"act":"allow","deviceVendor":"SiemGo","deviceVersion":"1.0","name":"traffic allowed","signatureId":"100"}
```

`host`, `app`, `msg` không có ở đó: `All()` bỏ trường đã `Hide` hay `Consume`.

### Một dòng thành hai sự kiện

Parser khai `read: [json]` và `split_array: Records`, bản ghi Kafka mang id `X`:

```text
{"account":"111","Records":[{"eventName":"A"},{"eventName":"B"}]}
```

`normalizer` thấy parser là `parsers.Splitter` và gọi `Split`:

```go
elements, found, err := jsonrec.ReadSplit(l.header.Msg, p.split, &outer)
// found = true; outer = [account=111]; elements = [{"eventName":"A"}, {"eventName":"B"}]
size := …                                   // len("account")+len("111") = 10, dưới 4 KiB
for i, element := range elements {
	out[i] = p.splitOne(child, l, element, shared, visit)
	// con 0: raw = {"eventName":"A"}; trường eventName=A, account=111
	// con 1: raw = {"eventName":"B"}; trường eventName=B, account=111
}
```

`Normalizer.children` đặt `event_id` của con `i` là `ids.SplitEventID(X, i)`. Đọc lại bản ghi thì ra đúng hai mã cũ, nên kho bỏ trùng được (INV-11). `raw_data` của con là **đúng các byte của phần tử**, không phải cả dòng: giữ cả dòng thì một dòng 256 KiB có 1.000 phần tử thành 256 MB (T-86).

Nếu mảng rỗng, hơn 1.000 phần tử, hay phần vỏ quá 4 KiB thì `splitLine` trả đúng một phần: cả dòng, `parse_error = split_limit`. Không tách một nửa.

## 3. Khái niệm Go mới

### Slice con trỏ vào dòng gốc

`ReadSplit` không chép phần tử nào. Nó ghi vị trí trong `json.Decoder` rồi cắt:

```go
start := valueStart(array, dec.InputOffset())   // byte đầu của phần tử
var raw json.RawMessage
dec.Decode(&raw)                                // đọc qua phần tử
out = append(out, array[start:dec.InputOffset()])  // cùng bộ nhớ với dòng, không phải raw
```

`raw` là **bản chép** do decoder làm; `array[start:end]` là một cửa sổ vào dòng gốc. Ở Node, `buf.subarray` cũng chia chung bộ nhớ như vậy, còn `buf.toString().slice` thì không. Cái giá: còn một phần tử được giữ thì cả dòng còn trong bộ nhớ (bài 1-11).

### `encoding/json` đọc từng token

`json.Unmarshal` vào `map[string]any` giống `JSON.parse`: mất thứ tự khoá, và `{"a.b":1,"a":{"b":2}}` làm phẳng ra hai `a.b` đè nhau theo thứ tự ngẫu nhiên của map. `jsonrec` đi từng token nên giữ đúng thứ tự trong dòng, và `Fields.Add` cho cái sau tên `a.b_2`:

```go
for r.dec.More() {
	tok, err := r.dec.Token()          // tên khoá
	…
	r.value(prefix+key, depth)         // đối tượng thì đệ quy, còn lại thì Add
}
```

Trần độ sâu và trần độ dài tên được xét **trong lúc đọc**, không phải sau khi đã dựng xong cây.

### Trạng thái nhỏ bằng hằng có kiểu

`Fields` cần ba loại trường: của sự kiện, header (đọc được nhưng không vào `unmapped`), và đã làm đầu vào cho bộ đọc khác. Thay vì hai cờ `bool` (bốn tổ hợp, một cái vô nghĩa), mỗi trường mang một trong ba hằng `stateOwn`, `stateHidden`, `stateConsumed`. TypeScript viết `'own' | 'hidden' | 'consumed'`; Go viết `type` riêng và `iota`.

### Bộ nhớ của vòng đời một lô

`split_array` đổi một giả định cũ: một bản ghi vào, một bản ghi ra. 500 dòng × 1.000 phần tử là 500.000 sự kiện. `Service.handle` vì vậy ghi mỗi khúc 10.000 rồi `clear(out)` để bộ thu gom rác lấy lại, và **chỉ commit offset sau khúc cuối**:

```go
if children += len(res.Children); children < s.chunk { continue }
durable, err := s.produce(ctx, p, out)      // khúc này đã bền
…
clear(out)                                   // thả bản mã hoá
out, children = out[:0], 0                   // dùng lại mảng nền
```

Chết giữa hai khúc thì cả lô được đọc lại: `events.norm` có thêm bản trùng, không thiếu cái nào.

`clear` trước khi `out[:0]` là cần: cắt về 0 chỉ đổi độ dài, mảng nền vẫn giữ con trỏ tới các bản mã hoá cũ.

### Fuzz một hàm đọc byte của người lạ

```go
f.Add([]byte(`CEF:0|a|b|c|d|e|f|g=h i\=j=k`))   // hạt giống: ca đáng nghi
f.Fuzz(func(t *testing.T, data []byte) {
	var fields parsers.Fields
	if err := cef.Read(data, &fields); err != nil {
		if !errors.Is(err, parsers.ErrSyntax) { t.Fatal(…) }   // lỗi nào cũng phải là lỗi của dòng
		return
	}
	…                                             // đọc được thì số trường phải trong trần
})
```

Fuzz không kiểm "kết quả đúng" (không có đáp án cho byte ngẫu nhiên) mà kiểm **bất biến**: không panic, không vượt trần, lỗi đúng loại. `go test` thường chỉ chạy hạt giống; `go test -fuzz FuzzCEF_T09 -fuzztime 20s ./internal/normalize/parsers/cef/` mới sinh đầu vào mới.

## 4. Vì sao không làm cách khác

**Mỗi bộ đọc trả một danh sách riêng.** Sạch hơn về giao diện, nhưng rồi phải gộp: xét trùng tên và trần thêm một lần nữa. Ghi thẳng vào một `*parsers.Fields` thì luật trùng tên có đúng một chỗ.

**Regex cho CEF.** Giá trị của CEF chứa dấu cách và `\=`; một regex đúng khó đọc hơn hai mươi dòng vòng lặp.

**Giữ cả dòng làm `raw_data` của mọi con.** Đúng ADR-0040 cũ, nhưng người gửi điều khiển được hệ số khuếch đại.

**Ca CEF ra 4001 khi có `src` mà không có `dst`.** OCSF đòi `dst_endpoint` cho Network Activity và cổng 3 kiểm điều đó, nên dòng chỉ có `src` ở lại lớp 0.

Một giới hạn còn lại: `kv`, `cef`, `leef` tin dấu cách và `=` của thiết bị. Thiết bị không thoát giá trị do người ngoài đặt (tên đăng nhập chứa ` dst=1.2.3.4`) thì giá trị tiêm đứng **trước** trường thật sẽ thắng; đứng sau thì chỉ thành `dst_2`.

## 5. Thử phá

Đã thử cả ba ngày 30/12/2026; mỗi cái làm test đỏ, rồi trả lại:

1. Trong `Fields.Add`, đổi `f.state[i] == stateConsumed` thành `f.state[i] != stateHidden` (trùng tên thì đè lên). `TestDecl_DottedKeyConflict` đỏ: `a.b` ra `2`, `a.b_2` mất.
2. Trong `readersOf`, bỏ `&& r.kind != readCEF && r.kind != readLEEF` (để `cef` đọc `msg`). `TestChain_CEFHeaders` đỏ ở cả ba dạng header RFC 3164.
3. Trong `Service.handle`, gọi `s.cons.Commit` ngay sau khúc đầu. `TestService_SplitArray_ResumeNoLoss` (cần lab) đỏ: chết sau khúc 1 thì tám sự kiện không bao giờ vào `events.norm`.

## 6. Tự kiểm

1. Vì sao `split_array` chỉ nhận `[json]` và `[syslog, json]`?
2. `event_id` của con tính từ gì, và vì sao không dùng `uuid` mới?
3. Một mảng có 1.001 phần tử thì kho nhận mấy sự kiện?
4. Vì sao phải đợi `events.norm` còn chỗ giữa hai khúc, trong khi giữa hai lô đã đợi rồi?

<details>
<summary>Đáp án</summary>

1. `raw_data` của con là đoạn byte của dòng. `json` đọc từ giá trị mà bộ đọc khác đã giải mã thì không còn đoạn byte nào của dòng để cắt.
2. Từ `event_id` của bản ghi và vị trí trong mảng. Đọc lại cùng bản ghi ra cùng mã, nên không nhân đôi trong kho (INV-11).
3. Một: cả dòng, Base Event, `parse_error = split_limit`.
4. Một lô tách có thể ghi thêm hàng triệu bản ghi sau lần xét đầu lô. Ghi tiếp khi đĩa đầy là để Kafka xoá phần chưa vào kho (INV-01).

</details>
