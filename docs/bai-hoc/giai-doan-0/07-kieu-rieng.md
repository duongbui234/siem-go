# Bài 07. Kiểu riêng và slice dùng chung bộ nhớ

## 1. Ticket này làm gì

Viết nốt công thức trong [internal/ids/ids.go](../../../internal/ids/ids.go): mã tín hiệu, mã cảnh báo (`AlertID`, 32 byte) và token khử trùng của khối ghi. Tên đăng nhập chứa ký tự gì cũng ra được khoá, đảo thứ tự hai trường thực thể trong tệp luật thì khoá không đổi. Chưa có ai gọi các hàm này: ticket 13 và 18 sẽ dùng.

```console
$ go test -v -run 'Golden|EntityOrder' ./internal/ids/
    --- PASS: TestIDs_Golden_INV11_T27/cảnh_báo,_hai_trường_thực_thể (0.00s)
    --- PASS: TestIDs_Golden_INV11_T27/token_khối_ghi (0.00s)
--- PASS: TestEntityOrder_SameKey_INV05 (0.00s)
```

## 2. Đi theo một đầu vào

Luật khai hai trường theo thứ tự `user.name` rồi `src_endpoint.ip`. Đây là `NewAlertID` và `appendEntity` chạy với đầu vào đó:

```go
declared := []ids.EntityField{{"user.name", "root"}, {"src_endpoint.ip", "203.0.113.9"}}

func NewAlertID(install uuid.UUID, ruleID string, entity []EntityField, start time.Time) AlertID {
	var buf [idBufSize]byte
	b := appendRule(buf[:0], alertScheme, install, ruleID) // "alert-v1", 16 byte install, "ssh-brute-force"
	return sha256.Sum256(appendTime(appendEntity(b, entity), start))
	// = 3524ad7f030a966a02ad8d67a64a590ad102176303579883f3d05b8ce8df6067 (đủ 32 byte)
}

func appendEntity(b []byte, entity []EntityField) []byte {
	var arr [2]EntityField                 // mảng 2 phần tử trên stack
	sorted := append(arr[:0], entity...)   // CHÉP hai phần tử sang arr; entity và sorted là hai vùng nhớ
	slices.SortFunc(sorted, /* theo Name rồi Value */)
	// sorted   = [{src_endpoint.ip 203.0.113.9} {user.name root}]
	// declared = [{user.name root} {src_endpoint.ip 203.0.113.9}]   ← vẫn nguyên
	for _, f := range sorted {
		b = appendPart(appendPart(b, f.Name), f.Value)
	}
	return b
}
```

`appendTime` nối `start.UnixMilli()`: 01:00 UTC và 08:00 giờ Việt Nam là cùng một số, nên cùng một khoá.

## 3. Khái niệm Go mới

**Kiểu riêng.** `type EventID [16]byte` và `type SignalID [16]byte` giống hệt nhau về hình dạng nhưng là hai kiểu. Truyền nhầm thì không biên dịch được:

```text
cannot use e (variable of array type ids.EventID) as ids.SignalID value in argument to wantSignal
```

TypeScript so kiểu theo hình dạng: `type EventID = Uint8Array` và `type SignalID = Uint8Array` là một, muốn tách phải dùng mẹo "branded type". Muốn đổi qua lại trong Go thì phải viết ra: `ids.SignalID(e)`.

Mỗi kiểu có method riêng: `AlertID.String()` ra 64 ký tự, `EventID.String()` ra 32.

**Slice dùng chung bộ nhớ.** Truyền slice vào hàm là chép "cửa sổ" (con trỏ, độ dài, sức chứa), không chép phần tử. Hàm xếp slice tại chỗ là xếp luôn mảng của người gọi:

```go
func bad(entity []EntityField) { slices.SortFunc(entity, …) } // người gọi thấy slice của mình bị đảo
```

Giống mảng của JavaScript (`array.sort()` cũng sửa tại chỗ). Khác ở `append`: `sorted := append(entity, x)` có thể ghi vào mảng của người gọi hoặc cấp mảng mới, tuỳ sức chứa còn hay hết. Muốn chắc là bản riêng thì `slices.Clone(entity)`, hoặc như ở đây: `append` vào một mảng khác.

**`slices.SortFunc` và `cmp.Or`.** Hàm so trả số âm, 0 hay dương như `Array.prototype.sort`. `cmp.Or(a, b)` trả đối số đầu tiên khác 0, nên đọc là "so theo Name, bằng nhau thì theo Value".

## 4. Vì sao không làm cách khác

**Nhận thực thể là `map[string]string`**: khỏi lo thứ tự khai, nhưng duyệt map trong Go có thứ tự ngẫu nhiên, nên vẫn phải rút khoá ra và xếp. Lại cho phép 0 hay 50 trường trong khi luật chỉ có một hoặc hai.

**Ghi thẳng phiên bản luật vào khoá**: sửa một dấu phẩy trong luật rồi tính lại cửa sổ hôm qua sẽ đẻ ra một loạt cảnh báo mới bên cạnh cảnh báo cũ (INV-05).

## 5. Thử phá

Đã thử cả ba:

1. Đổi `sorted := append(arr[:0], entity...)` thành `sorted := entity`. `TestEntityOrder_SameKey_INV05` đỏ: `slice của người gọi bị đổi thành [{src_endpoint.ip 203.0.113.9} {user.name root}]`.
2. Bỏ `slices.SortFunc`. Test thứ tự đỏ, và hàng golden hai trường đỏ.
3. Viết một hàm nhận `ids.SignalID` rồi truyền `ids.EventID`: không biên dịch được, không cần test.

## 6. Tự kiểm

1. Vì sao `AlertID` 32 byte mà `SignalID` 16?
2. `var arr [2]EntityField; s := append(arr[:0], a, b, c)` thì `s` trỏ vào đâu?
3. Vì sao `BlockToken` nhận mã topic chứ không nhận tên topic?

<details>
<summary>Đáp án</summary>

1. Ràng buộc PostgreSQL và API đang có đã dùng 64 ký tự hex cho mã cảnh báo (ADR-0036 mục 6). Mã tín hiệu đi vào kho sự kiện, nơi mỗi byte nhân với số dòng.
2. Vào một mảng mới trên heap: `arr` chỉ chứa được 2. `arr` giữ nguyên giá trị rỗng.
3. Xoá rồi tạo lại topic cùng tên thì offset đếm lại từ 0. Token theo tên sẽ trùng token cũ và ClickHouse bỏ khối dữ liệu mới mà không báo lỗi.

</details>
