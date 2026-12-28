# Bài 31: Dùng lại bộ biên dịch truy vấn ở một chỗ khác

## 1. Ticket này làm gì

Máy quét nội bộ đăng nhập hỏng cả ngày, luật `do-mat-khau` kêu vì nó. Giờ tạo được **ngoại lệ**: một điều kiện, một lý do, một hạn. Lần khớp bị chặn vẫn thành tín hiệu (tìm được, mang `status_id=3`), nhưng không thành cảnh báo. Chạy thử (cần lab đang bật):

```bash
go test -count=1 -run TestException -v ./internal/detect/
go test -count=1 -tags integration -run TestException_HitsOncePerSignal_INV05 -v ./internal/detect/
# --- PASS: TestException_HitsOncePerSignal_INV05
```

```text
POST /v1/exceptions
{"rule_id":"do-mat-khau","condition":"src_endpoint.ip=10.0.0.7","reason":"máy quét nội bộ","expires_at":"2027-01-31T00:00:00Z"}
→ 201 {"exception_id":"…"}
```

## 2. Đi theo một đầu vào

Câu của luật là `class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 10`. Bảng nó trả ra có hai cột: `src_endpoint.ip` và `lan`.

**Lúc lưu**, `detect.CreateException` biên dịch điều kiện trên đúng hai cột đó:

```go
query.CompileRowFilter(plan, "src_endpoint.ip=10.0.0.7") // được
query.CompileRowFilter(plan, "src_endpoint.ip=10.0.0.7 lan<50") // được: cột đếm cũng là cột
query.CompileRowFilter(plan, "user.name=root")
// lỗi: user.name is not available after stats (available: src_endpoint.ip, lan) → 400
query.CompileRowFilter(plan, "*") // lỗi: chặn mọi thứ là tạm dừng luật, không phải ngoại lệ
```

Mã thật gọi qua `detect.ruleFilter`. Hàm này bọc `CompileRowFilter` và từ chối thêm một thứ: cột mà lần khớp **không mang theo**. Với câu `... | stats count() as lan, dc(user.name) as tk by src_endpoint.ip`, bảng có cột `tk` nhưng lần khớp chỉ giữ `src_endpoint.ip` và `lan`:

```go
ruleFilter(rule, "tk>3") // lỗi: an exception of this rule can name only its "by" fields and its count() column → 400
```

Nhận điều kiện đó thì ngoại lệ nằm trong danh sách, trông như đang chặn mà không chặn gì. Lúc lưu, lúc chạy và lúc xem trước đều đi qua hàm này, nên ba chỗ không nói khác nhau.

**Lúc chạy**, `jobs` thấy hai lần khớp: `(10.0.0.7, lan=12)` và `(45.9.1.2, lan=12)`.

```go
if err == nil && !rule.Instant() { // luật khớp từng sự kiện xét trên từng sự kiện (bài 36)
	err = s.suppress(held, rule, res.Firings, now) // firings[0].Exception = mã ngoại lệ; firings[1] để trống
}
if err == nil {
	res.Signals, err = s.emit(held, rule, res) // CẢ HAI thành tín hiệu; cái đầu status_id=3
}
res.Firings = alerting(rule, res.Firings) // cái đầu bị bỏ; chỉ 45.9.1.2 thành cảnh báo
```

Trong `suppress`, mỗi điều kiện biên dịch **một lần**, rồi so với từng lần khớp:

```go
column := func(name string) (string, bool) {
	if name == countName { // "lan"
		return count, true // "12", true
	}
	j := slices.IndexFunc(f.Entity, …) // tìm "src_endpoint.ip" trong thực thể
	if j < 0 {
		return "", false // lần khớp không có cột này
	}
	return f.Entity[j].Value, true // "10.0.0.7", true
}
```

**Lúc ghi**, trong giao dịch dời mốc:

```sql
INSERT INTO siem.rule_signals … ON CONFLICT (signal_id) DO UPDATE …
RETURNING old.signal_id IS NULL,                                    -- tín hiệu mới?
          old.exception_id IS NULL AND new.exception_id IS NOT NULL -- vừa chuyển sang bị chặn?
```

Luật khớp từng sự kiện thì xét ngoại lệ ngay lúc đọc kho (`blockedBy`), và hai loại ngoại lệ nhìn thấy hai thứ khác nhau:

```go
if e.anyRule && e.filter.Match(column) ||             // ngoại lệ mọi luật: chỉ thấy THỰC THỂ của lần khớp
	!e.anyRule && e.filter.MatchEvent(&row.Values) {  // ngoại lệ của riêng luật: thấy cả sự kiện
	return e.id
}
```

Ví dụ: thực thể của luật là `src_endpoint.ip`, có ngoại lệ mọi luật `user.name=sv-quet`. Sự kiện mang `user.name=sv-quet` **vẫn** thành cảnh báo, vì thực thể không có `user.name`. Nếu xét trên cả sự kiện thì một ngoại lệ viết để quét một luật lặng lẽ làm câm mọi luật khớp từng sự kiện có cùng trường.

`hits` chỉ cộng khi cột thứ hai là `true`. Cửa sổ được tính lại mười lần thì vẫn đếm một.

Ngoại lệ bị tắt, rồi có thêm một log: số đếm chưa gấp đôi, nhưng trạng thái chặn đã đổi, nên tín hiệu được ghi lại (bản mới, `status_id=1`) và cảnh báo ra.

## 3. Khái niệm Go mới

### Hàm làm tham số, thay cho interface

```go
func (f *RowFilter) Match(value func(name string) (string, bool)) bool
```

`RowFilter` không biết lần khớp là gì. Nó chỉ hỏi "cho tôi cột tên này". Gói `query` nhờ vậy không import `alert` hay `detect`. Giống truyền callback trong TypeScript: `match(value: (name: string) => string | undefined)`.

Một hàm là đủ khi chỉ cần một việc. Cần hai ba việc đi cùng nhau thì mới khai `interface`.

### "Không có" khác "rỗng": `value, ok`

`("", true)` là có cột mà không có giá trị. `("", false)` là không có cột. TypeScript dùng `undefined`; Go trả hai giá trị. `Match` gặp `ok == false` là trả `false` ngay, **trước** khi xét điều kiện:

```text
ngoại lệ mọi luật: NOT src_endpoint.ip=10.0.0.7
lần khớp chỉ có user.name=root  → nếu coi thiếu là rỗng, "NOT ..." thành đúng và chặn nhầm
```

### `sync.Map.LoadOrStore`: làm một lần cho mỗi khoá

```go
if _, told := s.stale.LoadOrStore(staleException{id, r.Version}, true); !told {
	s.cfg.Log.WarnContext(ctx, "an exception no longer fits the rule and suppresses nothing", …)
}
```

Nhiều luật chạy song song cùng gọi. `LoadOrStore` làm "kiểm rồi ghi" trong một bước, không cần khoá tay. Khoá là một `struct`: Go cho phép mọi kiểu so sánh được làm khoá map.

### Thứ tự của map là ngẫu nhiên

```go
for _, id := range slices.SortedFunc(maps.Keys(hits), func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) }) {
```

Duyệt `map` trong Go mỗi lần một thứ tự. Ở đây mỗi vòng khoá một hàng PostgreSQL: hai luật khoá hai hàng theo hai thứ tự ngược nhau là khoá chéo. `maps.Keys` trả một *iterator*, `slices.SortedFunc` gom và sắp nó.

## 4. Vì sao không làm cách khác

- **Cú pháp riêng cho ngoại lệ** (`{"field":…,"op":…,"value":…}`). Thêm một ngôn ngữ phải giữ cho khớp với ô tìm. Dùng lại bộ biên dịch thì `AND`, `OR`, `NOT`, `in`, CIDR, regex có sẵn và nghĩa y hệt.
- **Sửa câu của luật để loại trừ** (`NOT src_endpoint.ip=10.0.0.7`). Không còn dấu vết là đã loại gì, không có hạn, không đếm được.
- **Không ghi tín hiệu bị chặn.** Ngoại lệ viết quá rộng sẽ im lặng nuốt một đợt tấn công.
- **Chỉ xét ngoại lệ lúc lưu, không xử lý lúc chạy khi luật đã đổi.** Luật đổi `by` sau đó thì điều kiện thành vô nghĩa. Lúc chạy nó được biên dịch lại; hỏng thì **không chặn gì** và log một lần: thà kêu thừa.
- **Đọc ngoại lệ hỏng thì chạy tiếp.** Sẽ bắn đúng thứ người vận hành đã bảo im, và mốc đã dời nên không làm lại được. Lần chạy hỏng, lần sau tính lại.

## 5. Thử phá

Đã chạy cả năm, rồi trả mã về như cũ.

1. `rowfilter.go`, `Match`: thiếu cột thì `return true`. Đỏ: `TestCompileRowFilter_Stats` và `TestException_SuppressedSignalVisible/cho_mọi_luật,_nhắc_trường_luật_không_có`.
2. `scheduler.go`, `alerting`: bỏ `f.Exception != uuid.Nil`. Đỏ: `TestException_Expires` và bốn ca của `TestException_SuppressedSignalVisible`.
3. `signal.go`: không ghi lại khi trạng thái chặn đổi. Đỏ: `TestException_HitsOncePerSignal_INV05` (còn một dòng bị chặn sau khi tắt).
4. `signal.go`: đếm mọi lần ghi của tín hiệu bị chặn. Đỏ: cùng bài, `hits = 2`.
5. `exception.go`: bỏ điều kiện hạn trong câu SQL của `jobs`. Đỏ: `TestException_Active`. Bài dùng đồng hồ giả **không** thấy lỗi này, vì kho giả tự lọc hạn: câu SQL phải được thử trên PostgreSQL thật.

## 6. Tự kiểm

1. Ngoại lệ `user.name=sv-quet` áp cho mọi luật. Luật `do-mat-khau` gom theo `src_endpoint.ip`. Nó có chặn gì của luật này không?
2. Vì sao `hits` không đếm số lần khớp?
3. Ngoại lệ hết hạn lúc 10:00. Lúc 10:05 `jobs` tính lại cửa sổ 09:50–09:55 vì có log tới muộn. Có cảnh báo không?
4. Vì sao `siem_app` không được `UPDATE` cột `condition`?

<details>
<summary>Đáp án</summary>

1. Không. Lần khớp của luật này không có cột `user.name`, nên không khớp.
2. Một cửa sổ được tính lại nhiều lần. Đếm lần khớp thì con số phụ thuộc số lần `jobs` chạy, không nói được gì.
3. Có. Hạn xét theo giờ **lúc chạy** (10:05), không theo giờ sự kiện.
4. `jobs` chạy câu do người viết trên dữ liệu do người ngoài gửi. Nếu nó bị chiếm và sửa được điều kiện, nó nới một ngoại lệ thành "mọi địa chỉ" mà không có dòng kiểm toán nào.

</details>
