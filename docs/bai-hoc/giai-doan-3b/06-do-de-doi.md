# Bài 06: Thay một đoạn mã đang chạy mà biết chắc đầu ra không đổi

> Mã đã đổi ở ticket 12: hai đoạn `pool.Get` và `pool.Put` dưới đây nay nằm trong `Program.frame` và `Program.release`; thứ tự `clear` rồi `Put` giữ nguyên ([bài 12](12-xml-theo-luong.md)).

## 1. Ticket này làm gì

Parser `sshd` giờ là tệp `content/parsers/sshd.yaml` nhúng trong binary; gói Go `parsers/sshd` đã xoá. Người dùng không thấy gì khác: cùng tên, cùng phiên bản `1.1.0`, cùng từng trường. Kèm theo, dòng log gốc trong `parsers.Input`, `framing.Frame` và `syslog.Message` mang kiểu `logging.RawLine`.

```bash
go test -run 'TestDecl|TestInput' -v ./internal/normalize/...
go test -run '^$' -bench 'Parser|Process_Sshd' ./internal/normalize/...
```

## 2. Đi theo một đầu vào

Một bản ghi của nguồn `web01` (parser `sshd`), từ lúc tiến trình khởi động:

```go
var shipped = sync.OnceValue(func() []parsers.Parser { // chạy đúng một lần, ở lần gọi đầu
	entries, err := content.Parsers.ReadDir("parsers")  // ["sshd.yaml"], đọc từ trong binary
	// …
	p, err := decl.Compile(src)                         // hỏng thì panic: lỗi của bản phát hành
	// …
})

func builtin() []parsers.Parser {
	return append([]parsers.Parser{syslog.New5424(), syslog.New3164()}, shipped()...)
}                                                       // syslog5424, syslog3164, sshd
```

Rồi `Process` gọi `Program.Parse` cho dòng `Failed password for root from 45.9.1.2 port 51234 ssh2`:

```go
f, ok := p.pool.Get().(*frame) // lần đầu pool rỗng → New cấp khung; lần sau lấy lại khung cũ
// …
defer func() {
	clear(f.slots)             // bỏ các chuỗi của dòng này trước
	p.pool.Put(f)              // rồi mới trả khung
}()
```

Đổi được mà không phải đoán nhờ bốn bước, theo đúng thứ tự:

1. **Golden trước.** 23 dòng đã chốt đầu ra từ bản Go. Bản YAML phải ra đúng từng byte: `TestDecl_SshdGolden`.
2. **So hai bản trên byte bất kỳ.** Khi cả hai còn trong repo, một bài fuzz tạm gọi cả `sshd.Parser{}` lẫn chương trình YAML trên cùng một dòng rồi so sự kiện và loại lỗi. Hơn một triệu lượt, không lệch. Golden chỉ hỏi 23 câu; bài này hỏi mọi câu máy nghĩ ra được.
3. **Đo.** Cả `Process`, 10 lượt: 6.465 so với 6.534 ns cho dòng khớp (+1%), trong trần 10% của F-05.
4. **Rồi mới xoá.** Bài so hai bản xoá theo, vì không còn gì để so.

Golden vẫn để sót một chỗ: không dòng nào có tên người dùng rỗng. Bỏ `keep_empty: true` thì 23 dòng vẫn xanh, trong khi kẻ dò gửi tên rỗng là chuyện thường. `TestDecl_SshdEmptyUser` thêm vào vì vậy.

## 3. Khái niệm Go mới

### `sync.OnceValue`

```go
var shipped = sync.OnceValue(func() []parsers.Parser { … })
```

Trả về một hàm. Gọi bao nhiêu lần, từ bao nhiêu goroutine, thân hàm chạy một lần; ai tới sau nhận kết quả cũ. Nếu thân panic thì mọi lần gọi sau panic lại. Giống một provider singleton của NestJS, nhưng chỉ tạo khi có người cần.

### `sync.Pool`: chỗ để dùng lại bộ nhớ, không phải cache

```go
p.pool.New = func() any { return &frame{slots: make([]string, n)} }
```

`Get` trả một vật đã `Put` trước đó, hoặc gọi `New`. Bộ gom rác được phép vứt mọi thứ trong pool bất cứ lúc nào, nên không để vào đó thứ gì cần còn. Ba điều phải nhớ:

- **Dọn trước khi `Put`.** Người lấy sau nhận đúng vật đó với dữ liệu cũ.
- **Cất con trỏ** (`*frame`), không cất slice trần: cất giá trị vào `any` lại cấp phát.
- **Không giữ con trỏ sau khi `Put`.** Hai goroutine cùng viết một khung là data race; `-race` bắt được.

JavaScript không có thứ tương đương: ở đó không ai quản vòng đời bộ nhớ bằng tay.

### `benchstat`: con số có đáng tin không

Một lượt benchmark dao động 15 tới 40% trên máy này. Chạy nhiều lượt rồi để `benchstat` nói:

```bash
go test -run '^$' -bench BenchmarkParser -count 8 ./internal/normalize/decl/ > pool.txt
# … sửa mã …
go test -run '^$' -bench BenchmarkParser -count 8 ./internal/normalize/decl/ > nopool.txt
go run golang.org/x/perf/cmd/benchstat@latest pool.txt nopool.txt
```

```text
Parser/rfc5424_failed-20     1.453µ ± 3%    1.533µ ± 3%   +5.51% (p=0.000 n=8)
Parser/rfc5424_other-20      788.9n ± 15%   869.9n ± 7%        ~ (p=0.065 n=8)
allocs/op  rfc5424_failed    15             17
```

`p` nhỏ nghĩa là chênh lệch khó do ngẫu nhiên. Dấu `~` nghĩa là **không** kết luận được, dù hai số nhìn khác nhau.

## 4. Vì sao không làm cách khác

- **Giữ bản Go cạnh bản YAML cho chắc.** Hai nguồn sự thật cho cùng một đầu ra; lần sửa sau chỉ sửa một bên.
- **Cấp khung mới mỗi dòng, khỏi pool.** Mã ngắn hơn và không có chuyện dữ liệu dòng trước sót lại. Đo được là chậm hơn khoảng 5% và thêm 2 lần cấp phát mỗi dòng ở đường nóng nhất của hệ thống, nên giữ pool; rủi ro được nhốt trong một hàm.
- **Tin golden là đủ.** Chỗ `keep_empty` ở trên cho thấy golden chỉ canh điều có trong nó.

## 5. Thử phá

Đã chạy cả ba, rồi trả mã về như cũ.

1. `sshd.yaml`: đổi `from: kq` thành `from: kqx`. Không bài nào chạy được: `panic: compile shipped parser sshd.yaml: line 16: nothing provides "kqx" in this case`. Tệp đi kèm hỏng thì CI đỏ ngay, không tới tay người dùng.
2. `sshd.yaml`: bỏ `keep_empty: true` ở ca đầu. Đỏ: `TestDecl_SshdEmptyUser` (golden vẫn xanh).
3. `parsers.go`: đổi `Payload` về `[]byte`. Đỏ: `TestInput_HidesLine_T17/input`.

## 6. Tự kiểm

1. Vì sao `clear(f.slots)` đứng trước `p.pool.Put(f)`?
2. `benchstat` in `~ (p=0.21)`. Kết luận được bản mới chậm hơn không?
3. `log.Debug("frame", "data", f.Data)` giờ in gì? Còn `"data", string(f.Data)`?
4. Vì sao bài so hai bản không ở lại trong repo?

<details>
<summary>Đáp án</summary>

1. Sau `Put`, goroutine khác có thể đã lấy khung; dọn lúc đó là ghi đè việc của nó.
2. Không. Đo thêm lượt, hoặc chấp nhận là chưa thấy khác.
3. Câu đầu in độ dài và chữ che. Câu sau in cả dòng: đổi kiểu tường minh là bỏ lớp che, và đó là chỗ người duyệt phải để ý.
4. Nó cần bản Go để so, mà bản đó đã xoá. Thứ ở lại là golden, fuzz chống panic và các bài cho từng chỗ golden sót.

</details>
