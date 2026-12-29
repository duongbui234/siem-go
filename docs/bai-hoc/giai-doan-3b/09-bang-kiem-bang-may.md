# Bài 09: Sáu cổng kiểm parser là một hàm thuần

## 1. Ticket này làm gì

Một parser ánh xạ sai không báo lỗi gì: log vẫn vào kho, chỉ là luật im lặng không khớp. Nên trước khi một parser được chạy, máy kiểm nó bằng sáu cổng (ADR-0032).

```bash
siemctl parser test cua-toi.yaml              # mẫu mặc định là cua-toi.ndjson cạnh nó
siemctl parser add cua-toi.yaml cac-dong.ndjson
siemctl parser samples sshd                   # chép mẫu của parser đi kèm để sửa
siemctl parser list                           # cột GATES, ví dụ 6/6
```

```bash
go test -race ./internal/normalize/gate/
go run ./cmd/siemctl parser test content/parsers/sshd.yaml content/parsers/samples/sshd.ndjson
```

Một dòng mẫu:

```json
{"line":"<86>Dec  3 10:11:12 web-01 sshd[1022]: Failed password for root from 45.9.1.2 port 51234 ssh2",
 "event":{"class_uid":3002,"activity_id":1,"status_id":2,"user.name":"root","src_endpoint.ip":"45.9.1.2"}}
```

(Trong tệp thật mỗi mẫu nằm trên một dòng.)

## 2. Đi theo một đầu vào

Chép `sshd.yaml`, đổi `id`, rồi làm hỏng một chỗ: địa chỉ nguồn ghi cứng đúng bằng địa chỉ của mẫu 1.

```yaml
src_endpoint.ip: {const: 45.9.1.2}   # đúng ra là {from: ip, as: ip}
```

[gate.Run](../../../internal/normalize/gate/gate.go) chạy:

```text
decl.Compile(tệp)          được                         → cổng 1 đạt, đi tiếp
ParseSamples(mẫu)          4 mẫu                        → cổng 2 còn đạt
mẫu 1: chạy parser         src_endpoint.ip = 45.9.1.2   → khớp kỳ vọng: cổng 3 KHÔNG thấy gì
mẫu 2: chạy parser         src_endpoint.ip = 45.9.1.2, mẫu đòi 10.0.1.5   → cổng 3 hỏng
checkIPs, mẫu 1:
  địa chỉ viết trong dòng  [45.9.1.2]
  thay bằng địa chỉ lạ     "... from 192.0.2.77 port 51234 ssh2"
  chạy lại                 src_endpoint.ip = 45.9.1.2, muốn 192.0.2.77     → cổng 4 hỏng
checkCoverage              9/12 giá trị có trong sự kiện = 75% < 80%       → cổng 5 hỏng
checkPrevious              chưa có bản trước            → cổng 6 đạt, kèm ghi chú
```

Dòng đáng để ý là mẫu 1. Nếu cả tệp chỉ có một mẫu, so kỳ vọng không bao giờ bắt được hằng số trùng giá trị. Đổi địa chỉ trong dòng rồi chạy lại thì bắt được.

Đầu ra thật (rút gọn):

```text
gate 3  FAIL  samples give the stated events with the required OCSF fields
        sample 2: src_endpoint.ip = "45.9.1.2", want "10.0.1.5"
gate 4  FAIL  values come from the line, junk is not read, every branch has a sample
        sample 1: after changing the addresses in the line, src_endpoint.ip = "45.9.1.2", want "192.0.2.77"
```

Cùng hàm đó được gọi ở ba nơi:

```text
CI          TestContentParsers_F21 → gate.Run cho từng tệp trong content/parsers
siemctl     parser test            → gate.Run, in từng cổng
ghi vào DB  content.ParserStore    → gate.Check = Run rồi gộp lỗi thành một error
```

Ba nơi không thể chấm khác nhau vì không nơi nào có luật riêng.

## 3. Khái niệm Go mới

### Trả dữ liệu, không in

`Run` trả `Report`, trong đó có `Results [gates]Result`. CI đổi nó thành `t.Fatal`, CLI thành bảng, kho parser thành `error`. Nếu `Run` tự in hay nhận `*testing.T`, hai nơi còn lại không dùng được.

`[gates]Result` là **mảng**, không phải slice: cỡ sáu là một phần của kiểu, gán `report` sang biến khác là chép cả sáu. TypeScript gần nhất là tuple, nhưng tuple vẫn là tham chiếu.

### `context` không tự ngắt việc ăn CPU

```go
ctx, cancel := context.WithTimeout(ctx, budget) // 10 giây
defer cancel()
```

Dòng này chỉ đặt một cái đồng hồ. Không gì dừng vòng lặp đang chạy cả. Muốn dừng thì mã phải tự hỏi giữa hai bước:

```go
if r.ctx.Err() != nil {
	return ocsf.Event{}, errors.New("out of time")
}
```

Và cuối cùng phân biệt hai lý do:

```go
switch {
case errors.Is(ctx.Err(), context.DeadlineExceeded): // hết 10 giây
case ctx.Err() != nil:                               // người bấm Ctrl+C
}
```

Một lần khớp regex đang chạy thì không hỏi được giữa chừng. Vì vậy `decl` chặn từ lúc biên dịch: tổng cỡ mọi regex của một tệp không quá 5.000 lệnh RE2. Số đo trên dòng 256 KiB: 500 lệnh mất 1,0 s, 2.000 lệnh mất 4,4 s. `sshd` dùng 124.

```go
tree, err := syntax.Parse(expr, syntax.Perl) // cây cú pháp, như regexp.Compile làm bên trong
prog, err := syntax.Compile(tree.Simplify()) // \d{3} được trải thành ba \d ở bước này
c.regexSize += len(prog.Inst)                // số lệnh máy regex sẽ chạy
```

Bài test hết giờ không chờ 10 giây: nó đưa vào một context đã hết hạn (`context.WithDeadline(ctx, time.Unix(0, 0))`). `testing/synctest` không giúp ở đây vì đồng hồ giả chỉ chạy khi mọi goroutine đứng chờ, còn việc này bận CPU.

### `recover` biến panic thành một lỗi của cổng

```go
defer func() {
	if recover() != nil { // bỏ giá trị panic: nó thường mang nguyên dòng log
		r.limits.fail("the parser panicked")
		err = errors.New("the parser panicked")
	}
}()
```

`err` là kết quả có tên của hàm, nên `defer` sửa được nó sau khi panic. TypeScript viết `try/catch`; Go không có, và `recover` chỉ có tác dụng khi gọi trong một hàm `defer`.

### Đọc JSON chặt

```go
dec := json.NewDecoder(bytes.NewReader(line))
dec.DisallowUnknownFields() // "evnet" là lỗi, không phải bị bỏ qua
dec.UseNumber()             // 51234 giữ là chữ "51234", không thành float64
if err := dec.Decode(&s); err != nil { ... }
if _, err := dec.Token(); !errors.Is(err, io.EOF) { // còn gì sau đối tượng đầu → lỗi
```

`JSON.parse` từ chối rác phía sau; `Decode` của Go thì đọc một giá trị rồi dừng, nên phải tự kiểm.

`UseNumber` còn để so sánh: sự kiện cũng đi qua JSON (`flatten`) với `UseNumber`, nên hai bên cùng kiểu `json.Number` và `reflect.DeepEqual` so được.

### Duyệt map theo thứ tự cố định

```go
for _, field := range slices.Sorted(maps.Keys(want)) {
```

Go cố ý xáo thứ tự duyệt map. Không sắp thì cùng một tệp hỏng in lỗi theo thứ tự khác nhau mỗi lần chạy. Object của JavaScript giữ thứ tự chèn, nên bên TS không gặp chuyện này.

## 4. Vì sao không làm cách khác

**Viết sáu cổng thành test Go.** CI chạy được, nhưng parser người dùng thêm trên máy đã cài thì không: ở đó không có trình biên dịch Go.

**Chạy cổng trong `normalizer` mỗi lần đọc bảng.** Bản siem-go sau siết thêm một cổng sẽ làm parser đang chạy ngừng đọc log ngay khi nâng cấp. Cổng chặn lúc **ghi**; `parser list` cho biết bản đang chạy còn đạt không.

**Lưu "6/6" cạnh bản parser.** Lúc ghi thì luôn là 6/6. Sau khi nâng cấp, số đã lưu nói sai.

**Đòi các mẫu ra ít nhất hai hành động khác nhau** (cách đọc thẳng nhất của "hành động không phải hằng số"). Loại log chỉ có một việc, như log truy vấn DNS, sẽ không bao giờ qua. Thay vào đó mẫu **phải khai** `activity_id`, và `status_id` nếu parser ghi nó, rồi cổng 3 so từng dòng. Cái mất: viết sai cả parser lẫn mẫu giống nhau thì cổng không thấy.

**Đo thời gian chạy từng dòng thay cho trần regex.** Đo xong thì đã tốn rồi, và `normalizer` không có chỗ nào dừng được.

## 5. Thử phá

Đã chạy cả sáu, rồi trả mã về như cũ.

| Bẻ | Bài đỏ |
|---|---|
| `Run`: bỏ dòng gọi `checkIPs` | `địa_chỉ_nguồn_là_hằng` |
| Cổng 4: không báo nhánh chưa có mẫu | `khoá_map_không_có_mẫu`, `ca_không_có_mẫu` |
| `parseSample`: bỏ `DisallowUnknownFields` | `khoá_lạ_trong_mẫu` |
| `Run`: bỏ `checkOutcomeStated` | `parser_ghi_status_id_mà_mẫu_không_nói` |
| Cổng 4: không báo dòng rác bị đọc | `nhận_cả_rác` |
| `addRegexSize`: bỏ trần | `regex_size_over_limit`, `regex_sizes_add_up_over_cases` |

Lần bẻ thứ ba lúc đầu **không** làm bài nào đỏ: ca cũ đưa `{"line":"x","evnet":{}}`, hỏng sẵn vì thiếu `event`. Bài chỉ có nghĩa khi mẫu đúng mọi thứ trừ đúng cái khoá lạ.

## 6. Tự kiểm

1. Vì sao một mình cổng 3 không bắt được địa chỉ ghi cứng khi chỉ có một mẫu?
2. `context.WithTimeout` đã đặt 10 giây. Vì sao vẫn cần trần cỡ regex?
3. Vì sao cổng 6 chạy bên trong giao dịch, còn năm cổng kia chạy trước?
4. `parser list` in `5/6` cho một parser đang chạy. Log có ngừng được đọc không?

<details>
<summary>Đáp án</summary>

1. Hằng số trùng đúng giá trị mẫu đòi. Phải đổi dòng rồi xem kết quả có đổi theo không.
2. Context chỉ được hỏi giữa hai dòng; một lần khớp đã bắt đầu thì chạy tới hết. Trong `normalizer` thì không có context nào chặn cả.
3. Cổng 6 cần mẫu của đúng bản đang chạy. Đọc ngoài giao dịch thì một lệnh `update` khác có thể đổi bản đó ngay sau khi đọc.
4. Không. `normalizer` chỉ biên dịch, không chạy cổng.

</details>
