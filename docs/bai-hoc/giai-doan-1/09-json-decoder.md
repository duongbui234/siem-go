# Bài 09. `json.Decoder` đọc từng phần, `json.RawMessage` giữ nguyên byte

## 1. Ticket này làm gì

Vector và Fluent Bit với cấu hình JSON mặc định không gửi mỗi log một dòng: chúng gửi cả lô thành **một mảng trên một dòng**. Tách theo dòng thì 500 log thành một sự kiện bị cắt ở 256 KiB, mà vẫn trả 200. Giờ mỗi phần tử của mảng là một sự kiện. Mã mới ở `internal/ingest/array.go`.

```console
$ curl -s --cacert deploy/lab/certs/ca.crt https://127.0.0.1:8444/ingest -H "Authorization: Bearer $TOKEN" \
    -H 'Idempotency-Key: b-09' -H 'Content-Type: application/json' --data-binary @lo.json
{"batch":"b-09","accepted":2}
```

## 2. Đi theo một đầu vào

`lo.json`, 248 byte, hai phần tử:

```text
[{"message":"<86>Dec 24 09:05:00 web-01 sshd[811]: Failed password for root from 45.9.1.2 port 5001 ssh2","host":"web-01"},
 {"message":"<86>Dec 24 09:05:01 web-01 sshd[811]: Failed password for root from 45.9.1.2 port 5002 ssh2","host":"web-01"}]
```

`splitBody` chọn đường:

```go
mediaType, _, _ := mime.ParseMediaType(contentType) // "application/json"
if mediaType == "application/json" && bytes.HasPrefix(bytes.TrimLeft(body, jsonSpace), []byte{'['}) {
	return splitArray(body, limit)                  // cả hai điều kiện đúng → vào đây
}
lines, ok := splitLines(body, limit)                // không chạy
```

`splitArray`:

```go
dec := json.NewDecoder(bytes.NewReader(body))
open, err := dec.Token()          // open = json.Delim('['); đọc đúng một ký tự
var raw json.RawMessage
for dec.More() {                  // còn phần tử trước "]" → true, true, rồi false
	dec.Decode(&raw)              // raw = đúng các byte của {…port 5001…}; lượt hai ghi đè bằng {…port 5002…}
	end := int(dec.InputOffset()) // vị trí ngay sau phần tử vừa đọc, tính trong body
	items = append(items, line{no: uint64(len(items)), data: body[end-len(raw) : end]})
	//                        no: 0, rồi 1          data: một "cửa sổ" nhìn vào body, không sao chép
}
last, err := dec.Token()          // json.Delim(']')
// sau "]" chỉ còn "\n" → không vào nhánh lỗi
```

Từ đây đường đi giống bài 08: hai bản ghi, `event_id` băm trên vị trí và byte của từng phần tử.

Trong kho:

```text
source_id  parser  parse_error  raw_data
bastion    sshd    syntax       {"message":"<86>Dec 24 09:05:00 web-01 sshd[811]: …","host":"web-01"}
bastion    sshd    syntax       {"message":"<86>Dec 24 09:05:01 web-01 sshd[811]: …","host":"web-01"}
```

`parse_error = syntax` là đúng ở lúc này: parser `sshd` đọc dòng syslog, còn đây là đối tượng JSON bọc ngoài. Bóc lớp vỏ `message` là việc của ticket 12, ở `normalizer`. `ingest` cố ý **không** đọc nội dung bản ghi.

**Gửi một nửa tệp đó** (mảng đứt): `Decode` lỗi ở phần tử đầu, trả 400 `bad-json-array`, không bản ghi nào vào Kafka. Nếu mảng đứt ở phần tử thứ 400, 399 phần tử đầu đã đọc được, nhưng `splitArray` trả `nil`: chưa hết mảng thì chưa giao gì.

## 3. Khái niệm Go mới

### `json.Unmarshal` và `json.Decoder`

`json.Unmarshal` giống `JSON.parse`: đưa cả văn bản, nhận cả cấu trúc. `json.Decoder` đọc từ một `io.Reader`, mỗi lần một mẩu:

| Lời gọi | Làm gì |
|---|---|
| `Token()` | Đọc một mẩu: ngoặc (`json.Delim`), chuỗi, số, `bool`, `nil` |
| `More()` | Trong mảng hay đối tượng đang mở, còn phần tử không |
| `Decode(&v)` | Đọc trọn một giá trị vào `v` |
| `InputOffset()` | Đã tiêu thụ tới byte thứ mấy |

Ở đây cần đọc từng phần vì trần 10.000. `[1,1,1,…]` dài 4 MiB là hai triệu phần tử: `Unmarshal` vào `[]json.RawMessage` dựng đủ hai triệu rồi ta mới kịp đếm.

Hai điều `Decoder` **không** làm hộ:

- Sau `]` nó dừng, không nhìn phần còn lại: `[1] x` và `[1][2]` qua trót lọt. `Unmarshal` thì báo lỗi. Vì vậy có phép kiểm đuôi.
- Nó không giới hạn số phần tử. Độ lồng thì có: quá 10.000 mức là lỗi, nên `[[[[…` 4 MiB không làm tràn stack.

### `json.RawMessage`: hoãn việc giải mã

`json.RawMessage` là `[]byte`. Giải mã vào nó thì nhận nguyên các byte của giá trị: khoảng trắng bên trong, khoá lặp, cả byte không phải UTF-8 đều còn. TypeScript không có thứ tương đương: `JSON.stringify(JSON.parse(s))` làm mất khoảng trắng, gộp khoá lặp và có thể đổi cách viết số, tức là đổi `event_id` và đổi bằng chứng.

### Bẫy: `Decode` dùng lại vùng nhớ

`var raw json.RawMessage` khai **ngoài** vòng lặp, và mỗi lần `Decode` ghi đè lên đúng mảng nền đó (`append((*m)[0:0], data...)`). Nếu viết `data: raw`, mọi `line` trỏ vào cùng một chỗ và cuối cùng đều mang nội dung của phần tử cuối. Đây là bẫy slice của [bài 16 giai đoạn 0](../giai-doan-0/16-mang-va-slice.md), ở một chỗ khó thấy hơn.

Cắt `body[end-len(raw) : end]` vừa đúng vừa rẻ: không sao chép, và `raw` chỉ còn dùng để biết độ dài.

### Fuzz bằng cách so với một bản tham chiếu

`FuzzSplitLines` (bài 08) kiểm tính chất của kết quả. `FuzzSplitArray` còn có một trọng tài sẵn có:

```go
var want []json.RawMessage
wantErr := json.Unmarshal(body, &want)
got, err := splitArray(body, limit)
// hai bên phải cùng nhận hoặc cùng từ chối, và từng phần tử giống hệt nhau
```

Mã tự viết để tiết kiệm bộ nhớ được so với cách đơn giản, tốn bộ nhớ, trên hàng trăm nghìn đầu vào.

## 4. Vì sao không làm cách khác

- **Nhận diện mảng chỉ bằng ký tự `[` đầu tiên.** Dòng log như `[2026-12-24 09:00] lỗi` sẽ bị 400, và bộ chuyển log thường bỏ luôn lô bị 4xx. Đòi cả `Content-Type`.
- **Trả 400 cho mọi mảng, kèm hướng dẫn đổi cấu hình.** Ít mã hơn và bớt một chỗ đọc byte người lạ, nhưng ai cũng vấp ở lần cài đầu (câu G1-13 của kế hoạch).
- **Đưa câu lỗi của `encoding/json` vào log cho dễ gỡ.** Câu đó chép một ký tự của thân (`invalid character 'x'`), mà log của siem-go không được chứa nội dung log (T-17).

## 5. Thử phá

Ba phép đã chạy, mỗi phép trên `array.go`, rồi `go test ./internal/ingest/`.

1. Bỏ khối kiểm đuôi. Đỏ: `TestSplitArray_INV11` (`chữ sau mảng`, `hai mảng`), `TestIngest_JSONArray_INV01` (nhận 200 cho 500 phần tử kèm rác) và `FuzzSplitArray` ngay ở mầm `[1] x`.
2. Đổi `data: body[end-len(raw) : end]` thành `data: raw`. Đỏ: `bản ghi 0: payload "2", muốn "1"`; với lô 500 phần tử, bản ghi 0 mang số 499.
3. Bỏ điều kiện `Content-Type`. Đỏ: hai ca `[ mà không phải json` và `[ không có Content-Type`.

## 6. Tự kiểm

1. Vì sao phải đọc hết mảng rồi mới giao cho Kafka, trong khi giao từng phần tử ngay khi đọc được sẽ tốn ít bộ nhớ hơn?
2. `event_id` của phần tử mảng gồm những gì? Vector gửi lại đúng lô đó thì sao?
3. Một ứng dụng gửi NDJSON với `Content-Type: application/json`. Chuyện gì xảy ra?

<details>
<summary>Đáp án</summary>

1. Mảng hỏng chỉ lộ ra khi đọc tới chỗ hỏng. Lúc đó nửa đầu đã nằm trong Kafka, ta trả 400 (nghĩa là "đừng gửi lại") cho một lô đã ghi một nửa.
2. Bản cài, nguồn, mã lô, vị trí trong mảng và băm byte của phần tử. Cùng mã lô và cùng byte thì ra cùng `event_id`. Nếu lần gửi lại đổi thứ tự khoá trong đối tượng thì byte khác, nên là sự kiện khác.
3. Thân mở đầu bằng `{`, không phải `[`, nên tách theo dòng: mỗi dòng một sự kiện.

</details>
