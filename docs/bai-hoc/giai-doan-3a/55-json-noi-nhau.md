# Bài 55: Nhiều đối tượng JSON nối nhau, và thêm trường protobuf không phá bản cũ

## 1. Ticket này làm gì

Công cụ nào gửi được cho Splunk (Vector, Fluent Bit, OTel Collector, Cribl) thì gửi được cho siem-go: đổi địa chỉ và token là xong. Cửa HTTP hiểu thêm **HTTP Event Collector (HEC)** ở `/services/collector…`, dùng đúng lõi của ticket 54 (trần, gzip, chờ Kafka), chỉ khác cách đọc token, cách tách thân và cách trả lời. Phần vỏ mà bên gửi ghi (`host`, `source`, `sourcetype`, `index`, `fields`, `time`) đi theo bản ghi tới `normalizer`, chỉ để đọc.

```bash
curl https://…:8444/services/collector/event -H "Authorization: Splunk $TOKEN" -d '{"event":"xin chào","host":"web-9"}'
# {"text":"Success","code":0}

# Trên Kafka thật (cần make lab-up): cắt đường tới Kafka giữa lô, đếm đủ mọi sự kiện đã được 200.
go test -count=1 -tags integration -run TestHEC_200OnlyAfterDurable_INV01 ./internal/ingest/
```

## 2. Đi theo một đầu vào

Đầu vào: thân 116 byte, hai đối tượng viết liền nhau, không phẩy, không xuống dòng.

```text
{"event":"Failed password for root from 45.9.1.2 port 4022 ssh2","host":"web-9","time":1798513200.5}{"host":"web-9"}
```

`splitHECEvents` (tệp `hec.go`), bỏ phần trần và lỗi:

```go
trimmed := bytes.TrimLeft(body, jsonSpace)
dec := json.NewDecoder(bytes.NewReader(body))
array := trimmed[0] == '['                  // false: '{', nên là các đối tượng nối nhau
var raw json.RawMessage
for !array || dec.More() {                  // !array = true: lặp tới khi Decode báo hết
	err := dec.Decode(&raw)                 // vòng 1: raw = đối tượng thứ nhất (100 byte)
	if errors.Is(err, io.EOF) && !array {   // vòng 3: hết thân → break
		break
	}
	if err != nil { return records{}, badEvent(len(items)) } // không vào
	end := int(dec.InputOffset())           // vòng 1: 100; vòng 2: 116
	it, copied, ok := hecItem(body[end-len(raw):end]) // cắt thẳng từ thân: body[0:100], rồi body[100:116]
	it.Line = uint64(len(items))            // 0, rồi 1
	items = append(items, it)
	extra += copied                         // 110, rồi 167
}
hold.Grow(extra)                            // giữ thêm 167 byte cho phần sao ra ngoài thân
```

`hecItem` với đối tượng thứ nhất:

```go
json.Unmarshal(object, &o)        // o.Event = `"Failed password …"`, o.Host = `"web-9"`, o.Time = `1798513200.5`
it = envelope.Item{Payload: object, ID: object} // mặc định: giữ cả đối tượng
switch {
case o.Event == nil:              // không: đối tượng thứ hai mới vào nhánh này
case o.Event[0] == '"':           // có
	json.Unmarshal(o.Event, &s)
	it.Payload = []byte(s)        // Failed password for root from 45.9.1.2 port 4022 ssh2 (53 byte)
}
when, present, valid := hecTime(o.Time) // 2026-12-29T03:00:00.5Z, true, true
attrs.add("host", "web-9")              // map {"host": "web-9"}; source, sourcetype, index vắng
```

Đối tượng thứ hai không có `event`: payload là cả `{"host":"web-9"}`, `it.Problem = "no event field"`. Nó **không** làm hỏng cả lô: một dòng cấu hình sai ở bên gửi không được làm mất 9.999 dòng kia (INV-04).

`ID` luôn là cả đối tượng, không phải payload: hai sự kiện cùng câu chữ mà khác `host` phải là hai sự kiện, không được gộp làm một khi kho bỏ trùng (ADR-0036).

Lõi chung sau đó giữ 2 × 512 byte cho hai bản ghi, giao cả lô cho Kafka (lúc này đang giữ 116 + 167 + 1.024 = 1.307 byte), và chỉ khi Kafka xác nhận cả hai mới trả `200 {"text":"Success","code":0}`.

Ở `normalizer`, bản ghi thứ nhất của một nguồn dùng parser `sshd`:

```text
parser đọc payload  → user root, IP 45.9.1.2; dòng không ghi giờ
withShell           → unmapped["envelope.host"] = "web-9"; time = 2026-12-29T03:00:00.5Z (của vỏ)
build               → source_id từ token, không phải "web-9" (INV-03)
```

Bản ghi thứ hai: `sshd` không đọc được `{"host":"web-9"}` nên thành Base Event `parse_error: syntax`, giữ thêm `unmapped["siem.envelope_error"] = "no event field"`. Nếu parser đọc được thì `parse_error` là `envelope`.

## 3. Khái niệm Go mới

### `json.Decoder` đọc một dòng giá trị

`json.Unmarshal` đòi đúng **một** giá trị JSON. `json.Decoder` đọc từ một `io.Reader` và mỗi lần `Decode` lấy đúng một giá trị kế tiếp, nên đọc được `{…}{…}{…}`, có hay không có khoảng trắng ở giữa. Hết thì `Decode` trả `io.EOF`.

```go
dec := json.NewDecoder(r)
for {
	var v Event
	err := dec.Decode(&v)
	if errors.Is(err, io.EOF) { break }
	if err != nil { return err }
}
```

So với TypeScript: `JSON.parse` chỉ đọc một giá trị. Muốn đọc nhiều đối tượng nối nhau ở Node thì phải tự tìm ranh giới hay dùng thư viện stream JSON.

Ba bẫy, cả ba đều gặp khi viết:

- **`dec.More()` không dùng được ở ngoài cùng.** Nó trả lời "trong mảng hay đối tượng này còn phần tử không", bằng cách xem ký tự kế có phải `]` hay `}` không. Ở ngoài cùng, thân `{"event":"a"}}` làm nó trả `false`, vòng lặp thoát êm, và cửa trả 200 cho một thân hỏng. Vì vậy ngoài cùng phải gọi `Decode` tới khi `io.EOF`, còn `More()` chỉ dùng bên trong `[…]`.
- **`null` giải vào struct mà không lỗi.** `json.Unmarshal([]byte("null"), &o)` trả `nil` và để `o` nguyên. Nên `hecItem` xét byte đầu là `{` trước.
- **`Decode(&raw)` dùng lại vùng nhớ của `raw`.** `json.RawMessage` là `[]byte` có sẵn `UnmarshalJSON` ghi đè lên chính nó. Giữ `raw` lại qua vòng sau là thấy byte của sự kiện sau. Code cắt `body[end-len(raw):end]` từ thân gốc, vừa đúng vừa không sao chép.

`dec.InputOffset()` là số byte decoder đã tiêu, tức vị trí ngay sau giá trị vừa đọc. Trừ `len(raw)` ra chỗ bắt đầu.

### Cắt chuỗi ở ranh giới ký tự

Thuộc tính quá 64 KiB thì cắt. Cắt thẳng `value[:room]` có thể chẻ đôi một chữ tiếng Việt (2 đến 3 byte), mà protobuf từ chối chuỗi không phải UTF-8, nên cả lô thành 503 mãi mãi. `attributes.add` lùi tới ranh giới:

```go
for room > 0 && !utf8.RuneStart(value[room]) { // byte ở vị trí room là byte nối (10xxxxxx) thì lùi
	room--
}
value = value[:room]
```

### Thêm trường protobuf mà không phá bản cũ

`ingest.proto` thêm kênh `CHANNEL_SPLUNK_HEC = 9` và ba trường 22, 23, 24. Lúc nâng cấp, `ingest` mới ghi các trường đó trong khi một `normalizer` cũ còn đang đọc. Protobuf cho phép vì mỗi trường trên dây là (số trường, kiểu dây, giá trị):

```text
bản mới ghi:  …channel=9, payload, …, 22: {"host","x"}, 23: {giờ}, 24: "no event field"
bản cũ đọc:   số 22, 23, 24 không quen → giữ nguyên trong "unknown fields", bỏ qua
              channel=9 không có tên → enum proto3 là số mở: vẫn đọc được, là 9
```

Đã thử ngày 29/12/2026: dựng lại mã của commit trước khi có ba trường, cho nó đọc byte như bản mới ghi. Kết quả: 38 byte lạ, kênh `9`, `sshd` vẫn đọc ra `user root`, và `log_name` trong OCSF là `"9"` đúng như ADR-0036 đã đoán. Không lỗi, chỉ mất phần vỏ cho tới khi `normalizer` được nâng cấp.

Luật để giữ được điều này: chỉ **thêm** số trường mới, không đổi kiểu hay dùng lại số đã bỏ (`reserved`). `buf breaking` trong CI chặn việc đó.

So với TypeScript: JSON cũng bỏ qua khoá lạ, nhưng không ai bắt bạn giữ tên khoá. Protobuf định danh bằng số, nên đổi tên trường thì an toàn còn đổi số thì không.

## 4. Vì sao không làm cách khác

**Đổi HEC thành từng dòng rồi dùng đường `/ingest`.** Bỏ được mã riêng, nhưng mất `event` là đối tượng, mất ranh giới khi `event` có LF, và phần vỏ không có chỗ đi.

**Giải cả thân vào `[]map[string]any`.** Gọn, nhưng mất byte gốc: `event_id` và `raw_data` phải là đúng cái đã gửi, mà giải rồi viết lại thì số `1798513200.5` hay thứ tự khoá có thể khác.

**Lấy `host` làm tên nguồn như Splunk.** Bên gửi nào cũng ghi được `host` bất kỳ, nên một token lọt ra sẽ giả được log của máy khác. Nguồn chỉ từ token (INV-03, T-01).

**Bỏ sự kiện không có `event`, hoặc trả 400 cả lô.** Bỏ thì mất log trong im lặng. 400 thì phần lớn bên gửi vứt cả lô. Giữ lại và gắn cờ là cách duy nhất không mất gì.

**Trả 408 khi thân tới quá chậm**, như `/ingest`. Bên gửi HEC hay coi mọi 4xx là "lỗi của tôi, vứt đi", nên cửa HEC trả 503 để họ giữ lại (ca nano số 4).

**Làm `ack` của HEC.** Splunk trả 200 trước khi ghi xong rồi cho bên gửi hỏi lại. siem-go chỉ trả 200 khi đã bền, nên hỏi lại không thêm được gì; `/ack` trả 400 mã 14.

## 5. Thử phá

Đã thử, mỗi lần một chỗ, rồi trả lại:

1. Trong `splitHECEvents`, đổi `for !array || dec.More()` thành `for dec.More()`. `TestHEC_ResponseCodes/rác_sau_sự_kiện` đỏ: `mã 200 {"text":"Success","code":0}`.
2. Bỏ `ID: object` để `event_id` băm payload. `TestHEC_Records` đỏ ở mọi bản ghi.
3. Đòi token bắt đầu bằng `sgo_` như `/ingest`. `TestHEC_ResponseCodes/token_không_phải_của_siem-go` đỏ: 401 thay vì 403 mã 4.
4. Bỏ trần cả lô của `/raw` (`kept := len(lines)`). `TestHEC_RawBatchAttributeLimit_T65` đỏ: `4196 bản ghi, 34390416 byte thuộc tính, 0 bản bị bỏ thuộc tính`.
5. Cho `/health` khoẻ khi chưa có bảng nguồn. `TestHEC_Health` đỏ: 200 thay vì 503.
6. Không bóc vỏ JSON cho kênh HEC ở `normalizer`. `TestNormalize_UnwrapByChannel` đỏ: parser `sshd` không thấy người dùng.
7. Trả 200 ngay sau khi giao cho Kafka, không chờ. `TestHEC_200OnlyAfterDurable_INV01` đỏ: `lô 3 khi không xác nhận nào về: 200, muốn 503`.

`FuzzHEC` chạy 120 giây, 1,1 triệu lần, không hỏng. Đo tốc độ trên máy đang bận: một lô 1.000 sự kiện mất khoảng 9 ms, tức hơn 100.000 sự kiện mỗi giây, gấp nhiều lần đỉnh 3.000 EPS mà NFR-24 đòi. Đọc JSON đắt hơn tách dòng khoảng năm lần; chưa tối ưu vì chưa cần.

## 6. Tự kiểm

1. Vì sao ngoài cùng dùng `Decode` tới `io.EOF` mà không dùng `More()`?
2. Hai sự kiện HEC cùng `event` nhưng khác `host`: một hay hai `event_id`?
3. `ingest` mới, `normalizer` cũ: chuyện gì xảy ra với `attributes`?
4. Vì sao cắt thuộc tính phải lùi tới đầu một ký tự UTF-8?

<details>
<summary>Đáp án</summary>

1. `More()` chỉ xem ký tự kế có đóng mảng hay đối tượng không; ở ngoài cùng nó làm thân có rác `}` được nhận.
2. Hai: `event_id` băm cả đối tượng, gồm phần vỏ.
3. Bản cũ bỏ qua trường lạ, sự kiện vẫn chuẩn hoá được, chỉ không có `unmapped["envelope.…"]`.
4. Chuỗi cắt giữa một ký tự không phải UTF-8 hợp lệ, protobuf không mã hoá được, và cả lô thất bại mãi.

</details>
