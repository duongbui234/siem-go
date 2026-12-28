# Bài 11. Thêm trường mà dữ liệu cũ vẫn đọc được; lát con giữ cả mảng gốc

> Ticket 54 của giai đoạn 3A đổi `envelope.BuildLine` thành `envelope.BuildItem`, nhận một `Item` thay cho số dòng và byte. Mọi điều dưới đây về cắt, băm trên cả dòng và không chép vẫn đúng.

## 1. Ticket này làm gì

Cả hai cửa giờ cắt dòng ở cùng một trần 256 KiB, và kho ghi lại dòng nào bị cắt, dài bao nhiêu trước khi cắt. Một dòng làm sự kiện phình quá to cũng vào kho với đủ dòng gốc, thay vì chỉ còn một thư lỗi không nội dung.

```console
$ curl -sS --cacert deploy/lab/certs/ca.crt -H "Authorization: Bearer $(cat bastion.token)" \
    -H 'Idempotency-Key: b-11b' --data-binary @big.log https://127.0.0.1:8444/ingest
{"batch":"b-11b","accepted":2,"truncated":1}
```

`big.log` có hai dòng: một dòng đăng nhập hỏng dài 399.994 byte, và một dòng mà tên đăng nhập là 262.000 byte `0x01`. Trong kho:

```text
parse_error  user_name  class_uid  truncated  original_size  length(raw_data)
(rỗng)       root       3002       1          399994         262144
too_big      (rỗng)     0          0          262088         262088
```

## 2. Đi theo một đầu vào

Đầu vào là dòng thứ nhất: `<86>Dec 24 … bastion sshd[811]: Failed password for root from 45.9.1.2 port 4022 ssh2: AAAA…`, 399.994 byte.

**Ở cửa HTTP**, `envelope.BuildLine` (tệp `internal/ingest/envelope/envelope.go`):

```go
eid := ids.HTTPEventID(c.Install, c.SourceID, batchID, line, data) // băm CẢ 399.994 byte
payload := data[:min(len(data), MaxRecordBytes)]                   // min(399994, 262144) → 262.144 byte đầu
return &ingestv1.RawRecord{
	// …
	Payload:      payload,
	Truncated:    len(payload) < len(data), // true
	OriginalSize: uint32(len(data)),        // 399994
}
```

Cửa syslog cắt sớm hơn, ngay lúc đọc: `framing.Reader` chỉ giữ tối đa `framing.MaxRecordBytes` byte và đọc bỏ phần còn lại để không lệch khung. `envelope.MaxRecordBytes` bằng đúng hằng đó, nên hai cửa không thể lệch nhau nữa.

**Ở normalizer**, `Normalizer.build` (tệp `internal/normalize/normalize.go`):

```go
return &eventv1.NormalizedEvent{
	// …
	RawData:      env.GetPayload(),      // 262.144 byte
	Truncated:    env.GetTruncated(),    // true
	OriginalSize: env.GetOriginalSize(), // 399994
}
```

Trước ticket này, hai trường cuối không có trong `NormalizedEvent`, nên cờ dừng ở `ingest.raw`.

**Ở event-sink**, `row.Columns` (tệp `internal/sink/row/row.go`) đổi `true` thành `1` và thêm hai cột vào câu INSERT:

```go
if r.ev.GetTruncated() {
	truncated[i] = 1                       // chạy nhánh này
}
originalSize[i] = r.ev.GetOriginalSize() // 399994
```

**Dòng thứ hai** ngắn hơn trần nên không bị cắt, nhưng đi một nhánh khác trong `Process`:

```go
event := n.build(&env, ev, src.Policy, parserName, parserVersion, parseErr)
// parser sshd chép 262.000 byte 0x01 vào user.name; JSON viết mỗi byte thành \u0001 (6 ký tự)
if proto.Size(event) > maxEventBytes {  // khoảng 2.097.000 > 900.000 → vào nhánh này
	parseErr = ParseErrorTooBig
	event = n.build(&env, ocsf.Event{}, src.Policy, parserName, parserVersion, parseErr)
	// ocsf.Event{} rỗng: không user, không IP, không unmapped. Còn RawData là cả dòng.
}
result := "event"
if parseErr != "" { // "too_big" → đúng
	result = "base_event"
	n.m.parseErrors.WithLabelValues(parserName, parseErr).Inc()
}
```

Việc đếm metric đứng **sau** phép đo: dựng hai lần nhưng một bản ghi chỉ được đếm một lần.

`raw_data` là kiểu `bytes`, nên byte `0x01` trong đó vẫn là một byte. Một dòng toàn `0x01` không có header syslog thì parser không chép gì ra trường nào, sự kiện không phình, và nó chỉ là lỗi cú pháp như mọi dòng lạ.

## 3. Khái niệm Go mới

### Thêm trường protobuf mà bản cũ và bản mới cùng sống

Tệp `api/proto/siem/event/v1/event.proto`:

```protobuf
  bool truncated = 30;                    // raw_data là phần đầu của một dòng dài quá trần
  uint32 original_size = 31;              // byte của dòng trước khi cắt; 0: ghi trước khi có trường này
```

Trên dây, protobuf không ghi tên trường, chỉ ghi **số**. Hệ quả:

- Bản **cũ** đọc bản ghi mới: gặp số 30, 31 lạ thì bỏ qua.
- Bản **mới** đọc bản ghi cũ: không thấy số 30, 31 thì trường nhận zero value, `false` và `0`.

Vì vậy chỉ được thêm số mới, không đổi kiểu và không dùng lại số đã bỏ (`reserved`). `make proto` chạy `buf breaking` để chặn.

Khác TypeScript: thêm `truncated?: boolean` vào một DTO thì bên đọc phân biệt được "không gửi" (`undefined`) với "gửi `false`". Trường proto3 thường thì không: cả hai đều là `false`. Ở đây không sao, và phải nghĩ cho từng trường: `original_size = 0` chỉ có thể nghĩa là "chưa ai đo", vì không bản ghi nào dài 0 byte (dòng trống bị bỏ từ đầu). Nếu 0 là một giá trị thật thì phải khai `optional`.

Mã đọc qua hàm `env.GetTruncated()` thay vì `env.Truncated`: hàm sinh ra trả zero value cả khi con trỏ `env` là `nil`.

### Thêm cột mà dữ liệu cũ vẫn đọc được

`migrations/clickhouse/0005_event_size.up.sql`:

```sql
ALTER TABLE ${db}.events
    ADD COLUMN IF NOT EXISTS `truncated` UInt8 AFTER unmapped_json,
    ADD COLUMN IF NOT EXISTS `original_size` UInt32 AFTER `truncated`;
```

ClickHouse chỉ đổi lược đồ; dữ liệu đã nằm trên đĩa không bị ghi lại, và đọc ra giá trị mặc định. Trên bản cài tạm có 13 dòng ghi trước đó, sau `siemctl migrate up` cả 13 đọc ra `0 0`.

Thứ tự nâng cấp có ý nghĩa. `event-sink` cũ trên lược đồ mới: chạy được, vì câu INSERT của nó nêu tên cột và hai cột mới nhận 0. `event-sink` mới trên lược đồ cũ: INSERT bị từ chối. `TestUp_EventSizeOnInstallWithData` đòi lỗi đó thuộc nhóm **Bug** (dừng, giữ offset) chứ không phải **Data** (đẩy từng dòng vào topic lỗi).

### Lát con giữ cả mảng gốc

```go
payload := data[:min(len(data), MaxRecordBytes)]
```

Dòng này không chép byte nào. `payload` là một cửa sổ (con trỏ, độ dài, sức chứa) nhìn vào cùng mảng với `data`, mà `data` lại là cửa sổ vào thân yêu cầu 4 MiB. Chừng nào còn ai giữ `payload`, bộ dọn rác giữ **cả mảng**, kể cả khi `payload` chỉ dài 10 byte. TypeScript có đúng chuyện này với `Buffer.subarray` (chung bộ nhớ) so với `Uint8Array.slice` (chép).

Ticket này đụng cả hai mặt của nó:

- **Cố ý không chép** ở `BuildLine`: thân yêu cầu không bị dùng lại, và chép là giữ ba bản của một lô 4 MiB cùng lúc.
- **Bắt buộc chép** ở `Build` của cửa syslog (`bytes.Clone(f.Data)`): `framing.Reader` dùng lại bộ đệm cho khung sau.
- **Phải tự nhả** trong `framing.Reader`. `r.buf = r.buf[:0]` đặt độ dài về 0 nhưng **giữ sức chứa**: sau một dòng 256 KiB, kết nối đó giữ 256 KiB cho tới khi đóng. `Reader.Next` giờ mở đầu bằng:

```go
if cap(r.buf) > keptBuffer { // 64 KiB
	r.buf = nil              // không còn ai trỏ vào mảng lớn → bộ dọn rác lấy lại
}
```

Nó đứng **trước** `Peek`, tức trước khi chặn chờ byte mới: một kết nối rảnh không giữ bộ đệm lớn. Cái giá là một lần cấp phát cho mỗi dòng dài hơn 64 KiB.

## 4. Vì sao không làm cách khác

**Để Kafka từ chối rồi ghi thư lỗi** (cách cũ). Thư lỗi cũng chung trần 1 MiB nên không mang được nội dung. Người viết được vào log, ví dụ gõ tên đăng nhập SSH, có thể làm dòng của chính mình biến khỏi kho (T-41).

**Cắt từng trường quá dài, giữ phần còn lại đã phân tích.** Luật sẽ so với tên đăng nhập bị cụt, và phải nghĩ riêng cho từng trường có thể dài. Bỏ hết và gắn `too_big` thì nói thật: sự kiện này chưa được phân tích. Cái mất: luật lọc theo tên đăng nhập không khớp nó.

## 5. Thử phá

1. Trong `Normalizer.build`, xoá dòng `Truncated: env.GetTruncated(),`. `TestIngest_LongLineFlagReachesStore_INV10` đỏ (`go test -tags integration ./internal/e2e/ -run LongLineFlag`).
2. Trong `Reader.Next`, đổi `keptBuffer` thành `HardLimitBytes` ở câu `if`. `TestReader_ReleasesLargeBuffer` đỏ: `bộ đệm còn giữ 204800 byte, muốn không quá 65536`.
3. Trong `BuildLine`, dời dòng băm xuống dưới dòng cắt và băm `payload`. `TestIngest_LongLinesDifferOnlyInTail_INV11` đỏ: `hai dòng khác đuôi cùng event_id …`.

Bản đầu của test ở mục 3 **không đỏ** khi thử phá: nó đặt hai dòng vào cùng một lô, mà vị trí trong lô cũng được băm, nên hai mã khác nhau dù băm kiểu nào. Test xanh chưa nói gì cho tới khi thấy nó đỏ.

## 6. Tự kiểm

1. Một `normalizer` bản cũ đọc `RawRecord` có `truncated = true`. Sự kiện nó ghi ra có gì?
2. Vì sao `original_size = 0` đủ để nhận ra dòng cũ, còn `truncated = 0` thì không?
3. `event_id` của một dòng HTTP bị cắt được băm trên bao nhiêu byte, và vì sao?
4. `r.buf = r.buf[:0]` và `r.buf = nil` khác nhau gì về bộ nhớ?

<details>
<summary>Đáp án</summary>

1. `truncated = false`, `original_size = 0`: bản cũ không biết hai trường của `NormalizedEvent` nên không chép. Kho đọc ra như dòng cũ.
2. Không dòng nào dài 0 byte nên 0 chỉ có nghĩa "chưa đo". `truncated = 0` là giá trị thật của mọi dòng ngắn.
3. Trên cả dòng trước khi cắt. Nếu không, hai dòng chỉ khác ở phần bị bỏ thành một sự kiện.
4. `[:0]` giữ nguyên mảng và sức chứa để `append` dùng lại. `nil` bỏ con trỏ tới mảng, nên bộ dọn rác thu hồi được.

</details>
