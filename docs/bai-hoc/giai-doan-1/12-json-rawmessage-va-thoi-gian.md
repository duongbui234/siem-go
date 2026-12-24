# Bài 12. `json.RawMessage` và thời gian: bóc vỏ mà không đổi byte, so giờ ở mốc biên

## 1. Ticket này làm gì

Dòng `sshd` mà bộ chuyển log bọc trong JSON giờ được hiểu như dòng thường, còn `raw_data` vẫn là đúng thứ đã gửi tới. Giờ trong log lệch quá +15 phút hay −365 ngày thì sự kiện dùng lúc nhận, mang cờ, và giữ giờ gốc.

```console
$ curl -sS --cacert deploy/lab/certs/ca.crt -H "Authorization: Bearer $(cat bastion.token)" \
    -H 'Idempotency-Key: b-12' -H 'Content-Type: application/json' \
    --data-binary @vector.json https://127.0.0.1:8444/ingest
{"batch":"b-12","accepted":3}
```

Ba phần tử của `vector.json` là một dòng `auth.log` kiểu Ubuntu 24.04, một thông điệp trần kiểu journald, và một dòng của máy chạy nhanh hai ngày. Trong kho:

```text
user_name  status_id  device_hostname  time_suspect  original_time
root       2          bastion          0
deploy     1                           0
root       2          bastion          1             2026-12-26T21:53:00Z
```

## 2. Đi theo một đầu vào

Đầu vào, phần tử thứ nhất của mảng:

```json
{"message":"2026-12-24T21:53:00.…+07:00 bastion sshd[811]: Failed password for root from 45.9.1.2 port 4022 ssh2","host":"bastion","file":"/var/log/auth.log","source_type":"file"}
```

Trong `Normalizer.Process` (tệp `internal/normalize/normalize.go`):

```go
input := env.GetPayload()           // cả đối tượng JSON
var wrapper map[string]string       // nil
// kênh HTTP và parser sshd khai Format() == parsers.Text → vào nhánh này
if env.GetChannel() == ingestv1.Channel_CHANNEL_HTTP && p.Format() == parsers.Text {
	if msg, extra, ok := unwrap(input); ok {
		input, wrapper = msg, extra   // input: "2026-12-24T21:53:00…: Failed password for root …"
	}
}
```

Bên trong `unwrap` (tệp `internal/normalize/wrapper.go`):

```go
if t := bytes.TrimLeft(line, " \t\r\n"); len(t) == 0 || t[0] != '{' { // t[0] là '{' → đi tiếp
	return nil, nil, false
}
var object map[string]json.RawMessage
if err := json.Unmarshal(line, &object); err != nil { // 4 khoá, mỗi giá trị còn nguyên là đoạn JSON
	return nil, nil, false
}
for _, k := range wrappedKeys { // "message" trước, rồi "log"
	// object["message"][0] là '"' → giải mã ra chuỗi → chọn "message"
	if v := object[k]; len(v) > 0 && v[0] == '"' && json.Unmarshal(v, &text) == nil {
		key = k
		break
	}
}
delete(object, key)             // còn host, file, source_type
for k, v := range object {
	// …chuỗi thì lấy chữ, còn lại giữ đoạn JSON
	extra[wrapperPrefix+k] = value // "envelope.host" = "bastion", …
}
```

Parser `sshd` nhận phần bên trong. Dòng này không có `<PRI>`, giờ là RFC 3339: `syslog.Detect` trả `Format3164`, `Parse3164` đọc giờ, máy `bastion`, ứng dụng `sshd`. Dòng journald thì `Detect` trả 0, nên `sshd.Parse` coi cả dòng là MSG và chỉ nhận vì nó khớp đúng biểu thức neo hai đầu.

**Dòng thứ ba** đi qua `pickTime`:

```go
logged := time.UnixMilli(loggedMillis).UTC()           // 2026-12-26T21:53:00Z
if logged.After(receivedAt.Add(maxFutureSkew)) ||       // sau lúc nhận + 15 phút → đúng
	logged.Before(receivedAt.Add(-maxLogAge)) {
	return receivedAt, logged.Format(time.RFC3339Nano)  // time = lúc nhận, giữ giờ gốc
}
```

`original` khác rỗng là cờ: `timeSuspect := originalTime != ""`. Hai thông tin không thể lệch nhau vì chỉ có một nguồn.

Giờ của dòng thứ ba viết kiểu BSD, không có năm. `guessYear` thử ba năm và lấy năm gần lúc nhận nhất:

```go
for y := year - 1; y <= year+1; y++ {   // 2025, 2026, 2027
	t := time.Date(y, ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, loc)
	// cách lúc nhận: 363 ngày, 2 ngày, 367 ngày → giữ 2026
	if best.IsZero() || t.Sub(receivedAt).Abs() < best.Sub(receivedAt).Abs() {
		best = t
	}
}
```

## 3. Khái niệm Go mới

### `map[string]json.RawMessage`

`json.RawMessage` là một `[]byte` giữ **nguyên đoạn JSON** của một giá trị, chưa giải mã. Giải mã vào `map[string]json.RawMessage` là chỉ mở lớp ngoài: lấy được tên khoá, còn giá trị để đó. Byte đầu nói kiểu của nó: `"` là chuỗi, `{` là đối tượng.

TypeScript chỉ có `JSON.parse`, mở hết mọi lớp; muốn giữ nguyên chữ của một nhánh thì không có cách sẵn. Giải mã vào `map[string]any` của Go cũng vậy: số thành `float64` (`12345678901234567` đổi chữ số), và đối tượng con mất thứ tự khoá.

Một bẫy đã gặp: giải mã `null` vào một `string` **không báo lỗi** và không đổi chuỗi. Vì thế `unwrap` kiểm `v[0] == '"'` trước, nếu không `{"message":null,"log":"…"}` sẽ chọn `message` rỗng và bỏ qua `log`.

### So hai thời điểm

`time.Time` so bằng `After`, `Before`, `Equal`, không bằng `==`: hai giá trị cùng một thời điểm có thể khác múi giờ hay khác phần đồng hồ đơn điệu bên trong, và `==` so cả những thứ đó. Trong JavaScript, `a === b` với hai `Date` cũng sai, vì một lý do khác (so tham chiếu).

`time.Duration` là số nguyên nano giây, nên `-maxLogAge` là một khoảng âm bình thường và `Sub(...).Abs()` là khoảng cách giữa hai thời điểm. `AddDate` và `time.Date` chuẩn hoá ngày tràn: 29/2 của năm không nhuận thành 1/3.

### Test ở mốc biên

Một luật "tính cả hai mốc" chỉ được canh bằng ca đứng **đúng** mốc. `TestNormalize_WrongClock_T28` có ba ca quanh mỗi mốc: trong 1 ms, đúng mốc, ngoài 1 ms. 1 ms là độ mịn của `time` trong OCSF. Đây là thói quen của `test.each` bên Jest, chỉ khác là Go viết bảng bằng slice struct.

## 4. Vì sao không làm cách khác

**Bung khoá lồng thành `a.b`.** Dòng có cả `"a.b"` và `"a":{"b":…}` sẽ đụng khoá, và một trong hai mất hoặc cả dòng bị từ chối. Giữ đối tượng con thành chữ JSON thì không có đụng nào để xử lý.

**Giữ luật đoán năm cũ** (đi trước hơn một ngày thì lùi một năm). Máy chạy nhanh hai ngày ghi ra giờ cách lúc nhận 363 ngày về trước, lọt trong khoảng tin được, nên không có cờ nào và sự kiện không bao giờ hiện trong cửa sổ hiện tại. Luật "năm gần nhất" sai theo hướng **nhìn thấy được**: dòng cũ hơn sáu tháng bị đọc thành giờ tương lai và bị gắn cờ.

## 5. Thử phá

1. Trong `pickTime`, đổi `logged.After(…)` thành `!logged.Before(…)`. `TestNormalize_WrongClock_T28/đúng_15_phút` đỏ.
2. Trong `Process`, bỏ điều kiện kênh `CHANNEL_HTTP`. `TestNormalize_EnvelopeOnlyOverHTTP` đỏ.
3. Trong `unwrap`, bỏ `v[0] == '"'`. `TestNormalize_Envelope_INV04/message_là_null_thì_xét_log` đỏ. Ca này được thêm vì lần thử đầu không có test nào đỏ.
4. Trong `Parse3164`, thay `guessYear` bằng luật cũ. `TestParse_GuessesNearestYear_T28` đỏ: `time = 2025-11-27T09:00:00Z, muốn 2026-11-27T09:00:00Z`.

## 6. Tự kiểm

1. Vỏ có khoá `"siem.source_id": "db-01"`. Nguồn của sự kiện là gì, và khoá đó đi đâu?
2. Vì sao một dòng JSON tới qua cửa syslog không bị bóc?
3. Log 60 ngày tuổi của một nguồn giữ 30 ngày có bị gắn cờ không? Nó bị xoá lúc nào?
4. Một dòng bọc dài 300 KB được xử lý thế nào?

<details>
<summary>Đáp án</summary>

1. Vẫn là nguồn của token. Khoá thành `envelope.siem.source_id` trong `unmapped`, chỉ là chữ.
2. Syslog là giao thức của chính dòng log; chỉ bộ chuyển gửi qua HTTP mới bọc. Bóc ở đó là đoán.
3. Không: ngưỡng giờ là 365 ngày cho mọi nguồn. Hạn xoá tính từ lúc **nhận**, nên còn đủ 30 ngày.
4. Cắt còn 256 KiB giữa đối tượng JSON, không giải mã được, parser nhận cả dòng và không hiểu: Base Event `syntax` có cờ `truncated`, `raw_data` giữ 256 KiB đầu.

</details>
