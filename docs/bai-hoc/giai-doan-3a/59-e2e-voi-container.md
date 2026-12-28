# Bài 59. Chạy container của người khác trong test: đếm mất và trùng theo mã dòng

## 1. Ticket này làm gì

`deploy/collectors/` có bốn tệp cấu hình mẫu cho rsyslog, Vector, Fluent Bit và OpenTelemetry Collector. Trang nguồn hiện đúng bốn tệp đó. Bài `TestE2E_Collectors_INV01` (`internal/e2e/collectors_test.go`) chạy bốn collector thật với đúng bốn tệp đó, cắt đường tới Kafka 5 phút rồi bật lại, và đòi không dòng nào mất.

Chạy thử (cần lab và Docker; lần đầu kéo bốn image):

```bash
make lab-up LAB_SERVICES="kafka-1 kafka-2 kafka-3 clickhouse postgres seaweedfs"
make collectors-test                               # khoảng 8 phút
E2E_COLLECTORS_DOWNTIME=30s make collectors-test   # vòng ngắn lúc sửa mẫu, khoảng 2 phút
```

Đầu ra thật của lượt ngày 29/12/2026 (đã bỏ tên tệp và số dòng ở đầu mỗi dòng):

```text
Kafka bị cắt trong 5m0s
rsyslog bị kill -9 giữa lúc đọc: ghi 100500, mất 0, trùng 558
--- PASS: TestE2E_Collectors_RsyslogKill_INV01 (33.47s)
mọi dòng đã tới kho sau 2m7s kể từ lúc Kafka bật lại
rsyslog    rsyslog/rsyslog:2026-10: ghi 6500, mất 0, trùng 0; dòng 5 MB để lại 4 dòng kho (kể cả bản gửi trùng), dài nhất 262144 byte, tổng 1048576 byte
vector     timberio/vector:0.64.0-debian: ghi 6500, mất 0, trùng 120; dòng 5 MB để lại 0 dòng kho (kể cả bản gửi trùng), dài nhất 0 byte, tổng 0 byte
fluentbit  fluent/fluent-bit:5.2.2: ghi 106500, mất 0, trùng 14069; dòng 5 MB để lại 0 dòng kho (kể cả bản gửi trùng), dài nhất 0 byte, tổng 0 byte
otelcol    otel/opentelemetry-collector-contrib:0.167.0: ghi 6500, mất 0, trùng 0; dòng 5 MB để lại 407 dòng kho (kể cả bản gửi trùng), dài nhất 32768 byte, tổng 13303842 byte
--- PASS: TestE2E_Collectors_INV01 (484.11s)
```

Hai bài chạy song song (`door` gọi `t.Parallel`), mỗi bài một bản cài riêng, nên bài `kill` xong trước trong lúc Kafka của bài kia còn đang bị cắt.

Đọc dòng `fluentbit`: ghi 106.500 dòng, **mất 0**, còn trùng thì nhiều. "Trả 200 nghĩa là đã bền" không hứa chiều ngược lại: một lô bị trả 503 vẫn có thể đã vào Kafka một phần, và bên gửi gửi lại thì dòng có hai bản.

## 2. Đi theo một đầu vào

Đầu vào: dòng thứ 37 mà bài ghi cho Fluent Bit, có tên người dùng mang hai byte hỏng.

`appendLines` ghi vào tệp log:

```go
c.written++                                  // c.written: 36 → 37
user := "deploy"
switch {
case c.written%badBytesEvery == 0:           // 37 % 37 == 0 → vào nhánh này
	user = badUser                           // "ren\xe9\xff": byte E9 và FF, không phải UTF-8
	c.bad++
case c.written%utf8Every == 0:               // không xét tới
	// …
}
_, _ = fmt.Fprintf(w, "%s web01 sshd[2211]: Accepted publickey for %s from … siemn=%s-%d\n", …, user, …, c.name, c.written)
// "… for ren\xe9\xff from 10.0.0.5 port 20037 ssh2 siemn=fluentbit-37"
```

`siemn=fluentbit-37` là **mã dòng**: không dòng nào khác mang nó, nên đếm mã là đếm dòng.

Fluent Bit đọc dòng đó rồi chạy bộ lọc trong `fluent-bit.yaml` (viết bằng Lua):

```lua
local s = record["log"]                        -- "… for ren\xe9\xff from …"
if type(s) ~= "string" or not string.find(s, "[\128-\255]") then
  return 0, timestamp, record                  -- không vào: chuỗi có byte lớn hơn 127
end
-- … vòng lặp: "ren" là ASCII; ở byte E9, rune_len đòi hai byte nối tiếp nhưng gặp FF → 0 → ghi "?";
--   ở byte FF, không khoảng nào khớp → 0 → ghi "?"
record["log"] = table.concat(parts)            -- "… for ren?? from …"
return 2, timestamp, record                    -- 2: bản ghi đã đổi, giữ giờ cũ
```

Bỏ bộ lọc thì dòng đi nguyên byte vào protobuf, cửa OTLP trả 400, và Fluent Bit bỏ cả lô. Có bộ lọc thì lô nhận 200, qua Kafka, vào kho.

`countMarks` hỏi kho:

```sql
SELECT source_id, count(), countIf(m != ''), uniqExactIf(m, m != ''), …
FROM (SELECT source_id, extract(raw_data, 'siemn=[a-z]+-[0-9]+') AS m FROM events WHERE source_id LIKE 'col-%')
GROUP BY source_id
-- count(): mọi dòng kho của nguồn, kể cả bản trùng và mảnh của dòng 5 MB
-- countIf(m != ''): dòng có mã, kể cả bản trùng
-- uniqExactIf(m, m != ''): số mã khác nhau → so với c.written là ra số dòng MẤT
-- countIf - uniqExactIf: số dòng TRÙNG
```

`waitArrived` hỏi lại mỗi giây tới khi `unique >= written` ở cả bốn nguồn. So số dòng (`count()`) thì một bản trùng sẽ che một dòng mất; so số mã thì không.

Cuối cùng `checkContent` đếm mã trong những dòng chứa `for ren?? from` và đòi bằng `c.bad`: bộ lọc không chỉ làm lô được nhận, nó còn đổi đúng chỗ.

## 3. Khái niệm Go mới

### Tiến trình sống lâu: `cmd.Start`, một goroutine `Wait`, và kênh đóng

Bài 17 đã dùng `os/exec` để giết tiến trình. Ở đây mỗi collector là một lệnh `docker run` chạy suốt bài, và bài cần hỏi "nó còn sống không" mà không chặn (`start` và `alive`):

```go
box := &container{name: name, out: &syncBuffer{}, done: make(chan struct{})}
cmd.Stdout, cmd.Stderr = box.out, box.out   // gom cả hai đầu ra; syncBuffer an toàn giữa các goroutine
if err := cmd.Start(); err != nil { … }     // Start trả về ngay, Run thì chờ tới khi thoát
go func() {
	defer close(box.done)                   // đóng kênh = báo cho MỌI bên đang chờ, mãi mãi
	box.err = cmd.Wait()                    // ghi err TRƯỚC khi đóng
}()
```

```go
select {
case <-c.box.done:                          // kênh đã đóng → nhận được ngay
	t.Fatalf("%s tự thoát: %v\n%s", c.name, c.box.err, …) // đọc err sau <-done là an toàn
default:                                    // còn chạy → đi tiếp, không chặn
}
```

Ở Node bạn viết `child.on('exit', …)` và giữ một cờ `exited`. Go không có sự kiện: một kênh được đóng là tín hiệu, và việc đóng kênh bảo đảm mọi thứ ghi trước đó (ở đây là `box.err`) thấy được ở bên nhận. Bẫy hay gặp: **gửi** một giá trị (`done <- struct{}{}`) thì chỉ một bên nhận được; `alive` được gọi nhiều lần và `stop` cũng chờ, nên phải là `close`.

### `go:embed` và gói chỉ có dữ liệu

```go
//go:embed rsyslog.conf vector.yaml fluent-bit.yaml otelcol.yaml
var files embed.FS
```

Trình biên dịch chép bốn tệp vào binary. `collectors.Samples()` trả nguyên nội dung, nên trang web và bài e2e dùng **cùng một chuỗi byte**: sửa mẫu mà quên trang là không thể. Dòng `image …@sha256:…` ở đầu mỗi tệp được đọc ra làm `Sample.Image`, nên phiên bản ghi cho người dùng cũng là phiên bản bài chạy. Ở NestJS bạn sẽ `readFileSync` lúc chạy và phải nhớ chép tệp vào bản build; `go:embed` hỏng ngay lúc biên dịch nếu thiếu tệp. Nó không đọc được thư mục cha, nên tệp `.go` nằm cạnh tệp mẫu.

### `t.Cleanup` chạy ngược thứ tự đăng ký

`prepare` gọi `t.TempDir()` (đăng ký việc xoá thư mục), rồi bài mới đăng ký `c.remove` (xoá container). Cleanup chạy **ngược**: container bị xoá trước, thư mục nó đang ghi vào bị xoá sau. Đảo hai dòng thì thư mục bị xoá khi collector còn ghi. Cleanup chạy cả khi `t.Fatalf`, nên bài hỏng không để lại container.

## 4. Vì sao không làm cách khác

**Chỉ kiểm cấu hình, không chạy collector.** `TestRsyslog_INV01` và các bài cùng tệp vẫn có, vì chúng chạy trong `make check`. Nhưng ba lỗi của ticket này đều chỉ lộ khi collector thật gửi vào siem-go thật: rsyslog giữ ký tự xuống dòng trong header (400, mất 500 trên 500 dòng), Fluent Bit gửi byte hỏng (400, mất 500 trên 500), và Fluent Bit không đọc lại tệp token dù cấu hình có `refresh_interval` (401 sau khi thu hồi). Đọc tài liệu không thấy cái nào.

**Để `fsync` từng dòng ở rsyslog "cho chắc".** Bản đầu của mẫu làm vậy, và không ai đo tốc độ. Đo ra vài trăm dòng mỗi giây, trong khi `kill -9` giữa lúc đọc vẫn mất khoảng 1.000 dòng. Số mất tròn như một lô là dấu vết: imfile gom 1.024 dòng trong RAM (`maxSubmitAtOnce`) và ghi chỗ đang đọc trước khi đẩy chúng đi. Đặt 1 thì mất 0 và còn khoảng 9.000 dòng mỗi giây; bỏ `fsync` thì cái mất thật là mất điện ở máy gửi (LLD 10 mục 3.12). `TestE2E_Collectors_RsyslogKill_INV01` giữ phần này: giết rsyslog ngay sau lô đầu, chạy lại, đếm dòng thiếu.

**Đòi đủ 100% ở bài `kill -9`.** Bản đầu làm vậy. Trên máy 20 nhân xanh mọi lượt, lên CI đỏ ngay lượt đầu: thiếu 3 trên 100.500, và rsyslog tự báo `lost 1 messages from diskqueue`. Đó là giới hạn của hàng đĩa rsyslog, không khoá cấu hình nào đã thử chặn được (TD-70). Nên bài đòi điều nó thật sự canh: không mất cả lô (thiếu không quá 50 dòng). Kéo theo một thay đổi nhỏ trong cách chờ. `waitArrived` chờ tới khi đủ, mà nay có thể không bao giờ đủ, nên `waitSettled` chờ tới khi đủ **hoặc** số dòng trong kho đứng yên 45 giây:

```go
got := countMarks(t, r)[c.source].unique
missing := c.written - int(got)                     // 100500 - 100497 = 3
if missing <= 0 || (got == last && time.Since(since) >= quiet) {
    return max(missing, 0)                          // lượt đầu: got khác last, chưa vào; 45 giây sau mới trả 3
}
if got != last {
    last, since = got, time.Now()                   // còn tăng thì đặt lại đồng hồ
}
```

45 giây vì mẫu lùi tối đa 30 giây giữa hai lần gửi lại: ngắn hơn thì một lần chờ bị coi là đã hết dòng.

**Dừng container Kafka của lab.** Đúng nghĩa đen hơn, nhưng mọi bài khác đang chạy trên lab đó sẽ đỏ. Cắt đường từ tiến trình siem-go (`testkit.Dialer`) cho collector thấy y hệt: 503.

**Thêm `testcontainers-go`.** Bốn lệnh `docker run`, một `docker stop` và một `docker kill` không đáng một phụ thuộc mới.

## 5. Thử phá

1. Bỏ khối `filters:` trong `deploy/collectors/fluent-bit.yaml`. `TestFluentBit_INV01` đỏ; `E2E_COLLECTORS_DOWNTIME=15s make collectors-test` đỏ với `fluentbit: đã ghi 500, kho có 0 (thiếu 500)`.
2. Trong `rsyslog.conf`, đổi `` `echo $SIEM_GO_AUTHORIZATION` `` thành `` `cat /etc/siem-go/rsyslog.env` ``. `TestRsyslog_INV01` đỏ. Bản đầu của mẫu đọc token bằng `cat`, và bài e2e đỏ với rsyslog 0 trên 500 dòng.
3. Trong `rsyslog.conf`, bỏ `maxSubmitAtOnce="1"`. `TestRsyslog_INV01` đỏ; `make collectors-test` đỏ ở `TestE2E_Collectors_RsyslogKill_INV01` với `mất 875 dòng sau kill -9, trần 50: xem maxSubmitAtOnce ở mẫu rsyslog` (lượt khác mất 512).
4. Trong `otelcol.yaml`, đổi `max_size: 40` thành `100`. `TestOTel_INV01` đỏ: `lô xấu nhất 9830400 byte (100 bản ghi × 32 KiB × 3), không dưới trần 4194304`.

## 6. Tự kiểm

1. Vì sao `waitArrived` so số mã khác nhau chứ không so số dòng trong kho?
2. Vì sao `done` được `close` thay vì gửi một giá trị vào?
3. Vì sao bài đợi 10 giây sau khi cấp token rồi mới bật collector?
4. Vì sao `render` chỉ đổi `MAY-SIEM-GO` ở dòng không phải chú thích, và đòi đúng một chỗ?
5. Fluent Bit mất 0 dòng nhưng trùng hàng chục nghìn. Vì sao đó vẫn là đạt?

<details>
<summary>Đáp án</summary>

1. Gửi lại sinh bản trùng. So số dòng thì một bản trùng bù cho một dòng mất và bài xanh sai.
2. Đóng kênh báo cho mọi bên nhận, mọi lần; gửi giá trị thì chỉ một lần nhận được nó.
3. Cửa nhận tra token trong bản chụp nguồn, đọc lại mỗi 5 giây. Gửi sớm thì 401 hay 403, và Fluent Bit, OTel Collector bỏ lô khi gặp chúng.
4. Để tệp chạy trong bài đúng là tệp người dùng chép, chỉ khác hai chỗ họ cũng phải đổi. Thêm một chỗ thứ hai mà bài lặng lẽ đổi cả hai thì người dùng đổi một chỗ là hỏng.
5. Giao ít nhất một lần: không mất là điều phải giữ, trùng là cái giá khi câu trả lời lạc. siem-go không khử trùng được vì bốn collector không đặt được `Idempotency-Key`.

</details>
