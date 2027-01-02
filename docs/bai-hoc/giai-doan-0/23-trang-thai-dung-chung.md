# Bài 23. Trạng thái dùng chung: ai đọc, ai ghi

> **Từ ticket 20 của giai đoạn 1:** gói `alertcase` và target `alert-case` đã gỡ. Chỗ bài nói `alert-case`, giờ đọc là `api`. Cách ghi cảnh báo hiện tại ở [bài 20](../giai-doan-1/20-giao-dich-va-upsert.md).

## 1. Ticket này làm gì

Trước đây Kafka, ClickHouse hay PostgreSQL chết là `/readyz` trả 503. Ba bản siem-go dùng chung các hệ đó, nên cả ba rời cân bằng tải cùng lúc. Giờ `/readyz` chỉ 503 khi **chính tiến trình** không nhận việc được; hệ nào chết thì nằm trong thân và trong số đo `siem_dependency_up`. `alert-case` cũng không còn chết khi PostgreSQL chết lúc khởi động.

```bash
go test ./internal/platform/health/ -count=1
```

```text
ok  	github.com/duongbui234/siem-go/internal/platform/health
```

## 2. Đi theo một đầu vào

Đầu vào: tiến trình `-target=all` kiểu `lab` đang chạy, ClickHouse vừa bị cắt.

`event-sink` ghi một lô và hỏng. Đường đi của tin đó, từ `writer.retry` tới `dependencies.failed` (tệp `sink/dependencies.go`):

```go
o := d.trackers[dep].Failed(time.Now()) // dep = "clickhouse"; o.Failures = 1
d.set(dep, false)                       // → d.probe.SetDependency("clickhouse", false)
// …log "dependency unavailable, retrying"
```

`Probe.SetDependency` (tệp `platform/health/health.go`):

```go
p.c.mu.Lock()
defer p.c.mu.Unlock()
p.c.up[dependency{p.name, name}] = up // up[{"event-sink","clickhouse"}] = false
                                      // up[{"ingest","kafka"}] = true, có từ trước
```

Không ai được báo gì thêm. Lần sau cân bằng tải hỏi `/readyz`, `Checker.status` dựng câu trả lời:

```go
names, all := c.waiting()   // names = nil, all = true: mọi target đã khởi động
s := status{Status: "ready"}
code := http.StatusOK
switch {
case closed(c.draining):    // kênh chưa đóng → false, không vào
case !all:                  // false → không vào
}
// …
for d, up := range c.up {   // thứ tự duyệt map là ngẫu nhiên, kết quả không phụ thuộc nó
	switch {
	case !up:                              // clickhouse → "down"
		s.Dependencies[d.name] = "down"
	case s.Dependencies[d.name] == "":     // kafka chưa có mục → "up"
		s.Dependencies[d.name] = "up"
	}
}
return code, s              // 200
```

Thân trả lời:

```json
{"status":"ready","profile":"lab","dependencies":{"clickhouse":"down","kafka":"up"}}
```

## 3. Khái niệm Go mới

### `atomic` hay `Mutex`

`Checker` bị nhiều goroutine dùng: mỗi target ghi, mỗi yêu cầu HTTP đọc. Go không tự bảo vệ gì cả, khác NodeJS nơi mã JavaScript của bạn chạy trên một luồng.

- Một giá trị đơn, ghi và đọc độc lập: `atomic.Bool`. `Probe.ready` là loại này.
- Một việc chỉ xảy ra một lần mà có người muốn **chờ** nó: một kênh được đóng, như `draining` (đang tắt). Hỏi "đã đóng chưa" cũng rẻ như đọc cờ, lại `select` được; đóng hai lần là panic nên đi kèm `sync.Once`.
- Nhiều trường phải nhất quán với nhau, hoặc một map: `sync.Mutex`. `probes`, `up`, `profile`, `note` nằm dưới một khoá `mu`.

Map của Go mà có một goroutine ghi trong lúc goroutine khác đọc thì chương trình **chết ngay** (`fatal error: concurrent map read and map write`), không `recover` được. `go test -race` bắt cả những chỗ chưa kịp chết.

Lưu ý trong `status`: `waiting` tự khoá rồi nhả, sau đó `status` khoá lại. `sync.Mutex` của Go **không khoá lại được** trong cùng goroutine; gọi `waiting` khi đang giữ `mu` là treo vĩnh viễn.

### `encoding/json` với struct

```go
type status struct {
	Status       string            `json:"status"`
	Waiting      []string          `json:"waiting,omitempty"`
	Profile      string            `json:"profile,omitempty"`
	Dependencies map[string]string `json:"dependencies,omitempty"`
	Note         string            `json:"note,omitempty"`
}
```

Chỉ trường viết hoa mới được mã hoá; thẻ đặt tên khoá. `omitempty` bỏ trường rỗng, nên kiểu `lab` không có `note`. Trường ra theo thứ tự khai trong struct, khoá của map được xếp theo bảng chữ cái, nên thân luôn giống nhau và test so được cả chuỗi. Giống `class-transformer` của NestJS, nhưng không có decorator chạy lúc nào cả: thẻ chỉ là chuỗi mà `encoding/json` đọc bằng phản chiếu.

### Một đồng hồ cho lời gọi không huỷ được

`normalizer` muốn báo Kafka `down` kể cả khi lời ghi treo mãi (TD-27). Trong `Service.produce`:

```go
marked := make(chan struct{})
stall := time.AfterFunc(stallAfter, func() {   // chạy ở goroutine khác sau 30 s
	p.SetDependency(health.Kafka, false)
	close(marked)
})
errs := s.prod.ProduceEach(pctx, recs...)
if !stall.Stop() {                             // false: hàm đã bắt đầu chạy
	<-marked                               // chờ nó xong, kẻo nó đè "up" ghi ngay sau đây
}
```

`Stop` không chờ hàm đang chạy. Thiếu hai dòng cuối thì một lần hiếm hoi trạng thái kẹt ở `down` cho tới lô sau.

## 4. Vì sao không làm cách khác

**Cổng quản trị tự ping ba hệ khi được hỏi.** Câu trả lời mới hơn, nhưng một hệ treo làm `/healthz` và `/readyz` treo theo, bộ giám sát tưởng tiến trình chết và khởi động lại nó, việc không chữa được gì. Cái giá của cách đã chọn: target rảnh không biết hệ của nó chết.

**Giữ `alert-case` thoát khi PostgreSQL chưa sống.** Với `-target=all`, một PostgreSQL chết kéo theo cả cửa nhận log, là thứ không cần PostgreSQL.

## 5. Thử phá

1. Trong `Checker.status`, cho hệ chết trả 503 (thêm `code = http.StatusServiceUnavailable` vào nhánh `case !up:`):

   ```text
   go test ./internal/platform/health/
   /readyz = 503 {"status":"ready","profile":"lab","dependencies":{"clickhouse":"down","kafka":"up"}}
   ```

2. Trong `Checker.waiting`, bỏ `len(c.probes) > 0 &&`:

   ```text
   /readyz = 200 {"status":"ready","profile":"lab"}
   muốn 503 {"status":"not_ready","profile":"lab"}
   ```

   Đây là lỗi thật đã làm CI đỏ: cổng quản trị trả 200 trong khe trước khi target nào đăng ký.

3. Cần `make lab-up`. Thêm `time.Sleep(100 * time.Millisecond)` vào `/healthz`:

   ```text
   go test -tags integration ./internal/app/ -run NeverAsks
   /healthz mất ít nhất 100.420326ms, muốn dưới 50 ms
   ```

## 6. Tự kiểm

1. Vì sao `SetDependency` không đổi mã của `/readyz`, kể cả khi mọi hệ đều chết?
2. Hai target cùng dùng Kafka, một thấy `down`, một thấy `up`. Thân ghi gì, số đo ghi gì?
3. `event-sink` rảnh cả đêm, ClickHouse chết lúc 2 giờ. `/readyz` nói gì?

<details><summary>Đáp án 1</summary>

Vì mã đó trả lời câu "có nên gửi việc cho tiến trình này không". Hệ dùng chung chết thì mọi bản đều thế, rút hết là không còn ai nhận; log vẫn nằm được trong Kafka và người gửi giữ được phần còn lại.

</details>

<details><summary>Đáp án 2</summary>

Thân ghi `down`. Số đo có hai chuỗi, mỗi target một giá trị, nên nhìn được ai thấy gì.

</details>

<details><summary>Đáp án 3</summary>

Vẫn `up`: trạng thái là của lần dùng cuối. Lô đầu tiên sau đó mới đổi nó thành `down`.

</details>
