# Bài 49: Hỏi thẳng từng hệ, mỗi phép khám một cái hạn

## 1. Ticket này làm gì

`siemctl doctor` trả lời một câu: cái gì đang hỏng. Nó không đọc số của Prometheus (lúc hỏng thì Prometheus có thể cũng hỏng), mà hỏi thẳng Docker, đĩa, Kafka, ClickHouse, PostgreSQL, `/readyz`, tệp chứng chỉ. Mã thoát 0 xanh, 1 vàng, 2 đỏ.

```sh
siemctl doctor
go test -race -run 'TestDoctor|TestRunChecks' ./internal/installer/ ./internal/siemctl/
```

Đã chạy trên một bản cài vứt đi sau khi `docker stop` container ClickHouse của nó (cắt bớt dòng, 5,8 giây):

```text
đỏ    đĩa         còn trống 33.2 GiB trên 335.8 GiB (9%) ở /var/lib/docker, …
xanh  container   kafka: chạy
đỏ    container   clickhouse: không chạy (exited)
                  → siemctl compose -dir … logs clickhouse
vàng  kafka       nhóm event-sink đứng: 5 bản ghi của events.norm chờ, không đọc thêm trong 5s
đỏ    clickhouse  không tới được (không nối được hay không trả lời)
xanh  postgresql  tới được, lược đồ khớp (siem 55)
xanh  readyz      sẵn sàng
…
3 đỏ, 4 vàng.
```

`readyz` vẫn xanh: ClickHouse chết thì siem-go vẫn nhận log vào Kafka. Dòng `kafka` mới cho thấy hậu quả: sự kiện đang dồn lại.

## 2. Đi theo một đầu vào

Ba phép: Kafka treo không nhìn `ctx`, PostgreSQL chậm nhưng nghe lời, `/readyz` trả ngay.

```go
// internal/installer/doctor.go
func RunChecks(ctx context.Context, checks []Check) []Finding {
	results := make([][]Finding, len(checks))          // ba ô, theo đúng thứ tự checks
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() { results[i] = runCheck(ctx, c) }) // ba goroutine, mỗi goroutine ghi ô của mình
	}
	wg.Wait()                                          // đúng 10 giây, không phải 30
	return slices.Concat(results...)
}

func runCheck(ctx context.Context, c Check) []Finding {
	limit := cmp.Or(c.Timeout, checkTimeout)           // c.Timeout == 0 → 10s
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	done := make(chan []Finding, 1)                    // có MỘT chỗ
	go func() { done <- c.Run(ctx) }()
	select {
	case found := <-done:                              // /readyz tới đây ngay
		return found
	case <-ctx.Done():                                 // Kafka tới đây sau 10s: Run của nó vẫn đang kẹt
		// …
		return []Finding{{Check: c.Name, Level: Red, Detail: detail, /* … */}}
	}
}
```

Với PostgreSQL, hai nhánh của `select` sẵn sàng gần như cùng lúc (nó trả về ngay khi `ctx` hết), Go chọn ngẫu nhiên một. Cả hai đều ra một dòng đỏ, nên không sao.

In ra thì theo `checkOrder` chứ không theo phép nào xong trước:

```go
slices.SortStableFunc(sorted, func(a, b Finding) int { return rank(a) - rank(b) })
// đĩa (0) → container (1) → … → tệp cũ (10); tên lạ đứng cuối
worst = max(worst, min(max(f.Level, Green), Red)) // xanh, vàng, đỏ → đỏ
```

### Nửa chạy trong container

Máy chủ không nối được Kafka hay PostgreSQL: chúng không mở cổng ra ngoài và mật khẩu chỉ container mới có. Nên `doctor` chạy chính `siemctl` trong mạng của bản cài rồi đọc JSON:

```go
// internal/installer/doctor.go, examineInside
err := in.runCompose(ctx, …, "run", "--rm", "-T", "--no-deps", "siemctl", "doctor", "-inside", "-json", …)
var found []Finding
if err == nil {
	err = json.Unmarshal(out.Bytes(), &found)  // [{"check":"kafka","level":"đỏ","detail":"…"}]
}
if err == nil && len(found) > 0 {
	for i := range found {                     // "<thư mục cài>" → /etc/siem-go
		found[i].Hint = strings.ReplaceAll(found[i].Hint, DirPlaceholder, in.dir)
	}
	return found
}
// container không chạy, in rác, hay in [] đều tới đây: một dòng ĐỎ "… CHƯA được khám"
```

Nhánh cuối là điểm quan trọng: không có dòng nào về Kafka **không** có nghĩa Kafka ổn. Cũng vì thế `-inside -json` luôn thoát mã 0: mã khác 0 chỉ còn nghĩa "không khám được".

### "Đứng" khác "chậm"

```go
// internal/siemctl/doctor.go, consumerFindings; hai lần đọc cách nhau 5 giây
for partition, end := range second[i].end {   // p0: lần một at=10 end=15; lần hai at=10 end=19
	at := second[i].at[partition]             // 10
	lag += max(end-at, 0)                     // 9
	if first[i].end[partition] > first[i].at[partition] && at == first[i].at[partition] {
		stalled = true                        // 15 > 10 và vẫn ở 10 → đứng
	}
}
```

Nếu lần một `at=15 end=15` rồi lần hai `at=15 end=19`: bốn bản ghi mới tới, nhóm chưa kịp chốt. Điều kiện đầu là `15 > 15` → sai, không báo đứng.

## 3. Khái niệm Go mới

### Kênh có một chỗ, để bỏ goroutine lại mà nó không kẹt

Go không có cách nào giết một goroutine từ ngoài. `runCheck` chỉ **thôi chờ** nó. Khi `Run` cuối cùng cũng trả về, goroutine đó gửi vào `done`:

- `make(chan []Finding)` (không chỗ): gửi phải có người nhận, mà người nhận đã đi → goroutine kẹt mãi.
- `make(chan []Finding, 1)`: gửi vào chỗ trống rồi thoát; kênh không ai đọc thì bộ thu rác dọn.

Ở Node, `Promise.race([check(), timeout(10_000)])` có đúng tính chất này: hết hạn thì bạn thôi chờ, việc kia vẫn chạy. `AbortController` giống `ctx`: chỉ có tác dụng nếu thư viện chịu nghe.

### Enum ra JSON bằng chữ: `encoding.TextMarshaler`

```go
type Level int
const ( Green Level = iota; Yellow; Red )

func (l Level) MarshalText() ([]byte, error)  { return []byte(l.String()), nil } // Red → "đỏ"
func (l *Level) UnmarshalText(text []byte) error { /* "đỏ" → Red; chữ lạ → lỗi */ }
```

`encoding/json` thấy kiểu có hai hàm này thì dùng chúng, không ghi số `2`. Không phải khai gì thêm: interface của Go khớp ngầm. `MarshalText` nhận giá trị (`l Level`), `UnmarshalText` nhận con trỏ (`l *Level`) vì nó phải ghi vào biến.

So với TypeScript: `enum Level { Green = "xanh" }` làm việc này ở mức khai báo; Go giữ số để so lớn nhỏ (`max(worst, f.Level)`), chỉ đổi thành chữ ở ranh giới.

### Lỗi nói loại, không nói nguyên văn (T-17)

```go
// internal/siemctl/doctor.go
func failureKind(err error) string {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "quá hạn"
	case errors.As(err, &pg):                    // lỗi do chính PostgreSQL trả → pg.Code, vd "28P01"
		return "PostgreSQL trả mã " + pg.Code
	}
	return "không nối được hay không trả lời"    // "dial postgres://siem_app:matkhau@…" rơi vào đây
}
```

`errors.As` lột từng lớp bọc cho tới khi gặp một lỗi đúng kiểu rồi gán vào `pg`. Đầu ra của `doctor` là thứ người ta chụp màn hình gửi đi hỏi, nên chuỗi `err.Error()` không bao giờ được in.

## 4. Vì sao không làm cách khác

**Mở cổng PostgreSQL và Kafka ra `127.0.0.1` để khám từ máy chủ.** Một nửa thay vì hai, nhưng thêm cửa vào kho chỉ để chẩn đoán, và phải để mật khẩu quản trị ở tiến trình trên máy chủ. Đổi lại, `doctor` cần dựng thêm một container (vài giây) và khi Docker hỏng thì chỉ còn nửa ngoài.

**Đọc số của Prometheus.** Có sẵn lịch sử, biết được "chậm dần". Nhưng bản một máy không buộc có Prometheus, và lúc đĩa đầy thì nó cũng chết.

**Coi nhóm đọc có bản ghi chờ là hỏng.** Đọc một lần là đủ, nhưng máy đang nhận log thì lúc nào cũng có vài bản ghi chờ: lệnh sẽ vàng mãi và người ta thôi đọc nó. Cái giá của cách đọc hai lần là mỗi lần `doctor` chờ thêm 5 giây.

**Đo cả tỉ lệ trống của ổ trong ClickHouse.** Bản đầu làm vậy: hai con số khác nhau cho cùng một ổ. Giờ chỉ đo ở máy chủ; phần ClickHouse lấy sự cố "đĩa sẽ đầy trong vài ngày" mà việc `disk-check` đã ghi.

## 5. Thử phá

Đã làm cả bốn, chạy `go test ./internal/installer/ ./internal/siemctl/` rồi trả lại:

1. Trong `runCheck`, bỏ nhánh `case <-ctx.Done()`: chỉ còn chờ `done`. `TestDoctor_HangingCheck` chết với `deadlock`: `synctest` thấy mọi goroutine đứng mà không đồng hồ nào cứu được.
2. Trong `RunChecks`, gọi `runCheck` lần lượt thay vì `wg.Go`. `TestDoctor_HangingCheck` đỏ: `RunChecks mất 20s, muốn 10s`.
3. Trong `failureKind`, trả `err.Error()`. `TestDoctor_FailureKind_T17` đỏ.
4. Trong `consumerFindings`, bỏ điều kiện "lần một còn bản ghi chờ". `TestDoctor_Consumers` đỏ ở ca "bắt kịp, mới tới giữa hai lần".

## 6. Tự kiểm

1. Đổi `make(chan []Finding, 1)` thành kênh không chỗ thì lệnh có treo không?
2. Vì sao `runCheck` cần `select` dù đã đưa `ctx` có hạn vào `Run`?
3. Container khám trả `[]` thì `doctor` in gì?
4. Vì sao database **mới hơn** binary chỉ vàng, còn **cũ hơn** thì đỏ?

<details>
<summary>Đáp án</summary>

1. Lệnh không treo, vì người gửi mới là bên kẹt. Goroutine đó nằm đó tới khi tiến trình thoát. Với `siemctl` thì vô hại, trong một máy chủ chạy lâu thì là rò.
2. `ctx` chỉ là lời nhắc. Một lời gọi hệ thống hay thư viện không nhìn nó thì vẫn chặn; `select` là chỗ duy nhất chắc chắn đi tiếp.
3. Một dòng đỏ `trong mạng` nói Kafka, ClickHouse, PostgreSQL, chứng chỉ, sao lưu chưa được khám.
4. Cũ hơn: binary sẽ đọc cột chưa có. Mới hơn: đúng là tình trạng sau khi quay lui một lần nâng cấp, và migration chỉ thêm ([bài 48](48-quay-lui.md)).

</details>
