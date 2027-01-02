# Bài 08: Thùng token không cần ai bơm

Ticket [08](../../../.scratch/giai-doan-3c/issues/08-han-muc-http.md). Mã: `internal/ingest/quota/quota.go`, `httpDoor.handle` trong `internal/ingest/http.go`, `internal/ingest/policy.go`, `internal/ingest/quotahits.go`. Thiết kế: [LLD 15b](../../thiet-ke/15b-nhip-song-va-han-muc.md) mục 3.4, 3.5, 3.7, 3.9.

## 1. Ticket này làm gì

Mỗi nguồn có một hạn mức byte mỗi giây, mặc định 2 MB. Gửi HTTP quá mức thì nhận 429 kèm `Retry-After`, trước khi siem-go đọc byte nào của thân. Ba `ingest` cùng chia một hạn mức: mỗi bản cho một phần ba, một bản chết thì hai bản kia tự nhận phần của nó. Nguồn khác không bị ảnh hưởng.

```sh
siemctl source limit fw-1 3000000
# source fw-1: limit 3000000 bytes per second, in effect within 10 seconds
make lab-up
go test -race -count=1 -v -tags integration -run TestIngest_NoisySourceThreeIngest_T03 ./internal/e2e
#     quota_test.go:204: ba ingest: gửi 23.4 lần hạn mức; nhận 299870 byte/giây (từng bản [99957 99957 99957]), hạn mức 300000
#     quota_test.go:221: hai bản còn lại đếm 2 sau 18s
#     quota_test.go:223: còn hai ingest: nhận 299871 byte/giây (từng bản [149936 149936])
#     quota_test.go:234: nguồn yên: câu trả lời chậm nhất 35ms
```

## 2. Đi theo một đầu vào

Nguồn `fw-1` có hạn mức 3.000.000 byte mỗi giây, ba `ingest` đang sống. Ta đứng ở một bản. Mỗi giây `fw-1` gửi vào bản này một lô 4.000.000 byte sau giải nén, tức gấp bốn phần của nó. Mọi số dưới đây in ra từ thùng thật chạy bằng đồng hồ giả.

Ba lô đầu qua hết, vì thùng mới đầy 10 giây: 10.000.000 byte. Xem lô ở **giây 3**, khi thùng còn đúng 0 từ giây 2:

```go
// internal/ingest/http.go, httpDoor.handle
if wait := d.quota.Check(source, quota.HTTP); wait > 0 { // wait = 0 → không vào
	// …
}
```

Bên trong `Check`:

```go
// internal/ingest/quota/quota.go
rate := t.rate(sourceID, d)              // 3.000.000 / 3 bản = 1.000.000
// … giữ khoá
b := t.advance(sourceID, d, rate)        // xem dưới: tokens 0 → 1.000.000
if b.tokens > 0 {                        // đúng
	return 0                         // cho qua, dù lô là 4.000.000
}
```

```go
// advance
now := time.Now()                                                       // giây 3
b.tokens = min(b.tokens+now.Sub(b.last).Seconds()*b.rate, burst(rate)) // min(0 + 1 × 1.000.000, 10.000.000) = 1.000.000
b.rate, b.last = rate, now                                              // 1.000.000, giây 3
```

Cửa đọc thân, giải nén, lúc này mới biết lô to bao nhiêu:

```go
d.charge(source, len(body), nil)                      // len(body) = 4.000.000
// … bên trong: d.quota.Take(source, quota.HTTP, size)
t.advance(sourceID, d, rate).tokens -= float64(n)     // 1.000.000 - 4.000.000 = -3.000.000: nợ ba giây
```

**Giây 4**, lô kế:

```go
b := t.advance(sourceID, d, rate)  // -3.000.000 + 1 × 1.000.000 = -2.000.000
if b.tokens > 0 { return 0 }       // sai, đi tiếp
return min(time.Duration(min(-b.tokens/b.rate, …)*float64(time.Second))+1, maxWait) // 2 giây + 1 nano giây
```

```go
d.hits.add(source, hitHTTP, 1, 0)                                  // một lần chạm, để 15 giây nữa ghi vào PostgreSQL
// …
out.retry = int(math.Ceil(min(wait, maxQuotaRetry).Seconds()))     // ceil(2,000000001) = 3
return out                                                         // 429, Retry-After: 3; thân chưa bị đọc
```

Trước giây 5, một `ingest` chết và số bản còn 2:

| Giây | Số bản | `tokens` lúc hỏi | Trả lời | `tokens` sau đó |
|---|---|---|---|---|
| 0 | 3 | 10.000.000 | nhận | 6.000.000 |
| 1 | 3 | 7.000.000 | nhận | 3.000.000 |
| 2 | 3 | 4.000.000 | nhận | 0 |
| 3 | 3 | 1.000.000 | nhận | -3.000.000 |
| 4 | 3 | -2.000.000 | 429, `Retry-After: 3` | -2.000.000 |
| 5 | **2** | -1.000.000 | 429, `Retry-After: 1` | -1.000.000 |
| 6 | 2 | 500.000 | nhận | -3.500.000 |
| 7 | 2 | -2.000.000 | 429, `Retry-After: 2` | -2.000.000 |

Giây 5 đáng nhìn nhất. Từ giây 4 tới giây 5 thùng được cộng 1.000.000, theo tốc độ **cũ**, dù lúc tính thì số bản đã là 2. Tốc độ mới 1.500.000 chỉ dùng cho khoảng sau đó: -1.000.000 thành 500.000 ở giây 6.

## 3. Khái niệm Go mới

### Tính lười theo thời gian, thay cho goroutine bơm

Cách hay thấy trong ví dụ là một goroutine với `time.Ticker`, mỗi nhịp thêm token vào channel. 10.000 nguồn là 10.000 goroutine thức dậy đều đặn để bơm những thùng không ai hỏi, và phải có người dừng chúng lúc tắt. NestJS với `setInterval` cũng vậy.

Ở đây thùng chỉ nhớ "tới lúc `last` còn `tokens`". Ai hỏi thì nhân khoảng đã trôi với tốc độ. Không goroutine, không có gì phải tắt, và nguồn im không tốn gì. Cách này dùng được cho mọi thứ tăng đều theo thời gian.

Hai điều phải đúng:

- `now.Sub(b.last)` dùng phần đồng hồ đơn điệu ([bài 07](07-dong-ho-cua-ai.md)), nên ai chỉnh giờ máy cũng không cho thêm token. `time.Now()` gọi **trong** khoá: gọi ngoài thì hai goroutine có thể vào khoá ngược thứ tự và khoảng đã trôi thành âm.
- Đổi tốc độ thì khoảng cũ phải tính bằng tốc độ cũ. Vì vậy thùng nhớ cả `rate`.

### Cho phép âm

Lô đến dạng nén: 100 KB trên dây có thể là 4 MB log. Chưa giải nén thì chưa biết trừ bao nhiêu, mà đã giải nén thì đã tốn việc. Cho thùng âm cắt được vòng này: còn token thì nhận cả lô, trừ sau, và món nợ làm các lô sau phải chờ. Trung bình vẫn đúng bằng hạn mức.

`golang.org/x/time/rate` không cho âm: `AllowN(now, n)` với `n` lớn hơn `burst` luôn trả `false`, tức nguồn hạn mức thấp không bao giờ gửi được một lô to.

Kiểu là `float64` vì phần cộng thêm thường lẻ: hai lần hỏi cách nhau 153 nano giây ở 1 MB mỗi giây là 0,153 byte. Dùng `int64` thì phần đó bị cắt về 0, và nguồn hỏi càng dày càng được ít.

### Struct các hàm, và trường `nil` có nghĩa

```go
type Policy struct {
	Live      func() int
	ByteLimit func(sourceID string) int64
	Recycle   func(sourceID string) bool
}
```

`ingest` không được đọc PostgreSQL, nên `app` đưa vào ba hàm đọc bản chụp trong bộ nhớ. Interface ba phương thức cũng làm được, nhưng bài thử thường chỉ quan tâm một hàm: với struct, `Policy{}` là một giá trị dùng được. Giá trị zero của Go luôn tồn tại, nên phải chọn nghĩa cho nó: ở đây quên nối thì được 2 MB mỗi giây, **không** thành vô hạn.

### Số đếm: lấy ra, hỏng thì trả lại

`TakeQuotaHits` đổi `map` đang giữ lấy `nil` trong khoá, rồi sắp xếp ngoài khoá. Ghi PostgreSQL hỏng thì `ReturnQuotaHits` **cộng** lại chứ không gán: trong lúc ghi đã có lần chạm mới. Số đếm không mang giờ, nên PostgreSQL chết cả ngày thì `map` vẫn nhiều nhất ba mục mỗi nguồn.

## 4. Vì sao không làm cách khác

- **Một bộ đếm chung ở PostgreSQL hay Redis.** Chia chính xác hơn, nhưng mỗi lô phải chờ một lượt mạng, và PostgreSQL chết thì hoặc ngừng nhận log hoặc bỏ hạn mức. INV-15 nói PostgreSQL chết thì vẫn nhận.
- **Trừ trước theo `Content-Length`.** Với thân nén, số đó nhỏ hơn log thật nhiều lần: nén mạnh là qua mặt được hạn mức.
- **Trả 503 thay vì 429.** 503 nói "siem-go hỏng", nên người trực sẽ đi tìm lỗi ở sai chỗ, và bộ cân bằng tải có thể coi máy đó là hỏng.
- **Không trả token khi Kafka từ chối.** Kafka nghẽn một phút thì nguồn gửi đúng luật mang nợ một phút cho những lô chưa bao giờ được nhận, và lúc Kafka sống lại nó nhận 429.

## 5. Thử phá

Đã tự thử cả bốn:

1. `internal/ingest/quota/quota.go`, trong `advance` đổi `.Seconds()*b.rate` thành `.Seconds()*rate`. Đỏ: `TestQuota_Bucket/nâng_hạn_mức_không_viết_lại_quá_khứ`.
2. `Take` không cho thùng xuống dưới 0. Đỏ: `TestQuota_Bucket/còn_một_byte_thì_nhận_cả_lô,_phần_dư_thành_nợ` và `TestQuota_Wait`.
3. `internal/ingest/http.go`, bỏ dòng `Take` với số âm. Đỏ: `TestIngest_UnavailableRefundsQuota`, cả ba giao thức.
4. Trong `rate`, bỏ phép chia cho số bản. Đỏ: `TestQuota_RedistributesWhenInstanceDies`.

Một chỗ phá mà **không** đỏ lúc viết: `Take` từng kẹp token ở cỡ thùng sau khi trả lại. Bỏ kẹp đi mọi bài vẫn xanh, vì lần hỏi sau đi qua `advance`, nơi đã có phép kẹp. Mã đó thừa và đã bỏ.

## 6. Tự kiểm

1. Giây 3 thùng có 1.000.000 mà lô là 4.000.000. Vì sao vẫn nhận, và nguồn có lợi được gì không?

<details><summary>Đáp án</summary>Lúc hỏi chưa biết cỡ lô. Nhận cả rồi ghi nợ 3.000.000, nên giây 4 bị từ chối và tới lúc trả hết nợ mới được nhận tiếp. Trung bình không đổi; cái lợi nhiều nhất là các lô đang bay cùng lúc, có trần 8 MiB mỗi nguồn.</details>

2. Vì sao `Check` cộng thêm một nano giây?

<details><summary>Đáp án</summary>Nợ đúng bằng 0 vẫn là chưa dương. Không cộng thì <code>Check</code> trả 0, mà 0 nghĩa là "được nhận"; và người hỏi lại đúng hẹn sẽ gặp thùng đúng 0, lại bị từ chối.</details>

3. Client đóng kết nối khi Kafka chưa trả lời. Vì sao lần này không trả lại token?

<details><summary>Đáp án</summary>Lô đã giao cho Kafka và có thể đã nằm trong đó. Trả lại thì nguồn nào cứ gửi xong là đóng kết nối sẽ gửi được không giới hạn.</details>

4. Một `ingest` chết. Trong 20 giây đầu nguồn được nhận bao nhiêu, và vì sao chấp nhận được?

<details><summary>Đáp án</summary>Hai phần ba hạn mức, vì hai bản kia chưa biết bản thứ ba đã chết. Bên gửi nhận 429 và gửi lại, nên log trễ chứ không mất, miễn là bộ đệm của nó đủ.</details>

5. `/ingest` có hai kiểu 429. Khác nhau ở đâu?

<details><summary>Đáp án</summary><code>over-quota</code>: nguồn gửi nhanh hơn số đã khai, lỗi ở phía nó hay ở con số. <code>source-busy</code>: nguồn có quá 8 MiB đang chờ Kafka xác nhận, lỗi ở phía Kafka chậm; HEC và OTLP trả kiểu này là 503.</details>
