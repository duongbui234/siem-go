# Bài 14. Benchmark, đo bộ nhớ của một tiến trình, và test chạy bằng thời gian thật

> Ticket 54 của giai đoạn 3A tách `httpDoor.handle` thành lõi và giao thức; đường đi của một lô và cách đo ở dưới giữ nguyên. Đường nén có mốc riêng ở `BenchmarkIngestGzip`.

## 1. Ticket này làm gì

Không thêm tính năng. Nó đưa ra bằng chứng cho nửa đầu: Kafka đứng 60 giây thì không ai nhận 200 oan, ba tiến trình `ingest` từ chối token đã thu hồi trong 10 giây, và cửa HTTP có con số tốc độ đầu tiên.

```console
$ make bench
BenchmarkIngest/lines=100-20   …   181596 ns/op   170.71 MB/s   550671 events/s   163313 B/op   737 allocs/op

$ go test -race -tags integration -run 'KafkaStalled60s|RevokeWithin10s' -v ./internal/e2e/
ba tiến trình trả 401 sau [3.4s 3.8s 4.5s]
168 câu trả lời, 143 lúc nghẽn (112 trả ngay); chậm nhất 10.033s; heap cao nhất 153 MiB, RSS 546 MiB; đang giữ cao nhất 64 MiB
đã gửi 3073, kho có 3073 sự kiện khác nhau trong 7041 dòng
```

## 2. Đi theo một đầu vào

Đầu vào: lô `stall-0-0`, 128 dòng 16 KiB, của nguồn `load-0`, gửi khi Kafka đang đứng. Bài là `TestIngest_KafkaStalled60s_INV10` (`internal/e2e/stall_test.go`).

```go
front := in.startChild(t, "ingest")                     // tiến trình siem-go riêng
front.waitAccepting(t, client, tokens[0], "warmup")     // 200: producer đã sẵn sàng
front.tell(t, "stall")                                  // viết "stall\n" vào stdin của con
```

Trong tiến trình con (`TestAppHelper`, tệp `child_test.go`), một goroutine đọc dòng đó và gọi `kafka.Stall()`: kết nối tới broker vẫn mở nhưng không byte nào đi qua.

Rồi lô đi qua cửa thật (`httpDoor.handle`, `internal/ingest/http.go`):

```text
Admit("load-0", 2.097.152 byte)   → được            (phần nguồn: 2,1 trên 8 MiB)
tách 128 dòng, Grow(128 × 512)    → được            (phần tiến trình: thêm khoảng 2,06 MiB)
hold.Send(recs)                   → 128 bản ghi vào bộ đệm producer, không ai trả lời
10 giây                           → timeout.C, 503, Retry-After 1 tới 5
defer hold.Close()                → trả phần NGUỒN; phần TIẾN TRÌNH giữ nguyên
```

Vài giây sau, goroutine của nguồn trong bài gửi lại **cùng mã lô, cùng thân**, và 2 MiB nữa bị giữ. Sau khoảng ba vòng của 12 nguồn, phần tiến trình chạm 64 MiB; từ đó `Admit` trả `ErrProcessFull` và câu 503 về ngay (112 trong 143 câu lúc nghẽn). Phần nguồn không bao giờ đầy, nên không có 429 nào.

Cứ 250 ms bài đọc ba số đo của tiến trình con:

```go
maxHeap = max(maxHeap, front.metric(t, "go_memstats_heap_alloc_bytes"))     // 153 MiB
maxQueued = max(maxQueued, front.metric(t, "siem_ingest_queue_total_bytes")) // 64 MiB
maxRSS = max(maxRSS, front.metric(t, "process_resident_memory_bytes"))       // 546 MiB, vì -race
```

Sau 60 giây, `tell("restore")`. Producer gửi nốt mọi thứ đang giữ, kể cả các bản của những yêu cầu đã nhận 503. Vì vậy kho có 7.041 dòng nhưng đúng 3.073 `event_id` khác nhau: 12 nguồn × 2 lô × 128 dòng, cộng dòng thử.

## 3. Khái niệm Go mới

### `testing.B` và `b.Loop`

```go
b.SetBytes(int64(len(body)))   // để có cột MB/s
b.ReportAllocs()               // B/op và allocs/op
for b.Loop() {                 // Go tự chọn số lượt cho đủ 1 giây
	reader.Reset(body)
	// … một yêu cầu
}
b.ReportMetric(float64(lines)*float64(b.N)/b.Elapsed().Seconds(), "events/s")
```

Gần với `benchmark.js`, nhưng có sẵn trong `go test`. `b.Loop` không tính phần dựng trước vòng lặp và không để trình biên dịch xoá mã vì "kết quả không ai dùng". Cách cũ `for i := 0; i < b.N; i++` phải tự gọi `b.ResetTimer()`.

Bẫy: benchmark đo đúng thứ bạn dựng ra. `BenchmarkIngest` dùng Kafka giả trả lời ngay và không có TLS, nên 550.000 sự kiện mỗi giây là tốc độ **phần việc của cửa trên một nhân**, không phải tốc độ hệ thống. Qua Kafka thật, cùng lô 100 dòng, đo được khoảng 25.000.

### Heap khác RSS

`heap_alloc` là byte Go đang giữ cho đối tượng, gồm cả rác chưa thu. RSS là bộ nhớ thật hệ điều hành cấp cho tiến trình. Bản `-race` có thêm bộ nhớ theo dõi truy cập nằm ngoài heap: heap vẫn 153 MiB, RSS nhảy từ 186 lên 546 MiB. Vì vậy bài đặt mốc trên heap.

`process_resident_memory_bytes` và `go_memstats_*` có sẵn vì `app` đăng ký hai bộ thu của `client_golang`. Node có `process.memoryUsage()` cho cùng hai số (`heapUsed`, `rss`).

### Chạy chính binary test làm tiến trình con

```go
cmd := exec.Command(os.Args[0], "-test.run=^TestAppHelper$")
cmd.Env = append(cmd.Env, "E2E_CHILD_TARGET="+target)
stdin, _ := cmd.StdinPipe()
```

`os.Args[0]` là binary test đang chạy; nó đã chứa toàn bộ siem-go. `TestAppHelper` tự bỏ qua nếu không có biến môi trường. Đóng `stdin` là lệnh tắt, nên bài cha có chết thì con cũng nhận EOF và thoát.

### Thời gian thật, và khi nào đừng gọi `t.Parallel`

Các test khác dùng `synctest` để đồng hồ giả. Bài Kafka đứng và bài thu hồi phải dùng đồng hồ thật, vì có Kafka, PostgreSQL và nhiều tiến trình ở ngoài. Bài thu hồi gọi `t.Parallel()` để chạy cùng các bài khác trong gói. Bài Kafka đứng thì cố ý không gọi:

```go
func TestIngest_KafkaStalled60s_INV10(t *testing.T) {
	in := newInstall(t) // không có t.Parallel() ở trên
```

Go chạy lần lượt các bài trong một gói. Bài nào gọi `t.Parallel` thì dừng ngay ở dòng đó, chờ mọi bài tuần tự xong rồi mới chạy tiếp, nhiều bài cùng lúc. Nên khi bài Kafka đứng đang chạy, trong gói không bài nào khác chạy. Trong Jest, tương tự là `test` thường so với `test.concurrent`.

Lý do: mốc 11 giây của bài chỉ dư 1 giây cho phần đọc thân và dựng bản ghi, và phần đó chậm đi khi bài khác tranh CPU. Lúc đầu bài này cũng chạy song song và xanh. Sau khi gói có thêm các bài giết tiến trình, mỗi bài năm tiến trình bản `-race`, một lượt trên CI ra 11,109 giây. Gói khác vẫn chạy cùng lúc, nên đây bớt tranh chấp chứ không hết. Giá là cả gói lâu thêm chừng 70 giây.

## 4. Vì sao không làm cách khác

**Đo bộ nhớ ngay trong tiến trình test bằng `runtime.ReadMemStats`.** Ít mã hơn nhiều. Nhưng tiến trình đó còn chạy `normalizer`, `event-sink` và các bài song song, nên số đo là của cả đám; mốc phải để rất rộng và không bắt được gì.

**Nới mốc 11 giây khi bài đỏ.** Một lượt ra 12,46 giây. Log của tiến trình con cho thấy thời gian nằm trong handler: 10 giây chờ Kafka, cộng 2,4 giây dựng bản ghi cho 12 lô đổ về cùng lúc trong bản `-race`. Đó là tải do chính bài tạo ra, nên sửa bài (ít dòng dài hơn, các nguồn bắt đầu lệch 300 ms) chứ không sửa mốc.

**So benchmark tự động trong CI.** Runner dùng chung dao động quá 10%, nên sẽ đỏ oan. Ghi thành nợ TD-31.

## 5. Thử phá

1. Trong `Batch.Close` (`publish/batch.go`), trả `giveTotal` ngay, không đợi `pending == 0`. Bài Kafka đứng đỏ: "đang giữ cao nhất 25 MiB, muốn gần trần 64 MiB".
2. Đổi `ackTimeout` thành 15 giây. Bài đỏ: "yêu cầu chậm nhất 15.037s, muốn không quá 11s".
3. Đổi `refreshEvery` (`snapshot/snapshot.go`) thành 30 giây. `TestSnapshot_RevokeWithin10s_INV09` đỏ: "trả 200 sau 10.18s thu hồi".

## 6. Tự kiểm

**Vì sao bài phải chờ một lô được 200 rồi mới làm nghẽn Kafka, dù `/readyz` đã 200?**

<details>
<summary>Đáp án</summary>

`/readyz` không đợi Kafka, để một cụm Kafka chết không kéo cả hàng `ingest` ra khỏi cân bằng tải. Làm nghẽn trước khi producer kiểm xong topic thì mọi lô nhận 503 ngay, không byte nào bị giữ. Đã gặp: một lượt ra "chậm nhất 1,9 giây, giữ 24 MiB", và chỉ phép kiểm "đang giữ gần trần" chặn được lượt đó khỏi xanh oan.

</details>

**Kho có 7.041 dòng cho 3.073 sự kiện. Có phải lỗi không?**

<details>
<summary>Đáp án</summary>

Không. 503 sau khi đã giao cho Kafka nghĩa là "không biết". Bản ghi vẫn tới Kafka khi nó tỉnh, và bản gửi lại cũng tới. Hai bản cùng `event_id`, nên mọi phép đếm phải đếm `event_id` khác nhau (INV-11).

</details>

**Bỏ phép kiểm "phải có ít nhất một 503 trả ngay" thì mất gì?**

<details>
<summary>Đáp án</summary>

Mất bằng chứng rằng trần đã đầy. Một lượt mà tải quá nhỏ vẫn có heap thấp và xanh, nhưng chẳng chứng minh được trần giữ được bộ nhớ.

</details>

**`b.ReportMetric` chia cho `b.N` hay không, và vì sao?**

<details>
<summary>Đáp án</summary>

Nhân với `b.N`: `lines × b.N` là tổng số sự kiện đã xử lý, chia cho tổng thời gian ra sự kiện mỗi giây.

</details>
