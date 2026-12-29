# Bài 02: Tìm gốc trước khi chờ

Ticket [02](../../../.scratch/giai-doan-0/issues/02-bo-thu-kafka.md). Mã: `internal/platform/testkit/testkit.go`, `internal/platform/kafkax/kafkax.go`.

## Ticket này làm gì

Một test đỏ trên CI, chạy lại thì xanh. Log CI có `UNKNOWN_TOPIC_OR_PARTITION` ở lần ghi đầu vào topic vừa tạo. Ticket này sửa gốc: bộ thử chỉ trả topic khi **từng** broker đã biết nó, và producer không bỏ bản ghi chỉ vì broker chưa biết topic.

```sh
make lab-up
go test -race -count=1 -tags integration ./internal/platform/testkit/
# ok  github.com/duongbui234/siem-go/internal/platform/testkit
```

## Đi theo một đầu vào

Đầu vào: một bài test gọi `testkit.Topic(t, 3)`.

```go
func Topic(t testing.TB, partitions int32) string {
	t.Helper()
	name := Name(t, "test")            // "test_1c96548a3f2f510f": 7 chữ đầu là giờ tạo
	CreateTopic(t, name, partitions)   // 3 partition
	return name
}
```

Trong `CreateTopic`:

```go
cl := client(t)                                             // đăng ký t.Cleanup(cl.Close)
adm := kadm.NewClient(cl)
resp, err := adm.CreateTopic(ctx, partitions, -1, nil, name) // -1: số bản sao mặc định của broker
// err = nil, resp.ReplicationFactor = 3
// … đăng ký t.Cleanup xoá topic
waitTopic(ctx, cl, name, 3, 3)
```

**Vì sao tên mang giờ tạo** (thêm ngày 29/12/2026). `t.Cleanup` chỉ chạy khi tiến trình test còn sống. Ctrl-C hay `go test` quá hạn thì topic và database nằm lại trên lab. Lượt sau dọn hộ (`sweep.go`), và để biết cái nào là rác, nó đọc giờ ngay trong tên, vì ba kho không có chung cách hỏi giờ tạo:

```go
v, _ := strconv.ParseUint("1c96548a3f2f510f", 16, 64)
at := time.Unix(int64(v>>36)*60, 0)          // v>>36 = 0x1c96548: số phút kể từ 1970 → 14:00 UTC ngày 29/12/2026
at.Before(now.Add(-staleAfter))              // quá 6 giờ → rác; bài đang chạy thì không bao giờ
```

Cũng ngày đó sửa lỗi thứ hai: `DROP DATABASE` từng dùng chung hạn 30 giây với các bước dựng. PostgreSQL ép một checkpoint trước khi xoá, mà lúc nhiều bài chạy song song đã đo checkpoint tới 134 giây, nên 596 lệnh xoá bị huỷ giữa chừng và chỉ để lại một dòng `t.Logf` không ai đọc. Giờ hạn xoá là 5 phút (`dropTimeout`) và xoá không được thì bài đỏ. So với NestJS: giống đặt `hookTimeout` của `afterAll` dài hơn timeout của bài, và để lỗi trong `afterAll` làm đỏ lượt chạy thay vì `console.log`.

`CreateTopic` của Kafka trả thành công khi **bộ điều khiển** đã nhận. Từng broker biết muộn hơn. `waitTopic` hỏi thẳng từng broker:

```go
for i, b := range cl.SeedBrokers() {              // i = 0: localhost:19092
	gap := topicGap(ctx, b, name, 3, 3)           // "UNKNOWN_TOPIC_OR_PARTITION: This server does not host this topic-partition."
	for gap != "" {                               // vào vòng
		select {
		case <-ctx.Done():                        // chưa hết 30 giây → không vào
			return fmt.Errorf("broker %s chưa thấy đủ topic: %s", addrs[i], gap)
		case <-time.After(20 * time.Millisecond): // nhánh này chạy
		}
		gap = topicGap(ctx, b, name, 3, 3)        // "" → ra khỏi vòng
	}
}                                                 // i = 1, 2: thường "" ngay lần đầu
return waitServing(ctx, cl, name, 3)              // thêm ở ticket 24, xem dưới
```

Trong 200 lần tạo liền trên lab, có 6 lần broker `19092` chưa biết topic ở câu hỏi đầu tiên. Đó là tỉ lệ làm CI đỏ lâu lâu một lần.

**Metadata đúng vẫn chưa đủ** (ticket 24). Ở lượt CI chạy 20 lần, một job đỏ với `NOT_LEADER_FOR_PARTITION` khi test hỏi offset ngay sau khi tạo topic. Broker công bố "tôi là leader" trong metadata **trước** khi dựng xong partition. `waitServing` hỏi leader một câu thật, tới khi mọi partition trả lời:

```go
for {
	ends, err := adm.ListEndOffsets(ctx, name) // gửi tới đúng leader của từng partition
	if err == nil {
		err = ends.Error()                     // lỗi nằm theo từng partition: NOT_LEADER_FOR_PARTITION
	}
	if err == nil && len(ends[name]) == partitions {
		return nil                             // đủ partition, không lỗi
	}
	// … chờ 20 ms hoặc ctx hết hạn
}
```

Với topic 12 partition, tạo rồi xoá liên tục trên lab, lần hỏi đầu tiên hỏng phần lớn số lượt. `TestTopic_ServingAfterCreate` canh điều đó. Client của sản phẩm không cần bước này: `franz-go` tự thử lại lỗi này khi ghi và đọc.

Phía producer: ghi vào topic chưa có. Trước ticket này `franz-go` thử bốn lần rồi trả `UNKNOWN_TOPIC_OR_PARTITION` sau khoảng 1 giây, tức là **bỏ bản ghi**. Giờ `NewProducer` có `kgo.UnknownTopicRetries(-1)`: bản ghi nằm chờ tới khi topic có, hoặc người gọi huỷ `ctx`, hoặc `Close`. Một chi tiết của `franz-go`: trong lúc chờ topic, nó chỉ canh `ctx` của bản ghi **đầu tiên** đang chờ topic đó.

## Khái niệm Go mới

### Đọc log tìm gốc trước khi sửa

Cách sửa dễ nhất là bấm chạy lại, hoặc thêm `time.Sleep` sau khi tạo topic. Cả hai không trả lời được câu "cái gì chưa xong?". Ở đây thứ tự là: đọc mã lỗi trong log CI → đoán "broker chưa biết topic" → viết test ép đúng điều đó (200 lần liền, hỏi từng broker) → thấy nó đỏ ở lần 91 → sửa → thấy xanh. Test đỏ trước khi sửa là bằng chứng bạn sửa đúng chỗ.

### `t.Helper` và `t.Cleanup`

- `t.Helper()` đánh dấu hàm hiện tại là hàm phụ. `t.Fatalf` bên trong sẽ báo dòng của **người gọi**, không phải dòng trong `testkit.go`.
- `t.Cleanup(f)` đăng ký việc dọn, chạy sau khi test (và mọi test con) xong. Giống `afterEach`, nhưng đăng ký ngay chỗ tạo tài nguyên, nên không quên.
- Thứ tự là **sau đăng ký thì chạy trước** (LIFO), giống `defer`. `CreateTopic` dựa vào điều này: `client(t)` đăng ký `cl.Close` trước, rồi mới đăng ký xoá topic. Lúc dọn, xoá topic chạy trước khi client còn mở.

Bẫy: `defer` chạy khi **hàm** trả về. Nếu `CreateTopic` viết `defer cl.Close()` thì client đóng ngay khi hàm trả về, và cleanup xoá topic sau đó sẽ hỏng.

### Tuỳ chọn dạng hàm (functional options)

```go
func client(t testing.TB, opts ...kgo.Opt) *kgo.Client {
	base := []kgo.Opt{
		kgo.SeedBrokers(KafkaBrokers()...),
		kgo.ProducerBatchCompression(kgo.ZstdCompression()),
	}
	cl, err := kgo.NewClient(append(base, opts...)...) // opts đứng sau nên đè mặc định
	// …
}
```

TypeScript sẽ viết `new Client({ brokers, compression: 'zstd' })`. Go không có tham số tuỳ chọn hay giá trị mặc định, nên thư viện nhận một danh sách **hàm sửa cấu hình**:

```go
// trong franz-go
func UnknownTopicRetries(n int) ProducerOpt {
	return producerOpt{func(cfg *cfg) { cfg.maxUnknownFailures = int64(n) }}
}
```

Được: thêm tuỳ chọn mới không phá mã cũ, và giá trị mặc định nằm một chỗ trong thư viện. Bẫy: `...` ở hai phía có hai nghĩa. `opts ...kgo.Opt` là nhận nhiều đối số; `append(base, opts...)` là trải slice ra.

## Vì sao không làm cách khác

- **`time.Sleep(500 * time.Millisecond)` sau khi tạo topic:** mọi test chậm thêm, mà máy CI đang bận vẫn có thể lâu hơn 500 ms. Không kiểm điều kiện nào nên không biết khi nào nó thôi đúng.
- **Hỏi "cụm" bằng `adm.ListTopics`:** `franz-go` gửi câu hỏi tới **một** broker bất kỳ. Broker đó biết topic không nói gì về broker giữ partition bạn sắp ghi.
- **Chỉ sửa bộ thử, giữ producer:** test hết đỏ, nhưng sản phẩm vẫn bỏ log đã nhận khi topic vừa được tạo lại.

## Thử phá

1. Trong `CreateTopic`, xoá lời gọi `waitTopic`. Chạy `go test -count=1 -tags integration -run TestTopic_Visible ./internal/platform/testkit/`: đỏ với `topic mang mã lỗi 3`. Đây là ca phụ thuộc thời điểm, lần đỏ đầu tiên của tôi ở lần thứ 91.
2. Xoá dòng `kgo.UnknownTopicRetries(-1)` trong `kafkax.NewProducer`. `TestProducer_UnknownTopicThenCreated` đỏ sau khoảng 1 giây.
3. Trong `.golangci.yml`, đổi mẫu `^kgo\.NewClient$` thành `^kgo\.NoSuchThing$`. `make lint-go` đỏ ở bước `lint-proof`, dù lượt lint chính vẫn "0 issues".

Nhớ `git checkout` lại sau mỗi lần thử.

## Tự kiểm

1. Vì sao `CreateTopic` thành công mà ghi ngay sau đó vẫn có thể lỗi?
2. `waitTopic` hỏi `SeedBrokers()` thay vì hỏi một lần. Khác nhau ở đâu?
3. Nếu `client(t)` được gọi **sau** `t.Cleanup` xoá topic thì chuyện gì xảy ra lúc dọn?
4. `UnknownTopicRetries(-1)` làm mất điều gì?

<details>
<summary>Đáp án</summary>

1. Kafka trả lời khi bộ điều khiển đã ghi nhận; mỗi broker cập nhật bản metadata riêng sau đó một khoảng, và leader còn cần thêm một khoảng nữa mới phục vụ được partition.
2. Mỗi phần tử gửi tới đúng một địa chỉ. Hỏi "cụm" thì chỉ một broker trả lời.
3. Không chạy được vì `adm` cần có trước; nhưng nếu dựng được, client đóng trước (đăng ký sau, chạy trước) và lệnh xoá topic lỗi, lab tích rác.
4. Gõ sai tên topic không còn thành lỗi: bản ghi chờ mãi. Người gọi phải có hạn trên `ctx`, hoặc `Close`.

</details>
