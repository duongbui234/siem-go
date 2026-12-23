# Bài 19. Topic bị thay dưới chân: lỗi canh gác, `errors.Is` và goroutine canh

## 1. Ticket này làm gì

Xoá một topic rồi tạo lại cùng tên thì Kafka cấp **mã** mới. Client đang chạy vẫn đọc và ghi theo mã cũ: bên ghi nhận lỗi và thử lại mãi, bên đọc có khi im hẳn. Giờ tiến trình nào dùng topic đó cũng thoát, lỗi nêu tên topic. Khởi động lại thì đọc đủ topic mới.

```bash
make lab-up
go test -race -tags integration -run TestGuard_RecreatedAfterSilence -v ./internal/app/
```

```text
app.Run = topic guard: topic guard_418199d6fec453df-events.norm: kafka topic was deleted or recreated
```

## 2. Đi theo một đầu vào

Đầu vào: `normalizer` đang chạy, không có log nào tới. Người vận hành xoá `events.norm`, chờ 25 giây, tạo lại.

Không bên nào trong tiến trình đang ghi `events.norm` lúc đó, nên không lỗi nào tự nổi lên. Chỉ `Guard` thấy, vì nó hỏi mã mỗi 10 giây (tệp `internal/platform/kafkax/guard.go`):

```go
// giây 0: Run gọi check ngay
meta, err := g.adm.Metadata(ctx, g.topics...) // events.norm → mã A
g.remember(name, id)                          // ids[events.norm] chưa có → nhớ A, trả nil

// giây 2: xoá topic
// giây 10, 20: check
t, ok := meta.Topics[name]
if !ok || t.Err != nil {                      // UNKNOWN_TOPIC_OR_PARTITION → vào nhánh này
	continue                                   // chưa biết gì, không phải lỗi: chờ tiếp
}

// giây 27: tạo lại
// giây 30: check
g.remember(name, id)                          // id = mã B
if old, ok := g.ids[name]; ok && old != id {  // A != B → vào nhánh này
	return fmt.Errorf("topic %s: %w", name, ErrTopicRecreated)
}
```

`Guard.Run` trả lỗi đó. Trong `process.run` (tệp `internal/app/app.go`):

```go
var watched chan error                     // nil khi không target nào dùng Kafka
// …
watched = make(chan error, 1)
go func() { watched <- watch(runCtx) }()   // Guard chạy cạnh các target

select {
case <-ctx.Done():                         // không: chưa ai yêu cầu tắt
case err := <-adminFailed:                 // không: cổng quản trị vẫn sống
case err := <-watched:                     // nhận ở đây
	watched = nil                            // đã nhận, đoạn tắt không chờ lần nữa
	errs = append(errs, fmt.Errorf("topic guard: %w", err))
case r := <-results:                       // không: target vẫn đang chạy
}
// xuống dưới: cancel() → mọi target dừng, rồi Close, rồi thoát mã 1
```

**Đường thứ hai: bên ghi đang có việc.** `ingest` vẫn nhận log thì không chờ được 10 giây: trong 10 giây đó nó đọc socket rồi mất mọi bản ghi. Ở đây lỗi tới ngay từ lần ghi:

```text
broker trả UNKNOWN_TOPIC_ID cho bản ghi
  → Producer.Produce gọi recreated(err)      // đổi thành ErrTopicRecreated, giữ lỗi gốc
  → callback onPublished (internal/ingest/conn.go) gọi fail(err)
  → ctx của Gateway.Run bị huỷ, nguyên nhân = err
  → listener đóng, mọi kết nối dừng, Run trả context.Cause(ctx)
```

## 3. Khái niệm Go mới

### Lỗi canh gác và `errors.Is`

```go
var ErrTopicRecreated = errors.New("kafka topic was deleted or recreated")
```

Một biến lỗi được xuất ra để nơi gọi nhận diện: tiếng Anh gọi là *sentinel error*. Nơi gọi hỏi:

```go
if errors.Is(err, kafkax.ErrTopicRecreated) {
```

`errors.Is` đi theo chuỗi bọc (`%w`) tới khi gặp đúng biến đó. So bằng `==` sẽ trượt, vì lỗi thật là `"topic X: " + ErrTopicRecreated`. TypeScript gần nhất là `instanceof`, nhưng `instanceof` chỉ nhìn một lớp ngoài; Go đi hết chuỗi.

### Bọc hai lỗi cùng lúc

```go
func recreated(err error) error {
	if errors.Is(err, kerr.UnknownTopicID) {
		return fmt.Errorf("%w: %w", ErrTopicRecreated, err)
	}
	return err
}
```

Hai `%w` làm lỗi thành một **cây**: `errors.Is` khớp cả `ErrTopicRecreated` lẫn `kerr.UnknownTopicID`. Có một bẫy. `kerr` coi `UNKNOWN_TOPIC_ID` là tạm thời, mà vòng ghi của `event-sink` thử lại mọi lỗi tạm thời. `errclass.Of` gặp cây thì lấy nhóm **nặng nhất**: `Bug` của lỗi canh gác thắng `Transient` của `kerr`, nên vòng dừng. `TestRecreated` giữ đúng điều này.

### Huỷ kèm nguyên nhân

`ctx.Err()` chỉ nói "đã huỷ". `context.WithCancelCause` cho gửi theo **vì sao**:

```go
ctx, fail := context.WithCancelCause(ctx)
defer fail(nil)                 // thoát bình thường: nguyên nhân mặc định
// … ở goroutine của producer:
fail(err)                       // lần gọi đầu thắng, các lần sau bị bỏ qua
// … ở Run, sau khi mọi kết nối đã dừng:
if cause := context.Cause(ctx); errors.Is(cause, kafkax.ErrTopicRecreated) {
	return cause
}
```

Callback của producer chạy ở goroutine khác và không được chặn. `fail` hợp chỗ đó: không chặn, gọi từ đâu cũng được, gọi nhiều lần vô hại. Trong `AbortController` của TypeScript, `abort(reason)` và `signal.reason` là cặp tương tự.

### Channel `nil` trong `select`

Đọc từ channel `nil` chặn mãi, nên nhánh đó của `select` coi như không tồn tại. Đó là cách `process.run` tắt nhánh `watched` khi tiến trình không có Guard, mà không phải viết hai câu `select`.

## 4. Vì sao không làm cách khác

**Dựng lại client rồi chạy tiếp.** Mọi trạng thái đang giữ thuộc về topic cũ: dải đã khai, lô dở, mã topic trong token khối ([bài 18](18-ghi-lai-khong-nhan-doi.md)). Sót một cái là mất hay trùng dữ liệu. Khởi động lại xoá hết.

**Ghi mã topic vào metadata của commit, so lúc khởi động.** Chống một chuyện không xảy ra: Kafka xoá offset của nhóm cùng lúc với topic. `TestSink_TopicRecreatedWhileStopped_INV11` chạy ca đó: tắt giữa chừng, tạo lại topic, chạy lại, đủ 60 dòng.

Cái giá của cách đã chọn: bản ghi còn nằm trong bộ nhớ `ingest` lúc đó bị mất, như khi tiến trình bị `kill -9`.

## 5. Thử phá

1. Trong `recreated` (tệp `kafkax.go`), trả thẳng `err`:

   ```text
   topicid_internal_test.go:77: recreated(UNKNOWN_TOPIC_ID) = write: UNKNOWN_TOPIC_ID: This server does not host this topic ID., lớp transient
   gateway_integration_test.go:668: gateway vẫn chạy sau 30s
   ```

2. Trong `onPublished` (tệp `conn.go`), thay `fail(err)` bằng `_ = fail`: lỗi chỉ còn nằm trong log.

   ```text
   --- FAIL: TestIngest_TopicRecreated (30.38s)
       gateway_integration_test.go:668: gateway vẫn chạy sau 30s
   ```

3. Trong `topicWatch` (tệp `app.go`), đổi `len(topics) == 0` thành `len(topics) >= 0`: không còn Guard nào.

   ```text
   guard_integration_test.go:89: tiến trình vẫn chạy 30 s sau khi topic được tạo lại
   ```

## 6. Tự kiểm

1. Topic chỉ bị xoá, chưa tạo lại. Vì sao `Guard` không coi là lỗi?
2. `ProduceSync` gặp một lô có hai lỗi: bản ghi đầu lỗi mạng, bản ghi sau lỗi topic bị tạo lại. Nó trả lỗi nào, và vì sao?
3. Vì sao `serve` nhận `context.CancelCauseFunc` chứ không trả lỗi lên `Run`?

<details><summary>Đáp án 1</summary>

Lúc đó chưa biết người vận hành làm gì tiếp. `ingest` giữ bản ghi trong bộ đệm rồi ngừng đọc socket, không mất gì. Thoát ngay thì mất phần đang giữ. (Bên đang đọc hay đang commit có thể vẫn thoát vì lỗi của chính nó, xem mục 3.6 của LLD 02.)

</details>

<details><summary>Đáp án 2</summary>

Lỗi topic bị tạo lại. Trả lỗi đầu tiên thì người gọi thấy lỗi tạm thời và gửi lại cả lô, lặp mãi vì bản ghi sau không bao giờ ghi được.

</details>

<details><summary>Đáp án 3</summary>

Lỗi phát hiện ở callback của producer, không phải ở goroutine đang chạy `serve`; lúc callback chạy, `serve` đang đọc khung khác. Và cả cửa nhận phải dừng chứ không chỉ một kết nối.

</details>
