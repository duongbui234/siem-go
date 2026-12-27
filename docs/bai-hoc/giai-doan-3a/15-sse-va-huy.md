# Bài 3A-15. Huỷ, gia hạn quyền chạy và luồng tiến độ: `context.WithCancelCause`, SSE, `http.ResponseController`

## 1. Ticket này làm gì

Trong lúc chờ, người hỏi thấy kho đã đọc bao nhiêu dòng. Huỷ thì ClickHouse dừng thật. `api` chết giữa chừng thì câu chạy lại ở bản khác. Kết quả cũ được dọn, và câu hay dùng lưu lại được ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.2, 3.3). Mã mới: `internal/search/sweep.go`, `saved.go`, phần `keepAlive` và `Cancel`, `internal/api/stream.go`.

Chạy thử (kết quả dưới đây là của một lần chạy thật trên database thử của lab, hơn 900.000 sự kiện):

```sh
curl -N -H "Authorization: Bearer $SIEM_API_KEY" http://127.0.0.1:8086/v1/searches/01a2b9a3-38e1-…/events
# event: progress
# data: {"state":"running","rows_read":0,"rows_total":0}
#
# event: done
# data: {"state":"done","rows_read":900040,"rows_total":900040}

curl -H "Authorization: Bearer $SIEM_API_KEY" http://127.0.0.1:8086/v1/saved-searches \
  -d '{"name":"đếm theo người","query":"* | stats count() by user.name"}'     # 201
# gửi lại đúng lệnh đó                                                       # 409, tên đã có
```

## 2. Đi theo một đầu vào

`truc-1` đặt câu `*` trên 100.000 sự kiện, kho bị bóp còn 1.000 dòng mỗi giây (bài `TestSearch_CancelReachesClickHouse_T08`), rồi huỷ.

**Nhận và chạy** (`run.go`, `execute`):

```go
held, abandon := context.WithCancelCause(ctx)   // context của lần chạy này, còn khi quyền còn
beat.Go(func() { r.keepAlive(held, abandon, &read, &total) })  // gia hạn song song
out := s.attempt(held, r, &read, &total)        // tra quyền, ghi phạm vi, đọc kho: đang chặn ở đây
```

**Gia hạn, mỗi giây** (`keepAlive`):

```go
asked := time.Now()
rctx, cancel := context.WithDeadline(ctx, held.Add(lease))  // không chờ PostgreSQL quá hạn quyền
err := s.cfg.DB.QueryRow(rctx, renewSQL, …).Scan(&requested)
// UPDATE … SET lease_until = now() + 30s, rows_read = 1000, rows_total = 100000
//  WHERE search_id = … AND lease = … AND state = 'running' RETURNING cancel_requested
switch {
case errors.Is(err, pgx.ErrNoRows):   // không vào: quyền còn
case err != nil && …:                 // không vào: PostgreSQL trả lời
case requested:                       // lần này false
default:
	held = asked                      // ← nhánh này chạy: còn quyền thêm 30 giây kể từ lúc GỬI
}
```

**Huỷ** (`DELETE /v1/searches/{id}` → `search.go`, `Cancel`), có thể ở một bản `api` khác:

```go
tx.QueryRow(ctx, lockSearch, id)        // FOR UPDATE: owner = truc-1, state = 'running'
owner != by.UserID && …                 // chính chủ → đi tiếp
tx.Exec(ctx, markCanceled, id)          // cancel_requested = true; state vẫn 'running'
return audit.Entry{Action: "search.cancel", …}, nil   // cùng giao dịch
```

`DELETE` trả 204 ngay. Lần gia hạn kế (tối đa một giây sau):

```go
case requested:                         // giờ là true
	abandon(errCancelRequested)         // huỷ held, kèm LÝ DO
```

`held` bị huỷ → context của câu đọc (con của `held`) bị huỷ → `clickhouse-go` gửi gói huỷ → ClickHouse dừng. `attempt` trả lỗi, và `execute` hỏi lý do:

```go
cause := context.Cause(held)            // errCancelRequested
switch {
case errors.Is(cause, errCancelRequested):
	r.cancelled(ctx, …)                 // state = 'canceled' ← nhánh này chạy
case errors.Is(cause, errLeaseLost):    // không vào
…
```

**Nếu thay vì huỷ, bản `api` này chết:** không còn ai gia hạn. Sau 30 giây, lượt dọn của một bản bất kỳ (`sweep.go`) thấy `lease_until < now()` và đưa câu về `queued`. Câu đã bị như vậy hai lần thì thành `failed` `runner-lost`, để một câu làm sập `api` không xoay vòng mãi.

## 3. Khái niệm Go mới

### `context.WithCancelCause`

`context.WithCancel` chỉ nói "dừng". `WithCancelCause` cho nói **vì sao**:

```go
held, abandon := context.WithCancelCause(ctx)
abandon(errCancelRequested)        // lý do đầu tiên thắng
abandon(nil)                       // gọi sau không đổi lý do
held.Err()                         // context.Canceled, như thường
context.Cause(held)                // errCancelRequested
```

Ở TypeScript đó là `controller.abort(reason)` và `signal.reason`. Cần lý do vì ba đường cùng làm truy vấn trả `context.Canceled` mà phải ghi ba kết cục khác nhau: người huỷ (`canceled`), mất quyền chạy (không ghi gì), tắt tiến trình (trả về hàng chờ). Chỉ nhìn lỗi thì không phân biệt được.

### Quyền chạy có hạn (lease)

Cột `lease` là một UUID mới mỗi lần nhận, `lease_until` là hạn. Bên giữ phải gia hạn; không gia hạn thì người khác được lấy. Đây là cách biết một tiến trình đã chết mà không cần hỏi nó.

Hai nửa phải khớp: bên lấy lại chờ hết hạn, **và** bên đang giữ tự bỏ khi không chắc mình còn hạn. Vì vậy `held = asked` lấy giờ từ trước khi gửi: PostgreSQL tính `now() + 30s` muộn hơn lúc gửi, nên mốc trong tiến trình luôn sớm hơn hay bằng mốc trong bảng. `time.Since` của Go dùng đồng hồ đơn điệu, nên chỉnh giờ máy không làm sai.

Mỗi câu ghi kết cục đều kèm `WHERE … AND lease = $2`. Một bản `api` bị treo 40 giây rồi tỉnh lại sẽ đổi 0 dòng, không đè được kết quả của bản đang chạy.

### SSE và `http.ResponseController`

Server-Sent Events là một phản hồi HTTP không kết thúc, mỗi sự kiện là vài dòng chữ rồi một dòng trống. NestJS có `@Sse()` trả `Observable`; Go viết thẳng:

```go
w.Header().Set("Content-Type", "text/event-stream")
out := http.NewResponseController(w)
out.SetWriteDeadline(time.Now().Add(5 * time.Second))  // lần ghi này có 5 giây
fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, data)  // mới nằm trong bộ đệm
out.Flush()                                            // giờ mới đi
```

Ba bẫy, cả ba đều có trong ticket:

- **Bọc `ResponseWriter` làm mất `Flush`.** `api` bọc `w` trong `response` để nhớ mã trạng thái. `ResponseController` chỉ xuyên qua được khi có `func (w *response) Unwrap() http.ResponseWriter`.
- **`WriteTimeout` của server cắt luồng sau 30 giây.** `SetWriteDeadline` trước mỗi lần ghi thay nó cho riêng kết nối này. Người không đọc thì bộ đệm TCP đầy, lần ghi đứng, 5 giây sau trả lỗi và handler về.
- **`Shutdown` chờ mọi handler** nhưng không huỷ context của chúng. `srv.RegisterOnShutdown(s.handler.StopStreams)` bảo các luồng đóng.

Số luồng cùng lúc có trần bằng cùng mẹo semaphore ở bài 3A-14: `select { case h.streams <- struct{}{}: … default: 503 }`.

## 4. Vì sao không làm cách khác

- **Gửi `KILL QUERY` thẳng tới ClickHouse khi nhận `DELETE`.** Phải cấp thêm quyền cho tài khoản đọc, và không giúp gì khi bản đang chạy câu đã chết. Một cờ trong PostgreSQL đi qua đúng con đường vốn có, từ bản `api` nào cũng được; giá là trễ tối đa một giây.
- **WebSocket thay SSE.** Ta chỉ cần một chiều. `EventSource` của trình duyệt tự nối lại, không cần thư viện, và đi qua bộ cân bằng tải như HTTP thường.
- **Bầu một bản `api` làm việc dọn.** Mọi câu SQL dọn đều lặp lại vô hại, nên bản nào chạy cũng được và không có gì để bầu.

## 5. Thử phá

Cả bốn dòng đã chạy thử; sửa một chỗ, chạy bài, rồi trả lại như cũ.

| Đổi | Thấy gì |
|---|---|
| Trong `keepAlive`, bỏ `abandon(errCancelRequested)` | `TestSearch_CancelReachesClickHouse_T08` đỏ: 3 giây sau khi huỷ, ClickHouse vẫn chạy câu |
| Trong `sweep`, không gọi `reclaim` | `TestSearch_APIKilled` đỏ: câu của bản đã chết vẫn `running` sau 1 phút |
| Trong `writeEvent`, bỏ `SetWriteDeadline` | `TestSSE_SlowReader` đỏ cả hai bài: người không đọc vẫn giữ luồng, người đọc đều bị `WriteTimeout` cắt |
| Ở đường `/events`, bỏ `Passive: true` | `TestSSE_DoesNotExtendSession` đỏ: trang tự nối lại giữ phiên sống mãi |

## 6. Tự kiểm

1. Người dùng bấm huỷ đúng lúc câu vừa đọc xong nhưng chưa ghi. Chuyện gì xảy ra?
2. PostgreSQL ngừng trả lời 10 giây rồi trả lời lại. Câu đang chạy có bị huỷ không?
3. Câu tìm chạy tối đa 30 giây, sao luồng tiến độ cần tuổi tối đa 5 phút?
4. Người có `searches.cancel_any` huỷ được câu của người khác. Họ đọc được kết quả không?

<details>
<summary>Đáp án</summary>

1. `finish` có `AND NOT cancel_requested`, nên đổi 0 dòng và gọi `cancelled`: câu thành `canceled`, không có kết quả.
2. Không. Mốc `held` còn hơn 20 giây; lần gia hạn hỏng chỉ ghi log, lần sau thành công thì `held` tiến lên. Quá 30 giây mới tự bỏ.
3. Câu có thể còn đang chờ trong hàng. Và luồng chỉ kiểm quyền lúc mở, nên đóng định kỳ để lần nối lại kiểm lại (INV-09).
4. Không. `Get` chỉ trả câu cho chủ, người khác nhận 404 (Nano17).

</details>
