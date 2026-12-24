# Bài 26. Thành viên có tên của nhóm Kafka, và việc bị loại

## 1. Ticket này làm gì

Thêm khoá cấu hình `instance` (biến `SIEM_INSTANCE`). Đặt nó thì một tiến trình bật lại sau sập làm tiếp ngay:

- `normalizer`, `event-sink` vào nhóm Kafka bằng `group.instance.id = instance`;
- `jobs` giữ quyền chạy luật dưới tên đó, và lúc khởi động bỏ hạn các quyền mang tên mình.

```sh
go test -race -tags integration -run Instance -v ./internal/e2e/ ./internal/platform/kafkax/ ./internal/detect/
```

Đo trên lab ngày 25/12/2026, `TestE2E_InstanceRestart_F04`: `normalizer` và `event-sink` bị `kill -9`, bật lại, kho đủ sau **7,3 giây**. Bỏ `instance` đi thì cùng bài đó mất **47 giây**.

## 2. Đi theo một đầu vào

### 2.1. Vì sao không tên thì chậm

Một thành viên nhóm Kafka được broker nhận ra bằng `member.id` do broker cấp. Tiến trình bị giết thì không báo rời nhóm; broker vẫn coi nó giữ partition tới khi hết *session timeout* (45 giây). Tiến trình mới vào là một người lạ, `member.id` khác, phải chờ.

Có `group.instance.id` thì broker nhận ra "vẫn là chỗ đó": trả lại đúng partition cũ ngay, không chia lại nhóm. `TestInstance_RestartResumes` đo được 11 mili giây.

```go
opts := append(cfg.opts(), kgo.ConsumerGroup(group), ...)
if cfg.InstanceID != "" {                                   // "may-1": chạy
	opts = append(opts, kgo.InstanceID(cfg.InstanceID))     // thành viên tĩnh
}
```

### 2.2. Hai tiến trình cùng tên

Đầu vào là `TestInstance_DuplicateIsFatal`: `old` đang đọc, rồi `fresh` vào cùng nhóm, cùng tên `may-1`.

1. Broker cấp `member.id` mới cho `fresh` và nhớ: tên `may-1` giờ thuộc id đó.
2. Khoảng 12 mili giây sau, nhịp tim của `old` bị trả `FENCED_INSTANCE_ID`.
3. `franz-go` nhét lỗi đó vào kết quả `PollFetches` rồi **tự vào lại nhóm**, lần nào cũng bị từ chối.
4. `Consumer.split` đổi nó thành lỗi của gói:

```go
errs = append(errs, fmt.Errorf("fetch %s[%d]: %w", topic, partition, c.named(recreated(err))))
// err là ErrGroupSession{FENCED_INSTANCE_ID}; errors.Is đi xuyên qua Unwrap tới mã lỗi
// named → ErrDuplicateInstance: instance "may-1" in group "...": ... FENCED_INSTANCE_ID
if err := errors.Join(errs...); Unusable(err) { // đúng: trả nil bản ghi và lỗi
	return nil, err
}
```

5. `normalizer` và `event-sink` thấy `kafkax.Unusable(err)` thì trả lỗi khỏi `Run`; cả tiến trình tắt, log nêu tên trùng.
6. `old.Close` không gửi `LeaveGroup` (thành viên có tên không bao giờ gửi), nên không đá `fresh`.

### 2.3. `jobs` bật lại

`Scheduler.tick`, bước đầu sau khi kiểm database:

```go
if !s.cfg.Reclaim || s.reclaimed { // Reclaim = có instance; reclaimed = false ở nhịp đầu
	return nil
}
n, err := s.cfg.Store.Expire(rctx, s.cfg.Owner) // UPDATE ... SET lease_until = now() WHERE lease_owner = 'may-1' ...
s.reclaimed = true                              // đúng một lần
```

Câu đó chỉ bỏ hạn, giữ `started_at`. Luật đang chạy dở lúc bị giết vì thế vẫn đi đường "dừng giữa chừng" của bài 25.

## 3. Khái niệm Go mới

**`errors.Is` đi qua mọi lớp bọc.** `franz-go` bọc mã lỗi Kafka trong `*kgo.ErrGroupSession`, kiểu này có phương thức `Unwrap() error`. `errors.Is(err, kerr.FencedInstanceID)` tự lần theo chuỗi đó. Bọc hai lỗi một lúc bằng `fmt.Errorf("%w: ... %w", ErrDuplicateInstance, err)` thì cả hai đều tìm được. TypeScript có `error.cause` nhưng phải tự viết vòng lặp.

**Lỗi canh (sentinel) là hợp đồng giữa hai gói.** `normalizer` không biết gì về mã 82 của Kafka; nó chỉ hỏi `kafkax.Unusable(err)`. Thêm một lỗi chết người mới thì sửa một chỗ trong `kafkax`.

**Hai lỗi giống mà khác.** `ErrFenced` nghĩa là "lượt chia đã đổi, tạo consumer mới rồi đọc lại". `ErrDuplicateInstance` nghĩa là "đừng vào lại". Trước ticket này `FENCED_INSTANCE_ID` nằm chung nhóm đầu; để vậy thì `event-sink` sẽ tạo consumer mới, loại bản kia, rồi bị loại lại, không bao giờ dừng.

**Đồng hồ giả và `now()`.** Trong `synctest`, hai lần `time.Now()` liền nhau bằng nhau. PostgreSQL thì câu sau có `now()` muộn hơn câu trước. `Expire` của kho giả lùi hạn thêm một nano giây để giống thật.

## 4. Vì sao không làm cách khác

**Mặc định `instance` là tên máy:** hai tiến trình trên một máy sẽ loại nhau. Người vận hành phải chủ động đặt.

**Hạ session timeout xuống vài giây:** áp cho mọi bản cài, và một lần GC hay mạng chập chờn đã làm nhóm chia lại.

**Để `franz-go` tự vào lại khi trùng tên:** bản cũ lặp lỗi mãi trong log mà `/readyz` vẫn xanh. Thoát thì thấy ngay.

**`jobs` phát hiện trùng tên:** không cần cho đúng đắn. Thế hệ của quyền đã chặn ghi đè; thêm một cơ chế nữa chỉ để cảnh báo thì chưa đáng.

## 5. Thử phá

| Đổi | Bài đỏ |
|---|---|
| Bỏ `kgo.InstanceID` trong `NewConsumer` | `TestInstance_DuplicateIsFatal` |
| Không đổi lỗi trong `split` | `TestInstance_DuplicateIsFatal` |
| `CommitPositions` trả `ErrFenced` khi trùng tên | `TestInstance_DuplicateIsFatal` |
| Bỏ bước `reclaim` | `TestInstance_ReclaimsOwnLeases` |
| Không đặt `reclaimed = true` | `TestInstance_ReclaimsOwnLeases` (`Expire` gọi 7 lần) |
| `app` không truyền `InstanceID` | `TestE2E_InstanceRestart_F04` (47 giây), `TestE2E_InstanceDuplicateExits` |

## 6. Tự kiểm

1. Đặt `instance` rồi tắt hẳn một trong hai `normalizer`. Partition của nó ra sao?
   <details><summary>Đáp</summary>Đứng yên tới hết session timeout (45 giây), rồi mới sang bản còn lại. Thành viên có tên không báo rời nhóm, đó là cái giá của việc nhận lại ngay khi bật lại.</details>
2. Vì sao bản bị loại là bản vào trước?
   <details><summary>Đáp</summary>Broker lấy <code>member.id</code> mới nhất cho một tên. Nó không biết bản nào "đúng"; một tiến trình bật lại sau sập phải thắng cái xác cũ.</details>
3. Trình giám sát tự bật lại bản đã thoát thì sao?
   <details><summary>Đáp</summary>Bản đó vào sau nên lại thắng, bản kia thoát. Hai bản thay nhau tới khi người vận hành sửa tên; mỗi lần thoát, log nêu tên trùng.</details>
4. `Expire` không xoá `started_at`. Nếu xoá thì mất gì?
   <details><summary>Đáp</summary>Một luật làm sập tiến trình sẽ không bao giờ bị đếm: mỗi lần bật lại nó trông như luật lành, và không có lùi dần.</details>
