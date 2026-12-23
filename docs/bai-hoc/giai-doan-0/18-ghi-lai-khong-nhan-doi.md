# Bài 18. Ghi lại mà không nhân đôi: hàm tất định, idempotent, ranh giới khối

## 1. Ticket này làm gì

Mỗi khối `event-sink` ghi vào ClickHouse mang một **token khử trùng**: kho đã thấy token đó thì bỏ cả khối. Token cũ tính từ **tên** topic, nên xoá rồi tạo lại topic (offset đếm lại từ 0) thì dữ liệu mới trùng token với dữ liệu cũ và bị bỏ, không một lỗi nào. Giờ token tính từ **mã** topic, theo công thức của ADR-0024.

```bash
make lab-up
go test -race -tags integration -run TestSink_TopicRecreated ./internal/sink/
```

Chạy bài này trên mã trước khi sửa, nó đỏ:

```text
service_integration_test.go:505: kho có 100 dòng của 1 đời topic, <nil>; muốn 200 dòng của 2 đời
```

## 2. Đi theo một đầu vào

Đầu vào: 100 bản ghi vào partition 0, `event-sink` ghi xong rồi tắt. Topic bị xoá, tạo lại cùng tên, rồi có 100 bản ghi mới.

```text
đời 1: topic mã A, offset 0..99
  gom khối [0..99]
  khai "siem-sink-batch/1|0|99" cạnh offset commit 0      ← sập sau đây thì gom lại đúng dải này
  token = T(A, partition 0, 0, 99, shard 0, đọc bù 0)
  INSERT 100 dòng                                          → kho 100 dòng
  commit 100

xoá topic (Kafka xoá luôn offset của nhóm), tạo lại

đời 2: topic mã B, offset lại 0..99
  gom khối [0..99]                                         ← cùng partition, cùng dải
  token cũ: băm("tên|0|0|99|0")        = token đời 1       → kho bỏ: vẫn 100 dòng
  token mới: T(B, 0, 0, 99, 0, 0)      ≠ T(A, …)           → kho nhận: 200 dòng
```

`Writer.insert` (tệp `internal/sink/writer/writer.go`):

```go
// shard = 0, refill = 0 (hằng số trong cùng tệp)
err := w.insertOnce(ctx, ids.BlockToken(topicID, partition, r.First, r.Last, shard, refill), items)
```

`ids.BlockToken` (tệp `internal/ids/ids.go`) ghép các phần, mỗi phần có độ dài đứng trước ([bài 06](06-byte-va-bam.md)), rồi băm. Với ba bộ đầu vào:

```go
BlockToken(a, 0, 0, 99, 0, 0) // a = 0b9d6c1e-…: 98dc55422547e3fd470e465960d14ad067b56fd6e23e1a63b051d8cf4c621bbd
BlockToken(b, 0, 0, 99, 0, 0) // b = c187929e-…: 3a159cbb9a74cd6fa9c5a4e9106966739a852c92cd014ff22b752bb0c6122caf
BlockToken(a, 0, 0, 99, 0, 1) // đọc bù lần 1:    7765ebd4ba2e40108cd9cb7ae23a14549161904a53f87b37b86ca73a4bc4382d
```

Đường sập rồi chạy lại thì sao? `topicID` vẫn là A, dải vẫn là `[0..99]` (đọc từ khai báo), nên token y hệt và kho bỏ lần thứ hai. Đó là điều `TestSink_KilledAfterInsert` kiểm, và nó vẫn xanh.

## 3. Khái niệm Go mới

### Tất định và idempotent

Một thao tác **idempotent** làm một lần hay mười lần cho cùng kết quả. `INSERT` không idempotent; `INSERT` kèm token thì có. Điều kiện: token phải là hàm **tất định** của đúng những gì định nghĩa khối, không hơn không kém.

| Đưa vào token | Vì sao | Nếu thiếu |
|---|---|---|
| mã topic | phân biệt hai đời topic cùng tên | mất dữ liệu sau khi tạo lại |
| partition, offset đầu, cuối | chính là khối | hai khối khác nhau cùng token |
| shard | sau này một lô chia ra nhiều shard | shard thứ hai bị bỏ |
| số lần đọc bù | ghi lại có chủ đích | kho từ chối phần đang thiếu |

Không đưa vào: giờ, mã tiến trình, số ngẫu nhiên. Một trong ba thứ đó là lần chạy lại ra token mới, và thành dòng trùng.

Kho chỉ nhớ token trong một cửa sổ (`replicated_deduplication_window`, lab đặt 50.000 khối hay 4 giờ). Gửi lại muộn hơn thì thành dòng trùng, và phép đếm theo `event_id` vẫn đúng.

### Hằng không có kiểu

```go
const (
	shard  = 0
	refill = 0
)
```

`shard` không khai kiểu. Nó nhận kiểu ở chỗ dùng: truyền vào tham số `uint32` thì là `uint32`, không phải đổi kiểu. Nếu viết `const shard int = 0` thì `BlockToken(…, shard, …)` không biên dịch. TypeScript chỉ có `number` nên không gặp chuyện này.

### `for range` trên số, và `clear`

```go
for life := range 2 { // life = 0, rồi 1
```

```go
clear(w.next) // w.next là []int64: đặt mọi phần tử về 0, giữ độ dài
```

Với map thì `clear` xoá hết khoá; với slice thì đưa về zero value chứ không cắt ngắn.

## 4. Vì sao không làm cách khác

**Băm nội dung khối.** ClickHouse tự làm được khi không đưa token. Nhưng ghi lại sau khi sập không chắc ra đúng khối đó: vài bản ghi trong dải có thể đã hết hạn trong Kafka, và thế là băm khác, thành dòng trùng. Dải offset đã khai thì không đổi.

**Giữ tên topic, cộng thêm giờ tạo topic.** Phải hỏi metadata riêng, và Kafka đã cho sẵn một mã đổi theo đúng việc tạo lại, đi cùng chính câu trả lời fetch ([bài 16](16-mang-va-slice.md)).

## 5. Thử phá

1. Trong `Writer.insert`, truyền `[16]byte{}` thay cho `topicID`: token không còn phân biệt hai đời.

   ```text
   service_integration_test.go:514: kho có 100 dòng của 1 đời topic, <nil>; muốn 200 dòng của 2 đời
   ```

2. Trong `ids.BlockToken`, bỏ số lần đọc bù ra khỏi phần băm. Hai test đỏ: bài golden của `ids` (công thức đã đổi), và:

   ```text
   service_integration_test.go:551: đọc bù lần 1: kho có 1 dòng, muốn 2
   ```

## 6. Tự kiểm

1. Vì sao test đặt `cfg.Limits.Rows = 100`?
2. Đổi công thức token trên một bản cài đang chạy thì chuyện gì có thể xảy ra đúng một lần?
3. `event_id` và token khối đều để chống trùng. Khác nhau ở đâu?

<details><summary>Đáp án 1</summary>

Để khối của cả hai đời chắc chắn là `[0..99]`. Lỗi chỉ hiện khi partition, offset đầu và offset cuối đều trùng; nếu nhịp fetch cắt khối khác đi thì mã cũ cũng ra 200 dòng và bài test xanh nhầm.

</details>

<details><summary>Đáp án 2</summary>

Một khối đã INSERT theo công thức cũ nhưng chưa commit, được gửi lại theo công thức mới. Kho không nhận ra, nên khối đó thành dòng trùng. `event_id` không đổi nên phép đếm vẫn đúng.

</details>

<details><summary>Đáp án 3</summary>

`event_id` định danh một **sự kiện** và được lưu trong dòng; hai dòng cùng `event_id` vẫn cùng nằm trong kho. Token định danh một **lần ghi một khối** và chỉ để kho bỏ lần ghi lặp. Trùng do `normalizer` chạy lại ([bài 17](17-giet-tien-trinh-that.md)) nằm ở offset khác, nên token khác và token không chặn được.

</details>
