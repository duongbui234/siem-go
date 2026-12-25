# Bài 01. Tên khác của kiểu, và ranh giới do máy canh

## 1. Ticket này làm gì

Không đổi hành vi nào. Trước ticket này sáu gói của sản phẩm import `franz-go`, thư viện Kafka, dù ADR-0021 nói chỉ `kafkax` được làm vậy (TD-35). Giờ chúng dùng `kafkax.Record`, và `golangci-lint` đỏ nếu ai import lại.

Đi kèm là `Inspector`: một chỗ hỏi Kafka "topic còn giữ từ đâu tới đâu, nhóm đã chốt tới đâu". Số đo tồn đọng dùng nó trước; đối soát (ticket 05) và phép đo hàng đợi (ticket 09) dùng sau.

```sh
make lint-go
# ok    lint-proof: scripts/testdata/nakedclient bị chặn
# ok    lint-proof: scripts/testdata/rawrecord bị chặn
go test -race -tags integration -run 'Inspector|RegisterLag' ./internal/platform/kafkax/
```

## 2. Đi theo một đầu vào

Đầu vào là `TestRegisterLag`: topic hai partition, năm bản ghi cùng khoá nên nằm chung một partition (lượt này là partition 1), nhóm chốt ba bản. Prometheus tới hỏi, `lagCollector.Collect` chạy:

```go
committed, err := c.insp.Committed(ctx, c.group, c.topic) // {1: 3}; partition 0 vắng mặt: chưa chốt lần nào
b, _ := c.insp.Bounds(ctx, c.topic, time.Time{})          // Start {0:0, 1:0}, End {0:0, 1:5}
for p, end := range b.End {                               // lượt p = 1, end = 5
	at, ok := committed[p]                                // 3, true
	if !ok || at < b.Start[p] {                           // không vào nhánh này
		at = b.Start[p]
	}
	ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(end-at), …) // 5 − 3 = 2
}
```

Lượt `p = 0`: `committed[0]` không có nên `ok` là `false`, nhánh `if` **chạy**, `at = 0`, lag là 0 − 0 = 0. Kết quả: `{0: 0, 1: 2}`.

Hỏi offset đã chốt **trước**, offset cuối **sau**. Đảo lại thì một lần chốt xen giữa cho lag âm.

## 3. Khái niệm Go mới

**Tên khác (`type A = B`) và kiểu mới (`type A B`).** Khác nhau đúng một dấu bằng:

```go
type goc struct{ Topic string }
func (g goc) Ten() string { return "goc:" + g.Topic }

type TenKhac = goc   // cùng một kiểu, thêm một cái tên
type KieuMoi goc     // kiểu khác, chỉ giống các trường

var a TenKhac = g    // gán thẳng
k := KieuMoi(g)      // phải đổi tay
```

In `%T` ra:

```text
main.goc goc:events.norm      ← TenKhac: máy vẫn thấy goc, còn nguyên method Ten()
main.KieuMoi events.norm      ← KieuMoi: kiểu riêng
KieuMoi có Ten(): false       ← kiểu mới mất hết method của kiểu gốc
```

Trong mã:

```go
type Record = kgo.Record
```

`[]*Record` và `[]*kgo.Record` là một, nên `fetches.Records()` trả về dùng được ngay, không phải chép một slice 16.384 phần tử sang kiểu của mình.

| | Go | TypeScript |
|---|---|---|
| Tên khác | `type A = B` | `type A = B`, y hệt |
| Kiểu mới | `type A B`, trình biên dịch phân biệt | Không có sẵn; phải giả bằng "branded type" |

Bẫy: ở TypeScript hai kiểu cùng hình dạng thay được cho nhau. Ở Go thì `type InstallID [16]byte` và `[16]byte` là hai kiểu có chủ ý ([bài 07 của giai đoạn 0](../giai-doan-0/07-kieu-rieng.md)). Muốn chống nhầm thì dùng kiểu mới; muốn giấu một phụ thuộc mà không tốn gì thì dùng tên khác.

**`depguard`.** Go không có `private` ở mức gói-với-gói (trừ thư mục `internal/`). Ranh giới "chỉ gói này được import thư viện kia" là luật của linter, trong `.golangci.yml`:

```yaml
kafka:
  files: ["$all", "!$test", "!**/internal/platform/kafkax/**", …]   # áp cho mọi tệp, trừ…
  deny:
    - pkg: github.com/twmb/franz-go                                  # khớp theo tiền tố: gồm cả pkg/kgo, pkg/kadm
```

Giống `no-restricted-imports` của ESLint.

**Vắng mặt khác với 0.** `Committed` trả `map[int32]int64` và bỏ hẳn partition chưa chốt. Đọc `m[0]` khi không có khoá thì Go trả 0, không báo gì; phải dùng dạng hai giá trị `at, ok := m[0]`. Nếu hàm này điền 0 thay cho "chưa chốt", đối soát sẽ hiểu là "nhóm đã đọc xong tới offset 0".

## 4. Vì sao không làm cách khác

- **Kiểu riêng `type Record struct {…}` của mình.** Ranh giới chặt hơn, nhưng mỗi lần đọc phải chép hàng nghìn bản ghi ở đường nóng, và mỗi trường mới của Kafka lại sửa hai chỗ. Cái mất khi dùng tên khác: `kafkax.Record` vẫn lộ mọi trường của `kgo.Record`, nên đổi thư viện Kafka thì vẫn phải sửa bên ngoài.
- **Chỉ viết quy tắc vào tài liệu.** Đã làm vậy từ ADR-0021, và sáu gói vẫn vi phạm mà không ai thấy tới khi viết bài 31.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Bỏ dấu bằng: `type Record kgo.Record` | Không biên dịch được, bảy lỗi, ví dụ `cannot use fetches.Records() (value of type []*kgo.Record) as []*Record value in return statement` |
| Trong `Collect`, thay cả khối `if` bằng `if !ok { continue }` | `TestRegisterLag` đỏ: thiếu `0: 0`. Partition mà nhóm chưa chốt lần nào biến mất khỏi số đo |
| Trong `.golangci.yml`, thêm `"!**/scripts/**"` vào `files` của luật `kafka` | Lint chính vẫn `0 issues`, nhưng `lint-proof` đỏ: `luật 'client Kafka chỉ qua internal/platform/kafkax' không bắt được scripts/testdata/rawrecord` |

Dòng cuối là lý do có `lint-proof.sh`: một luật chết thì không kêu gì cả.

## 6. Tự kiểm

1. `var r *kgo.Record = &kafkax.Record{}` có biên dịch được không? Nếu `Record` là kiểu mới thì sao?
   <details><summary>Đáp</summary>Được: hai tên của một kiểu. Kiểu mới thì không, phải viết <code>(*kgo.Record)(r)</code>.</details>
2. Vì sao luật `kafka` chừa tệp test?
   <details><summary>Đáp</summary>Bài thử phải làm những việc <code>kafkax</code> cố ý không cho, như chọn partition bằng tay hay xoá topic. Tạo client trần trong test vẫn bị luật <code>forbidigo</code> chặn.</details>
3. `Bounds` có thể trả cả kết quả lẫn lỗi. Ai được dùng phần kết quả đó?
   <details><summary>Đáp</summary>Số đo: thiếu một partition vẫn hơn mất cả. Đối soát thì phải bỏ lượt, vì "không hỏi được" không phải là "đủ".</details>
4. Nhóm đã chốt 100, nhưng Kafka xoá tới 250 và cuối là 300. Lag là bao nhiêu, vì sao không phải 200?
   <details><summary>Đáp</summary>50. Phần 100–250 không còn để đọc; kể nó vào "đang chờ" là hứa một việc không ai làm được nữa.</details>
