# Bài 25. Đo cái chậm nhất, không đo cái trung bình

## 1. Ticket này làm gì

Hai việc ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.9, mục 8):

- **Đếm nhanh.** Câu gom đếm thẳng dòng ở những giờ biết là không có bản trùng, phần còn lại vẫn bỏ trùng theo `event_id`. Mã: `internal/storage/fastcount.go`, `aggregate.go`, `internal/reconcile/duplicates.go` (đọc mốc).
- **`make bench-search`.** Dựng `siem-go` và `loggen` thật trên 86,4 triệu sự kiện, hỏi 20 câu qua REST trong khi đang nhận 1.000 sự kiện mỗi giây, mỗi câu 20 lần, bỏ lần đầu. Mã: `test/benchsearch/bench_test.go`.

Lượt đo đầu tiên đã trả công ngay: bốn câu lọc, kể cả `*`, **lỗi hết bộ nhớ** ở trần kiểu một máy. Bảng rút gọn của lượt thử (2 lượt), trước khi sửa:

```text
| 1 | loc   | *                                     | p95 0.22 s | limit-memory × 1 |
| 2 | loc   | status_id=2                           | p95 0.31 s | limit-memory × 1 |
| 11| stats | status_id=2 | stats count() by src_endpoint.ip   | p95 4.62 s |
Cả 20 lần: p50 1.51 s, p95 3.86 s, 4 lần lỗi.
```

Mọi test trước đó đều xanh: chúng chạy trên vài trăm nghìn dòng, nơi bộ nhớ không bao giờ đầy.

Bản cuối (`68c88cb`, 20 lượt): p95 **3,30 s**, p99 4,24 s, không lần lỗi nào. p95 còn thiếu 0,3 giây, ghi đúng như vậy ([báo cáo](../../nghien-cuu/2026-12-28-do-tim-kiem.md)).

## 2. Đi theo một đầu vào

`* | stats count by source_id` trên cả ngày 20/12. Việc nền đã xét tới `10:00` hôm nay và ghi một giờ có trùng: `00:00`.

```text
scanned_until = 10:00             // mốc; cũ hơn 1 giờ thì bỏ, đi đường chậm
since         = 09:59             // lùi 60 s: dòng đóng dấu trước, hiện ra sau
bẩn           = {00:00}           // từ PostgreSQL
              + câu xét dòng nhận từ 09:59, chỉ trong ngày 20/12  → không có
sạch_tới      = 09:00             // giờ tròn của since
mới           = giờ kho lúc xét - 60s
```

Câu SQL thành hai phần không giao nhau:

```text
phần đếm thẳng: giờ < sạch_tới, giờ ∉ {00:00}, giờ không vừa nhận dòng, time != received_at
                → mỗi dòng là một sự kiện, không GROUP BY event_id
phần còn lại:   NOT (điều kiện trên) → GROUP BY event_id, lấy bản mới nhất
UNION ALL rồi mới GROUP BY source_id
```

Giờ `00:00` (3,6 triệu dòng, có 100.000 bản gửi lại) đi phần chậm; 23 giờ kia đếm thẳng. Gom theo `event_id` cả 86 triệu dòng thì không xong.

Còn câu `*`: kho được xin 11.101 dòng mới nhất (10.000 dòng kết quả, thêm phần dư cho bản trùng). Câu cũ `ORDER BY time DESC` khiến ClickHouse xếp cả bảng, và vì `LIMIT` quá 10.000 nên nó đọc luôn cột `raw_data` của mọi dòng. Câu mới xếp theo `toStartOfHour(time)` trước, trùng đầu khoá sắp xếp của bảng, nên kho đọc ngược từ giờ cuối và dừng sớm: khoảng 0,25 s.

Một lần sửa "nhỏ" cho thấy vì sao phải đo lại sau mỗi thay đổi ở đường nóng. Soát mã thấy hai bản cùng giờ của một sự kiện được chọn bất kỳ, nên khoá chọn bản đổi từ `time` sang `(time, ingest_time)`. Test xanh. Nhưng khoá đó tốn thêm khoảng 65 MiB, câu gom vượt ngưỡng 400 MB, ClickHouse ghi ra đĩa, và hai câu chậm thêm gần 2 giây. Khoá phụ bị bỏ ở câu gom, giữ ở câu danh sách (25 ms), phần còn lại ghi thành nợ TD-55.

## 3. Khái niệm Go mới, so với TypeScript/NestJS

- **Interface có thể `nil` làm công tắc.** `Events.marks` là interface `Marks`; `nil` nghĩa là không đếm nhanh. Như một `@Optional()` provider trong NestJS, nhưng không cần khung nào: trường không gán thì là `nil`. Chú ý: gán một con trỏ `nil` vào interface thì interface **không** `nil`; vì vậy `targets.go` khai `var marks storage.Marks` rồi chỉ gán khi cần.
- **Bản sao nông thay cho lớp con.** `ForSearch` trả một `*Events` mới dùng chung client, khác hai trường. TS hay viết `class SearchEvents extends Events`; Go không có kế thừa và ở đây cũng không cần.
- **`t.Context()` bị huỷ trước `t.Cleanup`.** Bộ đo cần tắt `siem-go` bằng tín hiệu để nó tắt êm. `exec.CommandContext(t.Context(), …)` sẽ giết tiến trình ngay khi context huỷ, nên mã dùng `context.WithoutCancel(t.Context())` và tự gửi `SIGINT` trong `Cleanup`. Giống việc bạn không muốn `AbortSignal` của request giết luôn một job dọn dẹp.
- **Phân vị hạng gần nhất.** `percentile` lấy phần tử thứ `⌈p·n⌉`. Với 19 mẫu, p95 là `⌈18,05⌉ = 19`, tức **lần chậm nhất**. Ít mẫu thì p95 của một câu chính là max của nó; vì vậy bảng in cả p50, và p95 chung tính trên cả 380 lần.

## 4. Vì sao không làm cách khác

- **Đếm ước lượng** (`uniq` của ClickHouse) rẻ hơn hẳn, nhưng hai đường sẽ ra hai số (INV-08).
- **Bỏ trùng lúc ghi** cần kho nhớ mọi `event_id` đã nhận; ADR-0024 đã loại.
- **Một mốc duy nhất, không xét lại lúc tìm**: bản gửi lại tới sau lượt xét sẽ bị đếm đôi tới 5 phút.
- **Đo trong test integration**: bảng nhỏ không chạm trần, như mục 1 cho thấy. Bộ đo nặng (10 GiB, nhiều phút) nên đứng riêng, chạy bằng `make`.
- **Bỏ câu chậm khỏi bộ 20**: ticket cấm. Không đạt thì ghi số và hỏi.
- **Tăng `max_threads` hay trần bộ nhớ** cho câu tìm: nhanh hơn, nhưng lấy chỗ của đường ghi và của luật trên máy chung (NFR-17). Không tự đổi.

## 5. Thử phá

Đã phá thử từng chỗ rồi chạy test:

| Phá | Kết quả |
|---|---|
| Bỏ vế "giờ vừa nhận dòng" | `TestCount_FastEqualsExact_INV11/bản_lọt_sau_lúc_xét` đỏ |
| Bỏ vế `time != received_at` | `…/mốc_thật` đỏ |
| Bỏ lượt xét riêng của câu tìm | `…/mốc_thật` đỏ |
| Tin mốc cũ tới 100 giờ | `…/mốc_đã_cũ` đỏ |
| Bỏ vế `giờ < sạch_tới` | **không ca nào đỏ**: hai vế theo `ingest_time` đã đủ; giữ vì rẻ |
| Trả câu danh sách về như cũ | `TestScan_ListFitsInMemory_NFR21` đỏ cả hai ca |
| Bỏ riêng một trong ba cài đặt của câu danh sách | **không đỏ**: bảng test 2 triệu dòng quá nhỏ; chỉ `make bench-search` bắt được |

Hai lần test **tự nó sai**, đáng nhớ hơn mã sai:

- Bài so hai đường ngẫu nhiên xanh ngay từ đầu vì dữ liệu test đặt `received_at = time`: mọi dòng rơi vào đường bỏ trùng và không dòng nào đi đường mới. Nay bài có ca "mốc nói dối": bảo đường nhanh là không giờ nào trùng, nó **phải** đếm thừa. Không đếm thừa tức là đường nhanh không được đi.
- Ca "không ghi giờ" xanh cả khi bỏ vế bảo vệ, vì dữ liệu nhỏ nên một lượt xét thấy cả hai bản. Test phải tự dựng cảnh hai bản rơi vào hai lượt.

## 6. Tự kiểm

1. Vì sao mốc và danh sách giờ phải đọc bằng một câu PostgreSQL?

<details><summary>Đáp án</summary>Đọc hai câu thì việc nền có thể ghi xen giữa: mốc mới đi với danh sách cũ, và một giờ có trùng bị coi là sạch.</details>

2. `toStartOfHour(time)` đứng trước `time` trong `ORDER BY` có đổi thứ tự dòng không?

<details><summary>Đáp án</summary>Không. Hàm đó không giảm khi `time` tăng (kể cả trước 1970, nơi nó chặn lại), nên hai dòng khác giờ tròn đã được `time` xếp đúng thứ tự ấy. `TestScan_OrderAtTimeEdges` giữ điều này.</details>

3. Vì sao bỏ lần chạy đầu của mỗi câu, và cái đó giấu mất điều gì?

<details><summary>Đáp án</summary>Lần đầu trả giá nạp đĩa vào bộ nhớ đệm, không phải tốc độ thường ngày. Nó giấu mất cảm giác của người đầu tiên mở trang sau khi máy khởi động lại.</details>
