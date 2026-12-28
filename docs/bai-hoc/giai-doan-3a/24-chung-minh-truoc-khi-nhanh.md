# Bài 24. Chứng minh được thì mới đi đường tắt

## 1. Ticket này làm gì

Đếm đúng phải bỏ trùng theo `event_id`, và ở 86 triệu sự kiện phép đó không kịp 3 giây. Nhưng gần như giờ nào cũng không có bản trùng. Việc nền `duplicate-scan` trong `jobs`, mỗi 5 phút, ghi vào PostgreSQL hai thứ: giờ nào **có** trùng, và đã xét tới lúc nào. Ticket 25 sẽ đếm thẳng những giờ còn lại ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.9). Mã mới: `internal/storage/duplicates.go`, `internal/reconcile/duplicates.go`, migration `00023`.

Đo ở lab ngày 28/12/2026, 3,6 triệu dòng, 1% trùng:

```text
cả 3,6 triệu dòng đều mới:   1,0 đến 1,3 s, đỉnh 492 MiB
300.000 dòng mới (5 phút):   140 ms
câu kiểu luật chạy cùng lúc: p50 8 ms → 13 ms
```

## 2. Đi theo một đầu vào

Một lô được gửi lúc 09:59, mất câu trả lời, gửi lại lúc 10:00. Log ghi giờ 09:30, nên kho có hai dòng cùng `event_id`, cùng `time`.

```text
job: W = scanned_until = 09:56          # lượt trước xét tới đây
     since = W - 60s   = 09:55          # INSERT đóng dấu ingest_time lúc bắt đầu, dòng hiện ra muộn hơn
store.DuplicateHours(since):
     P = now64(3)                       → 10:01
     câu 1: giờ của dòng mới trong [09:55, 10:01)  → 09:00 (2 dòng, 0 dòng muộn)
     cụm: {first: 09:00, last: 09:00, late: false}
     câu 2: mã nào của cụm có hơn một dòng, trong các giờ từ 07:00 hôm trước tới 11:00 hôm sau?
                                        → giờ của chúng: 09:00
     trả ([09:00], until = 10:01)
job, trong MỘT giao dịch PostgreSQL:
     INSERT INTO siem.duplicate_hours (09:00) ON CONFLICT DO NOTHING
     scanned_until = 10:01
```

Câu 2 nhìn ±26 giờ vì hai phiên bản parser có thể đọc một dòng theo hai múi giờ. Nếu cụm có dòng **muộn** (giờ sự kiện cũ hơn lúc nhận quá 25 giờ) thì bỏ cận trên: bản kia có thể là bản ngày trước parser chưa đọc được giờ, mang giờ nhận, tức mới hơn nhiều.

Nếu ClickHouse chết ở câu 2: hàm trả lỗi, giao dịch không chạy, `scanned_until` vẫn 09:56. Lượt sau làm lại. Đánh dấu thừa chỉ làm chậm; tiến mốc mà thiếu giờ thì con số sai, nên hai thứ đó không được tách rời.

**Kết quả cũ tới đâu.** `duplicate_hours` không nói "giờ này sạch". Nó nói "trong các dòng nhận trước `scanned_until`, đây là những giờ có trùng". Dòng nhận sau đó chưa ai xét, nên câu tìm phải tự hỏi thêm; mốc cũ quá một giờ thì không tin nữa.

## 3. Khái niệm Go mới, so với TypeScript/NestJS

**Chép một struct để đổi một trường.** Câu xét được chạy lâu hơn câu người tìm:

```go
slow := &Events{client: e.client, timeout: duplicateTimeout}   // cùng client, cùng pool, chỉ khác hạn
```

`Events` không giữ khoá hay trạng thái, nên tạo thêm một cái là vô hại. Sửa `e.timeout` rồi sửa lại thì goroutine khác đang dùng `e` thấy hạn lạ: data race. Bên TS thường là `{ ...this, timeout }`, nhưng class NestJS có method thì spread làm mất prototype.

**Method expression.** `slices.SortFunc(hours, time.Time.Compare)`: `time.Time.Compare` là hàm thường `func(a, b time.Time) int`, lấy từ method. Không cần viết `func(a, b) { return a.Compare(b) }`. Phải dùng `time.Time.Equal` để bỏ trùng chứ không dùng `==`: hai `time.Time` cùng một lúc có thể khác `Location` và `==` cho `false`.

**Interface ở phía người dùng, một method.** `reconcile` khai `DuplicateStore` chỉ có `DuplicateHours`, `storage.Events` tự thoả nó, không cần `implements`. Test đưa vào một struct 10 dòng nhớ mốc đã được hỏi.

**`h.Tx`.** Việc nền ghi trạng thái qua giao dịch mà câu đầu tiên khoá dòng việc và kiểm mình còn giữ quyền. Bản `jobs` khác đã nhận việc thì giao dịch trả `lease.ErrLost` và không ghi gì.

## 4. Vì sao không làm cách khác

- **Đếm lại từng giờ rồi so (`count()` với `uniqExact`)**, như kế hoạch ban đầu: mỗi lượt phải gom mọi mã của mọi giờ có dòng mới. Cách này chỉ gom mã của **dòng mới**.
- **Ghi "giờ này sạch"** thay vì "giờ này bẩn": bảng lớn theo thời gian, và một giờ chưa có dòng nào trong bảng thì không biết là sạch hay chưa xét. Bảng giờ bẩn gần như rỗng, còn "đã xét tới đâu" nằm ở một mốc.
- **Ghi từng cụm ngay khi xét xong:** lượt đầu trên cả kho đỡ phải làm lại. Nhưng mốc đo theo `ingest_time` còn cụm chia theo giờ sự kiện, nên không tiến mốc từng phần được; ghi sớm chẳng tiết kiệm câu nào.
- **Tìm mọi bản ở mọi giờ, không cần cửa sổ:** mỗi 5 phút đọc cột `event_id` của cả kho.
- **ClickHouse tự bỏ trùng (`ReplacingMergeTree`):** chỉ bỏ khi gộp mảnh, lúc nào không biết, và khoá bỏ trùng phải là khoá sắp xếp.

## 5. Thử phá

Mỗi dòng đã làm thật rồi khôi phục:

| Sửa | Test đỏ |
|---|---|
| Dòng muộn vẫn giữ cận trên | `TestDuplicateHours_INV11` (bốn ca gửi lại muộn) |
| Cửa sổ 2 giờ thay vì 26 | `TestDuplicateHours_INV11/parser_mới_đọc_múi_giờ_khác` |
| Lọc theo `time` thay vì `toStartOfHour(time)` | `TestDuplicateHours_INV11/giờ_trước_1970` |
| Chỉ tìm trùng trong cùng một giờ | `TestDuplicateHours_INV11/trùng_vắt_hai_giờ` |
| Không lùi 60 giây so với mốc | `TestDuplicateJob_INV11` |
| Kho lỗi mà mốc vẫn tiến | `TestDuplicateJob_INV11` |

Còn một chỗ không test nào che được, vì nó là giới hạn đã chấp nhận: hai bản của một dòng **không ghi giờ** cách nhau ba ngày không bị đánh dấu. Ca đó nằm trong bảng test với đáp án "rỗng", và ticket 25 không bao giờ đếm thẳng loại dòng này.

## 6. Tự kiểm

1. Vì sao `since` là `W - 60s` chứ không phải `W`?
2. `jobs` bị giết giữa câu 2 và giao dịch PostgreSQL. Mất gì?
3. Vì sao `siem_app` được `INSERT` mà không được `DELETE` trên `duplicate_hours`?
4. Khôi phục ClickHouse bằng bản sao giữ `ingest_time` cũ. Việc nền thấy gì, và phải làm gì?

<details><summary>Đáp án</summary>

1. `ingest_time` đóng dấu khi INSERT bắt đầu, dòng nhìn thấy được khi INSERT xong. Một INSERT đang dở lúc xét mang dấu trước `W` mà lượt đó không thấy.
2. Không mất gì. Mốc chưa tiến nên lượt sau xét lại đúng quãng đó.
3. Thêm thừa một giờ chỉ làm câu tìm chậm. Xoá một giờ làm con số thừa mà không ai thấy, nên ngay cả tiến trình bị chiếm cũng không nên làm được.
4. Không thấy gì: các dòng cũ hơn mốc. `DELETE FROM siem.duplicate_scan;` để nó xét lại cả kho ([báo động](../../van-hanh/bao-dong.md)).

</details>
