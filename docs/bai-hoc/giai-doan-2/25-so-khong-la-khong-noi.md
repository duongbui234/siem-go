# Bài 25. Số 0 nghĩa là "không nói"

## 1. Ticket này làm gì

Tài khoản Backblaze không có thẻ chỉ được 2.500 lượt đọc mỗi ngày. Bản cài hằng ngày đang dùng khoảng 2.100, và ngày khôi phục thử thì hơn 11.000. Ticket thêm bốn con số để gọi thưa hơn:

```yaml
archive:
  every: 2h            # trước đây luôn là 30 phút
recovery:
  verify_days: 3       # trước đây luôn là 7
  verify_files: 500    # trước đây chỉ có trần theo dung lượng
```

Con số thứ tư, `SINGLE_WAL_SECONDS=300`, nằm ở `compose.env`. Cái mất: máy hỏng thì mất tối đa khoảng 2 giờ log cuối, thay vì khoảng 30 phút.

## 2. Đi theo một đầu vào

Đầu vào: lượt xuất gần nhất xong 3 giờ 20 phút trước, `every: 2h`. Có phải sự cố chưa?

```go
age := now.Sub(since)                          // 3h20m
limit := cmp.Or(rep.Every, defaultEvery)       // rep.Every = 2h, khác 0 → 2h
age < limit+lateSlack                          // 3h20m < 2h+1h30m = 3h30m → true → chưa
```

Cũng độ trễ đó trên một bản cài không khai gì: báo cáo có `Every` là 30 phút, mốc là 2 giờ, nên đã là sự cố. Nếu mốc vẫn là hằng "2 giờ" như cũ thì bản cài xuất 2 giờ một lần sẽ kêu trước **mọi** lượt, và người ta học cách bỏ qua nó.

## 3. Khái niệm Go mới

**Trường mới đọc từ JSON cũ là zero.** Báo cáo nằm trong PostgreSQL dưới dạng JSON, và lúc nâng cấp thì báo cáo ở đó do bản cũ viết:

```go
type Report struct {
	ExportedTo time.Time     `json:"exported_to"`
	Every      time.Duration `json:"every_ns,omitempty"` // báo cáo cũ không có → 0
}
```

`json.Unmarshal` không báo gì về một trường vắng mặt. Vì vậy 0 phải có nghĩa đúng: "bản viết ra nó chưa biết tới trường này", tức 30 phút. Quên điều đó thì mốc thành `0 + 1h30m`, và ngay sau khi nâng cấp có một sự cố giả.

**`cmp.Or(a, b)`** trả giá trị khác zero đầu tiên. Giống `a || b` của JavaScript, không phải `a ?? b`: Go không có "undefined" cho một `int`, nên không phân biệt được "khai là 0" với "không khai". Chỉ dùng khi 0 không phải là một giá trị hợp lệ. Khoảng cách 0 giữa hai lượt thì vô nghĩa, nên được.

**`math.MaxInt` thay cho "không giới hạn".** Trần số tệp mà 0 là không giới hạn thì mọi chỗ so sánh phải thêm `if most > 0`. Đổi một lần ở đầu:

```go
most := cmp.Or(cfg.MaxFiles, math.MaxInt)
```

rồi mọi phép tính phía sau, `most/3`, `most-len(recent)`, đều đúng mà không cần nhánh riêng.

## 4. Vì sao không làm cách khác

- **Đặt 30 phút vào bảng mặc định của cấu hình.** Mục `archive` trống hoàn toàn nghĩa là "chưa bật bản lưu", và mã hỏi điều đó bằng `a == (Archive{})`. Có một mặc định khác 0 là mục không bao giờ trống nữa.
- **Gộp nhiều partition vào một tệp** thì ít tệp hơn mà không phải xuất thưa. Nhưng một partition thiếu sự kiện sẽ giữ cả tệp lại, và mọi thứ dựa vào "một tệp là một dải của một partition" phải viết lại.
- **Bỏ lần tải về băm lại.** Bớt được 144 lượt, và mất đúng thứ cho biết kho giữ nguyên từng byte.
- **Tự đếm lượt gọi rồi dừng khi gần hết.** Nhà cho thuê đã tự chặn; dừng sớm hơn thì vẫn là dừng.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Mốc trễ không tính `Every` | `TestProblems`: trễ 209 phút với `every` 2 giờ đã kêu |
| `take` bỏ qua `most` | `TestVerify_FileLimit_F18`: tải cả sáu tệp khi trần là ba |
| Ngày cũ được dùng hết trần | Cùng bài: ba tệp đều của ngày cũ, không thử phút cuối nào |

## 6. Tự kiểm

1. Vì sao `verify_files: 500` vẫn không giới hạn được số lượt đọc?
   <details><summary>Đáp</summary>Bản kê của mọi tệp trong khoảng ngày đều phải đọc để biết các dải có nối nhau không. Số đó do <code>verify_days</code> và <code>every</code> quyết định.</details>
2. <code>archive.every: 0s</code> thì sao?
   <details><summary>Đáp</summary>Như không khai: 30 phút. <code>1m</code> thì bị từ chối lúc khởi động, vì dưới 5 phút.</details>
3. Khai <code>every: 2h</code> thì log trong kho trên máy có tới chậm hơn không?
   <details><summary>Đáp</summary>Không. Chỉ bản sao ở ngoài máy tới chậm hơn.</details>
