# Bài 28. Khoảng thời gian là một giá trị

## 1. Ticket này làm gì

Laptop tắt lúc 23:00, bật lúc 07:00. Ở phút đầu tiên, mọi câu hỏi kiểu "đã bao lâu chưa…" đều trả lời tám giờ: tám giờ chưa đối soát, tám giờ WAL chưa ra khỏi máy. Không có gì hỏng cả. Ticket cho siem-go biết nó đã **chạy** bao lâu trong một quãng, và mọi báo động "quá lâu" xét bằng con số đó.

Cũng có thêm một sự cố mới: `job-late:<việc>`, khi một việc nền quá ba chu kỳ chưa chạy xong lượt nào, kể cả việc chưa bao giờ chạy xong.

## 2. Đi theo một đầu vào

Đầu vào: bảng `run_spans` có hai dòng, và bây giờ là 07:03. Đoạn WAL cuối ra khỏi máy lúc 22:58.

```text
started_at  last_tick_at
18:00       23:00
07:00       07:03
```

`ReadWAL` hỏi `Uptime(ctx, db, 8h05m)`, tức từ 22:58 tới giờ:

```sql
tstzrange(18:00, 23:00) * tstzrange(22:58, 07:03)  -- → [22:58, 23:00)  = 2 phút
tstzrange(07:00, 07:03) * tstzrange(22:58, 07:03)  -- → [07:00, 07:03)  = 3 phút
sum                                                 -- → 5 phút
```

```go
w.Age   = 8h05m // cho câu báo: người đọc cần giờ thật
w.Awake = 5m    // cho phép xét: 5m < walLate (10 phút) → chưa có sự cố
```

Bật máy tới 07:08 mà đoạn đó vẫn chưa ra được thì `Awake` là 10 phút, và sự cố mở với câu "chưa ra khỏi máy từ 8h10m".

## 3. Khái niệm mới

**`tstzrange` là một kiểu, như số.** PostgreSQL có phép giao `*`, phép hợp `+`, `&&` để hỏi "có chạm nhau không", và `isempty`. Viết tay bằng `greatest` và `least` thì được, nhưng phải tự nhớ trường hợp hai khoảng không chạm nhau: hiệu ra số âm, và tổng sai mà không ai thấy.

**`WITH … UPDATE … INSERT … WHERE NOT EXISTS`** làm "nối dài, không thì mở mới" trong một câu. `Tick` chạy ở mỗi nhịp, nên phải rẻ và không được có kẽ hở giữa đọc và ghi.

**Cho thời gian trôi trong test mà không chờ.** `testing/synctest` giả được đồng hồ của Go, không giả được `now()` của PostgreSQL. Thay vì đẩy "bây giờ" tới, bài đẩy mọi thứ đã ghi lùi về quá khứ:

```go
b.exec(t, "UPDATE siem.run_spans SET started_at = started_at - $1::interval, …", 8*time.Hour)
```

Với mã đang thử thì hai cách như nhau: nó chỉ nhìn thấy hiệu số.

## 4. Vì sao không làm cách khác

- **Đếm lại từ 0 mỗi khi khởi động.** `jobs` cứ năm phút sập một lần thì không điều kiện nào đủ tuổi, và siem-go im lặng đúng lúc hỏng nặng nhất. Vì vậy nghỉ dưới hai phút không tính là nghỉ.
- **Một cột "giờ tắt máy gần nhất".** Chỉ biết lần nghỉ cuối. Quãng đang xét có thể chứa ba lần nghỉ.
- **Mọi thứ đều theo thời gian chạy.** Bản sao lưu thì không: máy bật hai giờ mỗi ngày thì "49 giờ chạy" là gần một tháng không có bản sao lưu. Với hai việc do systemd hẹn giờ, câu hỏi đúng là "đã bật đủ lâu để chạy bù chưa" (`Settled`: một giờ).

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| `job-late` xét bằng giờ tường | `TestAlarms_MachineOff8Hours`: ba sự cố gấp ngay khi bật máy |
| Chỉ tính từ lần bật gần nhất | `TestAlarms_CrashLoopStillFires`: sập năm lần mà không gì được báo |
| WAL xét bằng `Age` | `TestProblems` của `recovery`: "chưa ra khỏi máy từ 8h" |
| Bỏ `settled` | Cùng bài: bật máy sau ba ngày là báo bản sao lưu cũ, trong lúc nó đang chạy bù |

## 6. Tự kiểm

1. Đồng hồ máy bị chỉnh lùi mười phút. `last_tick_at` ra sao?
   <details><summary>Đáp</summary>Đứng yên nhờ <code>greatest</code>, tới khi giờ thật đuổi kịp. Lùi theo thì ràng buộc <code>last_tick_at >= started_at</code> có thể vỡ.</details>
2. PostgreSQL chết mười phút. Quãng đó được tính là chạy hay nghỉ?
   <details><summary>Đáp</summary>Nghỉ: không ghi được nhịp nào. Trong lúc đó siem-go cũng không biết gì, nên không báo là đúng; chuông canh ở ngoài lo phần này (ticket 37).</details>
3. Vì sao câu báo vẫn nói "8 giờ" trong khi chỉ xét 10 phút?
   <details><summary>Đáp</summary>Hai câu hỏi khác nhau. "Có hỏng không" thì tính lúc chạy. "Mất máy bây giờ thì mất bao nhiêu" thì tính giờ thật.</details>
