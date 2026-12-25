# Bài 34. Ngân sách lỗi

## 1. Ticket này làm gì

Mọi con số siem-go tự đo về mình đều là đoán từ bên trong: Kafka trả lời, hàng đợi trống, không lỗi nào trong log. Người gửi log thì chỉ quan tâm một điều: gửi vào có được nhận không, và có tìm lại được không. Ticket này cho siem-go tự làm người gửi. Cứ mười giây nó gửi một dòng vào chính cửa nhận của mình, bằng một token thật, rồi đi tìm dòng đó trong kho.

Kết quả thành hai sự cố: `ingest-failing` (cửa nhận không trả 200) và `search-late` (đã nhận mà 60 giây sau chưa tìm thấy). `siemctl smoke status` in hai con số của 28 ngày.

## 2. Đi theo một đầu vào

Kafka treo lúc 04:00:00. Bản cài đã chạy sáu giờ, mọi sự kiện thử đều tốt.

```go
err := p.cfg.Door.Send(sendCtx, batch, line) // cửa nhận chờ Kafka, hết 8 giây → lỗi
refused = 1                                  // nhánh else, thêm vào waiting, không chạy
countProbe(04:00, 1)                         // thùng 04:00: sent 1, refused 1
rep.Refused+rep.Late > 0                     // → true: dừng lượt, xét ngân sách ngay
```

`burnProblems` cộng các thùng, lần hỏng thứ sáu, lúc 04:00:58:

```go
long  := sum(history, now, 1h, …)  // → {sent: 366, bad: 6}
long.rate()                        // → 6/366 = 0.0164
s.times * goal.budget              // → 14.4 * 0.001 = 0.0144
short := sum(history, now, 5m, …)  // → {sent: 36, bad: 6}, 0.167
// 0.0164 ≥ 0.0144 và 0.167 ≥ 0.0144 → ingest-failing
```

Lần hỏng thứ năm thì `5/365 = 0.0137`, chưa tới ngưỡng. Một lần hỏng lẻ là `1/361 = 0.0028`: không ai bị gọi dậy. Việc `issues` chạy mỗi 30 giây nên sự cố mở trong khoảng một phút rưỡi; đo thật ngày 26/12/2026 là 77 giây.

## 3. Khái niệm mới

**Ngân sách lỗi.** Đích 99,9% nghĩa là được phép hỏng 0,1%. Coi phần được phép đó như tiền: câu hỏi thành "đang tiêu nhanh cỡ nào". Tốc độ 1 là vừa đủ hết sau 28 ngày. Tốc độ 14,4 là hết sau hai ngày. Một ngưỡng tốc độ thay cho hai ngưỡng phải tự đoán: hỏng bao nhiêu, trong bao lâu.

**Hai cửa sổ một lúc.** Cửa sổ dài trả lời "có đáng kể không", cửa sổ ngắn trả lời "còn đang xảy ra không". Chỉ có cửa sổ dài thì sự cố còn mở gần một giờ sau khi đã sửa xong.

**Cửa sổ trượt bằng thùng.** Nhớ từng sự kiện trong 28 ngày là 240.000 dòng. Ở đây cứ năm phút một dòng mang ba con số, và "một giờ qua" là tổng của mười hai dòng cuối:

```go
from := now.Add(-window).Truncate(bucketSize) // 04:03 − 5 phút = 03:58 → 03:55
```

`Truncate` làm tròn xuống, nên cửa sổ năm phút thật ra dài năm tới mười phút. Cái mất là độ chính xác ở mép, cái được là bảng không bao giờ quá 8.064 dòng.

## 4. Vì sao không làm cách khác

- **Đếm lỗi 5xx của người gửi thật.** Kafka chết lúc ba giờ sáng mà không nguồn nào đang gửi thì không có lỗi nào để đếm. Và cửa nhận đếm được yêu cầu tới nơi, không đếm được yêu cầu không tới được.
- **Báo khi N lần hỏng liên tiếp.** Kafka chập chờn, cứ ba lần hỏng một lần, thì không bao giờ có N lần liên tiếp. Tỉ lệ thì thấy.
- **Giữ kết quả trong bộ nhớ.** siem-go cứ vài phút sập một lần thì mỗi lần dậy lại thấy mình hoàn hảo.
- **Gửi thẳng vào hàm của cửa nhận, trong cùng tiến trình.** Nhanh hơn, và bỏ qua TLS, token, cổng nghe: đúng ba thứ hay hỏng sau một lần lên bản mới.

## 5. Thử phá

Đã tự thử ngày 26/12/2026.

| Đổi | Thấy gì |
|---|---|
| Bỏ cửa sổ ngắn | `TestBurnRate_OneMinuteOutage`: hỏng một phút, nửa giờ sau vẫn còn sự cố |
| Thùng ghi đè thay vì cộng dồn | `TestProbe_RefusedSurvivesRestart`: bị từ chối cả phút mà không có gì |
| Cửa nhận chuyển hướng thì đi theo | `TestHTTPDoor_Send`: token đi tới địa chỉ mới |
| Tìm thấy là tốt, không xét mất bao lâu | `TestProbe_Look`: 61 giây cũng thành kịp |
| `jobs` tính mã với số dòng khác | `TestE2E_ProbeFindsItsOwnEvent`: 90 giây không tìm thấy cái nào |

## 6. Tự kiểm

1. Máy tắt tám giờ. Con số nhận log của 28 ngày có tụt không?
   <details><summary>Đáp</summary>Không: tắt thì không có sự kiện thử nào, tốt cũng không, hỏng cũng không. Vì vậy <code>smoke status</code> luôn ghi "không gồm lúc máy tắt". Đó là con số của lúc siem-go chạy, không phải của cả tháng.</details>
2. Bản cài mới chạy được hai phút thì Kafka chết. Bao lâu sau mới có sự cố?
   <details><summary>Đáp</summary>Khoảng ba phút: phải đủ 30 mẫu, tức năm phút từ lúc bật. Ít hơn thì một yêu cầu rớt đã là vài phần trăm.</details>
3. <code>jobs</code> tự tính <code>event_id</code> thay vì đọc từ câu trả lời của cửa nhận. Hai bên tính lệch nhau thì thấy gì?
   <details><summary>Đáp</summary>Mọi sự kiện thử đều thành trễ, và <code>search-late</code> mở sau vài phút. <code>TestE2E_ProbeFindsItsOwnEvent</code> bắt việc đó trước khi phát hành.</details>
