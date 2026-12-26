# Báo động của siem-go

siem-go tự canh chính nó. Bảng này nói mỗi sự cố nghĩa là gì, làm gì tiếp, và làm sao cho nó kêu thử trên lab. `siemctl issues` in những gì đang mở; `siemctl issues -all` thêm phần đã đóng trong bảy ngày.

Bảng khớp với mã nhờ `TestAlarms_EveryOneCanFire`: thêm một báo động mà quên dòng ở đây, hay quên bài làm nó kêu, thì bài đó đỏ.

- **Gấp** là đang mất gì đó, hay sắp mất trong ngày. **Nhẹ** là cần xem trong tuần. Nhẹ thành gấp thì có thêm một tin; đã gấp thì giữ gấp tới khi hết.
- Hết thì tự đóng, không có tin nào. Còn mở sau 24 giờ thì nhắc một lần.
- "Bao lâu" chỉ tính lúc siem-go chạy. Tắt máy qua đêm không sinh báo động nào.
- Khoá kết thúc bằng `:` hay `-` là có tên đi sau, ví dụ `source-silent:bastion`. Riêng nguồn im (`source-silent:`) và luật (`rule-late:`, `rule-disabled:`, `rule-gap:`) thì từ bốn cái cùng loại gom thành một, `…:many`.
- **Một nguyên nhân, một tin.** ClickHouse chết thì chỉ `store-late` thành tin. Luật trễ và việc nền trễ vì nó vẫn hiện ở `siemctl issues`, và chỉ thành tin khi còn mở 10 phút sau khi kho đã sống lại (`search-late` là 45 phút, vì nó tính trên nửa giờ gần nhất). Chúng luôn đợi 6 phút trước khi được nói, để nguyên nhân kịp lộ ra.

## Log có vào không

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `ingest-failing` | Gấp | Cửa nhận đang từ chối sự kiện thử, nên cũng đang từ chối nguồn thật | Log của `ingest`; Kafka có sống không | Dừng hai trong ba broker Kafka, chờ hai phút |
| `search-late` | Gấp | Log nhận được mà 60 giây sau chưa tìm thấy | `store-late` có mở không; log của `event-sink` | Dừng `event-sink`, chờ vài phút |
| `store-late` | Gấp | Log nhận từ hơn 5 phút trước vẫn nằm trong Kafka | ClickHouse có sống không; log của `normalizer`, `event-sink` | Dừng ClickHouse, chờ sáu phút |
| `queue-filling:` | Nhẹ từ 50% hay đầy trong 6 giờ; gấp từ 80% hay đã phải ngừng | Kafka sắp hết chỗ cho phần chưa đọc; ở 90% siem-go ngừng nhận | Như `store-late`. Kho sống lại thì tự vơi | `retention.bytes` nhỏ, dừng ClickHouse, cho `loggen` chạy |
| `queue-unmeasured` | Gấp | Năm phút không đo được hàng đợi | Kafka có trả lời không; tài khoản có quyền Describe không | Dừng cả ba broker, chờ sáu phút |
| `source-silent:` | Nhẹ | Một nguồn ngừng gửi quá ngưỡng của nó | Máy đó có sống không; bộ chuyển log có chạy không. Nguồn vốn thưa log thì `siemctl source health` gợi ý ngưỡng. Cửa nhận vừa hỏng thì siem-go đợi nó thông lại 5 phút rồi mới đổ cho nguồn | Dừng `loggen`, chờ chín phút |

## Kho có đủ không

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `reconcile-stuck` | Gấp | Kho thiếu sự kiện đã nhận, và đọc bù từ Kafka không lấy lại được | `siemctl reconcile status`; log của `jobs` | Xoá một khối trong kho rồi dừng Kafka |
| `reconcile-lost` | Gấp, đứng yên tới khi có người xác nhận | Sự kiện đã trả 200 mà không còn ở đâu nữa | Xem dải nào, lúc nào; ghi lại vì sao; rồi `siemctl reconcile ack` | `siemctl reconcile run -partition … -mark-lost` trên một dải thử |
| `reconcile-excused-` | Gấp | Một partition có quá nhiều chỗ thiếu có lý do, nên chỉ phần mới được kiểm | Vì sao nhiều bản ghi vào topic lỗi đến vậy | Chỉ có trong bài thử |
| `retention-ttl` | Gấp | Bảng sự kiện không còn xoá log theo hạn đã khai | Ai vừa sửa bảng? `siemctl retention show` | Đổi tay TTL của bảng `events` |
| `retention-class-` | Gấp | Log mới nhất của một lớp mang hạn khác số đã khai | `siemctl retention show`; `normalizer` có đang chạy bằng bản chụp cũ không | Sửa tay hạn trong PostgreSQL, bỏ qua `siemctl` |
| `disk-low` | Nhẹ khi dự báo đầy trong 7 ngày; gấp khi còn dưới 15 GB | Ổ của ClickHouse hay Kafka sắp hết. Dưới 5 GB thì siem-go ngừng nhận log | Dọn ổ, hay giữ log ngắn lại: `siemctl retention set` | Tạo một tệp lớn cho tới khi còn 14 GB |

## Luật có chạy không

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `rule-late:` | Nhẹ sau 5 phút, gấp sau 1 giờ | Luật chưa xét tới bây giờ, nên chuyện vừa xảy ra chưa thành cảnh báo | `siemctl rule status`; kho có chậm không | Dừng ClickHouse, chờ bảy phút |
| `rule-disabled:` | Gấp | Luật bị ngắt vì ba lần hết giờ hay hết bộ nhớ, và không tự chạy lại | Viết câu truy vấn nhẹ hơn, tăng `version` | Một luật thử quét cả kho |
| `rule-gap:` | Nhẹ, tự đóng sau 24 giờ | Có quãng mà luật không xét, và sẽ không xét nữa | `siemctl rule status` nói quãng nào và vì sao; cần thì tự truy vấn quãng đó | Tắt máy hơn 72 giờ, hay gửi log có giờ cũ hơn 96 giờ |

## Bản lưu và sao lưu

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `archive-late` | Nhẹ khi quá khoảng cách hai lượt 90 phút; gấp sau 24 giờ | Phần log mới chưa có bản lưu ngoài máy | `siemctl archive status`; mạng; khoá của kho đối tượng | Dừng SeaweedFS của lab |
| `archive-full` | Gấp | Đã chạm trần `archive.max_bytes`, nên ngừng gửi | Tăng trần, hay chờ tệp cũ hết hạn khoá | Đặt trần nhỏ hơn phần đã dùng |
| `archive-nearly-full` | Nhẹ | Sắp chạm trần đó | Như trên, còn thời gian | Đặt trần sát phần đã dùng |
| `archive-unprotected` | Gấp | Bucket không giữ phiên bản hay không có khoá chống xoá, nên chưa gửi gì | `siemctl archive status` nói thiếu gì | Khai một bucket không có khoá chống xoá |
| `archive-missing` | Gấp | Tệp đã gửi nay không còn trong kho đối tượng | Ai có quyền xoá? `siemctl archive verify -all` | Xoá đúng phiên bản một tệp, bằng khoá chủ |
| `archive-tampered` | Gấp | Tệp đã gửi bị đè hay bị ẩn; bản gốc vẫn tải về được | Khoá nào đã làm việc đó? Đổi khoá | Ghi đè một tệp bằng khoá của `jobs` |
| `wal-late` | Nhẹ sau 10 phút, gấp sau 1 giờ | WAL của PostgreSQL chưa ra khỏi máy, và đang dồn trên ổ | Mạng; `docker compose logs postgres` | Dừng SeaweedFS của lab |
| `backup-late` | Gấp | 49 giờ chưa có bản sao lưu PostgreSQL nào đạt; mỗi ngày phải có một bản | `journalctl -u siem-go-backup` | Tắt hẹn giờ của sao lưu hai ngày |
| `backup-nearly-full` | Nhẹ | Kho sao lưu PostgreSQL sắp quá `recovery.max_bytes` | siem-go không tự chặn phần này: giảm số bản giữ, hay tăng trần | Đặt trần sát phần đã dùng |
| `restore-verify-late` | Gấp | Hơn tám ngày chưa lần khôi phục thử nào đạt, nên chưa biết bản sao lưu dùng được không | `journalctl -u siem-go-restore-verify`; `siemctl restore verify` | Tắt hẹn giờ của khôi phục thử tám ngày |
| `kit-unchecked` | Nhẹ | Phiếu khôi phục chưa kiểm, đã quá 90 ngày, hay thiếu một mục mới | `siemctl backup kit`, rồi `siemctl backup kit check` | Bản cài mới, chưa gõ `kit check` |

## Chính việc canh

| Khoá | Mức | Nghĩa là | Làm gì | Cho kêu thử |
|---|---|---|---|---|
| `job-late:` | Nhẹ sau 3 chu kỳ, gấp sau gấp đôi thế và ít nhất 1 giờ | Một việc nền không chạy tốt, nên những gì nó canh là "không biết" | Tin nói loại lỗi gần nhất; log của `jobs`. `job-late:wal-check` là nặng nhất: việc đó canh WAL, cả sao lưu, khôi phục thử và phiếu khôi phục | Dừng ClickHouse 15 phút: `disk-check` hỏng. Nó hiện ở `siemctl issues`, còn tin thì `store-late` đã mang |
| `channel-down:` | Gấp | Một kênh gửi không gửi được; các kênh khác đang nhận thay | `siemctl notify list` nói loại lỗi; `siemctl notify update`, rồi `notify test` | Đổi mật khẩu hộp thư |

Hai chuyện không nằm trong bảng, vì siem-go không báo được chúng: PostgreSQL chết, và cả máy chết. Chuông canh ở ngoài lo hai chuyện đó.

## Đã kêu thật chưa

`TestAlarms_EveryOneCanFire` chỉ biết có bài nêu khoá đó, không biết bài ấy có làm báo động kêu thật hay không. Vì vậy vẫn cần bảng này.

Bài thoát 7 của [giai đoạn 2](../ke-hoach/giai-doan-2.md#7-bài-thử-để-thoát-giai-đoạn) đòi mỗi dòng ở trên có một thư thật. Mới có một dòng có thư thật: `source-silent:`, ngày 26/12/2026, trên bản cài hằng ngày chứ không trên lab (dừng `loggen`: sự cố mở sau 8 phút 40 giây, đúng một thư, tự đóng sau 53 giây khi bật lại). Những gì đã đo trên hệ thật, chưa qua thư:

| Khoá | Ngày | Thấy gì |
|---|---|---|
| `ingest-failing` | 26/12/2026 | Kafka treo, mở sau 77 giây |
| `store-late` | 26/12/2026 | ClickHouse chết, mở sau 6 phút; sống lại thì đóng sau 1 phút |
| `disk-low` | 26/12/2026 | Tự kêu trên máy dev khi còn 11,8 GB |

Cắt thật ClickHouse, rồi Kafka, mỗi lần 14 phút, với một webhook thử nhận tin (26/12/2026): mỗi lần đúng một tin về nguyên nhân, dù `siemctl issues` có tới sáu sự cố. Một nguồn chết cùng lúc thì có tin của riêng nó, 5 phút sau khi mọi thứ thông lại.
