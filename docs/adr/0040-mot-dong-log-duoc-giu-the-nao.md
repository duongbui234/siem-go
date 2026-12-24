# ADR-0040. Một dòng log giữ nguyên như đã nhận, tối đa 256 KiB; parser quyết định có bóc vỏ JSON hay không

- **Trạng thái:** Đề xuất. Hướng đã chốt ở câu G1-11 và G1-12 (ddevtk, 24/12/2026), chờ duyệt bản viết
- **Ngày:** 24/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0021 và ADR-0029: nói rõ "200" hứa gì với một dòng quá dài

## Bối cảnh và vấn đề

`raw_data` là bản gốc của log. Ghi rồi thì không sửa lại được, nên phải chốt hai điều trước khi có log thật.

**Dòng quá dài.** Một lô 500 dòng có một dòng 400 KB. Kafka và kho đều có trần, nên không thể nhận dòng dài tuỳ ý. Nhưng quy tắc của dự án là "200 nghĩa là đã bền", và một lô nhận hết hoặc không nhận gì (ADR-0029). Ngoài ra, mã của giai đoạn 0 cho khai trần theo nguồn tới 1 MiB, mà bản ghi cỡ đó vượt trần của Kafka sau khi mã hoá và bị bỏ (TD-26). Nó còn làm rơi cờ "đã bị cắt" trước khi vào kho, trái INV-10.

**Dòng bị bọc.** Bộ chuyển log bọc dòng gốc trong JSON: Vector dùng khoá `message`, Fluent Bit đọc tệp thì dùng `log`. Parser `sshd` cần phần bên trong. Nhưng ứng dụng ghi log JSON cũng hay có khoá `message`, và parser của nó cần cả đối tượng.

## Yếu tố quyết định

- INV-01, INV-04, INV-10: đã nhận thì không mất; không hiểu thì giữ; chạm trần thì báo.
- Bảng thuật ngữ: log là bản ghi thô **đúng như nguồn gửi tới**.
- Một dòng hỏng không được làm kẹt cả nguồn.

## Phương án đã cân nhắc

Với dòng quá dài:

1. Giữ phần đầu, trả 200 kèm số dòng bị cắt.
2. Trả 413 cho cả lô.
3. Bỏ riêng dòng đó, nhận phần còn lại.

Với dòng bị bọc:

1. Parser khai nó đọc chữ hay đọc JSON.
2. Cứ có `message` là bóc, `raw_data` chỉ giữ phần bên trong.
3. Khai cách bóc theo từng nguồn.

## Quyết định

Chọn **phương án 1** ở cả hai.

### Dòng quá dài

- Một trần **256 KiB cho mọi nguồn và mọi cửa** (HTTP, syslog). Khoá `max_record_bytes` theo nguồn bỏ đi.
- Quá trần thì giữ 256 KiB đầu. HTTP trả 200 kèm số dòng bị cắt, ví dụ `{"batch":"b-7","accepted":500,"truncated":1}`; không có dòng nào bị cắt thì không có khoá đó.
- Sự kiện trong kho mang cờ `truncated` và độ dài gốc. Có số đo theo nguồn.
- `event_id` băm trên cả dòng gốc, trước khi cắt, để hai dòng chỉ khác nhau ở phần đuôi vẫn là hai sự kiện.
- **"200" hứa gì:** mọi dòng của lô đã bền, mỗi dòng tới 256 KiB đầu. Phần đuôi bị cắt không được hứa, và luôn được nói ra ở ba chỗ: phản hồi, sự kiện, số đo. Ngoài chỗ này, quy tắc "200 nghĩa là đã bền" không đổi.

### Dòng bị bọc

- Mỗi parser khai nó đọc **chữ** (`sshd`, syslog) hay đọc **JSON**.
- Nguồn dùng parser đọc chữ mà dòng nhận qua HTTP là một đối tượng JSON: parser được đưa giá trị của `message`, không có thì của `log`. Không có khoá nào là chuỗi thì parser nhận cả dòng; nó không hiểu thì thành Base Event như mọi dòng khác.
- Nguồn dùng parser đọc JSON: parser được đưa cả đối tượng.
- `raw_data` **luôn** là cả dòng đã nhận, trước khi bóc.
- Các khoá ngoài vào `unmapped` với tiền tố `envelope.`. Chúng không đổi được nguồn, parser hay thời gian của sự kiện (INV-03).

### Hệ quả

- Tốt: một dòng dài không làm kẹt 499 dòng kia, và không ai bị giấu việc nó bị cắt.
- Tốt: đổi parser của một nguồn về sau vẫn còn đủ bản gốc để xử lý lại.
- Tốt: trả được TD-26, vì 256 KiB luôn vừa trần 1 MiB của một bản ghi Kafka.
- **Xấu: mất phần đuôi quá 256 KiB**, và không nâng riêng cho một nguồn được.
- Xấu: `raw_data` dài thêm vài chục tới vài trăm byte mỗi dòng với log đi qua bộ chuyển, trước khi nén.
- Xấu: giờ mà bộ chuyển ghi trong vỏ không được dùng, chỉ giữ để đọc.

### Xác nhận

- `TestIngest_LongLineFlagReachesStore_INV10`: dòng 400 KB, từ HTTP và từ syslog; sự kiện trong kho có cờ và độ dài gốc.
- Một ca hai dòng 400 KB chỉ khác byte cuối: hai `event_id`.
- `TestNormalize_Envelope_INV04`: cùng một dòng bọc, chạy với parser đọc chữ và parser đọc JSON; `raw_data` giống hệt dòng đã gửi ở cả hai.
- `TestNormalize_EnvelopeCannotSetSource_INV03`.

## Ưu nhược của từng phương án

### Dòng quá dài: 413 cho cả lô

- Ưu: 200 luôn nghĩa là đủ từng byte.
- Nhược: gửi lại bao nhiêu lần cũng 413, nên 499 dòng tốt bị kẹt hoặc bị bên gửi bỏ.

### Dòng quá dài: bỏ riêng dòng đó

- Ưu: không giữ dòng cụt nào.
- Nhược: trái "nhận hết hoặc không nhận gì", và mất cả dòng thay vì mất phần đuôi.

### Bọc JSON: cứ có `message` là bóc

- Ưu: kho nhỏ hơn.
- Nhược: log JSON của ứng dụng bị xé ngay lúc nhận, sau này không ghép lại được.

### Bọc JSON: khai theo nguồn

- Ưu: không đoán gì.
- Nhược: quên khai thì mọi dòng của nguồn đó thành Base Event.
