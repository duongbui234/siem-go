# ADR-0024. Gửi lại thì không tính hai lần, thiếu thì tự tìm ra: định danh ổn định và đối soát

- **Trạng thái:** Đề xuất. Suy ra từ ADR-0021; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0021

**Người viết chọn, cần xem:** cách tính `event_id`; đếm theo sự kiện khác nhau thay vì theo số dòng; việc đối soát chạy mỗi 5 phút.

## Bối cảnh và vấn đề

Kafka bảo đảm "ít nhất một lần": không mất, nhưng có thể lặp. Có ba chỗ lặp, và không cơ chế có sẵn nào che được cả ba.

| Chỗ lặp | Vì sao | Cơ chế có sẵn che được không |
|---|---|---|
| Người gửi gửi lại | Mất câu trả lời 200, nên gửi lại cả lô | Không. Với Kafka đó là hai bản ghi khác nhau |
| `normalizer` chết giữa lúc ghi `events.norm` và commit offset | Bản khác xử lý lại lô | Chỉ giao dịch của Kafka |
| `event-sink` chết giữa lúc INSERT và commit offset | INSERT lại | ClickHouse bỏ khối trùng, nếu khối y hệt và còn trong cửa sổ nhớ |

Comment trong `internal/normalize/service.go` hiện ghi "kho bỏ được bản trùng" cho dòng thứ hai. Câu đó sai: hai lần ghi vào `events.norm` nằm ở hai offset khác nhau, nên thành hai dải khác nhau và hai khối khác nhau.

Còn chiều ngược lại là thiếu. Đo ngày 22/12/2026 trên ClickHouse 26.8.62 hai bản sao cho thấy một cách mất mà không ai báo:

```text
1. INSERT khối có token T vào ch1            → ch1 báo thành công
2. ch1 chết trước khi ch2 kịp chép khối đó   → ch2 thiếu 100 dòng
3. INSERT lại đúng khối đó, token T, vào ch2 → ch2 báo THÀNH CÔNG, nhưng vẫn thiếu 100 dòng:
                                               Keeper nhớ token T đã dùng nên bỏ khối đi
4. INSERT lại với token khác                 → 100 dòng vào
```

Nghĩa là "INSERT thành công" không đủ để kết luận dữ liệu còn đó, và ghi lại bằng token cũ không sửa được gì.

## Yếu tố quyết định

- INV-11: một sự kiện tính một lần dù gửi, xử lý hay ghi bao nhiêu lần.
- INV-12: đã chốt offset thì phải có trong kho; thiếu thì phải phát hiện được và bù được.
- Công thức định danh có phiên bản và có test mẫu cố định: đổi công thức là mọi `event_id` cũ mất nghĩa.
- Định danh không được giúp kẻ tấn công giấu sự kiện (T-32).

## Phương án đã cân nhắc

1. Định danh ổn định, đếm theo định danh, và một việc đối soát chạy đều.
2. Giao dịch của Kafka cho `normalizer`.
3. Bảng `ReplacingMergeTree`, để ClickHouse tự gộp dòng trùng.
4. `insert_quorum=2`.
5. Nhớ các định danh đã thấy trong bộ nhớ của `event-sink`.

## Quyết định

Chọn **phương án 1**. Gọi đúng tên là "hiệu quả một lần", không gọi là "đúng một lần".

### Mã bản cài

`install_id` là một UUID sinh lúc cài, không đổi, nằm trong cấu hình và trong PostgreSQL. Hai chỗ lệch nhau thì tiến trình từ chối chạy. Nó thay `tenant_id` ở mọi hợp đồng, nhưng **không** là cột đầu trong khoá sắp xếp của kho, vì chỉ có một giá trị.

### Công thức

Mỗi phần được ghi kèm độ dài đứng trước, nên không giá trị nào giả được ranh giới (T-27). Kết quả là 16 byte đầu của SHA-256.

| Định danh | Các phần |
|---|---|
| `event_id`, HTTP | `siem-v2`, `http`, `install_id`, `source_id`, mã lô của người gửi, số thứ tự dòng, băm nội dung dòng |
| `event_id`, syslog | `siem-v2`, `syslog`, `install_id`, `source_id`, mã kết nối, số thứ tự bản ghi trong kết nối |
| Khoá cảnh báo, luật theo lịch | `alert-v1`, `rule_id`, loại thực thể, giá trị thực thể, đầu cửa sổ |
| Khoá cảnh báo, luật tức thời | `alert-v1`, `rule_id`, loại thực thể, giá trị thực thể, đầu khoảng gộp của luật |
| Token khử trùng của khối ghi | `block-v2`, mã topic, partition, offset đầu, offset cuối, shard, số lần đọc bù |

Lý do của từng lựa chọn:

- **Băm nội dung dòng nằm trong `event_id`.** Nếu chỉ dùng mã lô và số dòng, kẻ có token gửi lại mã lô cũ với nội dung khác thì hai sự kiện khác nhau bị coi là một, và một cái biến mất khỏi mọi phép đếm.
- **Không dùng riêng băm nội dung.** Hai lần đăng nhập hỏng giống hệt nhau trong cùng một giây là hai sự kiện thật.
- **Phiên bản luật không nằm trong khoá cảnh báo.** Sửa luật rồi tính lại cửa sổ cũ thì cập nhật cảnh báo cũ, không đẻ thêm. Phiên bản luật là một trường của cảnh báo.
- **Mã topic** (`TopicId` của Kafka) thay cho tên topic. Xoá rồi tạo lại topic cùng tên thì offset đếm lại từ 0; token cũ trùng với token mới và dữ liệu mới bị ClickHouse bỏ im lặng.
- **Số lần đọc bù** bằng 0 ở đường thường. Lần bù thứ n dùng số n, đúng thứ phép đo ở trên cho thấy là bắt buộc.

### Mã lô của người gửi

- HTTP: header `Idempotency-Key`, tối đa 128 ký tự. Gửi lại sau lỗi mạng, 503 hay 429 thì giữ mã cũ và **nội dung cũ**.
- Người gửi không có mã: cổng tự sinh và trả lại trong câu trả lời. Lô đó vẫn không mất, nhưng gửi lại thì thành trùng. Có số đo theo nguồn để biết ai chưa gửi mã.
- Syslog không có chỗ cho mã lô. Kết nối đứt thì phần chưa được TCP xác nhận có thể lặp hoặc mất; giảm bằng relay có đệm đĩa (ADR-0029).

### Đếm theo sự kiện khác nhau

- Mỗi dòng trong kho mang `topic_id`, `partition`, `offset` của bản ghi trong `events.norm`.
- Luật và phép đếm trong ô tìm kiếm tính theo số `event_id` khác nhau, không theo số dòng.
- Danh sách kết quả bỏ dòng trùng trước khi trả.
- Đếm khác nhau tốn hơn đếm dòng. LLD của tìm kiếm được phép đếm dòng cho những khoảng mà việc đối soát đã chứng minh là không trùng; kết quả phải giống hệt nhau và có test so.

### Đối soát

Một việc trong `jobs`, có quyền chạy có hạn (ADR-0027), mỗi 5 phút:

```text
với từng partition p của events.norm:
1. offset đã chốt của event-sink                     → 18.450.000
2. đã kiểm tới đâu, lấy từ PostgreSQL                → verified_to = 18.390.000
3. trên TỪNG bản sao ClickHouse đang sống: đếm offset
   khác nhau có trong khoảng [18.390.000, 18.450.000) → ch1 đủ 60.000; ch2 có 59.900
4. so hai bản sao:
   - có ở một bản, thiếu ở bản kia                   → chờ nhân bản, hẹn lần sau
   - thiếu ở mọi bản còn sống quá 10 phút            → ĐỌC BÙ: đọc lại đúng dải đó từ Kafka,
                                                       INSERT với số lần đọc bù tăng một
   - offset nằm trong topic lỗi                      → tính là có lý do, không phải thiếu
5. khoảng đã đủ ở mọi bản sao                        → verified_to = 18.450.000
```

- Phép so này dựa vào việc offset **liên tục**. Điều đó đúng vì `events.norm` không nén theo khoá và siem-go không dùng giao dịch của Kafka; cả hai thứ đó đều để lại lỗ trong dãy offset.
- Báo động khi `verified_to` chậm hơn 1 giờ. Hạn chót thật là 72 giờ: quá đó Kafka không còn gì để bù.
- Đọc bù tạo dòng có `ingest_time` mới, nên luật theo lịch tự tính lại đúng các cửa sổ bị ảnh hưởng (ADR-0027).
- Bản sao chết sống lại mang theo khối cũ thì có dòng trùng (đã đo: 200 dòng, 100 `event_id` khác nhau). Không sai kết quả, vì mọi phép đếm đều theo `event_id`.
- Việc lưu dài hạn chỉ xuất những khoảng đã đối soát xong (ADR-0026).

### Hệ quả

- Tốt: ba chỗ lặp và một chỗ mất im lặng cùng được xử lý bằng hai cơ chế nhỏ, không cần giao dịch phân tán.
- Tốt: có một con số để trả lời "có mất gì không": số offset thiếu sau đối soát.
- Xấu: mỗi dòng thêm ba cột. Ba cột này gần như liên tiếp nên nén rất tốt; con số thật đo ở giai đoạn 0.
- Xấu: đếm khác nhau tốn CPU và bộ nhớ hơn đếm dòng.
- Xấu: đối soát chỉ phủ đoạn `events.norm` tới kho. Đoạn `ingest.raw` tới `events.norm` dựa vào thứ tự "ghi xong rồi mới commit" của `normalizer`, được canh bằng sự kiện thử gửi đều từ đầu tới cuối và bằng F-15.
- Xấu: lỗi trong bộ đối soát tệ như không có nó, vì nó tạo cảm giác an toàn. Vì vậy nó phải có test cố tình làm mất dòng.
- Xấu: người gửi đổi nội dung mà giữ mã lô thì tạo sự kiện mới, không phải cập nhật. Đây là điều ta muốn.

### Xác nhận

- `_INV11_T27`: test mẫu cố định cho cả năm công thức.
- `_INV11`: gửi lại lô ba lần; giết `normalizer` giữa ghi và commit; giết `event-sink` giữa INSERT và commit. Số sự kiện khác nhau đúng bằng số đã gửi.
- `_INV12` (F-13): xoá tay một khối trên mọi bản sao; trong 15 phút nó được bù và số thiếu về 0.
- `_T32`: cùng mã lô, nội dung khác; cả hai sự kiện đều tìm thấy.
- Test tạo lại topic cùng tên; dữ liệu mới vào kho đủ.

## Ưu nhược của từng phương án

### Định danh ổn định và đối soát

- Ưu: che cả ba chỗ lặp; kiểm được kết quả thay vì tin từng cơ chế.
- Nhược: phải viết và bảo vệ bộ đối soát.

### Giao dịch của Kafka

- Ưu: che đúng chỗ lặp thứ hai.
- Nhược: không che chỗ thứ nhất, vốn xảy ra nhiều nhất; thêm trạng thái ở broker, làm người đọc phải chờ giao dịch xong. Xét lại nếu số dòng trùng do `normalizer` vượt 0,1%.

### ReplacingMergeTree

- Ưu: kho tự dọn dòng trùng.
- Nhược: chỉ dọn khi gộp khối, không hẹn giờ; đọc đúng phải thêm `FINAL` hoặc vẫn phải đếm khác nhau.

### insert_quorum

- Ưu: "INSERT thành công" có nghĩa mạnh hơn.
- Nhược: một bản sao chết là ngừng ghi kho; đoạn mã đó vừa có hai lỗi mất dòng (ADR-0021). Có Kafka giữ 72 giờ thì đối soát rẻ hơn.

### Nhớ trong bộ nhớ

- Ưu: đơn giản.
- Nhược: chết là quên; hai bản không thấy bộ nhớ của nhau.
