# ADR-0027. Luật theo lịch chạy trên nhiều bản `jobs`: quyền chạy có hạn, có thế hệ, và mốc ghi cùng giao dịch với cảnh báo

- **Trạng thái:** Đề xuất. Suy ra từ ADR-0020; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0018

## Bối cảnh và vấn đề

ADR-0018 giải đúng bài khó nhất của luật theo lịch, sự kiện đến trễ, bằng cách tính lại những cửa sổ vừa có dữ liệu mới. Nhưng nó giả định **một** tiến trình và **một** bản kho. Có hai bản `jobs` và hai bản ClickHouse thì ba giả định hỏng:

- Hai bản cùng chạy một luật, hoặc không bản nào chạy.
- Một bản bị đứng hình 40 giây (dừng máy ảo, dọn rác), bản khác nhận việc, rồi bản cũ tỉnh dậy ghi đè mốc.
- `ingest_time` do hai máy đóng dấu bằng hai đồng hồ, và bản sao đang đọc có thể trễ.

## Yếu tố quyết định

- INV-07: lỗi hạ tầng thì giữ mốc, nên mỗi cửa sổ được tính ít nhất một lần kể từ khi dữ liệu của nó đủ.
- INV-06: khoảng nào bị bỏ thì phải thấy được.
- INV-05: chạy lại không tạo cảnh báo trùng.
- INV-14: bản mang thế hệ cũ không ghi được trạng thái.
- Không thêm một hệ phối hợp mới: PostgreSQL đã có.

## Phương án đã cân nhắc

1. Quyền chạy theo từng luật, có hạn và có thế hệ, trong PostgreSQL.
2. Bầu một bản chính cho cả `jobs`.
3. Khoá advisory của PostgreSQL.
4. Không phối hợp: cả hai cùng chạy, nhờ khoá cảnh báo để gộp.

## Quyết định

Chọn **phương án 1**. Thuật toán tính lại cửa sổ của ADR-0018 giữ nguyên.

### Quyền chạy

Bảng `rule_state`: `rule_id`, `covered_until`, `lease_owner`, `lease_until`, `lease_epoch`.

- Mỗi bản `jobs` cứ 5 giây tìm luật đến hạn mà không ai giữ hoặc đã hết hạn, bằng `FOR UPDATE SKIP LOCKED`, đặt mình làm chủ và **tăng `lease_epoch`**. Hạn 30 giây, gia hạn mỗi 10 giây. Giờ lấy từ `now()` của PostgreSQL, không lấy giờ của máy.
- Hết hạn mà chưa gia hạn được thì tự huỷ `context` của lần chạy.
- Quyền chia theo luật, nên hai bản cùng làm việc chứ không phải một bản ngồi chờ.

### Một lần chạy

```text
luật "5 lần đăng nhập hỏng trong 10 phút", jobs-2 giữ quyền, lease_epoch = 7

1. mốc = covered_until                                 → 10:20:00
   giờ kho lúc này                                     → 10:25:00, sẽ là mốc mới
2. hỏi kho: dòng có ingest_time trong [10:18, 10:25)
   chạm vào những cửa sổ nào theo giờ sự kiện          → 10:10–10:20, 10:20–10:30,
                                                         và 09:00–09:10 (log đến trễ)
3. tính lại TRỌN từng cửa sổ đó trên toàn bộ dữ liệu   → 09:00–09:10: srv-7 có 6 lần
4. MỘT giao dịch PostgreSQL:
   a. upsert cảnh báo theo khoá                        → cảnh báo cho srv-7
   b. thêm dòng vào outbox nếu là cảnh báo mới
   c. UPDATE rule_state SET covered_until = 10:25:00
      WHERE rule_id = R AND lease_epoch = 7 AND covered_until = 10:20:00
      → 1 dòng: commit
      → 0 dòng: đã có bản khác nhận việc; ROLLBACK, bỏ hết kết quả
```

Bản cũ tỉnh dậy cầm thế hệ 7 trong khi bảng đã là 8, nên bước 4c không trúng dòng nào. Đây là chỗ giữ INV-14, không phải hạn 30 giây; hạn chỉ để bớt làm trùng việc.

Số đếm trên cảnh báo chỉ tăng, như ADR-0018: lần đọc trúng bản sao còn thiếu vài dòng không kéo số đếm xuống.

Commit mà mất kết nối thì **không biết** đã xong hay chưa. Đọc lại `covered_until`: đã là 10:25 thì xong, còn 10:20 thì chạy lại.

### Khoảng lùi 2 phút

Mỗi lần chạy xét lại 2 phút **trước** mốc. Lý do: một dòng có thể chỉ hiện ra ở bản sao đang đọc sau khi mốc đã đi qua `ingest_time` của nó. Khoảng lùi phải dài hơn thời gian đó:

| Phần | Giây |
|---|---|
| INSERT chạy lâu nhất | 30 |
| Bản sao được phép trễ | 60 |
| Hai đồng hồ lệch nhau | 5 |
| Tổng | 95, làm tròn lên 120 |

ADR-0018 cũng dùng 2 phút, nhưng chỉ tính phần thứ nhất. Hai phần sau là mới, và 2 phút chỉ đủ khi chúng bị chặn thật:

- Đọc theo cấu hình "luật" của ADR-0025: bản sao trễ quá 60 giây không được dùng; mọi bản đều trễ thì lỗi, giữ mốc.
- Mỗi lần chạy so giờ của từng bản ClickHouse với giờ PostgreSQL. Lệch quá 5 giây: không tăng mốc, báo động.

Khoảng lùi không làm cảnh báo trễ đi: phần mới nhất được đọc ngay, phần lùi chỉ là đọc thừa. Đọc thừa vô hại vì cảnh báo ghi lặp được.

### Giới hạn

- Cửa sổ cũ hơn **96 giờ** không tính lại; sự kiện quá cũ vẫn vào kho, có số đo riêng. ADR-0018 đặt 72 giờ; kéo thêm một ngày vì Kafka giữ tới 72 giờ và đọc bù xong thì sự kiện đã 72 giờ tuổi.
- `jobs` chết lâu: chạy bù tối đa **72 giờ**, tối đa một nửa số luồng dành cho chạy bù, cửa sổ hiện tại được ưu tiên. Quá 72 giờ thì ghi rõ khoảng bị bỏ và báo động.
- Mỗi luật có hạn thời gian, trần bộ nhớ, trần số dòng quét. Quá hạn ba lần liên tiếp thì luật bị ngắt và báo động (T-16).

### Gửi thông báo

`jobs` đọc outbox bằng `SKIP LOCKED`, gửi, rồi đánh dấu. Chết giữa gửi và đánh dấu thì gửi lại: email và webhook **có thể trùng**. Mỗi thông báo mang mã cảnh báo để bên nhận tự bỏ trùng.

### Hệ quả

- Tốt: chết một bản, bản kia nhận luật trong tối đa 35 giây, không sót và không trùng cảnh báo.
- Tốt: dữ liệu đọc bù tự được luật xét lại.
- Xấu: PostgreSQL chết thì luật theo lịch dừng. Chạy bù khi sống lại.
- Xấu: gần như cửa sổ nào cũng được tính vài lần; log đến lắt nhắt thì nhiều hơn. Đo và gộp nếu cần.

### Xác nhận

- `_INV07`: chèn sự kiện trễ 1 giờ, 25 giờ, và đọc bù; cảnh báo đúng. PostgreSQL hoặc kho lỗi giữa lần chạy; mốc đứng yên.
- `_INV06`: `jobs` ngừng 80 giờ; 8 giờ đầu thành khoảng hở nhìn thấy được, phần còn lại được chạy bù.
- `_INV14`: dừng một bản bằng SIGSTOP 60 giây rồi cho chạy tiếp; lần ghi của nó bị từ chối.
- `_INV05`: giết ở mọi điểm giữa bước 1 và sau commit; một cảnh báo.
- Test đồng hồ: lệch 10 giây thì mốc không tăng.

## Ưu nhược của từng phương án

### Quyền theo từng luật

- Ưu: chia tải; sai một luật không giữ các luật khác.
- Nhược: nhiều dòng phải gia hạn hơn.

### Một bản chính

- Ưu: dễ nghĩ hơn.
- Nhược: bản kia ngồi không; vẫn cần thế hệ để chặn bản cũ tỉnh dậy.

### Khoá advisory

- Ưu: không cần bảng.
- Nhược: khoá gắn với kết nối, không có số thế hệ, nên không chặn được lần ghi muộn.

### Không phối hợp

- Ưu: không viết gì thêm.
- Nhược: gấp đôi tải lên kho; mốc bị hai bên ghi đè.
