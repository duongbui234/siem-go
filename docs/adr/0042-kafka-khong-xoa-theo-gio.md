# ADR-0042. Kafka chỉ xoá log theo dung lượng, không theo giờ; mất số đo hàng đợi thì tính theo mức xấu nhất

- **Trạng thái:** Đề xuất
- **Ngày:** 25/12/2026
- **Người quyết định:** ddevtk (chốt hướng ở G2-2 và G2-16; chưa duyệt văn bản này)
- **Thay thế:** không. Bổ sung ADR-0021; đổi một dòng của nó (`retention.ms` 7 ngày). Phần còn lại giữ nguyên

## Bối cảnh và vấn đề

ADR-0021 hứa không bao giờ xoá phần chưa vào kho: người ghi dừng khi hàng đợi đầy 90%. Lời đó còn hai lỗ.

**Xoá theo giờ.** `retention.ms` là 7 ngày, và Kafka xoá theo giờ mà không nhìn ai đã đọc. Ví dụ: ClickHouse đang hỏng, người vận hành tắt máy nghỉ 9 ngày. Hàng đợi mới đầy 5% nên không ai dừng ghi. Bật lại thì phần tồn đã quá 7 ngày, và Kafka xoá nó trước khi kho kịp sửa.

**Không đo được.** Mức đầy phải hỏi Kafka mới biết. Kế hoạch cũ định: hỏi lỗi quá 5 phút mà vẫn ghi được thì cứ ghi. Như vậy là có một khoảng thời gian không giới hạn mà lời hứa không còn ai canh.

## Yếu tố quyết định

- INV-01: 200 nghĩa là đã bền, không có ngoại lệ.
- INV-10: chạm trần thì báo, không im lặng bỏ.
- INV-15: đường nhận chỉ phụ thuộc Kafka.
- Một lỗi thoáng qua khi hỏi số đo không được làm ngừng nhận.

## Phương án đã cân nhắc

Với việc xoá theo giờ:

1. Bỏ giới hạn giờ ở hai topic chính.
2. Giữ 7 ngày, dựa vào báo động "bản ghi quá già".
3. Nâng lên 30 ngày.

Với lúc mất số đo:

1. Ghi tiếp không giới hạn, chỉ báo.
2. Ghi tiếp theo ước tính xấu nhất, chạm 90% thì dừng.
3. Dừng ngay.

## Quyết định

Chọn **phương án 1** cho câu đầu và **phương án 2** cho câu sau.

### Chỉ xoá theo dung lượng

- `ingest.raw` và `events.norm`: `retention.ms=-1`. `retention.bytes` giữ nguyên công thức 72 giờ ở tải thiết kế.
- Ba topic nhỏ (`alert` và hai topic lỗi) giữ hạn giờ như cũ: chúng không chứa phần nào của lời hứa 200 mà chưa được đọc ở chỗ khác.
- Bản cài đã có topic thì `siemctl migrate up` đổi cấu hình; bước kiểm lúc khởi động từ chối topic chính còn hạn giờ.

### Mất số đo

```text
lần đo cuối, 10:00                            → đầy 10%
từ đó hỏi Kafka đều lỗi, nhưng ghi vẫn được
ước tính = 10% + byte đã ghi từ 10:00 ÷ retention.bytes, coi như không ai đọc thêm
ở đúng tải thiết kế, 72 giờ là 100%           → chạm 90% sau 57,6 giờ → dừng ghi
hỏi lại được                                  → bỏ ước tính, dùng số thật
```

- Byte tính là byte sau nén, ở partition đầy nhất.
- Mở sự cố sau 5 phút không đo được, không đợi tới lúc dừng.
- Vừa khởi động mà chưa đo được lần nào thì chưa nhận: lúc đó không có con số nào để cộng tiếp.
- Khi có nhiều bản cùng ghi một topic (giai đoạn 3C), mỗi bản nhân phần mình ghi với số bản đang sống.

### Hệ quả

- Tốt: trên đường từ 200 tới kho không còn chỗ nào Kafka tự xoá phần chưa đọc, ở mọi tải.
- Tốt: lỗi ở phần hỏi số đo không làm ngừng nhận trong nhiều giờ.
- **Xấu: log gốc nằm trong Kafka lâu hơn 72 giờ khi ít tải.** Khai 8 EPS mà thật 1 EPS thì khoảng 24 ngày. Bí mật lỡ có trong log cũng nằm lâu như vậy (T-39).
- Xấu: mất số đo rất lâu thì ngừng nhận dù hàng đợi có thể đang trống.

### Xác nhận

- `TestTopics_NoTimeRetention_INV01`: hai topic chính có `retention.ms=-1`; topic còn hạn giờ thì tiến trình từ chối chạy.
- `TestFill_BlindEstimateStops_INV01`: cắt đường hỏi số đo mà vẫn ghi được; người ghi dừng trước khi offset đầu của Kafka vượt offset đã đọc.
- `TestFill_BlindShortOutage`: mất số đo 10 phút thì vẫn nhận.

## Ưu nhược của từng phương án

### Giữ 7 ngày

- Ưu: không đổi gì.
- Nhược: đi vắng hơn 7 ngày lúc kho hỏng là mất log đã nhận 200.

### 30 ngày

- Ưu: xa hơn.
- Nhược: vẫn là lời hứa có điều kiện.

### Mất số đo thì ghi tiếp không giới hạn

- Ưu: không bao giờ ngừng nhận oan.
- Nhược: đẩy mất log chưa đọc mà không ai biết.

### Mất số đo thì dừng ngay

- Ưu: chắc nhất.
- Nhược: một lần hỏi lỗi là 503 cho mọi nguồn.

## Thông tin thêm

Kế hoạch ở [khối 2.2](../ke-hoach/giai-doan-2.md#22-hàng-đợi-đo-báo-dừng-ở-90-dự-báo).
