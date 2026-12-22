# ADR-0029. Cân bằng tải theo từng giao thức; mỗi target tự báo sẵn sàng theo lỗi của chính nó

- **Trạng thái:** Đề xuất. Suy ra từ ADR-0020; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không

**Người viết chọn, cần xem:** Kafka nghẽn thì `ingest` vẫn báo sẵn sàng và trả 503; hạn mức mỗi nguồn chia đều theo số máy.

## Bối cảnh và vấn đề

Có ba bản `ingest` thì phải có thứ đứng trước chia việc. Thứ đó chết thì cả hệ thống coi như chết, nên bản thân nó cũng phải có hai. Và nó phải biết bản nào còn dùng được.

Mã hiện tại sai ở đúng chỗ này: Kafka nghẽn 30 giây thì mỗi `ingest` hạ `/readyz`. Kafka nghẽn là nghẽn cho **cả ba**, nên cả ba cùng rời khỏi cân bằng tải, và người gửi nhận lỗi kết nối thay vì một câu "thử lại sau" có nghĩa.

## Yếu tố quyết định

- T-01, T-30: thành phần đứng giữa không được giả làm một nguồn.
- Không để một sự cố ở phần dùng chung làm mọi bản cùng bị loại.
- Triển khai bản mới không được rớt yêu cầu nào.
- Không trạng thái dính máy nào: bản nào cũng phục vụ được mọi yêu cầu.

## Phương án đã cân nhắc

1. Hai máy HAProxy với một địa chỉ ảo (keepalived); hoặc bộ cân bằng tải có sẵn của nơi cài.
2. DNS trỏ tới nhiều máy.
3. Người gửi tự chọn máy.

## Quyết định

Chọn **phương án 1**. siem-go chỉ yêu cầu hành vi trong bảng dưới; ai có sẵn bộ cân bằng tải khác thì dùng.

### Theo từng giao thức

| Giao thức | Chia ở tầng | Ai kiểm TLS | Địa chỉ người gửi |
|---|---|---|---|
| HTTP, có token | L7 hoặc L4, không dính phiên | Cân bằng tải hoặc `ingest` | Header chỉ tin từ địa chỉ cân bằng tải đã khai |
| HTTP có mTLS | **L4, chuyển thẳng** | `ingest` | PROXY protocol v2 |
| Syslog TLS | **L4, chuyển thẳng** | `ingest` | PROXY protocol v2 |
| Syslog TCP | L4 | Không có | PROXY protocol v2; bắt buộc, vì danh tính dựa vào địa chỉ |
| Syslog UDP | Chuyển gói giữ nguyên địa chỉ nguồn | Không có | Địa chỉ gói tin |
| Web, API | L7, không dính phiên | Cân bằng tải | Như HTTP |

- Chứng chỉ client do chính `ingest` kiểm. Nếu cân bằng tải kiểm rồi báo lại bằng header thì ai chạm được vào `ingest` cũng tự khai được danh tính (T-30).
- PROXY header chỉ được đọc từ địa chỉ trong danh sách khai trước. Kết nối từ nơi khác mà có header đó thì đóng.
- Kết nối syslog sống rất lâu, nên thêm một `ingest` mới thì nó không nhận việc ngay. Mỗi kết nối bị đóng êm sau khoảng 1 giờ, có ngẫu nhiên, để chia lại.
- **UDP mất gói lúc chuyển máy.** keepalived mặc định mất khoảng 3,6 giây để đổi địa chỉ ảo; ở 10.000 EPS là khoảng 36.000 sự kiện. Không ai sửa được điều này ở phía nhận. Khuyến nghị: đặt relay có đệm đĩa (rsyslog, Vector, Fluent Bit) cạnh nguồn, gửi tiếp bằng TLS hay HTTP. Tài liệu cài đặt nói thẳng: UDP không nằm trong lời hứa "không mất".

### Sẵn sàng và còn sống

| Câu hỏi | Đường | Trả "không" khi |
|---|---|---|
| Còn sống? | `/healthz` | Tiến trình kẹt thật. **Không bao giờ** chạm Kafka, kho hay PostgreSQL |
| Nhận việc được? | `/readyz` | Đang tắt; chưa có bản chụp nguồn nào; đĩa hoặc cổng của **chính máy này** hỏng |

- Kafka nghẽn: `/readyz` vẫn 200, còn yêu cầu nhận log trả **503 kèm `Retry-After`** có ngẫu nhiên.
- PostgreSQL chết: `api` vẫn báo sẵn sàng và trả 503 có nghĩa cho từng yêu cầu.
- Một `ingest` không nối được Kafka trong khi hai bản kia nối được: cân bằng tải thấy tỉ lệ 503 của riêng nó và tạm loại. Có trần: không bao giờ loại quá nửa số máy.

### Mã trả lời của đường nhận

| Mã | Nghĩa | Người gửi làm gì |
|---|---|---|
| 200 | Cả lô đã bền ở ít nhất hai broker | Xoá khỏi đệm |
| 400 | Lô hỏng, gửi lại cũng hỏng | Bỏ, báo người vận hành |
| 401 | Token sai | Dừng, báo người vận hành |
| 413 | Lô quá lớn | Chia nhỏ |
| 429 | Nguồn này vượt hạn mức | Chờ `Retry-After`, gửi lại cùng mã lô |
| 503 | Phía nhận đang có sự cố, hoặc không biết đã ghi hay chưa | Chờ, gửi lại cùng mã lô |

Một lô là một đơn vị: nhận hết hoặc không nhận gì.

### Bảo vệ khi quá tải

- Hạn mức theo nguồn: mỗi máy giữ `hạn mức / số máy đang sống`, số máy lấy từ bản chụp. Lệch vài phần trăm, đổi lại không cần kho đếm chung.
- Trần số byte đang xử lý của cả tiến trình, tính trước khi giải nén. Chạm trần thì trả 503 ngay, không xếp hàng.
- Mỗi `ingest` phải gánh được **một nửa** tổng tải: khi một trong ba máy chết, hai máy còn lại chia nhau.

### Thứ tự tắt

```text
nhận SIGTERM
1. /readyz trả 503                          → cân bằng tải bắt đầu loại máy này
2. chờ 6–10 giây, VẪN nhận yêu cầu          → cân bằng tải hỏi mỗi 2 giây, 3 lần mới loại
3. ngừng nhận kết nối mới; báo đóng cho kết nối cũ
4. chờ các lô đang chạy xong, đẩy hết producer
5. đóng Kafka, thoát                        → tổng dưới 30 giây
```

Bỏ bước 2 là lỗi phổ biến nhất: máy đóng cổng trước khi cân bằng tải biết, và vài chục yêu cầu lỗi ở mỗi lần triển khai.

### Hệ quả

- Tốt: triển khai và mất một máy đều không làm người gửi HTTP mất log.
- Tốt: sự cố Kafka hiện ra đúng tên của nó: 503, chứ không phải "không kết nối được".
- Xấu: thêm hai máy hoặc hai tiến trình cân bằng tải và một địa chỉ ảo; nhiều đám mây không cho dùng VRRP và phải dùng bộ có sẵn.
- Xấu: hạn mức chia đều sai khi tải lệch hẳn về một máy.

### Xác nhận

- Test: Kafka nghẽn 60 giây; `/readyz` của cả ba vẫn 200, yêu cầu nhận 503, không yêu cầu nào treo.
- Test: thay lần lượt cả ba `ingest` khi đang có tải; 0 yêu cầu lỗi, đối soát đủ.
- `_T30`: PROXY header từ địa chỉ lạ bị từ chối.
- F-19: tắt máy cân bằng tải đang giữ địa chỉ ảo; HTTP không mất, đo số gói UDP mất và công bố.

## Ưu nhược của từng phương án

### HAProxy và địa chỉ ảo

- Ưu: mọi loại người gửi đều dùng được, kể cả tường lửa chỉ nhập được một địa chỉ IP.
- Nhược: một thành phần nữa.

### DNS nhiều địa chỉ

- Ưu: không thêm máy.
- Nhược: nhiều thiết bị hỏi DNS một lần rồi nhớ mãi; máy chết vẫn nhận một phần ba lưu lượng.

### Người gửi tự chọn

- Ưu: bỏ được cân bằng tải. Vector và Fluent Bit làm được.
- Nhược: thiết bị mạng thì không.
