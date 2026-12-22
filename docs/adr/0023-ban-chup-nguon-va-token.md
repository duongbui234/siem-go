# ADR-0023. Nguồn lấy từ danh tính kết nối; bảng nguồn và token được chụp vào bộ nhớ

- **Trạng thái:** Đề xuất. Việc giữ token trong bộ nhớ ddevtk chốt ngày 22/12/2026; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0012

**Đã chốt:** giữ token trong bộ nhớ, chấp nhận thu hồi trễ. **Người viết chọn, cần xem:** con số 5 và 10 giây; không từ chối log khi bản chụp quá cũ; cho phép danh tính yếu với syslog không mã hoá.

## Bối cảnh và vấn đề

Phần đúng của ADR-0012 vẫn giữ: nguồn của một sự kiện chỉ đến từ danh tính của kết nối, không bao giờ từ nội dung log. Phần phải đổi là "mỗi yêu cầu tra PostgreSQL một lần, không cache". Với quy tắc đó, PostgreSQL chuyển máy 30–45 giây là cả ba `ingest` cùng trả 503, dù Kafka vẫn khoẻ. Mục tiêu 99,9% bị một phần không cần thiết cho việc nhận log kéo xuống.

## Yếu tố quyết định

- INV-15: đường nhận log không phụ thuộc PostgreSQL.
- INV-09: thu quyền phải có hiệu lực trong một hạn biết trước.
- T-01 (giả nguồn), T-05 (lộ token), T-31 (token đã thu hồi còn dùng được), T-33 (bản chụp hỏng).
- Khởi động lại `ingest` lúc PostgreSQL đang chết cũng phải chạy được. Đây mới là ca khó: bộ nhớ chỉ giúp tới lần khởi động lại đầu tiên.

## Phương án đã cân nhắc

1. Chụp cả bảng vào bộ nhớ, làm mới đều đặn, lưu thêm một bản trên đĩa.
2. Tra PostgreSQL mỗi yêu cầu (ADR-0012).
3. Nhớ từng token đã gặp trong vài phút.
4. Token tự chứa chữ ký (JWT).

## Quyết định

Chọn **chụp cả bảng**. Phần nhận diện nguồn của ADR-0012 chuyển nguyên sang đây.

### Danh tính

| Kênh | Danh tính | Mức |
|---|---|---|
| HTTP | Token 256 bit ngẫu nhiên, tiền tố `sgo_`, gắn đúng một nguồn; kho chỉ giữ SHA-256 | Mạnh |
| Syslog TLS, HTTP có mTLS | Vân tay chứng chỉ client đã kiểm chuỗi, `ingest` tự kiểm (ADR-0029) | Mạnh |
| Syslog UDP, TCP không mã hoá | Cặp (cổng nghe, dải địa chỉ đã khai) | **Yếu**: UDP giả được địa chỉ |

- Danh tính yếu chỉ có hiệu lực khi người vận hành khai cho đúng nguồn đó. Sự kiện mang trường hệ thống `source_auth` để luật và người xem biết mức tin.
- Địa chỉ gửi là thuộc tính của kết nối, không phải nội dung log, nên quy tắc gốc không đổi. Tên máy hay APP-NAME trong dòng syslog vẫn không có hiệu lực gì.
- Một nguồn có nhiều token cùng lúc, để đổi token mà không ngừng nhận.
- Tên nguồn `audit` và `findings` dành cho sự kiện nội bộ. Trường hệ thống do siem-go ghi sau khi parser chạy xong.

### Bản chụp

```text
mỗi 5 giây:
1. đọc số phiên bản cấu hình từ PostgreSQL                → 812, đang giữ 811 nên đi tiếp
2. đọc CẢ bảng nguồn và token                             → 40 nguồn, 55 token
3. kiểm: có rỗng không, có mất quá nửa so với bản cũ không → 55 so với 56: nhận
4. đổi con trỏ nguyên tử sang bản mới                     → yêu cầu kế tiếp thấy bản 812
5. ghi ra đĩa: tệp tạm, fsync, đổi tên                    → lần khởi động sau dùng được ngay
```

- **Luôn đọc cả bảng**, không đọc phần thay đổi: một bản sai được bản kế tiếp sửa, không có chuỗi thay đổi nào để lệch.
- **Bản chụp bất thường bị từ chối:** rỗng, hoặc mất quá nửa số nguồn hay token, thì giữ bản cũ và báo động. Muốn xoá nhiều thật thì đặt cờ xác nhận qua `siemctl`. Cloudflare mất khoảng 55% log khách trong 3,5 giờ năm 2024 vì một cấu hình rỗng được đẩy đi.
- **Trên đĩa chỉ có mã băm**, quyền tệp 0600, kèm mã kiểm toàn vẹn.
- Cùng cơ chế dùng cho parser theo nguồn ở `normalizer` và tập luật ở `matcher`.

### Thu hồi và cấp mới

| Tình huống | Kết quả |
|---|---|
| Thu hồi khi PostgreSQL sống | Mọi `ingest` từ chối trong **tối đa 10 giây** |
| Thu hồi khi PostgreSQL chết | Không ghi được vào bảng. Dùng **tệp chặn khẩn** trên từng máy `ingest` (`siemctl token block --local`), có hiệu lực trong 10 giây |
| Token lạ, bản chụp mới | 401 |
| Token lạ, bản chụp cũ quá 60 giây | 503: có thể là token vừa cấp mà ta chưa thấy; 401 sẽ khiến người gửi bỏ log |
| Token vừa cấp | Dùng được sau tối đa 5 giây |
| Bản chụp cũ quá 15 phút | Báo động, **vẫn nhận log** bằng bản đang có |

Vẫn nhận khi bản chụp rất cũ là lựa chọn có chủ ý. Kẻ có token đã thu hồi chỉ bịa được log cho đúng nguồn đó, còn từ chối thì mất log của mọi nguồn.

**Người dùng thì khác.** Phiên và quyền của người dùng tra PostgreSQL ở mỗi yêu cầu, nên thu quyền có hiệu lực ngay. PostgreSQL chết thì người dùng không đăng nhập được, và đó là đánh đổi chấp nhận được.

### Hệ quả

- Tốt: PostgreSQL chết, kể cả khi khởi động lại `ingest`, thì vẫn nhận log và vẫn trả 200.
- Tốt: tra token là một lần đọc map trong bộ nhớ.
- **Xấu: INV-09 yếu đi.** Trước đây token bị thu hồi mất hiệu lực ngay ở yêu cầu kế tiếp; giờ còn dùng được tối đa 10 giây, và lâu hơn khi PostgreSQL chết mà không ai dùng tệp chặn khẩn.
- Xấu: mã băm token nằm trên đĩa của mỗi máy `ingest`. Từ mã băm của 256 bit ngẫu nhiên không lần ra được token.

### Xác nhận

- `_INV03_T01`: thân yêu cầu tự khai `source_id` khác, sự kiện vẫn thuộc nguồn của token.
- `_INV09`: thu hồi token; sau 10 giây mọi `ingest` trả 401. Chạy với đồng hồ giả và chạy thật với ba tiến trình.
- `_INV15`: dừng PostgreSQL 10 phút, khởi động lại một `ingest`; vẫn 200.
- `_T33`: bảng nguồn bị làm rỗng; bản cũ được giữ, có báo động.
- `depguard`: `internal/ingest` không import `pgx` hay `internal/source`; nó chỉ nhận một interface tra cứu.

## Ưu nhược của từng phương án

### Chụp cả bảng

- Ưu: chi phí đều, không phụ thuộc tải; sống qua khởi động lại.
- Nhược: thu hồi trễ vài giây.

### Tra mỗi yêu cầu

- Ưu: thu hồi tức thì; không có trạng thái.
- Nhược: đường nhận không bao giờ sẵn sàng hơn PostgreSQL.

### Nhớ token đã gặp

- Ưu: ít bộ nhớ hơn.
- Nhược: PostgreSQL chết thì token chưa gặp bị từ chối; khởi động lại là mất hết; mỗi token hết hạn vào một lúc khác nhau nên khó nói thu hồi trễ bao lâu.

### JWT

- Ưu: không cần tra gì.
- Nhược: thu hồi sớm cần một danh sách chặn dùng chung, tức quay lại đúng bài toán này.
