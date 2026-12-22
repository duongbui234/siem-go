# ADR-0031. Sản phẩm chỉ có một kho là ClickHouse; WAL và kho cột tự viết là nhánh học riêng

- **Trạng thái:** Đề xuất. Việc tách nhánh học ddevtk chốt ngày 22/12/2026; văn bản chờ duyệt
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** ADR-0014

**Đã chốt:** WAL và kho dữ liệu tự viết tách ra, không nằm trên đường sản phẩm. **Người viết chọn, cần xem:** cho ClickHouse tính phần `stats` thay vì kéo hết dữ liệu về Go.

## Bối cảnh và vấn đề

ADR-0014 định thay ClickHouse bằng một kho cột tự viết, và để giữ đường đó mở thì mọi phép gom phải làm trong Go: kho chỉ trả từng sự kiện.

Hai điều đã đổi. Kho tự viết không còn trên đường sản phẩm. Và mục tiêu tìm 24 giờ trong 3 giây ở 1.000 EPS là 86 triệu sự kiện: kéo 86 triệu dòng về Go để đếm mất hàng chục giây và nhiều GB truyền qua mạng, trong khi ClickHouse làm việc đó ngay tại chỗ dữ liệu nằm.

## Yếu tố quyết định

- INV-08: một câu truy vấn có một nghĩa, dù chạy ở đâu.
- NFR-21: tìm 24 giờ gần nhất, p95 dưới 3 giây.
- Phần học sâu nhất về Go (tệp, mmap, định dạng nhị phân, khôi phục sau mất điện) vẫn cần có chỗ.

## Phương án đã cân nhắc

1. ClickHouse là kho duy nhất, được giao tính `stats` khi dịch được trọn; kho tự viết nằm ở nhánh học.
2. Giữ ADR-0014.
3. Dịch thẳng mọi truy vấn sang SQL, bỏ bộ tính bằng Go.

## Quyết định

Chọn **phương án 1**.

### Kho của sản phẩm

Interface vẫn hẹp và khai ở phía dùng (`query` khai cái nó cần đọc, `sink` khai cái nó cần ghi). Lý do giờ là để test được, không phải để thay kho.

```text
câu:  source=vpn action=fail | stats count by src_ip | where count > 100

1. bộ dịch hỏi: MỌI điều kiện lọc có dịch sang SQL chính xác được không?
   → source=vpn, action=fail: được
2. phép gom có trong danh sách đã kiểm chứng không?
   → count theo src_ip: có
   → cả hai "có": ClickHouse gom, trả 312 dòng thay vì 4,1 triệu
   → một cái "không": ClickHouse lọc phần dịch được (được trả THỪA, không được trả THIẾU),
     Go lọc lại cho đúng và tự gom, trong trần bộ nhớ đã đặt
3. where count > 100 chạy ở Go trên 312 dòng
```

- Bộ tính bằng Go là **chuẩn**. Luật tức thời dùng nó. Phép nào muốn giao cho ClickHouse phải qua test so sánh ngẫu nhiên: cùng dữ liệu, cùng câu, hai đường ra cùng kết quả.
- Đếm luôn theo `event_id` khác nhau (ADR-0024), ở cả hai đường.
- Chỗ hay lệch và phải có test riêng: chữ hoa thường, giá trị rỗng so với không có, so số với chuỗi, múi giờ, Unicode.
- ADR-0017 (ngôn ngữ truy vấn) giữ nguyên. Chữ "spool" trong đó đọc là "bộ tính bằng Go".

### Nhánh học

- Nằm ở thư mục `hoc/`, có `go.mod` riêng. Sản phẩm không import được, và `depguard` chặn thêm một lớp.
- Hai bài: WAL nhỏ (ghi nối, CRC, fsync theo nhóm, đọc lại sau mất điện), rồi kho cột thu nhỏ (khối, chỉ mục thưa, bloom filter, gộp khối).
- Làm lúc nào cũng được từ sau giai đoạn 1. Không chặn giai đoạn nào, không tính vào tiêu chí thoát, không nằm trong CI chính.
- Muốn đưa vào sản phẩm thì cần ADR mới, kèm số đo so với thứ nó thay.

### Hệ quả

- Tốt: truy vấn gom chạy ở nơi có dữ liệu.
- Tốt: nhánh học được phép thử và hỏng mà không ảnh hưởng ai.
- Xấu: INV-08 giờ phải bảo vệ bằng test trên hai đường tính, không phải bằng việc chỉ có một đường.
- Xấu: rời ClickHouse sau này khó hơn. Chấp nhận: không có kế hoạch rời.

### Xác nhận

- `_INV08`: test so sánh ngẫu nhiên hai đường, chạy trong CI với ClickHouse thật.
- Mỗi kết quả tìm kiếm ghi đã đi đường nào, để điều tra khi nghi sai.
- `depguard`: `internal/query` không import `clickhouse-go`; không gói nào trong repo chính import `hoc/`.

## Ưu nhược của từng phương án

### Giao cho ClickHouse khi dịch được trọn

- Ưu: nhanh ở chỗ cần; vẫn có một định nghĩa đúng.
- Nhược: hai đường tính phải giữ khớp.

### Giữ ADR-0014

- Ưu: một đường tính, đúng nhờ cấu trúc.
- Nhược: không đạt mục tiêu 3 giây; tối ưu cho một kho sẽ không dùng.

### Chỉ SQL

- Ưu: ít mã nhất.
- Nhược: luật tức thời không có SQL để chạy, nên vẫn phải có bộ tính bằng Go; hai bên lệch mà không ai biết.
