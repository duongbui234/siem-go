# ADR-0026. Ba tầng lưu trữ; bản lưu dài hạn là Parquet và cũng là bản sao lưu của kho

- **Trạng thái:** Chấp nhận (ddevtk, 23/12/2026)
- **Ngày:** 22/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không

**Người viết chọn, cần xem:** thời hạn 30 ngày, 90 ngày, 12 tháng; dùng Parquet; khôi phục trong 8 giờ khi mất cả địa điểm.

## Bối cảnh và vấn đề

Log cần tìm nhanh trong vài tuần đầu, cần còn đó sau một năm. Giữ hết trên NVMe nhân đôi thì đắt; xoá sớm thì khi điều tra không còn gì.

Có thêm hai lý do để có một bản lưu ngoài cụm. Nhân bản không phải sao lưu: một lệnh `DROP TABLE` nhầm được nhân bản ngay lập tức. Và mất cả địa điểm thì ba máy cùng mất.

## Yếu tố quyết định

- Các con số đã tìm thấy: [Nghị định 333/2026](https://congbaocdn.chinhphu.vn/180507251028987904/2026/9/4/470335-1787890927_v1_1788486330_signed.pdf) đòi log hệ thống truy lại được ít nhất 12 tháng, phần bị cơ quan chức năng yêu cầu giữ ít nhất 24 tháng; TCVN 14423:2026 đòi từ 1 tới 12 tháng tuỳ cấp độ hệ thống; PCI DSS đòi 12 tháng, 3 tháng gần nhất xem được ngay. Không phải nơi cài nào cũng thuộc diện này; đây là mức mặc định an toàn, không phải ý kiến pháp lý.
- NFR-23: mất địa điểm, mất tối đa 1 giờ dữ liệu, chạy lại trong 8 giờ.
- Bản lưu phải đọc được mà không cần siem-go.
- T-34: kẻ vào được cụm không xoá được bản lưu.

## Phương án đã cân nhắc

1. ClickHouse hai tầng cộng Parquet xuất ra kho đối tượng.
2. ClickHouse giữ hết, tầng lạnh trên S3 tới 12 tháng.
3. Chỉ dùng lệnh `BACKUP` của ClickHouse.
4. Lưu lại topic Kafka ra kho đối tượng.

## Quyết định

Chọn **phương án 1**.

| Tầng | Ở đâu | Tuổi | Số bản | Tìm được |
|---|---|---|---|---|
| Nóng | NVMe của ClickHouse | 0–30 ngày | 2 | Ngay |
| Lạnh | Đĩa S3 của ClickHouse | 30–90 ngày | 2, mỗi bản sao một thư mục | Ngay, chậm hơn |
| Lưu | Parquet trong bucket riêng | Tới 12 tháng | 1, trong kho đối tượng có mã sửa lỗi | Chạy nền, bằng hàm `s3()` của ClickHouse |
| Giữ theo yêu cầu | Khoá tệp trong bucket lưu | Tới 24 tháng | 1 | Như trên |

Dung lượng ước tính ở 1.000 EPS, 1 KB mỗi sự kiện, nén 6 lần, đĩa đầy tối đa 70%: nóng 1,2 TB, lạnh 1,7 TB, lưu 5,3 TB. Hệ số nén phải đo lại bằng dữ liệu thật trước khi dùng để mua đĩa.

### Xuất Parquet

Một việc trong `jobs`, mỗi 30 phút, theo **dải offset đã đối soát xong** (ADR-0024), không theo thời gian:

```text
1. lấy dải kế tiếp của partition 3: [18.390.000, 18.450.000)         → đã verified
2. ClickHouse ghi thẳng ra S3, mỗi offset một dòng, xếp theo ngày    → siem-go/<install_id>/events/dt=2026-12-22/p=3/18390000-18450000.parquet
3. đọc lại tệp, tính SHA-256, đếm dòng                               → 60.000 dòng
4. ghi bản kê cạnh tệp: băm, số dòng, dải offset, phiên bản lược đồ
5. PostgreSQL ghi "đã lưu tới 18.450.000"
```

- Theo offset nên không có chuyện sự kiện đến trễ bị bỏ sót, và chạy lại thì ra đúng tên tệp cũ.
- Tệp không bao giờ được sửa. Bucket riêng, khoá truy cập riêng, `jobs` chỉ có quyền thêm. Việc xoá do khoá khác và chính sách của bucket làm.
- Trường gốc `raw` có trong tệp, nên chuẩn hoá lại được từ bản lưu.
- Không đặt quy tắc tự xoá trên bucket mà ClickHouse dùng làm đĩa: xoá tệp dưới chân nó là hỏng bảng.

### Khôi phục

| Mất gì | Dựng lại từ đâu |
|---|---|
| Một khối trong kho, còn trong 72 giờ | Kafka, tự động |
| Cả bảng, do lệnh nhầm | Parquet, rồi phần cuối từ Kafka |
| PostgreSQL | Sao lưu đầy đủ mỗi ngày cộng nhật ký ghi trước đẩy ra ngoài mỗi 60 giây; quay về được một thời điểm bất kỳ |
| Kafka | Không sao lưu. Dữ liệu chưa vào kho chỉ nằm ở đây, nên mất cả ba máy là mất tối đa phần chưa xuất |
| Cả địa điểm | Parquet và sao lưu PostgreSQL ở nơi khác |

PostgreSQL dùng pgBackRest. **Mỗi tuần** một việc tự khôi phục cả hai vào môi trường trống, đếm sự kiện và so với bản kê. Sao lưu chưa khôi phục thử thì không tính là có.

### Kho đối tượng

Mã chỉ dùng phần S3 mà mọi bản đều có: đọc, ghi, liệt kê, tải nhiều phần. Lab dùng SeaweedFS. MinIO không chọn vì kho mã bản cộng đồng đã ngừng. Tính năng khoá tệp chống xoá (WORM) tuỳ từng sản phẩm và chưa kiểm; không hứa cho tới khi thử.

### Hệ quả

- Tốt: định dạng mở; DuckDB hay ClickHouse khác đọc được.
- Tốt: một cơ chế phục vụ cả lưu dài hạn lẫn khôi phục.
- Xấu: thêm một hệ phải có, từ giai đoạn 2.
- Xấu: dữ liệu quá 90 ngày tìm chậm, chỉ chạy nền.
- Xấu: xoá một sự kiện cụ thể khỏi bản lưu theo yêu cầu pháp lý phải viết lại tệp.

### Xác nhận

- F-18: khôi phục hằng tuần, số sự kiện khớp bản kê.
- Test: sửa một byte trong tệp lưu thì phát hiện được bằng băm.
- Test: chạy lại việc xuất sau khi bị giết ở từng bước; không thiếu, không thừa dải nào.

## Ưu nhược của từng phương án

### Hai tầng cộng Parquet

- Ưu: rẻ ở phần dài hạn, độc lập với ClickHouse.
- Nhược: hai đường đọc cho hai loại tuổi.

### Chỉ tầng lạnh của ClickHouse

- Ưu: tìm một kiểu cho mọi tuổi.
- Nhược: lưu hai bản suốt 12 tháng; tệp trên S3 vô nghĩa nếu mất thông tin trên đĩa máy; `DROP TABLE` là mất cả.

### BACKUP của ClickHouse

- Ưu: có sẵn.
- Nhược: chỉ ClickHouse đọc được; không dùng để tìm. Vẫn dùng làm lưới thứ hai cho phần nóng.

### Lưu lại topic Kafka

- Ưu: gần nguồn nhất.
- Nhược: thêm một dịch vụ; vẫn cần Parquet để đọc.
