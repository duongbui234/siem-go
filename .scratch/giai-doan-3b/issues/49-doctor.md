# 49: `siemctl doctor` nói cái gì đang hỏng

**Status:** ready-for-human
**Loại:** feat
**Khu vực:** siemctl
**Thiết kế:** mục 3B.10 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/49-hoi-thang-tung-he.md`, mỗi phép khám có hạn riêng

**What to build:** Xem đĩa trước, rồi hỏi thẳng từng hệ, chứng chỉ sắp hết hạn, phiên bản; không dựa vào Prometheus.

**Blocked by:** 48

**Kiểm nhanh:** dừng ClickHouse rồi chạy `siemctl doctor`

- [x] Mỗi phép khám hỏng một cách có một test
- [x] Một hệ treo không làm cả lệnh treo
- [x] Không in bí mật

## Comments

**30/12/2026.** `siemctl doctor` và `siemctl doctor -inside`, theo LLD 13 mục 3.9 (mục đó đã sửa cho khớp mã).

Đã thử trên Docker thật, chỉ trên bản cài vứt đi: `docker stop` và `docker pause` ClickHouse đều cho đỏ ở cả dòng container lẫn dòng `clickhouse`, thêm dòng vàng nhóm `event-sink` đứng; lệnh xong sau gần 6 giây, mã thoát 2. Không giá trị nào trong các tệp bí mật của bản đó xuất hiện ở đầu ra. Trên lab (test `integration`): lược đồ thiếu, topic thiếu, Kafka không tới được, `normalizer` đứng.

Giới hạn, chưa làm:

- Chưa chạy trên bản cài đang giữ log thật. Máy này đang còn dưới 10% đĩa trống nên `doctor` sẽ báo đỏ ở dòng đĩa.
- "Đĩa kho đầy dần" chỉ có khi việc `disk-check` của `jobs` đã ghi sự cố; chưa làm đĩa đầy thật.
- Chứng chỉ sắp hết hạn, sao lưu hỏng hay trễ mới thử bằng test trên hàm quyết mức, chưa trên bản cài thật.
- `doctor` chỉ đọc hạn tệp chứng chỉ mà cấu hình khai, không bắt tay TLS với cổng đang chạy.
- Câu in ra bằng tiếng Việt, theo đầu ra sẵn có của `siemctl`; lỗi và log vẫn tiếng Anh.
