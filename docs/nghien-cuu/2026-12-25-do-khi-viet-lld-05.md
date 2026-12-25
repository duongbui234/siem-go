# Đo khi viết LLD 05 (25/12/2026)

Báo cáo tại một thời điểm, không sửa lại cho khớp hiện tại. Trả lời các rủi ro ở [mục 8 của kế hoạch giai đoạn 2](../ke-hoach/giai-doan-2.md#8-rủi-ro-và-việc-phải-thử-trước-khi-viết-lld), trước khi [LLD 05](../thiet-ke/05-doi-soat-va-ban-luu.md) chốt hợp đồng.

**Máy đo:** laptop của ddevtk, 20 luồng, ổ NVMe. Mọi thứ chạy trong container, máy ảo và thư mục tạm riêng; không đụng dữ liệu lab. Lab và dự án khác vẫn đang chạy trên cùng máy. Mỗi phép chạy một tới vài lượt, nên con số chỉ dùng để chọn thiết kế.

## 1. Tóm tắt

| # | Câu hỏi | Trả lời |
|---|---|---|
| 1 | Đếm lại mọi offset trên bảng thật | 30 triệu dòng đủ cột: 0,7 giây; 0,9–1,2 giây khi đang ghi nặng. Suy ra 6–10 giây cho 72 giờ ở 1.000 EPS. Không cần đổi thiết kế |
| 2 | Không có `flush.messages=1` thì cắt điện có mất thật không | Có, **mất sạch** ở mọi vòng đã so sổ: hàng nghìn bản ghi đã xác nhận mỗi vòng |
| 3 | Fsync của ClickHouse theo ADR-0037 đủ chưa | Đủ ở mọi lần cắt, kể cả dòng nằm trong mảnh đã gộp. Không có fsync thì bảng không mở được nữa |
| 4 | `flush.messages=1` thêm bao nhiêu độ trễ | p99 ở 1.000 EPS: 7 ms lên 13 ms. Không cần tăng thời gian gom |
| 5 | Câu Parquet bị giết giữa chừng | `wait_end_of_query=1`: 500. Không có: 200 với tệp cụt |
| 6 | Khoá chống xoá của SeaweedFS | Thật, đúng lời hứa của ADR-0044 |
| 7 | Backblaze | **Chưa thử**, chờ tài khoản của ddevtk |
| 8 | pgBackRest gửi tới SeaweedFS, và tới bucket có khoá chống xoá | Được cả hai, qua TLS với CA tự ký |

Ba điều tìm thấy thêm:

- **Hồ sơ `siem_reader` chặn kết quả quá 200.000 dòng.** Câu xuất 500.000 dòng lỗi 396; phải gửi `max_result_rows=0`.
- **Mã hiện có so `retention.ms` sai khi giá trị cần là `-1`.** `stronger` trong `internal/platform/kafkax/topicadmin.go` trả "mạnh hơn" cho 7 ngày so với `-1`.
- **Kafka đặt `log.flush.interval.messages=1` ở mức broker thì `__consumer_offsets` cũng nhận.**

## 2. Đếm offset trên bảng đủ cột

Bảng `siem.events` chép đúng từ lab: đủ cột, `ReplicatedMergeTree`, mọi chỉ số và fsync. 30 triệu dòng (12 partition, 2,5 triệu offset mỗi partition), 3,48 GiB trên đĩa, 21 mảnh.

| Phép | Thời gian |
|---|---|
| Đếm cả 30 triệu, máy yên | 0,71–0,81 s |
| Đếm 3,6 triệu mới nhất | 0,11–0,12 s |
| Đếm cả 30 triệu, trong lúc nạp thêm 6 triệu dòng | 0,92–1,19 s |

Câu đếm cả bảng đọc 744 MiB, tức 26 byte mỗi dòng, dùng 23–32 MiB bộ nhớ và 8 luồng. Nó chỉ đọc ba cột `topic_id`, `partition`, `offset`; các cột khác không làm chậm. Con số cho 259 triệu dòng là **suy ra** theo tỉ lệ, chưa đo ở cỡ đó trên bảng đủ cột.

**Kho giữ 90 ngày.** Giả bằng bảng có 937.566 khối con, gần bằng 90 ngày ở 1.000 EPS: phần soi chỉ số offset mất 14–17 ms.

**Tìm chỗ thiếu.** Xoá 100 offset ở partition 3 và 1 offset ở partition 7: hai bước (khúc 65.536, rồi tập hợp hiệu) ra đúng `[390.000, 390.100)` và `[77, 78)`, mỗi bước dưới 0,2 giây. `bitmapAndnotCardinality` trừ đúng phần có lý do. Dựng tập từ 10.000 dải, gồm một triệu offset, mất 12 ms.

## 3. Độ trễ của `flush.messages=1`

Một broker, `acks=all`, gom 5 ms. 10 giây mỗi mức, đo lúc máy tương đối yên.

| Tải | p99 không có | p99 có |
|---|---|---|
| 100 EPS | 7,9 ms | 12,6 ms |
| 1.000 EPS | 7,0 ms | 13,4 ms |
| 5.000 EPS | 7,2 ms | 27,0 ms |

Gom 20 ms ở 1.000 EPS làm p99 thành 27,3 ms, tức chậm hơn chứ không nhanh hơn.

**Đếm byte đã ghi.** `CompressedBytes` của hook `OnProduceBatchWritten` không gồm phần đầu lô. Cộng 61 byte mỗi lô thì khớp đúng từng byte với cỡ mà `DescribeLogDirs` trả: 8.309.273 + 61 × 2.925 = 8.487.698. Cùng câu trả lời có `UsableBytes` (yêu cầu phiên bản 5).

## 4. Cắt điện

Máy ảo QEMU với KVM, Debian 13, 4 nhân, 4 GB, ổ `cache=writeback`. Trong đó Kafka 4.3.2 và ClickHouse 26.8.62.8 chạy bằng Docker. Chương trình ghi đứng ngoài máy ảo và ghi sổ thứ đã được xác nhận. `SIGKILL` tiến trình QEMU sau 13–25 giây, bật lại đúng ổ đó, so sổ. 9 vòng: một vòng với hạt giống 7, tám vòng với hạt giống 11.

| Thứ được ghi | Đã xác nhận mỗi vòng | Mất |
|---|---|---|
| Topic có `flush.messages=1` | 5.155–10.034 bản ghi | 0 ở cả 9 vòng |
| Topic không có | Hàng nghìn bản ghi, ví dụ 9.880, 8.672 và 8.359 | Tất cả, kể cả bản ghi xác nhận 24 giây trước. Sau khi bật lại, tệp `.log` dài 0 byte |
| Bảng có ba cấu hình fsync của ADR-0037 | 68–158 khối | 0 ở cả 9 vòng |
| Bảng không có | | Bảng không mở được (lỗi 231): khoảng 167 mảnh hỏng, cỡ 0 byte |

Thêm ba lần cắt liên tiếp trên cùng một ổ: vẫn 0 mất, với 68.500–103.500 dòng nằm trong mảnh đã gộp, bậc gộp cao nhất là 7.

**Chưa thử:** siem-go và PostgreSQL trong cùng máy ảo; phần đó là việc của ticket 10. Máy ảo cũng không thử được ổ đĩa nói dối về lệnh đẩy.

## 5. Xuất Parquet

500.000 offset của một partition, qua cổng HTTP của ClickHouse, xếp theo offset, một offset một dòng:

- 49 MB, 1,9–2,2 giây. Hai lần chạy ra hai tệp cùng băm.
- `X-ClickHouse-Summary` có `result_rows` đúng bằng số dòng của tệp.
- Nạp lại vào bảng trống: số dòng, số `event_id` và tổng băm các cột khớp bản gốc. `clickhouse-local` mở thẳng được tệp.
- `KILL QUERY` lúc đang trả: có `wait_end_of_query=1` thì HTTP 500 (mã 394); không có thì HTTP 200 kèm tệp cụt 12,6 MB, và kết nối đứt.

`filippo.io/age` 1.4.0: mã hoá 49,1 MB mất 0,43 giây, thêm 12 KB. Lật một bit hay cắt nửa tệp thì giải mã báo lỗi.

## 6. S3

SeaweedFS 4.59, `minio-go` 7.4.1. Bucket bật khoá chống xoá, hạn mặc định governance 365 ngày. Bằng khoá của `jobs`:

| Lệnh | Kết quả |
|---|---|
| Ghi, rồi ghi đè | Được; phiên bản gốc vẫn tải về được |
| Xoá không nêu phiên bản | Được; phiên bản gốc vẫn tải về được |
| Xoá đúng phiên bản gốc | Từ chối |
| Như trên, đòi bỏ qua governance | Từ chối |
| Rút ngắn hạn khoá | Từ chối |

Chủ bucket xoá đúng phiên bản mà không đòi bỏ qua governance cũng bị từ chối.

## 7. pgBackRest

`postgres:18.7-alpine` cài thêm gói `pgbackrest` 2.60.1 của Alpine 3.25. Kho `s3`, kiểu đường dẫn, TLS với CA tự ký, mã hoá `aes-256-cbc`, `repo1-bundle=y`.

- Ba bản đầy đủ, mỗi bản 1–1,8 giây với database thử rất nhỏ, giữ hai bản. 11 tệp WAL, 0 lỗi.
- Ghi A, sao lưu, ghi B, `DROP TABLE`, rồi quay về thời điểm giữa B và lệnh xoá: có đủ A và B.
- Kết quả như nhau ở bucket chỉ bật phiên bản và bucket có khoá chống xoá.

## 8. PostgreSQL

Lược đồ và câu nhận quyền ở mục 4.1 của LLD chạy trên 18.7, chạy lại lần hai không lỗi. Role `siem_app` không sửa được `reconcile_excused`, không xoá được `archive_files` hay `job_state`, và đọc được `pg_stat_archiver`.
