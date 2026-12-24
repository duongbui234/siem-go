# Đo khi viết LLD 04 (24/12/2026)

Báo cáo tại một thời điểm, không sửa lại cho khớp hiện tại. Trả lời những câu mà [LLD 04](../thiet-ke/04-truy-van-canh-bao-luat.md) cần trước khi chốt hợp đồng.

**Máy đo:** máy của ddevtk, lab `deploy/lab`: ClickHouse 26.8.62.8, PostgreSQL 18.7, trong Docker. Dữ liệu và bảng tạm ở database `lld04`, đã xoá. Mỗi phép đo chạy một đến vài lượt, nên con số chỉ dùng để chọn thiết kế, không phải để công bố.

## 1. Gom hai tầng ở cỡ một lần chạy luật

3,6 triệu sự kiện (một giờ ở 1.000 sự kiện mỗi giây), 50.000 địa chỉ IP, gom `(khoá, event_id)` rồi gom theo khoá:

| Khoảng | Thời gian | Bộ nhớ |
|---|---|---|
| Một cửa sổ 5 phút | 45 ms | 87 MiB |
| Cả giờ | 0,32 s | 835 MiB |

- `max_bytes_before_external_group_by = 100 MB`: câu vẫn xong (0,34 s) và ra số đúng, tức tràn ra đĩa chạy.
- `max_result_rows` chỉ tính kết quả cuối, không tính câu con. Đặt 100 với 50.000 nhóm thì lỗi 396.
- `uniqExact` ở 24 giờ (đo [trước khi grill](2026-12-24-do-truoc-giai-doan-1.md)) cần 5–7 GiB; hai tầng có tràn ra đĩa cần 2,1 GiB, 9,7 s. Dùng hai tầng.

## 2. Tìm cửa sổ bị chạm

Dữ liệu ghi đều theo giờ, khoảng `ingest_time` 3 phút:

| Câu | Thời gian | Bộ nhớ đỉnh | Granule đọc |
|---|---|---|---|
| `SELECT DISTINCT` mốc cửa sổ, lọc `ingest_time`, giờ sự kiện ≥ giới hạn cũ | 9 ms | 1,4 MiB | 32 trên 442 |
| Đếm dòng tới trễ quá 96 giờ (`min`, `max`, `count`) | 7 ms | | |

Chỉ số `idx_ingest_time` (minmax) đủ dùng; không cần cấu trúc phụ.

## 3. Tham số chuỗi của ClickHouse phải thoát

`{p:String}` đọc giá trị theo cú pháp `TabSeparated`. Thử 15 giá trị, gửi thô và gửi đã thoát:

| Cách gửi | Kết quả |
|---|---|
| Thô | 5 trong 15 sai: `a\b`, `a\\b`, `a\'` **đổi nghĩa im lặng**; tab và xuống dòng lỗi 457 |
| Đổi `\` thành `\\`, tab thành `\t`, xuống dòng thành `\n` | 0 sai: kể cả NUL, `\r`, ESC, UTF-8 hỏng, tiếng Việt, `%`, `_`, chuỗi `{p:String}`, chuỗi rỗng |

**Kết luận:** `storage` phải thoát mọi tham số chuỗi. Không thoát thì truy vấn `user.name="a\\b"` trả sai mà không lỗi.

## 4. Vài hành vi phải biết

| Câu hỏi | Trả lời |
|---|---|
| `lower('ĐẶNG Root')` | `ĐẶNG root`: chỉ gập ASCII, khớp ADR-0017. Byte không phải UTF-8 vẫn đi qua |
| `toIPv6('45.9.1.2')`, `toIPv6('::')` | `::ffff:45.9.1.2`, `::` |
| Gom không `GROUP BY` trên tập rỗng | Một dòng: 0, mảng rỗng, giờ epoch |
| Driver đọc cột `IPv6` và `groupUniqArray` | `net.IP` 16 byte; `[]string` |
| `SELECT now64(3, 'UTC')` | Chạy, dùng để so đồng hồ |
| Xin `max_execution_time = 61` khi hồ sơ đặt `MAX 60` | Lỗi 452 |

## 5. Mã lỗi khi đọc

| Mã | Khi nào |
|---|---|
| 516 | Sai mật khẩu |
| 497 | Tài khoản đọc thử `INSERT` |
| 60 | Bảng không có |
| 158 | Quá `max_rows_to_read` |
| 396 | Quá `max_result_rows` với `result_overflow_mode = 'throw'` |
| 241 | Quá bộ nhớ |
| 159 | Quá `max_execution_time` phía máy chủ |
| không có mã | Hạn của client hết trước: `context deadline exceeded` |

Để phân biệt "câu quá chậm" (159) với "đường truyền treo", hạn của client phải dài hơn hạn của máy chủ.

## 6. PostgreSQL: cảnh báo và quyền chạy

`bootstrap.sql`, ba migration đang có và bản nháp `00004` áp sạch dưới role `siem_migrate`.

- Upsert cảnh báo với số đếm 12, 31, 31, 20: tạo, cập nhật, **không chạm dòng nào**, chỉ thêm nguồn. Số đếm cuối 31, tập nguồn là hợp của hai lần. `RETURNING old.alert_id IS NULL` (PostgreSQL 18) phân biệt được tạo mới.
- Đóng rồi đóng lại: lần hai trúng 0 dòng. Upsert sau khi đóng: số đếm tăng, trạng thái vẫn `closed`.
- `DELETE` bằng `siem_app`: bị từ chối ở cả `alerts`, `rule_gaps`.
- Quyền chạy: hai "bản" nhận hai luật khác nhau; hai phiên cùng lúc với `SKIP LOCKED` thì phiên sau chỉ thấy dòng không bị khoá; thế hệ cũ gia hạn hay dời mốc trúng 0 dòng; `old.started_at IS NOT NULL` cho biết lần trước dừng giữa chừng.

## 7. Chưa đo

- Cả một lượt giết 1.000 điểm: con số 1,5 giờ trong kế hoạch là tính tay.
- `franz-go` làm gì khi một thành viên khác dùng cùng `group.instance.id` (`FENCED_INSTANCE_ID`): ticket làm tên cố định phải thử.
- Kết quả hai đường trên 10.000 câu ngẫu nhiên: chính là test của ticket.
