# Số đo trước giai đoạn 1

- **Ngày:** 24/12/2026
- **Người đo:** Claude, cho lần grill [giai đoạn 1](../ke-hoach/giai-doan-1.md)
- **Máy:** i7-12700H, 20 luồng, 38 GB RAM, NVMe, ext4, đang chạy kèm một dự án khác. Đo trong container tạm, đã xoá; chương trình đo dùng một lần không vào repo

## 1. Tóm tắt

| Câu hỏi | Trả lời |
|---|---|
| Đếm khác nhau chính xác 24 giờ ở 1.000 EPS tốn bao nhiêu RAM? | `uniqExact`: 5,1 đến 6,9 GiB. Vượt trần 4 GB của kế hoạch |
| Có cách nào vẫn đúng mà dưới 4 GB không? | Có: gom hai tầng, tràn ra đĩa từ 2 GB. 2,1 GiB RAM, 9,7 giây, số đúng |
| Consumer bị SIGKILL thì bao lâu đọc lại được? | Mặc định 44,5 giây. Đặt `group.instance.id` cố định: 10 đến 12 mili giây |
| IP ở cột IPv6 đọc ra có giống chữ của `netip` không? | Không, ở hai dạng: IPv4 nhúng và `::1.2.3.4` |

## 2. Đếm sự kiện khác nhau

ClickHouse 26.8.62.8, 8 luồng, 86,4 triệu mã 16 byte (24 giờ ở 1.000 EPS). Mỗi cách chạy một lần.

Sinh mã ngay trong câu, không đọc đĩa:

| Câu | RAM | Giây |
|---|---|---|
| `uniqExact`, một nhóm | 6,94 GiB | 3,2 |
| `uniqExact`, 10 nguồn | 5,65 GiB | 3,9 |
| `uniqExact`, 50.000 IP | 6,67 GiB, rồi chết vì trần của container | 3,3 |
| `uniqExact`, 10 nguồn, chỉ 1 giờ (3,6 triệu) | 0,3 GiB | 0,2 |
| Đếm dòng, 10 nguồn | dưới 1 MB | 0,3 |

Đọc từ một bảng `MergeTree` có khoá sắp xếp của `siem.events`, 86,5 triệu dòng, trong đó 100.000 dòng trùng, gom theo 10 nguồn:

| Cách | RAM | Giây | Tổng |
|---|---|---|---|
| A. `uniqExact` | 5,10 GiB | 8,6 | 86.400.000, đúng |
| A dưới trần 4 GB | Lỗi 241, `MEMORY_LIMIT_EXCEEDED` | | |
| B. `GROUP BY nguồn, event_id` rồi đếm, `max_bytes_before_external_group_by` 2 GB, trần 4 GB | 2,10 GiB | 9,7 | 86.400.000, đúng |
| C. Như B, gom theo thứ tự khoá sắp xếp, trần 4 GB | Lỗi 241 | | |

- B cho cùng con số với A nên không phải nới ADR-0024.
- B chưa đạt NFR-21 (24 giờ, p95 dưới 3 giây). Việc đó của giai đoạn 3; ADR-0024 cho phép đếm dòng ở khoảng đã đối soát.
- Chưa đo: bảng thật có đủ cột, nhiều câu chạy cùng lúc, đĩa cần cho phần tràn.

## 3. Nhóm đọc Kafka sau SIGKILL

Kafka 4.3.2 một broker, `franz-go` 1.22.4, topic 12 partition, cùng tuỳ chọn với `kafkax.NewConsumer`. Một thành viên đọc được bản ghi, chưa commit, bị SIGKILL, rồi bật lại ngay. Đo từ lúc bật tới bản ghi đầu tiên.

| Cấu hình | Ba lần |
|---|---|
| Mặc định, phiên 45 giây | 44,5; 44,5; 44,5 giây |
| `SessionTimeout` 10 giây | 9,5; 9,5; 9,5 giây |
| `InstanceID` cố định, phiên 45 giây | 11, 10, 12 mili giây |

Theo [tài liệu của `franz-go`](https://pkg.go.dev/github.com/twmb/franz-go@v1.22.4/pkg/kgo#InstanceID), thành viên có tên cố định đóng lại thì không báo rời nhóm: tắt hẳn một bản thì partition của nó chờ hết phiên 45 giây mới sang bản khác. Chưa đo chiều này.

## 4. Chữ của địa chỉ IP

| Địa chỉ | ClickHouse, cột `IPv6` | `netip.Addr.String()` |
|---|---|---|
| `45.9.1.2` lưu dạng IPv4 nhúng | `::ffff:45.9.1.2` | `::ffff:45.9.1.2`; sau `Unmap()`: `45.9.1.2` |
| `::1.2.3.4` | `::1.2.3.4` | `::102:304` |
| `64:ff9b::1.2.3.4` | `64:ff9b::102:304` | `64:ff9b::102:304` |
| `2001:db8:0:0:1:0:0:1` | `2001:db8::1:0:0:1` | `2001:db8::1:0:0:1` |
| Rỗng, `::` | `::` | `::` |

Vì vậy `storage` đọc 16 byte rồi để Go viết ra chữ, không dùng chữ của ClickHouse.
