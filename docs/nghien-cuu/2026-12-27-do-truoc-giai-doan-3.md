# Số đo trước giai đoạn 3

- **Ngày:** 27/12/2026
- **Người đo:** Claude, khi soát lại [kế hoạch 3A](../ke-hoach/giai-doan-3a.md)
- **Máy:** laptop i7-12700H, 20 luồng, 38 GB RAM, NVMe. Đo trên bản cài hằng ngày đang chạy, chỉ đọc. Mục 5 thử riêng cùng ngày, khi grill vòng 1, không đụng bản cài

## 1. Tóm tắt

| Câu hỏi | Trả lời |
|---|---|
| Một sự kiện nặng bao nhiêu trong kho? | 102,6 byte, kể cả chỉ mục |
| 86,4 triệu sự kiện (24 giờ ở 1.000 EPS) nặng bao nhiêu? | Khoảng 9 GB nếu log giống bản cài này. ADR-0030 đoán 12–36 GB |
| Đĩa còn đủ cho bài đo NFR-21 không? | Đủ: còn trống 59 GB |
| Câu gom cả kho của bản cài hằng ngày mất bao lâu? | Khoảng 0,2 giây cho 726.578 sự kiện, đếm theo `event_id` khác nhau |
| Trần bộ nhớ của tài khoản đọc có hợp kiểu một máy không? | Không: mỗi câu được tới 4 GB, mà container ClickHouse chỉ có 3 GB |
| Trình duyệt có tuân giới hạn tên của một CA tự cài không? | Có: Chrome 159, Firefox 162 và Go 1.27 đều chặn |

## 2. Cỡ một sự kiện

`siem.events` có 726.151 dòng, 71,03 MiB trên đĩa.

| Phần | MiB |
|---|---|
| Chỉ mục chữ `idx_raw` | 25,2 |
| `ocsf_json` | 16 |
| `raw_data` | 12,9 |
| `event_id` | 10,9 |
| Phần còn lại | 6 |

- Dòng gốc của nguồn `laptop` dài trung bình 380 byte.
- Log ở đây lặp nhiều: 93% là nhật ký của một laptop. Log nhiều nguồn khác nhau sẽ nén kém hơn, nên 9 GB là đầu thấp.
- `event_id` là băm nên không nén được: khoảng 16 byte mỗi dòng ở mọi loại log.

## 3. Câu gom

`class_uid>=0 | stats count() by source_id`, 48 giờ, chạy ba lần qua `siemctl query`: 0,64; 0,62; 0,63 giây. Riêng việc bật container `siemctl` mất khoảng 0,43 giây, đo bằng một câu sai cú pháp, vốn dừng trước khi hỏi ClickHouse.

Ở 86,4 triệu sự kiện, cùng cách đếm mất 9,7 giây với 2,1 GiB ([số đo 24/12](2026-12-24-do-truoc-giai-doan-1.md)). Đường đếm nhanh (3A.4e) vì vậy cần cho 1.000 EPS, không cần cho bản cài này.

## 4. Bộ nhớ của kiểu một máy

| Container | Trần | Đang dùng, ngay sau khi khởi động lại |
|---|---|---|
| ClickHouse | 3 GiB | 719 MiB |
| siem-go | 1 GiB | 56 MiB |
| Kafka | 1 GiB | 449 MiB |
| PostgreSQL | 512 MiB | 62 MiB |

Chưa đo: tìm kiếm và luật tranh nhau 3 GiB ra sao. Đó là câu 10 ở mục 8 của kế hoạch 3A.

## 5. Giới hạn tên của CA

Hai CA cùng được cài làm CA tin cậy: một CA thường, và một CA mang `nameConstraints` (critical) chỉ cho `siem.lan`, `localhost`, `127.0.0.1`. Máy chủ HTTPS thử chạy trên loopback. "Vào được" nghĩa là máy chủ nhận được yêu cầu HTTP.

| Chứng chỉ | CA | Go 1.27.5 | Chrome 159 | Firefox 162 |
|---|---|---|---|---|
| `siem.lan`, `127.0.0.1` | Có giới hạn | Nhận | Vào được | Vào được |
| `evil.example` | Có giới hạn | Từ chối | Chặn | Chặn |
| `127.0.0.2` | Có giới hạn | Từ chối | Chặn | Chặn |
| `evil.example` | Thường (đối chứng) | Nhận | Vào được | Vào được |
| `127.0.0.2` | Thường (đối chứng) | Nhận | Vào được | Vào được |

- Chỉ Go nói rõ lý do từ chối. Với hai trình duyệt, lý do suy ra từ hai dòng đối chứng: cùng tên, cùng cổng nghe, chỉ khác CA.
- Chưa thử: Safari, Edge, trình duyệt trên điện thoại, và kho CA của Windows, macOS.
