# Giới hạn của tài khoản Backblaze không có thẻ (26/12/2026)

Báo cáo tại một thời điểm, không sửa lại cho khớp hiện tại. Đi kèm [báo cáo thử Backblaze](2026-12-26-thu-backblaze.md).

## 1. Giới hạn

Trang Caps & Alerts của tài khoản ghi, và đòi có thẻ mới cho sửa:

| Mỗi ngày, tính lại lúc 0 giờ GMT | Giới hạn |
|---|---|
| Lưu trữ | 10 GB, 0 USD |
| Tải về | 1 GB |
| Lượt Class B | 2.500 |
| Lượt Class C | 2.500 |

Tài liệu công khai không nêu các con số này cho tài khoản không thẻ; [bảng giá](https://www.backblaze.com/cloud-storage/transaction-pricing) ghi cả ba loại A, B, C là miễn phí. Theo cùng trang: `PutObject`, `DeleteObject` là A; `GetObject`, `HeadObject`, `GetObjectLockConfiguration` là B; `ListObjectsV2`, `ListObjectVersions`, `GetBucketVersioning` là C.

## 2. siem-go gọi bao nhiêu

| Việc | Đo hay tính | B | C |
|---|---|---|---|
| Đẩy một đoạn WAL | Đo bằng `--log-level-console=trace` với SeaweedFS: 3 yêu cầu | 1 | 1 |
| Một lượt sao lưu đầy đủ | Đo: 31 yêu cầu, kể cả ghi | dưới 31 | dưới 31 |
| Một lượt xuất: kiểm bucket | Đọc mã | 1 | 1 |
| Một tệp đã xuất: tải về băm lại | Đọc mã | 1 | 0 |
| Khôi phục thử: mỗi tệp trong khoảng ngày | Đọc mã: bản kê, rồi tệp | 2 | 0 |

Đo trên bản cài hằng ngày: 78 đoạn WAL trong 74 phút, 12 tệp mỗi lượt xuất (mỗi partition một tệp).

| Mỗi ngày, Class B | WAL 60 giây, xuất 30 phút, thử 7 ngày | WAL 300 giây, xuất 2 giờ, thử 3 ngày và 500 tệp |
|---|---|---|
| WAL | 1.440 | 288 |
| Tệp tải về băm lại | 576 | 144 |
| Kiểm bucket, sao lưu | khoảng 80 | khoảng 45 |
| **Ngày thường** | **khoảng 2.100** | **khoảng 480** |
| Khôi phục thử thêm | khoảng 9.200 | khoảng 1.250 |
| **Ngày khôi phục thử** | **khoảng 11.300, vượt** | **khoảng 1.700** |

## 3. Dựng lại toàn bộ thì vẫn cần thẻ

Một năm là khoảng 52.000 tệp và 7 GB: riêng bản kê và tệp đã là 105.000 lượt B, tức sáu tuần ở 2.500 lượt mỗi ngày. Mất máy thật thì thêm thẻ lúc đó; dữ liệu không cần gửi lại.
