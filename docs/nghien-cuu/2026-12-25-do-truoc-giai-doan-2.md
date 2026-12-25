# Số đo trước giai đoạn 2

- **Ngày:** 25/12/2026
- **Người đo:** Claude, cho lần grill [giai đoạn 2](../ke-hoach/giai-doan-2.md)
- **Máy:** laptop i7-12700H, 20 luồng, 38 GB RAM, NVMe, đang chạy kèm bộ test của một dự án khác (load 15 đến 19). Đo trong container tạm, đã xoá

## 1. Tóm tắt

| Câu hỏi | Trả lời |
|---|---|
| Đếm lại 72 giờ offset ở 1.000 EPS tốn bao nhiêu? | `groupBitmap`: 4,5 đến 5,0 giây, 45 MiB. `uniqExact`: quá trần 4 GB |
| Khoá Backblaze chỉ có quyền ghi có xoá được tệp không? | Theo tài liệu thì gọi được lệnh xoá không nêu phiên bản, và lệnh đó chỉ ẩn tệp. Tài liệu tự mâu thuẫn, chưa thử |
| Chuông canh có tạm dừng được khi tắt máy không? | Có, bằng một lệnh API. Nhịp kế tiếp tự mở lại |
| Từ máy này gọi được Telegram, Healthchecks, Backblaze, SMTP của Gmail không? | Được, không proxy, không VPN |
| Máy có luôn bật không? | Không. 19 lần khởi động từ 09/12 đến 25/12, phần lớn là tắt qua đêm |

## 2. Đếm offset

ClickHouse 26.8.62.8, trần container 6 GB, 8 luồng, trần mỗi câu 4 GB. Bảng 259,2 triệu dòng (72 giờ ở 1.000 EPS), 12 partition Kafka, 3,58 GiB, 34 khối. Khoá sắp xếp, cách chia phân vùng và chỉ mục `idx_ingest_time`, `idx_offset` như `siem.events`, nhưng chỉ có 9 cột và dùng `MergeTree`.

Mọi câu gom theo `partition`. Mỗi câu chạy hai lần:

| Câu | Giây | RAM |
|---|---|---|
| 1 giờ mới nhất (3,9 triệu), lọc `ingest_time`, `uniqExact` | 0,27; 0,27 | 155 MiB |
| Như trên, `groupBitmap` | 0,11; 0,15 | 31 MiB |
| 1 giờ mới nhất, chỉ lọc `offset`, `groupBitmap` | 0,13; 0,16 | 10 MiB |
| 20 triệu offset mới nhất, `groupBitmap` | 0,62; 0,65 | 35 MiB |
| Cả 72 giờ, `groupBitmap` | 4,5; 5,0 | 45 MiB |
| Cả 72 giờ, `uniqExact` (một lần) | Lỗi 241, `MEMORY_LIMIT_EXCEEDED` | |

- `groupBitmap` rẻ vì offset gần như liên tiếp, đúng dạng mà bitmap nén tốt. Đây là phép đếm chính xác; đã so với `uniqExact` ở hai partition của câu 1 giờ, bằng nhau.
- Lọc bằng `offset` nhanh ngang lọc bằng `ingest_time`, nên không cần dựa vào giờ để đếm.
- Chưa đo: bảng thật đủ cột, đang có người ghi, có dòng trùng, và khi kho giữ 90 ngày thay vì 72 giờ.

## 3. Chỗ lưu ngoài: Backblaze B2

Đọc tài liệu, chưa tạo bucket.

| Điều | Tài liệu nói |
|---|---|
| Giá | [10 GB đầu miễn phí, rồi 6,95 USD mỗi TB mỗi 30 ngày](https://www.backblaze.com/cloud-storage/pricing); tải về miễn phí tới 3 lần dung lượng trung bình |
| Quyền xoá | [Xoá theo tên cần `writeFiles`, xoá đúng phiên bản cần `deleteFiles`](https://www.backblaze.com/docs/cloud-storage-s3-compatible-app-keys). Bảng quyền ở cùng trang lại xếp lệnh xoá dưới `deleteFiles` |
| Xoá không nêu phiên bản | [Chèn một dấu xoá](https://www.backblaze.com/apidocs/s3-delete-object), bản cũ còn |
| Phiên bản | [Bucket luôn giữ phiên bản](https://www.backblaze.com/docs/cloud-storage-s3-compatible-api-bucket-versions) |
| Khoá chống xoá | [Có governance và compliance, 1 đến 3.000 ngày](https://www.backblaze.com/docs/cloud-storage-object-lock); gỡ governance cần quyền `bypassGovernance`. Muốn có hạn mặc định thì phải bật lúc tạo bucket |
| Quy tắc tự xoá | [Không xoá được phiên bản còn bị khoá](https://www.backblaze.com/docs/cloud-storage-lifecycle-rules) |

Hệ quả: câu "khoá của `jobs` xoá thì bị từ chối" có thể không đúng ở đây. Thứ giữ được dữ liệu là phiên bản cộng khoá chống xoá.

## 4. Chuông canh: Healthchecks.io

- [Gói miễn phí theo dõi 20 việc](https://healthchecks.io/pricing/). Chu kỳ và độ trễ [từ 60 giây](https://healthchecks.io/docs/api/).
- Tối đa [5 nhịp mỗi phút](https://healthchecks.io/docs/http_api/) cho một việc.
- `POST /api/v3/checks/<uuid>/pause` tạm dừng, cần khoá đọc-ghi; [khoá chỉ có hiệu lực trong một dự án](https://healthchecks.io/docs/api/).
- Việc đang tạm dừng mà nhận một nhịp thì [tự chạy lại](https://healthchecks.io/docs/configuring_checks/).
- Mã nguồn mở, giấy phép BSD, [có sẵn image Docker](https://healthchecks.io/docs/self_hosted/).

## 5. Đường ra mạng từ máy này

Ngày 25/12/2026, không có biến proxy, không có giao diện VPN: `api.telegram.org` trả 302, `hc-ping.com` 200, `healthchecks.io` 301, điểm S3 của Backblaze 403 (chưa có khoá), `smtp.gmail.com:587` trả lời chào. Đổi nhà mạng thì phải thử lại, nhất là Telegram.
