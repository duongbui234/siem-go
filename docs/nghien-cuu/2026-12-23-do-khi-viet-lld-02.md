# Số đo khi viết LLD 02

- **Ngày:** 23/12/2026
- **Người đo:** Claude, để trả lời ba câu còn ngờ ở [mục 8 của kế hoạch giai đoạn 0](../ke-hoach/giai-doan-0.md#8-rủi-ro-và-việc-phải-thử-trước-khi-viết-lld) và vài câu lộ ra khi viết [LLD 02](../thiet-ke/02-chot-hop-dong-du-lieu.md)
- **Phiên bản:** Kafka 4.3.2, `franz-go` v1.22.4, ClickHouse 26.8.62.8 với Keeper nhúng, PostgreSQL 18.7
- **Máy:** i7-12700H, 38 GB RAM, NVMe, có việc khác cùng chạy. Container và chương trình đo đã xoá, không vào repo

Đi tiếp [báo cáo trước khi grill](2026-12-23-do-truoc-giai-doan-0.md).

## 1. Tóm tắt

| Câu hỏi | Trả lời |
|---|---|
| Khối gửi lại sau khi mới ghi được một phần các phân vùng? | Đủ và không trùng. Không cần cắt khối theo ngày |
| Xoá topic lúc `event-sink` đang tắt, có nhảy cóc qua log mới không? | Không. Kafka xoá offset cùng topic; lần chạy sau đọc từ 0 |
| Mất điện khi mảnh cũ đã bị dọn sau lúc gộp? | **Mất toàn bộ** phần đã gộp, nếu không bật fsync cho lúc gộp. Bật thì mất 0 |
| Client có tự báo khi topic bị tạo lại không? | Không phải lúc nào cũng báo. Xoá hơn 20 giây rồi mới tạo lại thì bên đọc im lặng mãi |
| Chỉ có quyền INSERT thì có kiểm được cấu hình fsync của bảng không? | Có, qua `system.tables.engine_full` |

## 2. Khối vắt nhiều phân vùng

Khối 100 dòng nằm ở hai ngày nhận, gửi lại cùng token theo năm thứ tự (chỉ nửa đầu rồi cả khối, chỉ nửa sau rồi cả khối, cả khối hai lần, từng nửa rồi cả khối, cả khối rồi nửa đầu), trên `ReplicatedMergeTree` và `MergeTree`: mười ca đều ra 50 + 50 dòng.

Giết thật: INSERT 9.000 dòng trải 90 phân vùng, `kill -9` khi mới xong 4. Bật lại, gửi cùng token: 90 phân vùng, 9.000 dòng. Gửi lần nữa: không thêm dòng nào.

## 3. Mất điện sau khi gộp

Cách cắt điện như báo cáo trước. Mỗi vòng ghi 60 dòng, gộp, chờ, cắt.

| Cấu hình | Mất sau lần cắt 1, 2, 3, 4 (cộng dồn) |
|---|---|
| Mảnh cũ dọn sau 1 giây, gộp không fsync | 60/60, 120/120, 180/180, 240/240 |
| Mảnh cũ dọn sau 1 giây, `min_rows_to_fsync_after_merge = 1` | 0, 0, 0, 0 |
| Mảnh cũ dọn sau 480 giây (mặc định), gộp không fsync | 0, 0, 0, 0 |

Hàng cuối không mất vì mảnh cũ còn đó lúc cắt. Hạ thời gian dọn xuống 1 giây là để tới được tình huống xấu mà không phải chờ 8 phút.

Giá, đo bằng `OPTIMIZE … FINAL` trên 600.000 dòng, 79 MB, giới hạn 4 nhân, xen kẽ hai bảng:

| Lượt | Không fsync | Có fsync |
|---|---|---|
| 1 | 3,9 giây | 4,9 giây |
| 2 | 4,3 giây | 5,5 giây |
| 3 | 5,1 giây | 5,8 giây |

**Giới hạn:** chưa đo mảnh nhiều GB; bảng thử mất điện không có chỉ mục toàn văn.

## 4. Kafka: xoá và tạo lại topic

| Tình huống | Bên đọc | Bên ghi |
|---|---|---|
| Tạo lại ngay | Im khoảng 12 giây rồi báo `UNKNOWN_TOPIC_ID` | Trong 5 giây mọi bản ghi lỗi `UNKNOWN_TOPIC_ID` |
| Xoá 10 giây rồi tạo lại | Chưa đo | Bản ghi nằm chờ suốt 10 giây, rồi tất cả lỗi `UNKNOWN_TOPIC_ID` ở giây 14,6 |
| Xoá 22 giây rồi tạo lại | Không báo lỗi, không đọc được bản ghi nào trong 25 giây theo dõi | Chưa đo |

- `kgo.KeepRetryableFetchErrors()` làm bên đọc báo trong nửa giây, nhưng topic chỉ bị xoá cũng ra cùng lỗi.
- Hỏi metadata theo tên thì thấy ngay: thiếu topic, hoặc cùng tên mà khác mã.
- **Offset:** commit muộn 0, 0, 0,05, 0,3, 1, 3, 10, 10 giây sau khi xoá: cả tám lần bị từ chối với `UNKNOWN_TOPIC_ID`, và nhóm đọc lại đủ 150/150 từ offset 0. Tắt nhóm, xoá, tạo lại, bật: 300/300 từ offset 0.
- **Đính chính:** trong lúc đo có một lần commit ngay sau khi xoá được nhận và nhìn thấy được, nên đã từng nghi là đọc sẽ nhảy cóc. Thử lại nhiều lần thì không tái hiện được.

## 5. Kafka: những điểm khác

| Điều thử | Kết quả |
|---|---|
| Mã topic trong câu trả lời fetch | Khớp mã lúc tạo |
| `UnknownTopicRetries(-1)`, ghi trước khi topic có 4 giây | Ghi xong ở giây 6,8. Mặc định thì bỏ cuộc sau 1 giây |
| `MaxBufferedBytes` | Chặn đúng trần, nhưng chỉ khi `MaxBufferedRecords` cũng được nâng |
| Bản ghi 2 MiB, trần 1 MiB | `MESSAGE_TOO_LARGE` ngay ở client |
| Một producer, hai cách chọn partition theo topic | Đúng: 11 → 11 ở topic chính, băm khoá ở topic lỗi |
| `segment.bytes` nhỏ nhất | 1.048.576; 1.000.000 bị từ chối |

Cách rải bản ghi không khoá trên 12 partition, số bản ghi ít nhất và nhiều nhất của một partition:

| Cách | Gửi chậm, 360 bản ghi | Gửi nhanh, 240.000 bản ghi |
|---|---|---|
| Mặc định của `franz-go` (đổi partition mỗi 64 KiB) | 0 đến 274 | 18.906 đến 22.194 |
| Đổi mỗi lô | 21 đến 37 | 11.891 đến 24.683 |
| Lần lượt từng bản ghi | 30 đến 30 | 20.000 đến 20.000 |

## 6. ClickHouse và PostgreSQL: quyền và lệnh

- `ReplicatedMergeTree` không ghi đường dẫn thì lỗi 36.
- `DROP TABLE` không có `SYNC` rồi tạo lại ngay: lỗi 253, và `DROP … SYNC` chạy sau đó cũng không gỡ được. `DROP DATABASE … SYNC` ngay từ đầu thì tạo lại được.
- Tài khoản đọc với `max_execution_time = 30` đổi được con số đó. Thêm `MIN 1 MAX 60` thì 5 giây được, 0 và 61 giây bị từ chối.
- PostgreSQL: `siem_app` đọc được `siem.install`, không sửa được, không tạo được bảng; dòng thứ hai bị khoá chính chặn.
