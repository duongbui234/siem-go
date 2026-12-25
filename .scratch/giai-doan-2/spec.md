# Giai đoạn 2: khôi phục, đo, biết mình mù

Status: needs-triage
Loại: feature
Khu vực: reconcile, archive, recovery, lease, platform, ingest, normalize, siemctl, loggen, ops

Kế hoạch gốc: [giai-doan-2.md](../../docs/ke-hoach/giai-doan-2.md), grill xong ngày 25/12/2026. Quyết định: [ADR-0042](../../docs/adr/0042-kafka-khong-xoa-theo-gio.md), [0043](../../docs/adr/0043-doi-soat-dem-lai-phan-da-kiem.md), [0044](../../docs/adr/0044-ban-luu-ma-hoa-truoc-khi-roi-may.md), cùng [0021](../../docs/adr/0021-kafka-la-diem-ben.md), [0024](../../docs/adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0026](../../docs/adr/0026-tang-luu-tru-va-sao-luu.md), [0030](../../docs/adr/0030-ba-mien-loi-hai-kieu-cai.md). Số đo: [trước khi grill](../../docs/nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md), [khi viết LLD 05](../../docs/nghien-cuu/2026-12-25-do-khi-viet-lld-05.md).

Thiết kế chi tiết: nửa đầu ở [LLD 05](../../docs/thiet-ke/05-doi-soat-va-ban-luu.md), **chờ ddevtk duyệt**. Ticket nửa đầu: [issues/](issues/), số 01 tới 18. Nửa sau là LLD 06, viết khi nửa đầu gần xong. Chưa có mã.

## Tiêu chí thoát

Chín bài ở [mục 7 của kế hoạch](../../docs/ke-hoach/giai-doan-2.md#7-bài-thử-để-thoát-giai-đoạn). Tag `v0.2.0` khi cả chín đạt.

| Bài | Ticket |
|---|---|
| 1. Xoá tay một khối, tự có lại | 04; chạy lại trên bản cài hằng ngày ở 18 |
| 2. ClickHouse chết tới khi hàng đợi 90% | 07 |
| 3. Khôi phục tự động bốn tuần liền | 17; đồng hồ bắt đầu ở 18 |
| 4. Tắt một nguồn rồi bật lại | Nửa sau |
| 5. Tắt hẳn siem-go | Nửa sau |
| 6. Cắt điện kiểu một máy | 10 |
| 7. Mọi báo động đều kêu được | Nửa sau |
| 8. Phá bản lưu bằng khoá của `jobs`, trên kho thật | 13 |
| 9. Dựng lại chỉ với phiếu, ddevtk làm tay | Sau 18 |

## Vấn đề

Giai đoạn 1 không mất log khi một tiến trình chết. Còn những cách mất mà nó không biết:

- Một khối trong kho bị xoá nhầm hay hỏng: không ai đếm lại, nên không ai hay.
- ClickHouse đứng lâu: Kafka xoá phần chưa đọc, dù người gửi đã nhận 200.
- Kiểu một máy mất điện: Kafka mặc định không ép dữ liệu xuống đĩa, và bản thử ngày 25/12/2026 mất sạch mọi bản ghi vừa xác nhận.
- Hỏng ổ đĩa: không có bản nào ở chỗ khác.
- Có bản sao lưu mà chưa khôi phục thử thì chưa biết nó dùng được không.

## Lời giải

Cứ 5 phút `jobs` đếm lại kho theo offset và lấy lại chỗ thiếu từ Kafka. Hàng đợi 90% thì ngừng nhận. Kiểu một máy có một bài cắt điện thật chứng minh. Sự kiện đã kiểm và PostgreSQL rời máy liên tục, đã mã hoá, và mỗi tuần máy tự dựng lại từ đó.

## User story

**Nửa đầu**

1. Là người vận hành, tôi muốn hỏi "có mất gì không" và nhận một con số.
2. Là người vận hành, tôi muốn phần mất trong kho tự được lấy lại, và phần không lấy lại được thì được nói thẳng là mất hẳn, ở dải nào.
3. Là người vận hành, tôi muốn một dòng bị từ chối có lý do không bị báo thiếu ở mọi lượt.
4. Là người gửi, tôi muốn nhận 503 khi siem-go không còn chỗ, không phải 200 cho một dòng sẽ bị xoá.
5. Là người dùng một máy, tôi muốn mất điện không làm mất log đã nhận.
6. Là người vận hành, tôi muốn cài kiểu một máy bằng hai lệnh.
7. Là người vận hành, tôi muốn hỏng cả ổ đĩa thì vẫn dựng lại được, mất nhiều nhất khoảng 45 phút cuối.
8. Là người vận hành, tôi muốn nhà cung cấp chỗ lưu không đọc được log của tôi.
9. Là người vận hành, tôi muốn kẻ chiếm được máy không phá được bản lưu đã gửi đi.
10. Là người vận hành, tôi muốn biết phiếu khôi phục đúng trước khi cần tới nó.
11. Là người vận hành, tôi muốn máy tự khôi phục thử mỗi tuần và ghi lại thời gian, phần mất.
12. Là người vận hành, tôi muốn gõ nhầm hạn giữ log không làm mất log.

**Nửa sau:** thông báo, báo động, nguồn im lặng, `smoke`, chuông canh; viết cùng LLD 06.

## Quyết định

Ở [mục 9 của kế hoạch](../../docs/ke-hoach/giai-doan-2.md#9-câu-cần-chốt-khi-grill). Mười chỗ mới của LLD, kèm cái mất, ở [mục 12 của LLD 05](../../docs/thiet-ke/05-doi-soat-va-ban-luu.md#12-cần-ddevtk-xem).

## Cách chia ticket

| # | Khối | Ticket |
|---|---|---|
| 01–04 | 2.1 | `kafkax.Record`; việc nền có quyền chạy; đếm; đọc bù |
| 05–07 | 2.2 | Bỏ hạn giờ; đo hàng đợi; ngừng ghi |
| 08–10 | 2.10 | Kiểu một máy; bản cài hằng ngày; cắt điện |
| 11–14 | 2.3 | S3; xuất; soát; hạn giữ log |
| 15–16 | 2.4 | Sao lưu PostgreSQL; phiếu |
| 17–18 | 2.5 | Khôi phục thử; timer, đóng nửa đầu |

Thứ tự theo dòng `Blocked by` của từng ticket; 01, 02, 05, 11 làm được ngay.

## Cần ddevtk làm

- Ticket 09: gõ `sudo systemctl enable --now siem-go`.
- Ticket 13: tài khoản Backblaze B2 có xác thực hai bước. Dùng tiếp ở 16 và 18.
- Ticket 16: in phiếu, cất ra ngoài máy, chạy `kit check`.
- Sau 18: bài thoát 9, dựng lại trên một máy ảo trống chỉ với phiếu.

## Ngoài phạm vi

Như [mục 3 của kế hoạch](../../docs/ke-hoach/giai-doan-2.md#3-làm-và-không-làm).
