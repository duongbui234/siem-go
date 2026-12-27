# Giai đoạn 2: khôi phục, đo, biết mình mù

Status: ready-for-agent
Loại: feature
Khu vực: reconcile, archive, recovery, lease, platform, ingest, normalize, siemctl, loggen, ops

Kế hoạch gốc: [giai-doan-2.md](../../docs/ke-hoach/giai-doan-2.md), grill xong ngày 25/12/2026. Quyết định: [ADR-0042](../../docs/adr/0042-kafka-khong-xoa-theo-gio.md), [0043](../../docs/adr/0043-doi-soat-dem-lai-phan-da-kiem.md), [0044](../../docs/adr/0044-ban-luu-ma-hoa-truoc-khi-roi-may.md), cùng [0021](../../docs/adr/0021-kafka-la-diem-ben.md), [0024](../../docs/adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0026](../../docs/adr/0026-tang-luu-tru-va-sao-luu.md), [0030](../../docs/adr/0030-ba-mien-loi-hai-kieu-cai.md). Số đo: [trước khi grill](../../docs/nghien-cuu/2026-12-25-do-truoc-giai-doan-2.md), [khi viết LLD 05](../../docs/nghien-cuu/2026-12-25-do-khi-viet-lld-05.md).

Thiết kế chi tiết: nửa đầu ở [LLD 05](../../docs/thiet-ke/05-doi-soat-va-ban-luu.md), ddevtk duyệt ngày 25/12/2026. Ticket nửa đầu: [issues/](issues/), số 01 tới 23. Nửa sau là [LLD 06](../../docs/thiet-ke/06-bao-dong-va-thong-bao.md), ddevtk duyệt ngày 26/12/2026; ticket số 27 tới 40, cách chia duyệt cùng ngày.

## Tiêu chí thoát

Chín bài ở [mục 7 của kế hoạch](../../docs/ke-hoach/giai-doan-2.md#7-bài-thử-để-thoát-giai-đoạn). Tag `v0.2.0` khi cả chín đạt.

| Bài | Ticket |
|---|---|
| 1. Xoá tay một khối, tự có lại | 06; chạy lại ở 23 |
| 2. ClickHouse chết tới khi hàng đợi 90% | 10; chạy lại ở 23 |
| 3. Khôi phục tự động, một lượt do timer chạy | 21; đồng hồ bắt đầu ở 22 |
| 4. Tắt một nguồn rồi bật lại | 36; bản cài hằng ngày ở 40 |
| 5. Tắt hẳn siem-go | 37; bản cài hằng ngày ở 40 |
| 6. Cắt điện kiểu một máy | 13; chạy lại ở 23 |
| 7. Mọi báo động đều kêu được | 39 |
| 8. Phá bản lưu bằng khoá của `jobs`, trên kho thật | 18; chạy trên Backblaze ở 22 |
| 9. Dựng lại chỉ với phiếu, ddevtk làm tay | Sau 23 |

## Kết quả thoát

Đang dở: nửa đầu xong phần mã ngày 25/12/2026; Backblaze thật đã thử ngày 26/12/2026 (ticket 15). Các bài còn lại chờ nửa sau hoặc ticket 22.

| # | Bài thử | Chạy ở đâu | Kết quả |
|---|---|---|---|
| 1 | Xoá tay một khối | Lab, `TestReconcile_DropPart_INV12`, trước và sau mốc đã kiểm; `TestReconcile_RefillTriggersRule_INV07` | Đạt: kho đủ lại trong lượt đối soát kế; luật thấy dòng bù, không có cảnh báo thứ hai. Chưa làm trên bản cài hằng ngày: xoá dữ liệu thật thì phải hỏi ddevtk trước |
| 2 | ClickHouse chết tới khi hàng đợi 90% | Lab, `TestQueue_StopsBothWriters_INV01` | Đạt: `events.norm` dừng ở 91% của trần, cửa nhận trả 503, `/readyz` vẫn 200 và nói vì sao, không đoạn chưa đọc nào bị xoá |
| 3 | Khôi phục tự động, một lượt do timer chạy | Bản cài hằng ngày | **Đạt.** Tiêu chí cũ là bốn tuần liền; ddevtk rút xuống một lượt ngày 27/12/2026. Lượt do timer chạy lúc 03:05 ngày 27/12/2026, từ Backblaze: đạt sau 4 phút 8 giây, 175 tệp, 721.507 sự kiện, 63,1 MB; mất tối đa 4 phút 4 giây cuối của PostgreSQL và 42 phút 40 giây cuối của sự kiện (bản lưu gửi 2 giờ một lần, ticket 25). Lượt gõ tay ngày 26/12 đạt sau 1 phút 21 giây: 435.940 sự kiện. Diễn tập trên một bản cài riêng với SeaweedFS (`make single-check`) đạt sau 13 giây |
| 4 | Tắt một nguồn rồi bật lại | Bản cài hằng ngày | Đạt ngày 26/12/2026: sự cố mở sau 8 phút 40 giây, đúng một thư, bật lại tự đóng sau 53 giây |
| 5 | Tắt hẳn siem-go | Bản cài hằng ngày | Phần một đạt ngày 27/12/2026: `down` thì chuông ngoài báo sau 215 giây. Phần tắt laptop êm chưa làm |
| 6 | Cắt điện | Máy ảo QEMU | Đạt 20/20 vòng với hạt giống 7 trên `5f3b701`: 111.049 dòng đã nhận 200, mất 0, đọc bù 0. Chạy lại trên mã cuối `8039d27`, hạt giống 11: 20/20 vòng, 109.264 dòng, mất 0, đọc bù 0; phép đối chứng mất 370 trên 3.371 dòng |
| 7 | Mọi báo động đều kêu được | Lab và các bản cài tạm, `make alarm-drill` với thư thật | Đạt ngày 27/12/2026: 29/29 khoá của [bảng báo động](../../docs/van-hanh/bao-dong.md) có thư thật (28 khoá trong một lượt 16 phút, `reconcile-late` trong lượt riêng sau đó). Nhiều khoá bị phá yếu hơn một lần hỏng thật, kê ở mục "Đã kêu thật chưa" của bảng. |
| 8 | Phá bản lưu bằng khoá của `jobs` | Lab, `TestArchive_OriginalSurvives_T34` | Đạt trên SeaweedFS. Trên Backblaze: bản gốc còn sau mọi lệnh (`TestS3_OriginalSurvives_T34`); **chưa** thử phần mở sự cố, làm ở ticket 22 |
| 9 | Dựng lại chỉ với phiếu | Máy ảo trống | Chưa hẹn ngày. Phần máy làm được đã có bài: `TestBackup_KitIsEnough` |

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

23 ticket, ddevtk duyệt cách chia ngày 25/12/2026.

| # | Khối | Ticket |
|---|---|---|
| 01–02 | chung | Dọn đường, không đổi hành vi: `kafkax`; quyền chạy |
| 03–04 | 2.3 | Hạn giữ log; việc nền đầu tiên canh nó |
| 05–07 | 2.1 | Đối soát; đọc bù; thiếu có lý do và mất hẳn |
| 08–10 | 2.2 | Kafka không xoá theo giờ; đo hàng đợi; ngừng nhận |
| 11–13 | 2.10 | Kiểu một máy; bản cài hằng ngày; cắt điện |
| 14–18 | 2.3 | Kho đối tượng; thử Backblaze; xuất; xuất tiếp sau khi chết; soát |
| 19–20 | 2.4 | Sao lưu PostgreSQL; phiếu |
| 21–22 | 2.5 | Khôi phục thử; bật tất cả trên bản cài hằng ngày |
| 23 | | Đóng nửa đầu |

Thứ tự theo dòng `Blocked by` của từng ticket. Làm được ngay: 01, 02, 03, 08, 11, 14.

Thêm trong lúc bật thật, ngày 26/12/2026: 24 (không vượt 10 GB), 25 (giới hạn lượt gọi của Backblaze), 26 (trả TD-38).

**Nửa sau**, 14 ticket, ddevtk duyệt cách chia ngày 26/12/2026:

| # | Khối | Ticket |
|---|---|---|
| 27–28 | 2.6 | Sự cố ở một chỗ; máy tắt không phải là sự cố |
| 29–33 | 2.8 | HTTP ra ngoài; khoá bản cài; thư; các kênh còn lại; cảnh báo của luật |
| 34–35 | 2.6 | Sự kiện thử; chưa vào kho, sắp đầy, chạy trễ |
| 36 | 2.7 | Nguồn im lặng |
| 37 | 2.9 | Chuông canh |
| 38–39 | 2.6 | `siemctl smoke`; báo động nào cũng kêu được |
| 40 | | Bật trên bản cài hằng ngày, đóng nửa sau |
| 41 | 2.3 | Xác nhận chỗ bản lưu bị phá (trả TD-44), thêm ngày 27/12/2026 |

Làm được ngay: 27, 29, 30.

Hai quan hệ chặn cố ý nới, ở nửa đầu:

- **12 không chờ 10.** Có log thật sớm hơn. Trong lúc chưa có 10, ClickHouse chết lâu thì bản cài hằng ngày có thể mất log.
- **13 không chờ 06.** Bài cắt điện phải đạt mà không nhờ đọc bù.

Báo cáo đo ngày 25/12/2026 viết trước lần chia này: "ticket 10" ở đó nay là 13.

## Cần ddevtk làm

- Ticket 12: gõ `sudo systemctl enable --now siem-go`.
- Ticket 15: tài khoản Backblaze B2 có xác thực hai bước. Xong 26/12/2026.
- Ticket 25: ảnh trang Caps & Alerts của Backblaze trước 7 giờ sáng 27/12/2026.
- Ticket 30: in lại phiếu khôi phục (xong 26/12/2026). Ticket 31: mật khẩu ứng dụng của hộp thư (xong 26/12/2026). Ticket 32: bot Telegram (xong 26/12/2026). Ticket 37: tài khoản Healthchecks.io (xong 27/12/2026), còn bật hai unit tạm dừng bằng `sudo`.
- Ticket 22: cài hai timer; in phiếu, cất ra ngoài máy, chạy `kit check`.
- Sau 23: bài thoát 9, dựng lại trên một máy ảo trống chỉ với phiếu.

## Ngoài phạm vi

Như [mục 3 của kế hoạch](../../docs/ke-hoach/giai-doan-2.md#3-làm-và-không-làm).
