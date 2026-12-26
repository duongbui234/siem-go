# 39: Báo động nào cũng kêu được

**Status:** done
**Loại:** test
**Khu vực:** monitor, ops
**Thiết kế:** mục 9 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/39-doc-ma-cua-minh.md`, `go/ast` để đọc chính mã của mình trong test

**What to build:** Mỗi báo động trong bảng của kế hoạch đã kêu thật một lần trên lab. Bảng Grafana không còn ô nào trỏ vào số đo không tồn tại. Bỏ Jaeger (G2-11).

**Blocked by:** 32 (Telegram, Slack, webhook); 34 (Sự kiện thử mỗi 10 giây); 35 (Chưa vào kho, sắp đầy, chạy trễ); 36 (Nguồn im lặng); 37 (Chuông canh)

**Kiểm nhanh:** `go test -race -run 'EveryOneCanFire|MetricsExist|EveryKeyIsRead' ./...`

- [x] `TestAlarms_EveryOneCanFire`: thêm báo động mà không có ca làm nó kêu thì đỏ
- [x] `TestDashboards_MetricsExist`; `TestConfig_EveryKeyIsRead`
- [x] Dashboard của lab, tệp luật Prometheus mẫu
- [x] Bài thoát 7 trên lab: mỗi dòng một thư thật (27/12/2026)

## Comments

**26/12/2026, Claude:** mã xong. Còn đúng ô cuối: bài thoát 7, mỗi dòng của [bảng báo động](../../../docs/van-hanh/bao-dong.md) một thư thật. Nó chờ hộp thư của ticket 31.

- Bảng Grafana: `docker compose -f deploy/lab/compose.yaml up -d prometheus grafana`, rồi mở http://127.0.0.1:3001 (tài khoản của lab nằm trong compose.yaml).

**26/12/2026, Claude, sau rà soát mã:** giới hạn của `TestAlarms_EveryOneCanFire`: nó chỉ thấy khoá có mặt trong một tệp test, không chứng minh bài đó làm báo động kêu. Thứ chứng minh là bài thoát 7, mỗi dòng một thư thật.

**27/12/2026, Claude:** bài thoát 7 đạt. `make alarm-drill` với thư thật: 28/28 khoá có thư, 28 sự cố thành tin, 16 phút. Trước đó một lượt nháp với máy nhận giả để sửa bài. Dòng nào giả trạng thái thay vì hỏng thật thì ghi ở [bảng báo động](../../../docs/van-hanh/bao-dong.md#đã-kêu-thật-chưa). `TestAlarms_EveryOneCanFire` giờ đòi thêm mỗi khoá có một kịch bản diễn tập, và không còn tính tệp diễn tập là "có bài thử".

**27/12/2026, Claude, sau rà soát mã:** còn một câu cần ddevtk chốt trước khi đóng. Bảng báo động của kế hoạch (và [ADR-0024](../../../docs/adr/0024-dinh-danh-on-dinh-va-doi-soat.md)) có "mốc đối soát chậm hơn 1 giờ"; mã không có báo động đó, lý do và cái mất ở [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md) mục 3.13. Chọn một: ADR thay thế câu đó, hay làm báo động. Bài diễn tập cũng được sửa (bỏ ngủ chờ quãng cố định, `disk-low` phải do ổ của ClickHouse, ngắt script thì không còn tiến trình gửi thư) và chạy lại với máy nhận giả.

**27/12/2026, ddevtk chốt:** làm báo động. Đã làm: khoá `reconcile-late`, việc nền `watermark-check` ([LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md) mục 3.13). Thư thật cho khoá này đi ngày 27/12/2026, 372 giây sau khi sự cố mở (bản cài tạm, `doi-soat-dung-moc`). Mỗi dòng của bảng ở kế hoạch nay đã có thư thật.
