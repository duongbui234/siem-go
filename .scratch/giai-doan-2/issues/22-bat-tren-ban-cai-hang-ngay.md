# 22: Bật tất cả trên bản cài hằng ngày

**Status:** ready-for-human
**Loại:** ops
**Khu vực:** ops
**Thiết kế:** mục 3.14, 3.15, 3.16 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** không, ticket này không có mã Go

**What to build:** Bản cài hằng ngày tự gửi sự kiện và tự sao lưu vào Backblaze, tự khôi phục thử mỗi Chủ nhật, không ai gõ lệnh. Đồng hồ bốn tuần của bài thoát 3 bắt đầu chạy.

**Blocked by:** 07 (Thiếu có lý do, và mất hẳn); 12 (Bản cài hằng ngày); 15 (Thử Backblaze thật); 17 (Xuất tiếp sau khi chết giữa chừng); 18 (Soát bản lưu mỗi ngày); 20 (Phiếu khôi phục); 21 (Khôi phục thử)

**Kiểm nhanh:** `systemctl list-timers 'siem-go-*'` và `siemctl restore verify --last`

- [x] **Cần ddevtk:** cài hai timer bằng `sudo`; in phiếu, cất ra ngoài máy, chạy `kit check`
- [x] **Cần ddevtk:** đặt quy tắc tự xoá cho bucket sự kiện trên trang web Backblaze: ẩn sau 365 ngày, xoá 1 ngày sau khi ẩn
- [ ] Hai timer `Persistent=true`: tắt máy qua giờ hẹn thì bật lên chạy bù
- [x] `siemctl archive verify -all` xanh cho mọi tệp của một ngày chạy thật
- [x] Một lượt `restore verify` do timer chạy, ghi "đạt"; thời gian và phần mất ghi vào spec
- [ ] Bài thoát 8 trên Backblaze: phá một tệp bằng khoá của `jobs`, có sự cố, bản gốc tải về được

## Comments

**26/12/2026, Claude:** lượt sao lưu đầu tiên do timer chạy đạt: 02:30:33, 11 giây, 3,9 MB, cả kho PostgreSQL 27,3 MB. Còn chờ lượt khôi phục thử Chủ nhật.

**26/12/2026, Claude:** ddevtk đã đặt quy tắc tự xoá; đọc lại bằng `b2_list_buckets` thấy đúng 365 và 1 ngày. Đường S3 thì khoá của siem-go bị từ chối (`not entitled`), nên siem-go không tự kiểm được quy tắc này.

**26/12/2026, Claude:** đã bật trên bản cài hằng ngày, bản `v0.1.0-43-g69ab547`, khoá đọc loại hậu lượng tử.

- Phần tồn đọng 435.940 sự kiện, 12 tệp, 36 MB ra hết trong khoảng một phút; `archive verify -all` 12/12 tệp khớp sau 12 giây.
- `backup run` 12 giây, 3,9 MB trên kho.
- `restore verify` gõ tay: đạt sau 1 phút 21 giây, đủ 435.940 sự kiện, mất tối đa 25 giây cuối của PostgreSQL và 4 phút cuối của sự kiện.
- ddevtk đã cất phiếu, `kit check` đạt, hai timer đang chạy. Lượt sao lưu tự động đầu tiên 26/12 02:30, khôi phục thử tự động đầu tiên 27/12 03:00.
- Còn lại: các ô chưa tick. Bốn tuần của bài thoát 3 tính từ lượt do timer chạy, không tính lượt gõ tay.

**26/12/2026, Claude:** ticket 15 xong, hai bucket và ba khoá đã có. Chưa bật gì trên bản cài hằng ngày. Quy tắc tự xoá bị sót lúc tạo bucket; chưa gấp, tệp đầu tiên hết hạn vào tháng 12/2027.

**25/12/2026, Claude:** chưa làm được phần nào trên máy thật: chờ ticket 15. Đã diễn tập trọn đường trên một bản cài riêng với SeaweedFS (`scripts/single-check.sh`, chạy cả trong CI): `storage.sh`, lên lại, `backup run`, xuất, in phiếu, `restore verify` đạt sau 13 giây với 6 sự kiện. Diễn tập tìm ra ba chỗ sẽ hỏng, đã sửa:

- `siem.yaml` của bản cài sinh trước đó thiếu `clickhouse.http_url` và `recovery.postgres_container`; `storage.sh` giờ tự thêm.
- `siemctl archive status` không có `-config` thì không biết tệp cấu hình ở đâu; lệnh của bản cài giờ tự điền.
- Bật timer mà chưa `systemctl link` tệp `.service` thì timer không chạy.

Việc phải làm trên máy này, sau khi có bucket và khoá: `make single-setup` (sinh bốn unit còn thiếu, không ghi đè gì), `make single-upgrade` (lấy `siemctl` mới), `deploy/single/storage.sh /etc/siem-go`, rồi đúng các bước nó in ra. Lệnh `sudo` duy nhất là hai lệnh `systemctl`.

**26/12/2026, Claude:** `archive verify -all` trên bản cài hằng ngày sau một ngày chạy thật: 154 trên 154 tệp, 0 lệch. Hai timer khai `Persistent=true`; chạy bù thì chưa thấy, cần máy tắt qua giờ hẹn.

**27/12/2026, ddevtk chốt cách chạy bài thoát 8 trên Backblaze:** chỉ hai phép, bằng khoá của `jobs`: ẩn một tệp (chủ tài khoản bỏ ẩn lại trên web), và xoá đúng một phiên bản (phải bị từ chối). Bỏ phép ghi đè trên kho thật: `TestS3_OriginalSurvives_T34` đã cho thấy bản gốc còn, và một tệp bị đè thì sự cố đứng mở tới 12 tháng (TD-44). Cái mất: đường mở sự cố khi **bị đè** chỉ được thử trên SeaweedFS. Chạy sau lượt khôi phục thử của timer, lúc ddevtk ngồi máy.

**27/12/2026, Claude:** hai timer đều chạy đúng giờ, máy bật suốt. Sao lưu 02:36: 11 giây, 4,0 MB trên kho, giữ 4 bản, cả kho 46,3 trên 1000 MB. Khôi phục thử 03:05: **đạt** sau 4 phút 8 giây, 175 tệp, 721.507 sự kiện, 63,1 MB; mất tối đa 4 phút 4 giây cuối của PostgreSQL và 42 phút 40 giây cuối của sự kiện. Đã ghi vào spec. Ô chạy bù vẫn trống vì chưa có lần nào tắt máy qua giờ hẹn.
