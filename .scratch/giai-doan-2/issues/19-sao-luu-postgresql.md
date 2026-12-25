# 19: Sao lưu PostgreSQL

**Status:** done
**Loại:** feat
**Khu vực:** recovery, siemctl, ops
**Thiết kế:** mục 3.14 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/19-goi-chuong-trinh-ngoai.md`, `exec.CommandContext`, đọc mã thoát, vì sao khoá không được nằm trên dòng lệnh

**What to build:** PostgreSQL quay về được một phút bất kỳ trong 14 ngày, từ bản sao lưu nằm ngoài máy. `siemctl backup status` nói bản gần nhất và tuổi của WAL cuối.

**Blocked by:** 04 (Việc nền đầu tiên: canh hạn giữ log mỗi ngày); 11 (Kiểu một máy); 14 (Kho đối tượng)

**Kiểm nhanh:** `make recovery-test`

- [x] `TestBackup_PointInTime`: ghi A, ghi B, `DROP TABLE`, quay về giữa: có đủ A và B
- [x] `TestBackup_StoreDown`: kho chết 15 phút, sống lại, chuỗi WAL liền
- [x] `backup status`: tuổi WAL cuối dưới 2 phút
- [x] WAL cũ 10 phút là sự cố nhẹ, 1 giờ là gấp; database không ghi gì không báo oan
- [x] Bucket PostgreSQL giữ phiên bản cũ 30 ngày; bí mật đi bằng tệp, không có trong `docker inspect` hay `ps`
- [x] Gói `recovery` khớp `kien-truc.md`; `make recovery-test` có job CI riêng

## Comments

**25/12/2026, Claude:** xong, trên container thật với SeaweedFS; chưa thử Backblaze (ticket 15).

- Quay về giữa lúc ghi B và lúc `DROP TABLE`: đủ A và B. Bản dựng lại tắt `archive_mode`.
- Kho đối tượng chết đúng 15 phút trong lúc PostgreSQL ghi liên tục: WAL dồn lại và thấy được; kho sống lại thì khôi phục qua cả đoạn đứt ra đủ mọi dòng. `make recovery-test` mặc định dùng 20 giây; `RECOVERY_DOWNTIME=15m` là đúng con số của ticket.
- Database không ai ghi thì không báo oan: xét theo đoạn còn chờ, không theo tuổi của lần đẩy cuối.
- Ba lỗi chỉ container thật mới nói ra: pgBackRest nối bằng role không có trong image này, tệp CA 0600 mà uid 70 không đọc được, và bản dựng lại dừng giữa lúc phát lại WAL vì `max_connections` thấp hơn bản thật.
- Bucket giữ phiên bản cũ 30 ngày: lab đã đặt và kiểm (`scripts/lab-s3.sh`); trên Backblaze là việc của ticket 15 và 22.

`siemctl backup run` chạy trên máy chủ chứ không trong container, vì nó cần Docker. `up.sh` lấy binary ra từ image; `siem-go-backup.timer` được sinh ở bản cài hằng ngày nhưng chưa bật (ticket 22).
