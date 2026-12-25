# 15: Image PostgreSQL có pgBackRest; `backup run`, `status`; `wal-check`

**Status:** needs-triage
**Loại:** feat
**Khu vực:** recovery, siemctl, ops
**Thiết kế:** mục 3.14 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/15-goi-chuong-trinh-ngoai.md`, `exec.CommandContext`, đọc mã thoát, vì sao khoá không được nằm trên dòng lệnh

**What to build:** PostgreSQL quay về được một phút bất kỳ trong 14 ngày, từ bản sao lưu nằm ngoài máy.

**Blocked by:** 02, 08, 11

**Kiểm nhanh:** `make recovery-test`

- [ ] `TestBackup_PointInTime`: ghi A, ghi B, `DROP TABLE`, quay về giữa: có đủ A và B
- [ ] `TestBackup_StoreDown`: kho chết 15 phút, sống lại, chuỗi WAL liền
- [ ] `backup status` in bản đầy đủ gần nhất và tuổi WAL cuối, dưới 2 phút
- [ ] WAL cũ 10 phút là sự cố nhẹ, 1 giờ là gấp; database không ghi gì không báo oan
- [ ] Bucket PostgreSQL giữ phiên bản cũ 30 ngày; bí mật đi bằng tệp, không có trong `docker inspect` hay `ps`
- [ ] Gói `recovery` vào `kien-truc.md` đúng mũi tên; `make recovery-test` có job CI riêng

## Comments
