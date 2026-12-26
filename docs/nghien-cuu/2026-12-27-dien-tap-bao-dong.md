# Diễn tập báo động với thư thật, 27/12/2026

Bản ghi của một lượt chạy, không sửa về sau. Bằng chứng cho bài thoát 7 của giai đoạn 2: phần in ra của bài, chép từ ba tệp log.

- Mã: `internal/e2e/drill_test.go` ở commit `7c1b820` (trước các sửa sau rà soát mã).
- Lệnh: `scripts/alarm-drill.sh` kèm `SIEM_DRILL_MAIL` (Gmail, một người nhận), từ 00:44 tới 00:59 ngày 27/12/2026.
- Kết quả: cả ba nhóm đạt; 28/28 khoá của [bảng báo động](../van-hanh/bao-dong.md) có thư; 28 sự cố thành tin, 5 sự cố không thành tin trong lúc bài còn chạy.
- "Có tin" nghĩa là máy chủ thư đã trả lời nhận. Bài không đọc hộp thư.

## Chờ bao lâu

Tính từ lúc kịch bản bắt đầu chờ.

| Nhóm | Khoá | Chờ |
|---|---|---|
| lab | `archive-unprotected` | 45s |
| lab | `queue-filling:ingest.raw` | 1m10s |
| lab | `channel-down:hong` | 55s |
| lab | `reconcile-excused-8` | 45s |
| lab | `reconcile-stuck` | 0s |
| lab | `archive-missing` | 25s |
| lab | `archive-tampered` | 25s |
| lab | `backup-late` | 40s |
| lab | `rule-gap:thu-duong-di` | 1m5s |
| lab | `backup-nearly-full` | 45s |
| lab | `restore-verify-late` | 50s |
| lab | `archive-nearly-full` | 30s |
| lab | `archive-late` | 45s |
| lab | `archive-full` | 0s |
| lab | `retention-class-0` | 40s |
| lab | `retention-ttl` | 45s |
| lab | `reconcile-lost` | 30s |
| lab | `rule-disabled:do-mat-khau` | 3m5s |
| lab | `source-silent:web-01` | 5m10s |
| lab | `store-late` | 6m10s |
| lab | `ingest-failing` | 1m10s |
| lab | `search-late` | 11m10s |
| lab | `queue-unmeasured` | 11m45s |
| lab | `job-late:source-check` | 10m40s |
| lab | `rule-late:do-mat-khau` | 12m40s |
| disk | `disk-low` | 45s |
| wal | `kit-unchecked` | 40s |
| wal | `wal-late` | 11m10s |

## Mọi sự cố đã mở

Thời gian ở cột cuối tính từ lúc sự cố mở.

| Nhóm | Sự cố | Mức | Tin |
|---|---|---|---|
| lab | `archive-unprotected` | gấp | có tin sau 10 s |
| lab | `queue-filling:ingest.raw` | nhẹ | có tin sau 8 s |
| lab | `channel-down:hong` | gấp | có tin sau 8 s |
| lab | `reconcile-excused-8` | gấp | có tin sau 10 s |
| lab | `reconcile-stuck` | gấp | có tin sau 9 s |
| lab | `archive-missing` | gấp | có tin sau 10 s |
| lab | `archive-tampered` | gấp | có tin sau 13 s |
| lab | `backup-nearly-full` | nhẹ | có tin sau 13 s |
| lab | `restore-verify-late` | gấp | có tin sau 16 s |
| lab | `backup-late` | gấp | có tin sau 9 s |
| lab | `archive-nearly-full` | nhẹ | có tin sau 9 s |
| lab | `archive-late` | gấp | có tin sau 11 s |
| lab | `archive-full` | gấp | có tin sau 8 s |
| lab | `retention-class-0` | gấp | có tin sau 10 s |
| lab | `retention-ttl` | gấp | có tin sau 13 s |
| lab | `reconcile-lost` | gấp | có tin sau 9 s |
| lab | `rule-gap:thu-duong-di` | nhẹ | có tin sau 9 s |
| lab | `rule-disabled:do-mat-khau` | gấp | có tin sau 8 s |
| lab | `source-silent:web-01` | nhẹ | có tin sau 8 s |
| lab | `job-late:source-check` | nhẹ | không thành tin |
| lab | `store-late` | gấp | có tin sau 9 s |
| lab | `rule-late:thu-duong-di` | nhẹ | không thành tin |
| lab | `ingest-failing` | gấp | có tin sau 8 s |
| lab | `search-late` | gấp | có tin sau 368 s |
| lab | `job-late:store-check` | nhẹ | không thành tin |
| lab | `job-late:source-check` | nhẹ | không thành tin |
| lab | `queue-unmeasured` | gấp | có tin sau 371 s |
| lab | `job-late:source-check` | nhẹ | có tin sau 369 s |
| lab | `rule-late:thu-duong-di` | nhẹ | không thành tin |
| lab | `rule-late:do-mat-khau` | nhẹ | có tin sau 368 s |
| disk | `disk-low` | gấp | có tin sau 10 s |
| wal | `kit-unchecked` | nhẹ | có tin sau 9 s |
| wal | `wal-late` | nhẹ | có tin sau 8 s |
