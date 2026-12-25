# 04: Việc nền đầu tiên: canh hạn giữ log mỗi ngày

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** lease, app, storage, siemctl
**Thiết kế:** mục 3.2, 3.13, 4.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/04-vong-viec-nen.md`, vòng việc nền tắt êm, giao dịch có kiểm thế hệ

**What to build:** `jobs` có vòng việc nền dùng chung: đăng ký tên, chu kỳ và một hàm là có nhận quyền, gia hạn, lùi dần sau khi sập và ghi kết quả. Việc đầu tiên chạy trong đó so hạn khai với hạn thật mỗi ngày; lệch thì `retention show` nói ra. Hai bản `jobs` cùng chạy thì mỗi lượt chỉ một bản làm.

**Blocked by:** 02 (Tách quyền chạy khỏi `detect`); 03 (Xem và đổi hạn giữ log)

**Kiểm nhanh:** `go test -race -tags integration -run 'Runner|Held|Retention|Jobs' ./internal/...`

- [ ] Migration `00005_viec_nen` chạy lại lần hai không lỗi; `siem_app` không xoá được `job_state`
- [ ] `TestRunner_KilledMidRun_INV14`, `TestRunner_CrashBackoff`, `TestHeld_StaleEpochWritesNothing_INV14`
- [ ] Yêu cầu do `siemctl` đặt trong lúc việc đang chạy không bị xoá nhầm
- [ ] `TestRetention_DailyDrift_Nano6`: sửa tay hạn khai, sửa tay `TTL` của bảng: mỗi ca một sự cố; mới đổi trong 1 giờ thì chưa xét
- [ ] `TestJobs_ClickHouseDependency_TD32`; TD-32 thành đã trả
- [ ] `last_error` chỉ là loại lỗi (T-17); `siem_job_*`

## Comments
