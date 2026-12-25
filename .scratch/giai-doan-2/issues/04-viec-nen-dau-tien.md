# 04: Việc nền đầu tiên: canh hạn giữ log mỗi ngày

**Status:** done
**Loại:** feat
**Khu vực:** lease, app, storage, siemctl
**Thiết kế:** mục 3.2, 3.13, 4.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/04-vong-viec-nen.md`, vòng việc nền tắt êm, giao dịch có kiểm thế hệ

**What to build:** `jobs` có vòng việc nền dùng chung: đăng ký tên, chu kỳ và một hàm là có nhận quyền, gia hạn, lùi dần sau khi sập và ghi kết quả. Việc đầu tiên chạy trong đó so hạn khai với hạn thật mỗi ngày; lệch thì `retention show` nói ra. Hai bản `jobs` cùng chạy thì mỗi lượt chỉ một bản làm.

**Blocked by:** 02 (Tách quyền chạy khỏi `detect`); 03 (Xem và đổi hạn giữ log)

**Kiểm nhanh:** `go test -race -tags integration -run 'Runner|Held|Retention|Jobs' ./internal/...`

- [x] Migration `00005_viec_nen` chạy lại lần hai không lỗi; `siem_app` không xoá được `job_state`
- [x] `TestRunner_KilledMidRun_INV14`, `TestRunner_CrashBackoff`, `TestHeld_StaleEpochWritesNothing_INV14`
- [x] Yêu cầu do `siemctl` đặt trong lúc việc đang chạy không bị xoá nhầm
- [x] `TestRetention_DailyDrift_Nano6`: sửa tay hạn khai, sửa tay `TTL` của bảng: mỗi ca một sự cố; mới đổi trong 1 giờ thì chưa xét
- [x] `TestJobs_ClickHouseDependency_TD32`; TD-32 thành đã trả
- [x] `last_error` chỉ là loại lỗi (T-17); `siem_job_*`

## Comments

**25/12/2026, Claude:** xong. Khác LLD, đã ghi vào LLD: `Outcome.Report` thay `Detail`; yêu cầu mang giờ đặt nên hai yêu cầu giống nội dung vẫn phân biệt được; panic của một việc tính như một lần sập của riêng nó; mỗi việc một goroutine; cột `storage_classes.changed_at` để biết từ lúc nào hạn mới có hiệu lực; công thức hạn giữ chuyển thành gói `retention`. Mở rộng so với ticket: `retention show` tự tính lệch tại chỗ thay vì đợi kết quả hằng ngày. Đã thử trên lab: đặt một quyền giả đang dở, tiến trình mới nhận lại sau 5 giây với `crashes=1`, chạy tốt thì về 0.
