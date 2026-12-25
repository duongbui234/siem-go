# 02: Quyền chạy tách khỏi `detect`; vòng việc nền; `jobs` báo ClickHouse chết

**Status:** needs-triage
**Loại:** feat
**Khu vực:** lease, detect, app, storage
**Thiết kế:** mục 3.2, 4.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/02-vong-viec-nen.md`, `context.WithCancelCause`, đóng goroutine gia hạn đúng một lần, giao dịch có kiểm thế hệ

**What to build:** Một việc nền đăng ký tên, chu kỳ và một hàm; `jobs` lo phần nhận quyền, gia hạn, lùi dần sau khi sập và ghi kết quả. Hai bản `jobs` cùng chạy thì mỗi lượt chỉ một bản làm.

**Blocked by:** không

**Kiểm nhanh:** `go test -race -tags integration ./internal/lease/... ./internal/detect/... ./internal/app/...`

- [ ] Migration `00005_viec_nen` chạy lại lần hai không lỗi; `siem_app` không xoá được `job_state`
- [ ] `TestKeep_Synctest`: gia hạn mỗi 10 giây; `ErrLost` khi bản khác giữ quyền; `ErrExpired` sau 25 giây không gia hạn được
- [ ] `TestRunner_KilledMidRun_INV14`, `TestRunner_CrashBackoff`, `TestHeld_StaleEpochWritesNothing_INV14`
- [ ] `detect` dùng `lease.Keep`, `Owner`, `Backoff`; mọi bài cũ của nó xanh, câu nhận quyền của luật không đổi
- [ ] Yêu cầu do `siemctl` đặt trong lúc việc đang chạy không bị xoá nhầm
- [ ] `TestJobs_ClickHouseDependency_TD32`; TD-32 thành đã trả
- [ ] `last_error` chỉ là loại lỗi (T-17)

## Comments
