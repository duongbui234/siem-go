# 28: Máy tắt không phải là sự cố

**Status:** done
**Loại:** feat
**Khu vực:** monitor, lease
**Thiết kế:** mục 3.2 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/28-tstzrange.md`, kiểu khoảng thời gian của PostgreSQL, `testing/synctest` cho tám giờ trong một mili giây

**What to build:** Tắt laptop qua đêm rồi bật lại thì không có sự cố "quá lâu chưa…" nào. `jobs` cứ năm phút sập một lần thì vẫn bị báo. Việc nền không chạy, kể cả chưa chạy lần nào, là một sự cố.

**Blocked by:** 27 (Mọi sự cố nằm ở một chỗ)

**Kiểm nhanh:** `go test -race -tags integration -run 'RunSpans|MachineOff|CrashLoop|NeverRan' ./internal/...`

- [x] `TestAlarms_MachineOff8Hours`: tắt 8 giờ rồi bật, không sự cố nào mở
- [x] `TestAlarms_CrashLoopStillFires`: sập mỗi 5 phút vẫn báo
- [x] `TestRunSpans_GapInTheMiddle`: khoảng nghỉ nằm giữa quãng đang xét
- [x] `TestJobs_NeverRan_Nano7`: `job-late:<việc>` cho cả việc chưa chạy lần nào
- [x] Đồng hồ máy nhảy lùi không sinh sự cố

## Comments

**26/12/2026, Claude:** xong. Ba điều kiện của nửa đầu cũng báo nhầm sau khi tắt máy qua đêm, đã sửa cùng lúc: bản lưu trễ, WAL kẹt, và bản sao lưu cũ sau vài ngày tắt máy.

- Sao lưu và khôi phục thử không xét theo tổng thời gian chạy: máy bật hai giờ mỗi ngày thì gần một tháng mới báo. Chúng xét bằng giờ thật, sau khi siem-go đã chạy đủ một giờ để systemd chạy bù.
- PostgreSQL chết thì không ghi được nhịp, nên quãng đó tính là nghỉ. Chuông canh (ticket 37) lo phần này.
