# 28: Máy tắt không phải là sự cố

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** monitor, lease
**Thiết kế:** mục 3.2 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/28-tstzrange.md`, kiểu khoảng thời gian của PostgreSQL, `testing/synctest` cho tám giờ trong một mili giây

**What to build:** Tắt laptop qua đêm rồi bật lại thì không có sự cố "quá lâu chưa…" nào. `jobs` cứ năm phút sập một lần thì vẫn bị báo. Việc nền không chạy, kể cả chưa chạy lần nào, là một sự cố.

**Blocked by:** 27 (Mọi sự cố nằm ở một chỗ)

**Kiểm nhanh:** `go test -race -tags integration -run 'RunSpans|MachineOff|CrashLoop|NeverRan' ./internal/...`

- [ ] `TestAlarms_MachineOff8Hours`: tắt 8 giờ rồi bật, không sự cố nào mở
- [ ] `TestAlarms_CrashLoopStillFires`: sập mỗi 5 phút vẫn báo
- [ ] `TestRunSpans_GapInTheMiddle`: khoảng nghỉ nằm giữa quãng đang xét
- [ ] `TestJobs_NeverRan_Nano7`: `job-late:<việc>` cho cả việc chưa chạy lần nào
- [ ] Đồng hồ máy nhảy lùi không sinh sự cố

## Comments
