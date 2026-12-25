# 06: Đọc bù

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** reconcile, platform, sink, siemctl
**Thiết kế:** mục 3.1, 3.4 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/06-iter-giu-tai-nguyen.md`, `iter.Seq2` giữ một client mạng, dọn khi người gọi `break`

**What to build:** Khối mất trong kho tự quay lại sau một lượt, đúng số dòng, và cảnh báo của nó không ra lần thứ hai. `siemctl reconcile run` làm ngay, không chờ 5 phút.

**Blocked by:** 05 (Đối soát: thiếu bao nhiêu, ở đâu)

**Kiểm nhanh:** `go test -race -tags integration -run 'Reconcile|ReadRange' ./internal/...`

- [ ] `TestReconcile_DropPart_INV12` (F-13): khối trước mốc và khối sau mốc
- [ ] `TestReconcile_KillEveryStep_INV12`: chết ở từng bước; tệ nhất là dòng trùng cùng `event_id`
- [ ] `TestReconcile_StaleOwner_INV14`, `TestReconcile_RefillTriggersRule_INV07`
- [ ] `TestReadRange_StopsAtEnd`, `TestReadRange_DoesNotMoveGroup`
- [ ] Số lần đọc bù vào token của khối ghi; đường thường vẫn ra đúng token cũ
- [ ] Còn thiếu sau khi bù thì giữ nguyên, sự cố từ lượt thứ hai; chưa phân loại lý do
- [ ] Thêm điểm giết của `jobs` vào bộ phá mỗi đêm; bài thoát 1 chạy được trên lab

## Comments
