# 04: Đọc bù; topic lỗi là lý do; `reconcile run`, `ack`

**Status:** needs-triage
**Loại:** feat
**Khu vực:** reconcile, platform, sink, siemctl
**Thiết kế:** mục 3.1, 3.4 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/04-iter-giu-tai-nguyen.md`, `iter.Seq2` giữ một client mạng, dọn khi người gọi `break`

**What to build:** Khối mất trong kho tự quay lại sau một lượt, đúng số dòng, và cảnh báo của nó không ra lần thứ hai. Phần Kafka không còn giữ thì được nói ra là mất hẳn.

**Blocked by:** 03

**Kiểm nhanh:** `go test -race -tags integration -run 'Reconcile|ReadRange' ./internal/...`

- [ ] `TestReconcile_DropPart_INV12` (F-13): khối trước mốc và khối sau mốc
- [ ] `TestReconcile_KillEveryStep_INV12`: chết ở từng bước của mục 3.4; tệ nhất là dòng trùng cùng `event_id`
- [ ] `TestReconcile_DLQIsReason`: lượt sau không hỏi lại Kafka về dòng đó
- [ ] `TestReconcile_ExpiredIsNotMissing`, `TestReconcile_LateNormalizedAlreadyExpired`
- [ ] `TestReconcile_KafkaAlreadyDeleted_INV06`: thành `lost`, ERROR; `ack` đóng; `siem_app` không tự đóng được
- [ ] `TestReconcile_StaleOwner_INV14`, `TestReconcile_RefillTriggersRule_INV07`
- [ ] `TestReadRange_TrimmedHead`, `TestReadRange_StopsAtEnd`, `TestReadRange_DoesNotMoveGroup`
- [ ] `writer` nhận số lần đọc bù làm tham số; đường thường vẫn ra đúng token cũ
- [ ] Thêm điểm giết của `jobs` vào bộ phá mỗi đêm
- [ ] Bài thoát 1 chạy được trên lab

## Comments
