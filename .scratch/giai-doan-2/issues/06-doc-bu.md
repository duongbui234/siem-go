# 06: Đọc bù

**Status:** done
**Loại:** feat
**Khu vực:** reconcile, platform, sink, siemctl
**Thiết kế:** mục 3.1, 3.4 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/06-iter-giu-tai-nguyen.md`, `iter.Seq2` giữ một client mạng, dọn khi người gọi `break`

**What to build:** Khối mất trong kho tự quay lại sau một lượt, đúng số dòng, và cảnh báo của nó không ra lần thứ hai. `siemctl reconcile run` làm ngay, không chờ 5 phút.

**Blocked by:** 05 (Đối soát: thiếu bao nhiêu, ở đâu)

**Kiểm nhanh:** `go test -race -tags integration -run 'Reconcile|ReadRange' ./internal/...`

- [x] `TestReconcile_DropPart_INV12` (F-13): khối trước mốc và khối sau mốc
- [x] `TestReconcile_KillEveryStep_INV12`: chết ở từng bước; tệ nhất là dòng trùng cùng `event_id`
- [x] `TestReconcile_StaleOwner_INV14`, `TestReconcile_RefillTriggersRule_INV07`
- [x] `TestReadRange_StopsAtEnd`, `TestReadRange_DoesNotMoveGroup`
- [x] Số lần đọc bù vào token của khối ghi; đường thường vẫn ra đúng token cũ
- [x] Còn thiếu sau khi bù thì giữ nguyên, sự cố từ lượt thứ hai; chưa phân loại lý do
- [x] Thêm điểm giết của `jobs` vào bộ phá mỗi đêm; bài thoát 1 chạy được trên lab

## Comments

**25/12/2026, Claude:** xong. Khác LLD, đã ghi vào LLD: `ReadRange` nhận `Slice` có mã topic; đọc bù xong thì gọi lại nguyên bước so thay cho phép tính riêng; lô ghi bù 16 MiB; `lease.Do` chờ kết quả một yêu cầu. Bốn điểm giết mới của `jobs` có bài riêng; bộ phá mỗi đêm giờ xoá một khối của kho trước mỗi điểm giết `jobs`. Thử phá phát hiện bài đầu tiên không bảo vệ số đọc bù trong token: `DROP PART` và `TRUNCATE` xoá luôn token khỏi Keeper, chỉ `DELETE` thì không; bài đã thêm ca `DELETE`. Trên lab: 66 dòng xoá ở ticket 05 về đủ ngay lượt đầu, `reconcile run` mất 2,5 giây.
