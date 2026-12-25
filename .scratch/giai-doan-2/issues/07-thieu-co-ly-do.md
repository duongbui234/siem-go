# 07: Thiếu có lý do, và mất hẳn

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** reconcile, platform, siemctl
**Thiết kế:** mục 3.4 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/07-loi-mang-du-lieu.md`, kiểu lỗi mang dữ liệu (`*Trimmed`) và `errors.As`

**What to build:** Dòng bị kho từ chối hay đã quá hạn giữ không bị báo thiếu ở mọi lượt nữa. Phần Kafka không còn giữ thì được nói thẳng là mất hẳn, ở dải nào, tới khi người quản trị gõ `reconcile ack`.

**Blocked by:** 06 (Đọc bù)

**Kiểm nhanh:** `go test -race -tags integration -run 'Reconcile|ReadRange' ./internal/...`

- [ ] `TestReconcile_DLQIsReason`: lượt sau không hỏi lại Kafka về dòng đó; hơn 100.000 thư thì đọc tiếp ở lượt kế
- [ ] `TestReconcile_ExpiredIsNotMissing`, `TestReconcile_LateNormalizedAlreadyExpired`
- [ ] `TestReconcile_KafkaAlreadyDeleted_INV06`: thành `lost`, ERROR; `ack` đóng; `siem_app` không tự đóng được
- [ ] `TestReadRange_TrimmedHead`; offset nhảy qua là `no_record`
- [ ] `reconcile status` in số có lý do theo loại; `siem_reconcile_excused_total`

## Comments
