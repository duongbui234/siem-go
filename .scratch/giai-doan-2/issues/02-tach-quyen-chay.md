# 02: Tách quyền chạy khỏi `detect`

**Status:** ready-for-agent
**Loại:** refactor
**Khu vực:** lease, detect
**Thiết kế:** mục 3.2 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/02-huy-kem-nguyen-nhan.md`, `context.WithCancelCause`, đóng goroutine gia hạn đúng một lần

**What to build:** Không đổi hành vi nào. Phần giữ quyền, tên người giữ và lùi dần nằm ở một gói mà việc nền khác dùng lại được; luật vẫn chạy y như cũ.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration ./internal/lease/... ./internal/detect/...`

- [ ] `TestKeep_Synctest`: gia hạn mỗi 10 giây; `ErrLost` khi bản khác giữ quyền; `ErrExpired` sau 25 giây không gia hạn được
- [ ] `detect` dùng `lease.Keep`, `Owner`, `Backoff`; mọi bài cũ của nó xanh mà không sửa kỳ vọng, câu nhận quyền của luật không đổi
- [ ] Các điểm giết của `jobs` ở giai đoạn 1 vẫn xanh

## Comments
