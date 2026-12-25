# 14: `retention show`, `set`; canh lệch mỗi ngày

**Status:** needs-triage
**Loại:** feat
**Khu vực:** source, siemctl, storage
**Thiết kế:** mục 3.13 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/14-hoi-lai-truoc-khi-lam.md`, đọc câu trả lời qua `io.Reader` để test được, nhận ra terminal

**What to build:** Đổi hạn giữ log bằng một lệnh, rút ngắn thì phải xác nhận, và hạn thật khác hạn khai thì có sự cố trong một ngày.

**Blocked by:** 02

**Kiểm nhanh:** `go test -race -tags integration -run Retention ./internal/...`

- [ ] `TestRetention_ShortenNeedsConfirm_Nano6`: gõ sai, không terminal, `-confirm` sai: không đổi gì
- [ ] `TestRetention_DailyDrift_Nano6`: sửa tay `storage_classes`, sửa tay `TTL` của bảng: mỗi ca một sự cố
- [ ] Dưới 7 ngày thì từ chối
- [ ] Log cũ giữ hạn cũ; `normalizer` nhận hạn mới trong 10 giây

## Comments
