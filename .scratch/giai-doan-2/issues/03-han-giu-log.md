# 03: Xem và đổi hạn giữ log

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** source, siemctl, storage
**Thiết kế:** mục 3.13 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/03-hoi-lai-truoc-khi-lam.md`, đọc câu trả lời qua `io.Reader` để test được, nhận ra terminal

**What to build:** `siemctl retention show` nói hạn khai, hạn thật của log mới nhất và `TTL` của bảng. `retention set` đổi hạn; rút ngắn thì phải gõ lại số ngày.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `go test -race -tags integration -run Retention ./internal/...`

- [ ] `TestRetention_ShortenNeedsConfirm_Nano6`: gõ sai, không terminal, `-confirm` sai: ba ca không đổi gì
- [ ] Kéo dài không hỏi; dưới 7 ngày thì từ chối
- [ ] Log cũ giữ hạn cũ; `normalizer` nhận hạn mới trong 10 giây

## Comments
