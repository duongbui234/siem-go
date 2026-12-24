# 12: Bóc vỏ JSON; thời gian sai

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** normalize
**Thiết kế:** mục 3.10, 3.11 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/12-json-rawmessage-va-thoi-gian.md`, `map[string]json.RawMessage`, `time.Time` và so sánh thời điểm, test dạng bảng ở mốc biên

**What to build:** Dòng `sshd` do Vector hay Fluent Bit bọc trong JSON được hiểu như dòng thường, mà dòng gốc vẫn nguyên. Máy sai đồng hồ không đẩy log ra khỏi cửa sổ hiện tại.

**Blocked by:** 08

**Kiểm nhanh:** `go test -race ./internal/normalize/...`

- [ ] `TestNormalize_Envelope_INV04`: cùng một dòng, parser đọc chữ và parser đọc JSON; `raw_data` giống hệt dòng đã gửi
- [ ] `TestNormalize_EnvelopeCannotSetSource_INV03`
- [ ] `TestNormalize_DottedKeyClash_Nano3`: chỉ dòng đó bị xử lý riêng, cả lô vẫn vào
- [ ] `TestNormalize_WrongClock_T28`: sáu mốc quanh +15 phút và −365 ngày; giờ gốc ở `metadata.original_time`
- [ ] Luật giờ cũ (+1 giờ, số ngày giữ của nguồn) bị bỏ
- [ ] Nợ mới vào sổ: dòng không có giờ mà gửi lại có thể bị đếm ở hai cửa sổ; cập nhật T-28

## Comments
