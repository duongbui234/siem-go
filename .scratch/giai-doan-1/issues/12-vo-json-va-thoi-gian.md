# 12: Bóc vỏ JSON; thời gian sai

**Status:** done
**Loại:** feat
**Khu vực:** normalize
**Thiết kế:** mục 3.10, 3.11 của [LLD 03](../../../docs/thiet-ke/03-nhan-log-qua-http.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/12-json-rawmessage-va-thoi-gian.md`, `map[string]json.RawMessage`, `time.Time` và so sánh thời điểm, test dạng bảng ở mốc biên

**What to build:** Dòng `sshd` do Vector hay Fluent Bit bọc trong JSON được hiểu như dòng thường, mà dòng gốc vẫn nguyên. Máy sai đồng hồ không đẩy log ra khỏi cửa sổ hiện tại.

**Blocked by:** 08

**Kiểm nhanh:** `go test -race ./internal/normalize/...`

- [x] `TestNormalize_Envelope_INV04`: cùng một dòng, parser đọc chữ và parser đọc JSON; `raw_data` giống hệt dòng đã gửi
- [x] `TestNormalize_EnvelopeCannotSetSource_INV03`
- [x] `TestNormalize_DottedKeyClash_Nano3`: chỉ dòng đó bị xử lý riêng, cả lô vẫn vào
- [x] `TestNormalize_WrongClock_T28`: sáu mốc quanh +15 phút và −365 ngày; giờ gốc ở `metadata.original_time`
- [x] Luật giờ cũ (+1 giờ, số ngày giữ của nguồn) bị bỏ
- [x] Nợ mới vào sổ: dòng không có giờ mà gửi lại có thể bị đếm ở hai cửa sổ; cập nhật T-28

## Comments

- 24/12/2026: xong. Ngoài hai mục LLD, phải thêm hai việc thì "được hiểu như dòng thường" mới đúng: parser đọc được header không có `<PRI>` kể cả giờ RFC 3339 (Ubuntu 24.04 ghi `auth.log` như vậy) và MSG trần của journald; và cách đoán năm của giờ BSD đổi thành "năm gần lúc nhận nhất", vì luật cũ ghi máy chạy nhanh hai ngày thành năm ngoái, không cờ. Cả hai đã ghi vào LLD 03 mục 3.10.
- Golden đổi ba dòng cũ: dòng 31/12 nhận ngày 25/11 (giờ là giờ tương lai, có cờ), dòng nhanh 2 giờ 40 phút (nay dùng lúc nhận), và MSG trần (nay là đăng nhập hỏng). Thêm ba dòng mẫu.
- Nợ mới TD-30.
