# 19: Mẫu của luật là dòng log thô, và CI cố ý phá parser

**Status:** done
**Loại:** test
**Khu vực:** content, loggen
**Thiết kế:** mục 3B.9 của [kế hoạch 3B](../../../docs/ke-hoach/giai-doan-3b.md)
**Bài học:** `docs/bai-hoc/giai-doan-3b/19-bai-thu-cua-bai-thu.md`, cố ý làm hỏng để biết bài thử có kiểm gì không

**What to build:** Mẫu đi qua parser thật rồi mới khớp luật; một bước CI bỏ lần lượt từng trường luật cần và đòi bài thử đỏ theo. `make rules-check`.

**Blocked by:** 11, 13, 17

**Kiểm nhanh:** `make rules-check` in bảng luật và số mẫu

- [x] `TestRules_RawSamples_F21`: mỗi luật ít nhất hai mẫu khớp và hai mẫu không khớp, một mẫu gần giống
- [x] `TestRules_BrokenParserMustFail`
- [x] CI chạy `make rules-check`

## Ghi chú khi làm

- Mẫu dòng thô là `{parser, raw, source_id?}` trong danh sách `{match: …}` đã có, không phải dạng `match: […]` của ví dụ ở mục 3B.7; mẫu bảng trường cũ vẫn chạy (LLD 11c mục 3.7).
- Thêm khoá `requires` (ADR-0034) ở đây vì đây là chỗ đầu tiên dùng nó; `ignore_when`, `suspicious_when` vẫn thuộc ticket 20.
- Luật về đăng nhập siem-go không có parser: mẫu của nó là dòng bản sao kiểm toán, `parser: siem-go-audit`.
- Mẫu chỉ gọi được parser đi kèm (TD-92). Khoá `lookup` trong mẫu chờ ticket 31.
