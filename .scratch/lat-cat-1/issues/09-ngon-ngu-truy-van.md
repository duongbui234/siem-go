# 09: Ngôn ngữ truy vấn

**Status:** needs-triage
**Loại:** feat
**Khu vực:** query
**Bài học:** `docs/bai-hoc/lat-cat-1/09-lexer-parser.md`, "Từ chuỗi tới cây: lexer, parser đệ quy, type switch, fuzz"

**What to build:** Một câu truy vấn thành kế hoạch đã kiểm, và lọc được sự kiện trong bộ nhớ đúng theo bảng ngữ nghĩa. Chưa chạm kho.

**Blocked by:** 02

- [ ] `Compile` theo EBNF ở LLD mục 8.1; lỗi có vị trí byte và nói phải viết thế nào
- [ ] Bảng test có mọi dòng của mục 8.3 (`_INV08`), cộng `a OR b c` và `a b OR c d` để giữ độ ưu tiên
- [ ] Trường lạ: lỗi có gợi ý tên gần nhất; `*` và `?` trong từ trần: lỗi "chưa hỗ trợ"
- [ ] Trần độ dài, độ sâu, số nút, số lệnh, số trường `by`: mỗi trần một ca (`_T08`)
- [ ] Fuzz `Compile`: không panic, không quá 100 ms; câu biên dịch được thì in lại ra câu cho cùng cây
- [ ] So chữ gập đúng `A–Z`: test quét mọi rune, chỉ 26 chữ hoa đổi (khác `strings.EqualFold` ở U+212A và U+017F)
- [ ] Luật `depguard`: `query` không import `storage` (F-01)

## Comments

Kế hoạch chứa ticket này đã ngừng ngày 22/12/2026 (ADR-0020, 0021). Không làm theo bản này. Nội dung sẽ được xét lại khi viết ticket của giai đoạn 0 và 1 trong `docs/plan.md`.
