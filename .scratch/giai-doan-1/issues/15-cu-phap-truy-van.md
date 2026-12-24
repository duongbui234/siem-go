# 15: Cú pháp truy vấn: phân tích, kiểm trường, lỗi có vị trí

**Status:** ready-for-agent
**Loại:** feature
**Khu vực:** query
**Thiết kế:** mục 3.1 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/15-lexer-va-parser-de-quy.md`, lexer, parser đệ quy, interface đóng và type switch

**What to build:** Gói `internal/query` nhận một câu và trả cây câu đã kiểm. Câu sai hay dễ hiểu nhầm thì trả lỗi có vị trí byte và gợi ý cách viết đúng, trước khi đụng tới kho nào.

**Blocked by:** không

**Kiểm nhanh:** `go test -race ./internal/query/...`

- [ ] `query.Compile` theo đúng cú pháp; lỗi là `*SyntaxError` có vị trí
- [ ] Mọi dòng "lỗi biên dịch" của bảng ngữ nghĩa mục 3.1 là một ca trong `TestSemantics_INV08`
- [ ] `a=1 AND b=2 OR c=3` (bằng trường thật) lỗi kèm hai cách viết; `a=1 b=2 OR c=3` chạy (ADR-0039)
- [ ] `TestLimits_INV10_T08`: 8 KiB, sâu 64, 256 nút, 25 lệnh, 4 trường `by`, 1 `stats`
- [ ] `FuzzCompile` không panic; `FuzzRoundTrip`: in cây ra chữ rồi phân tích lại ra đúng cây đó
- [ ] `depguard` cấm `internal/query` import kho, `clickhouse-go`, `pgx`; bảng gói ở `kien-truc.md` cập nhật

## Comments
