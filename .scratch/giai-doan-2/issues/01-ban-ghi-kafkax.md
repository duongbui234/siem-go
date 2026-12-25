# 01: `kafkax.Record`; chỉ `kafkax` biết `franz-go`

**Status:** needs-triage
**Loại:** refactor
**Khu vực:** platform, ingest, normalize, sink
**Thiết kế:** mục 3.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/01-ten-khac-cua-kieu.md`, tên khác (`type A = B`) khác kiểu mới (`type A B`) ở đâu, `depguard`

**What to build:** Ngoài `platform/kafkax` và `platform/errclass`, không tệp mã sản phẩm nào import `franz-go`, và `make lint` đỏ khi có tệp vi phạm. Không đổi hành vi nào.

**Blocked by:** không

**Kiểm nhanh:** `make lint && go test -race ./internal/...`

- [ ] `type Record = kgo.Record`; mọi chỗ ngoài `kafkax`, `errclass` và mã test dùng tên mới
- [ ] Luật `depguard` mới; `scripts/lint-proof.sh` có một ca vi phạm phải đỏ
- [ ] Test cũ xanh mà không sửa kỳ vọng nào
- [ ] TD-35 thành đã trả; bỏ câu "mã chưa theo" ở `kien-truc.md` mục 3.3 luật 2

## Comments
