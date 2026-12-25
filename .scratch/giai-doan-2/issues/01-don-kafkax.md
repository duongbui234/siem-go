# 01: Dọn `kafkax`: `Record`, một chỗ hỏi offset

**Status:** ready-for-agent
**Loại:** refactor
**Khu vực:** platform, ingest, normalize, sink
**Thiết kế:** mục 3.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/01-ten-khac-cua-kieu.md`, tên khác (`type A = B`) khác kiểu mới (`type A B`) ở đâu, `depguard`

**What to build:** Không đổi hành vi nào. Ngoài `kafkax`, `errclass` và mã test, không gói nào import `franz-go`; số đo tồn đọng đang có hỏi Kafka qua đúng chỗ mà đối soát và phép đo hàng đợi sẽ dùng.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `make lint && go test -race -tags integration ./internal/platform/kafkax/... ./internal/sink/... ./internal/normalize/... ./internal/ingest/...`

- [ ] `type Record = kgo.Record`; mã sản phẩm ngoài `kafkax`, `errclass` dùng tên mới
- [ ] Luật `depguard` mới; `scripts/lint-proof.sh` có một ca vi phạm phải đỏ
- [ ] `Inspector` có `Committed` và `Bounds`; số đo tồn đọng dùng nó, tên metric và nhãn không đổi
- [ ] Test cũ xanh mà không sửa kỳ vọng nào
- [ ] TD-35 thành đã trả; bỏ câu "mã chưa theo" ở `kien-truc.md` mục 3.3 luật 2

## Comments
