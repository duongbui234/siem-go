# 01: Dọn `kafkax`: `Record`, một chỗ hỏi offset

**Status:** done
**Loại:** refactor
**Khu vực:** platform, ingest, normalize, sink
**Thiết kế:** mục 3.1 của [LLD 05](../../../docs/thiet-ke/05-doi-soat-va-ban-luu.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/01-ten-khac-cua-kieu.md`, tên khác (`type A = B`) khác kiểu mới (`type A B`) ở đâu, `depguard`

**What to build:** Không đổi hành vi nào. Ngoài `kafkax`, `errclass` và mã test, không gói nào import `franz-go`; số đo tồn đọng đang có hỏi Kafka qua đúng chỗ mà đối soát và phép đo hàng đợi sẽ dùng.

**Blocked by:** không, làm được ngay

**Kiểm nhanh:** `make lint && go test -race -tags integration ./internal/platform/kafkax/... ./internal/sink/... ./internal/normalize/... ./internal/ingest/...`

- [x] `type Record = kgo.Record`; mã sản phẩm ngoài `kafkax`, `errclass` dùng tên mới
- [x] Luật `depguard` mới; `scripts/lint-proof.sh` có một ca vi phạm phải đỏ
- [x] `Inspector` có `Committed` và `Bounds`; số đo tồn đọng dùng nó, tên metric và nhãn không đổi
- [x] Test cũ xanh mà không sửa kỳ vọng nào
- [x] TD-35 thành đã trả; bỏ câu "mã chưa theo" ở `kien-truc.md` mục 3.3 luật 2

## Comments

Xong ngày 25/12/2026. Hai chỗ đổi nhỏ ở số đo tồn đọng: nhóm chưa vào lần nào cũng có mẫu (trước đây vắng tới khi nhóm có thành viên), và phần Kafka đã xoá qua chỗ nhóm chốt không còn bị đếm là đang chờ. `FetchOffsets` cho một nhóm mới tinh có thể trả `COORDINATOR_NOT_AVAILABLE` trong giây đầu; đó là lỗi tạm thời, người gọi hỏi lại.
