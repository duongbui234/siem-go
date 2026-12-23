# 14: Cửa nhận chia theo nguồn, `ingest.raw` không khoá

**Status:** done
**Loại:** feat!
**Khu vực:** ingest, normalize, loggen
**Thiết kế:** mục 3.7 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/14-suc-ep-nguoc.md`, `sync.Mutex`, `sync.Cond`, giữ chỗ theo byte

**What to build:** Một nguồn ồn chỉ làm nghẽn chính nó. Một kết nối lớn trải ra mọi partition. Mỗi nguồn khai được số ngày giữ riêng.

**Blocked by:** 06, 10

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/normalize/... ./internal/e2e/...`

- [x] `TestIngest_NoisySourceDoesNotBlockOthers_INV10`, cùng ca đầy trần tổng
- [x] `TestIngest_SourceFromConnectionNotLog_T01`
- [x] `TestIngest_OneConnectionSpreads`: khoảng 4 MB log, ít nhất 10 trong 12 partition có bản ghi
- [x] Bản ghi syslog dùng công thức mã sự kiện mới
- [x] Tệp nguồn không còn tầng tenant; tệp kiểu cũ bị từ chối; hai nguồn khác lớp thời hạn cho hai ngày hết hạn khác nhau
- [x] Số đo của cửa nhận mang nhãn nguồn

## Comments

Làm ngày 24/12/2026.

- Tenant rời đường xử lý ngay ở ticket này, không chờ ticket 15: `ingest.raw` không khoá thì `normalizer` và `event-sink` không còn khoá để đọc tenant. Ticket 15 còn lại việc xoá trường proto, gói `tenant` và công thức mã cũ.
- `events.norm` và topic lỗi cũng không khoá cho tới ticket 22 (`KeepPartition`).
- Thêm khoá cấu hình `ingest.total_queue_bytes`; phải ít nhất gấp đôi `ingest.queue_bytes`.
- `TestIngest_OneConnectionSpreads`: cả 12 partition có bản ghi; đặt lại khoá theo nguồn thì chỉ 1.
- Nợ mới: TD-26.
- Lab: `make lab-certs` sinh chứng chỉ `web-01`, `db-01` và tệp nguồn kiểu mới. Chứng chỉ `acme-web01`, `globex-web01` cũ còn trên đĩa, không tệp nào trỏ tới.
