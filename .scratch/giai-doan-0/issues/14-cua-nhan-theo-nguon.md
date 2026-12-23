# 14: Cửa nhận chia theo nguồn, `ingest.raw` không khoá

**Status:** ready-for-agent
**Loại:** feat!
**Khu vực:** ingest, normalize, loggen
**Thiết kế:** mục 3.7 của [LLD 02](../../../docs/thiet-ke/02-chot-hop-dong-du-lieu.md)
**Bài học:** `docs/bai-hoc/giai-doan-0/14-suc-ep-nguoc.md`, `sync.Mutex`, `sync.Cond`, giữ chỗ theo byte

**What to build:** Một nguồn ồn chỉ làm nghẽn chính nó. Một kết nối lớn trải ra mọi partition. Mỗi nguồn khai được số ngày giữ riêng.

**Blocked by:** 06, 10

**Kiểm nhanh:** `go test -race -tags integration ./internal/ingest/... ./internal/normalize/... ./internal/e2e/...`

- [ ] `TestIngest_NoisySourceDoesNotBlockOthers_INV10`, cùng ca đầy trần tổng
- [ ] `TestIngest_SourceFromConnectionNotLog_T01`
- [ ] `TestIngest_OneConnectionSpreads`: khoảng 4 MB log, ít nhất 10 trong 12 partition có bản ghi
- [ ] Bản ghi syslog dùng công thức mã sự kiện mới
- [ ] Tệp nguồn không còn tầng tenant; tệp kiểu cũ bị từ chối; hai nguồn khác lớp thời hạn cho hai ngày hết hạn khác nhau
- [ ] Số đo của cửa nhận mang nhãn nguồn

## Comments
