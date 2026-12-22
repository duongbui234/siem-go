# Kế hoạch siem-go

**Trạng thái:** Đề xuất, chờ ddevtk duyệt. Viết lại ngày 22/12/2026 theo hướng ddevtk chốt cùng ngày.

siem-go là bản dựng lại nano bằng Go, mục đích là **học Go** ([ADR-0011](adr/0011-dung-lai-nano-de-hoc-go.md)). Claude viết mã, ddevtk đọc, chạy thử và duyệt. Mỗi ticket kèm một bài học.

**Đang ở:** bước 0, chờ duyệt bộ thiết kế này. Chưa có dòng mã nào của kiến trúc mới.

## 1. Đích

Một SIEM chạy trên một máy cho một tổ chức: nhận log, chuẩn hoá, lưu, tìm kiếm bằng ngôn ngữ riêng, chạy luật, quản lý cảnh báo, có web. Cuối cùng kho dữ liệu là kho tự viết bằng Go.

Đủ tốt nghĩa là ddevtk giải thích được từng phần, và các bất biến `INV-xx` trong [kien-truc.md](kien-truc.md#4-bất-biến) có test giữ.

## 2. Nhịp làm việc

1. **Thiết kế.** Mỗi bước mở đầu bằng một LLD trong `docs/thiet-ke/` và các ticket trong `.scratch/`. ddevtk duyệt trước khi có mã.
2. **Ticket.** Mỗi ticket là một lát nhỏ chạy được. Mã, test, sửa LLD (nếu khác) và bài học nằm trong cùng commit.
3. **Đọc.** ddevtk đọc bài học, chạy phần "Thử phá", hỏi lại chỗ chưa rõ. Câu hỏi hay thì bổ sung vào bài.
4. **Thoát bước.** Chạy đủ tiêu chí thoát, ghi kết quả vào spec của bước, cập nhật dòng "Đang ở".

Bước sau chỉ được thiết kế chi tiết khi bước trước gần xong, vì điều học được sẽ đổi thiết kế.

## 3. Tài liệu

| Tài liệu | Trả lời |
|---|---|
| [kien-truc.md](kien-truc.md) | Hình dạng chung, bất biến, khi một phần chết |
| [mo-hinh-de-doa.md](mo-hinh-de-doa.md) | Ai có thể làm gì xấu, chặn ở đâu |
| [adr/](adr/README.md) | Vì sao chọn thế này mà không phải thế kia |
| [thiet-ke/](thiet-ke/) | LLD của từng bước |
| [bai-hoc/](bai-hoc/README.md) | Bài học theo ticket |
| [quy-tac-code.md](quy-tac-code.md), [quy-trinh-ky-thuat.md](quy-trinh-ky-thuat.md) | Viết mã thế nào, làm việc thế nào |
| [no-ky-thuat.md](no-ky-thuat.md) | Chỗ cố ý làm tạm |

## 4. Các bước

Tiêu chí thoát là thứ đo được bằng lệnh hoặc test. "Khái niệm Go" là phần bài học phải dạy.

### Bước 0: dọn nền

Bỏ Kafka, protobuf và tenant khỏi đường sự kiện; lược đồ mới.

- **Khái niệm Go:** đồ thị import, `go list`, `go mod tidy`, refactor dựa vào trình biên dịch và test, `embed`, `io/fs`.
- **Thoát khi:** `go list -deps ./...` không còn `franz-go` và `protobuf`; `make lab-up` chỉ dựng ClickHouse, PostgreSQL, Prometheus, Grafana, Jaeger; `siemctl migrate up`, `down`, `up` chạy sạch trên database mới; `make check` xanh.
- **Ticket:** 01–03 trong [.scratch/lat-cat-1](../.scratch/lat-cat-1/spec.md).

### Bước 1: lát cắt mỏng

loggen → HTTP có token → parser sshd → ClickHouse → `lọc | stats | where` → một luật theo lịch → đúng một cảnh báo. Thiết kế ở [thiet-ke/01-lat-cat-dau.md](thiet-ke/01-lat-cat-dau.md).

- **Khái niệm Go:** `net/http`, `context`, `encoding/json`, interface nhỏ ở phía người dùng, channel và `select`, `iter.Seq2`, `testing/synctest`, chạy tiến trình thật trong test.
- **Thoát khi:** sáu tiêu chí trong [spec](../.scratch/lat-cat-1/spec.md) đạt trong CI.
- **Ticket:** 04–15.

### Bước 2: ngôn ngữ truy vấn và API tìm kiếm

Thêm `table`, `sort`, `head`, `timechart`, `eval`, `dedup`, `top`, `rare`, `rex`; so khớp mẫu và regex trong lọc; trường trong `unmapped`; API tìm kiếm chạy nền.

- **Khái niệm Go:** đại số trên AST, generics cho toán tử, fuzzing có bộ mẫu, `container/heap` cho `top` và `sort | head`, semaphore, `singleflight`, huỷ việc bằng `context`.
- **Thoát khi:** 12 lệnh có bảng test ngữ nghĩa; fuzz 10 phút không panic; test so kết quả đẩy và không đẩy điều kiện xanh trên dữ liệu ngẫu nhiên (INV-08); kết quả chưa xong trả 409, không trả trang rỗng; truy vấn vượt mỗi trần đều có lỗi riêng (INV-10).

### Bước 3: vòng đời luật

Luật nằm trong PostgreSQL với trạng thái Staging → Live → Alerting và Paused; chạy thử trên dữ liệu cũ; thời gian nguội theo thực thể; cửa sổ gối nhau; `lookup`, `eventstats`, `streamstats`, `sequence`.

- **Khái niệm Go:** máy trạng thái bằng kiểu, giao dịch pgx, `FOR UPDATE SKIP LOCKED`, `errgroup`, `testing/synctest` cho lịch dài ngày.
- **Thoát khi:** hai tiến trình `jobs` chạy song song mà mỗi cửa sổ chỉ sinh một cảnh báo; đợt tấn công vắt qua ranh giới cửa sổ ra đúng một cảnh báo (trả TD-15); luật "ít hơn N" chỉ tính khi cửa sổ đã đóng (trả TD-16); đổi trạng thái luật sai thứ tự bị từ chối.

### Bước 4: WAL, luật tức thời, syslog

Ghi bền vào WAL tự viết rồi mới trả 200, ClickHouse chết vẫn nhận; luật tức thời theo [ADR-0015](adr/0015-luat-tuc-thoi-tren-duong-nhan.md); khoá idempotency; nối lại syslog TLS.

- **Khái niệm Go:** `os.File.Sync`, `encoding/binary`, `hash/crc32`, gom fsync bằng channel, `atomic.Pointer`, test giết tiến trình ở mọi điểm.
- **Thoát khi:** `kill -9` ở 100 điểm ngẫu nhiên không mất và không trùng sự kiện nào đã nhận 200; ClickHouse dừng 10 phút mà cửa nhận vẫn trả 200, sau đó kho đủ dòng; đĩa đầy thì ngừng nhận và báo, không ghi đè; gửi lại cùng khoá idempotency không nhân đôi (trả TD-14).
- **Mang theo từ mã cũ.** Event Sink cũ đã giải bài toán "ghi lại sau khi chết mà không trùng". Nó bị gỡ ở ticket 01, nên WAL phải có lại đủ các ca sau, tên cũ để tra trong lịch sử git:

| Ca test cũ | Điều phải giữ |
|---|---|
| `TestSink_KilledAfterInsert`, `TestBuffer_DeclaredRangeIsReplayedExactly` | Ranh giới lô ghi bền **trước** INSERT; chạy lại cắt đúng lô cũ, token cũ |
| `TestBuffer_DeclaredRangeSurvivesExpiredRecords` | Dải đã khai báo quyết định token, không phải các bản ghi còn đọc được |
| `TestWrite_RetriesTransientWithSameToken` | Thử lại dùng cùng token |
| `TestWrite_BisectsRejectedRow`, `TestHalves` | Chia đôi theo số thứ tự, tất định |
| `TestWrite_StopLetsRunningInsertFinish`, `TestWrite_StopGivesUpHungInsert`, `TestWrite_StopDuringBackoff` | Tắt êm: chạy nốt INSERT trong hạn, không bắt đầu việc mới |
| `TestSink_StoreOutage`, `TestSink_BadBatchBetweenGoodOnes_KT03` | Kho chết thì giữ; lô hỏng không chặn lô sau |
| `TestGateway_SyslogTLSToIngestRaw_T01`, `TestGateway_RejectsCertificates`, `TestGateway_KafkaDownStopsReading` | Syslog TLS: nguồn từ vân tay chứng chỉ đã kiểm chuỗi, hết chỗ thì ngừng đọc socket |

### Bước 5: người dùng, quyền, kiểm toán

Đăng nhập, phiên, vai trò, nguồn nào người nào được xem, mọi thao tác có dấu vết. Thay token API tĩnh (trả TD-04).

- **Khái niệm Go:** middleware, giá trị trong `context`, `crypto/*`, băm mật khẩu, `go/ast` để viết test quét mọi handler.
- **Thoát khi:** test quét AST chứng minh mọi handler đều qua kiểm quyền; người bị cấm một nguồn không thấy nguồn đó qua tìm kiếm, luật hay cảnh báo; bảng kiểm toán từ chối `UPDATE` và `DELETE` của role ứng dụng (T-07).

### Bước 6: web

Tìm kiếm, cảnh báo, luật, nguồn, theo [ADR-0019](adr/0019-web-html-template.md).

- **Khái niệm Go:** `html/template` và thoát ký tự theo ngữ cảnh, `embed`, SSE, `http.ResponseController`.
- **Thoát khi:** làm trọn việc "thấy cảnh báo, xem sự kiện, đóng kèm kết luận" trên trình duyệt; bộ chuỗi độc không chạy được (T-04); vẫn là một binary.

### Bước 7: parser khai báo và kho cách ly

Parser viết bằng YAML cộng hàm Go; dòng không hiểu gom thành cụm; năm cổng kiểm trước khi bật parser mới; parse lại sự kiện cũ.

- **Khái niệm Go:** biên dịch cấu hình thành closure, golden test, generics, thuật toán gom cụm.
- **Thoát khi:** parser `sshd` khai báo cho đúng golden của parser viết tay (trả TD-09); parser sai không bật được; parse lại giữ nguyên `event_id`.

### Bước 8: spool thu nhỏ

Kho cột viết bằng Go thay ClickHouse: segment bất biến, manifest, gộp nền, đọc theo ảnh chụp.

- **Khái niệm Go:** `io.ReaderAt`, mã hoá cột, `container/heap`, `sync.Pool`, `pprof`, benchmark, chống cấp phát.
- **Thoát khi:** cùng bộ truy vấn trên cùng dữ liệu, ClickHouse và spool ra kết quả giống hệt (INV-08); test giết tiến trình của bước 4 xanh trên spool; có ADR mới thay ADR-0001 kèm số đo; `-store=spool` chạy trọn lát cắt đầu.

### Bước 9: gói nội dung

Luật và parser đóng thành gói tất định, ký Ed25519 ([ADR-0008](adr/0008-goi-noi-dung-co-chu-ky.md)).

- **Khái niệm Go:** `archive/tar`, `crypto/ed25519`, `io/fs`, build tất định.
- **Thoát khi:** build hai lần cho cùng SHA-256; gói sửa một byte, sai khoá, quay lui đều bị từ chối (T-13).

### Bước 10: connector

Kéo log từ API bên ngoài, có mốc kéo bền và thuê có hạn.

- **Khái niệm Go:** `net.Dialer.Control` chống SSRF, plugin qua interface, `iter`, lease.
- **Thoát khi:** connector mẫu kéo từ máy chủ giả, chết giữa chừng rồi kéo tiếp không sót; địa chỉ nội bộ bị chặn kể cả qua chuyển hướng và DNS đổi giữa chừng.

### Bước 11: sức khoẻ hệ thống

Nguồn im lặng, parser hỏng, luật trễ thành cảnh báo vận hành, gửi ra ngoài qua outbox.

- **Khái niệm Go:** Prometheus collector tự viết, outbox trong giao dịch.
- **Thoát khi:** tắt một nguồn thì có đúng một cảnh báo vận hành, bật lại thì nó tự đóng.

## 5. Phụ thuộc giữa các bước

```mermaid
flowchart LR
  Z[0 Dọn nền] --> A[1 Lát cắt mỏng]
  A --> B[2 Truy vấn]
  B --> C[3 Vòng đời luật]
  C --> D[4 WAL, tức thời, syslog]
  A --> E[5 Quyền, kiểm toán]
  A --> G[7 Parser khai báo]
  B --> F[6 Web]
  C --> F
  E --> F
  B --> H[8 Spool thu nhỏ]
  D --> H
  C --> I[9 Gói nội dung]
  G --> I
  D --> J[10 Connector]
  C --> K[11 Sức khoẻ]
  D --> K
```

Thứ tự mặc định là theo số. Bước 5 hoặc 7 có thể lên trước bước 2 nếu ddevtk muốn đổi gió: chúng chỉ cần bước 1.

## 6. Việc xong khi

Một ticket xong khi:

- `make check` xanh; phần chạm kho thì `make test-integration` cũng xanh.
- Có test cho đường bình thường và ít nhất một điểm hỏng, ghi mã `INV-xx`, `T-xx` trong tên khi test bảo vệ chúng.
- Mọi hàm có comment đầy đủ (`quy-tac-code.md` mục 7).
- LLD, bảng gói ở [kien-truc.md mục 3](kien-truc.md#3-target-và-gói) và sơ đồ khớp mã.
- Bài học đi kèm nằm trong cùng commit.
- Nợ mới đã vào sổ; chạm biên tin cậy thì mô hình đe doạ đã cập nhật.

Một bước xong khi mọi tiêu chí thoát của nó đạt và kết quả đã ghi vào spec.

## 7. Cổng của lab

Lệch khỏi mặc định để không đụng dự án khác trên cùng máy. Mọi cổng chỉ nghe trên 127.0.0.1.

| Dịch vụ | Cổng |
|---|---|
| `ingest` HTTP | 8444 |
| `api` REST, sau này là web | 8086 |
| Cổng quản trị (`/healthz`, `/readyz`, `/metrics`) | 9464 |
| syslog TLS (bước 4) | 6514 |
| ClickHouse HTTP, native | 8124, 19001 |
| PostgreSQL | 5433 |
| Prometheus | 9091 |
| Grafana | 3001 |
| Jaeger UI, OTLP gRPC, OTLP HTTP | 16687, 14317, 14318 |
| Kafka (gỡ ở ticket 01) | 19092, 29092, 39092 |

## 8. Thư viện

Mặc định dùng thư viện chuẩn. Thêm thư viện mới thì ghi lý do trong commit; thứ dạy được Go thì tự viết.

| Việc | Dùng |
|---|---|
| HTTP, JSON, log, test | `net/http`, `encoding/json`, `log/slog`, `testing` |
| So sánh trong test | `go-cmp` |
| ClickHouse | `clickhouse-go/v2`, chỉ trong `storage/chquery` |
| PostgreSQL, migration | `pgx/v5`, `goose` |
| Cấu hình, YAML | `koanf`, `go.yaml.in/yaml/v3` |
| Metric | `prometheus/client_golang` |
| Đồng thời | `sync`, `golang.org/x/sync` |

Tự viết, không dùng thư viện: parser ngôn ngữ truy vấn, WAL, kho cột, bộ lập lịch, bộ gom lô.

## 9. Việc còn mở

| # | Việc | Khi nào |
|---|---|---|
| 1 | LLD của bước 2 | Khi ticket 14 xong |
| 2 | Jaeger trong lab chưa có gì gửi tới. Giữ hay bỏ | Bước 11 |
