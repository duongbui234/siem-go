# LLD 04. Truy vấn, cảnh báo, luật và bộ giết tiến trình

**Trạng thái:** Đã duyệt (ddevtk, 25/12/2026), gồm chín chỗ ở mục 12.

**Thuộc giai đoạn:** [giai đoạn 1](../ke-hoach/giai-doan-1.md), nửa sau: khối 1.5, 1.6, 1.7, 1.9b, 1.8, 1.10, 1.11. **Spec:** [.scratch/giai-doan-1/spec.md](../../.scratch/giai-doan-1/spec.md). **Ticket:** 15 tới 31 trong [.scratch/giai-doan-1/issues/](../../.scratch/giai-doan-1/issues/). **ADR mới đi kèm:** [ADR-0041](../adr/0041-luat-lam-sap-jobs.md), Chấp nhận ngày 25/12/2026.

**Thay đổi 30/12/2026 ([ADR-0055](../adr/0055-canh-bao-mang-dau-dem-thieu.md)):** cảnh báo ở mọi đường của mục 3.5 thêm `count_incomplete`: số sự kiện có thể thiếu vì luật tức thời chạm trần tín hiệu ([LLD 12](12-matcher-va-bang-tra.md) mục 3.7).

**Thay đổi 28/12/2026 (giai đoạn 3A, ticket 14):** `siemctl query` thành client của REST bằng khoá API và không còn đọc kho bằng `siem_reader`; mục 3.3 tả bản của giai đoạn 1, bản hiện hành ở [LLD 08](08-tim-kiem.md) mục 3.2.

**Thay đổi 25/12/2026 (ticket 31):** quét đầu ra gồm cả câu lỗi trong hai topic lỗi và dạng base64 của mồi; trường `instance` của thân lỗi được bỏ đúng bản chép đường dẫn; hai đường lỗi tạo bằng tuỳ chọn chỉ dành cho test của `app` (mục 3.13).\n\n**Thay đổi 25/12/2026 (ticket 30):** cửa syslog có trần riêng, không dùng chung với cửa HTTP, và `siem_syslog_connections` thay tên `siem_ingest_connections` (mục 5 và 7); một nguồn chiếm hết trần là nợ TD-33.

**Thay đổi 25/12/2026 (ticket 29):** điểm ngẫu nhiên sinh từ cặp (hạt giống, số điểm), hạn đồng hồ ngẫu nhiên dưới 10 giây thay vì đúng 10 giây, hai bản cài chạy song song cho hai kiểu; lượt đêm thêm e2e 10 phút (mục 3.12).

**Thay đổi 25/12/2026 (ticket 28):** ghi cách bộ giết nhận ra từng khe, hai bài chia nhau mười ba điểm, và bài kéo hạn của luật về bây giờ thay vì chờ nhịp một phút (mục 3.12).

**Thay đổi 25/12/2026 (ticket 27):** nói rõ `make e2e` làm thế nào: mỗi target một tiến trình, "dừng" kho là cắt đường của từng tiến trình chứ không dừng container, bốn bài mang tag riêng và có job CI riêng, lab chưa dựng thì báo "không chạy" và thoát lỗi (mục 3.12).

**Thay đổi 25/12/2026 (ticket 26):** ghi lại cách `franz-go` báo trùng `instance`, bản nào thoát, và `jobs` trùng tên thì sao (mục 3.10); `jobs` bỏ hạn quyền của mình bằng `Expire` trong `StateStore`.

**Thay đổi 25/12/2026 (ticket 25):** sau một lần chạy bù còn việc, vòng lập lịch làm nhịp kế ngay chứ không chờ 5 giây; câu ghi mốc nhận cờ "đã bỏ cửa sổ" thay vì một chuỗi lỗi, và thêm câu trả quyền có đếm; khoảng hở `too_many_results` ghi theo từng cửa sổ mất cảnh báo (mục 3.9).

**Thay đổi 25/12/2026 (ticket 24):** trong giao dịch ghi, câu dời mốc đứng **đầu** thay vì cuối, để bản đã mất quyền dừng trước khi chạm bảng cảnh báo (mục 3.9); thêm metric `siem_detect_store_errors_total{kind}` cho sai mật khẩu và thiếu quyền (mục 7); lệnh ở mục 2 sửa theo lần chạy thật trên lab.

**Thay đổi 25/12/2026 (ticket 23):** `jobs` kiểm database đúng bản cài trước khi ghi gì; quyền không trả được thì thử lại ở nhịp sau, để một lần PostgreSQL chết không bị tính là luật làm sập; dừng gia hạn trước câu ghi; luật `paused` không đăng ký, không chạy (mục 3.8). `siemctl rule status` hiện thêm người đang giữ quyền (mục 3.11).

**Thay đổi 25/12/2026 (ticket 22):** đọc thư mục luật chặt thêm ba chỗ (tệp `.yml`, thư mục con, tài liệu YAML thứ hai là lỗi), `name` không chứa ký tự điều khiển, mọi khoá đều bắt buộc (mục 3.7).

**Thay đổi 25/12/2026 (ticket 21):** nói rõ phần HTTP của các đường một cảnh báo: phương thức sai 405, mã không đúng dạng 404, thân `close` là đúng một đối tượng, `HEAD` đi theo `GET`, địa chỉ có zone viết trong ngoặc kép (mục 3.5).

**Thay đổi 25/12/2026 (ticket 20):** cấu hình từ chối `api.listen_addr` không phải loopback; tham số lặp cũng là 400; 503 kèm `Retry-After: 5`; `api` báo PostgreSQL sống hay chết theo từng lần đọc (mục 3.5).

**Thay đổi 25/12/2026 (ticket 19):** đường đứt giữa một khối kết quả là lỗi tạm thời, không phải lỗi lập trình (mục 3.2); `siemctl query` có `-config`, `-to` mặc định là bây giờ, cắt 100 dòng lúc in chứ không lúc tính (mục 3.3).

**Thay đổi 25/12/2026 (ticket 18):** bản trùng có thể mang giờ khác nhau, nên đường Go cũng tính giờ đầu, giờ cuối trên mọi bản; câu quét chỉ `LIMIT 1 BY event_id` khi vừa là danh sách vừa lọc đúng hẳn; `type_uid >` và `>=` chặn thêm số quá 15 chữ số (mục 3.2); bài so hai đường đối chiếu cả hai với bộ tính Go trên dữ liệu trong bộ nhớ (mục 9).

**Thay đổi 25/12/2026 (ticket 17):** câu quét bỏ trần `max_result_rows` của hồ sơ; thoát thêm CR và NUL (mục 3.2).

**Thay đổi 25/12/2026 (ticket 16):** nói rõ `Row`, `ScanPlan.Fields` và việc làm tròn khoảng thời gian (mục 3.1); danh sách cột của câu quét theo `Fields` (mục 3.2).

**Thay đổi 25/12/2026 (ticket 15):** chữ trần được mở đầu bằng `:`, vì bảng ngữ nghĩa mục 3.1 vốn viết `::ffff:45.9.1.2` không ngoặc.

**Thay đổi 25/12/2026:** ddevtk duyệt, cùng ADR-0041 và ticket 15 tới 31.

**Thay đổi 24/12/2026:** bản đầu. Số đo ở [báo cáo khi viết LLD này](../nghien-cuu/2026-12-24-do-khi-viet-lld-04.md).

Đọc [kế hoạch giai đoạn 1](../ke-hoach/giai-doan-1.md) trước. Kế hoạch nói **làm gì và vì sao**; tài liệu này nói **làm thế nào**. Nửa đầu (nguồn, token, cửa HTTP) là [LLD 03](03-nhan-log-qua-http.md), đã xong.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại, kèm lý do (mục 10)
- [x] 3. Hợp đồng đã chạy thử: DDL và SQL ở mục 3 và 4 chạy trên PostgreSQL 18.7 và ClickHouse 26.8.62.8
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao (mục 3.9, 6)
- [x] 5. Danh tính lấy từ đâu (mục 3.4, 3.5, 3.10). `T-42`, `T-43` đã vào [mô hình đe doạ](../mo-hinh-de-doa.md)
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. ddevtk đã duyệt (25/12/2026)

## 1. Phạm vi

**Mục tiêu.** Người phân tích hỏi kho bằng một câu ngắn. Một luật chạy theo lịch thấy đợt dò mật khẩu và sinh đúng một cảnh báo, đọc và đóng được qua API. Giết tiến trình nào, ở chỗ nào, thì log đã nhận 200 vẫn đủ và cảnh báo không nhân đôi. Nội dung log và bí mật không lọt ra log hay metric của siem-go.

**Liên quan.** INV-02, 05, 06, 07, 08, 10, 14; NFR-05, 13, 17; F-04, 07, 08, 11, 15; T-04, 08, 16, 17, 25, 26, 27, 28, 42, 43. Tạo nợ TD-15. Trả TD-29.

**Không làm ở đây.** Web. Thông báo và outbox (2.8). Người dùng và vai trò (3A.1). Thời gian nguội, ngoại lệ, tín hiệu, chế độ nháp và "chỉ ghi nhận" (3A.5). Ký tự đại diện, tìm toàn văn, `unmapped.*` (3A.4). Tách gói `lease` (2.1). Luật tức thời (3B.4). Nội dung nhúng trong binary (3B.7).

**Chỗ LLD này thêm hoặc khác kế hoạch.** Mục 12 nói cái mất.

| Chỗ | Vì sao |
|---|---|
| Luật làm sập `jobs`: lần đầu chạy lại ngay, từ lần hai mới lùi; luật bị nghi chạy một mình (ADR-0041) | Theo đúng ADR-0034 thì giết một `jobs` là luật đang chạy nghỉ 5 phút, trái lời hứa 35 giây của ADR-0027 |
| Thêm `siemctl rule validate` (ADR-0034 đã tả) và `siemctl rule status` (mới) | Sai một chữ trong tệp luật thì `jobs` không khởi động, nên phải kiểm được trước. Khoảng hở phải có chỗ xem |
| `where` sau `stats` trong **luật** chỉ được `>` và `>=` trên cột đếm | Luật "ít hơn N" báo sai trên cửa sổ đang mở (TD-16). Cấm thì không sinh ra món nợ đó |
| Mỗi câu tối đa một `stats` | Đủ cho phase này; nới sau không đổi nghĩa câu nào |
| Tham số chuỗi của ClickHouse phải thoát trước khi gửi | Đo thấy không thoát thì `a\b` đổi nghĩa im lặng |
| Giá trị thực thể lưu tối đa 1.024 byte, có cờ `entity_truncated` | Một tên đăng nhập 200 KB không được thành 200 KB trong mỗi cảnh báo và mỗi phản hồi API. Khoá vẫn tính trên giá trị gốc |
| `group.instance.id` cố định chỉ khi đặt khoá `instance` | Lấy mặc định là tên máy thì hai tiến trình cùng máy đá nhau |
| `api.token` thay cho `alertcase.api_token` | Lệnh ở kế hoạch dùng `SIEM_API_TOKEN` |
| 1.9b (gỡ `alertcase`) gộp vào ticket làm target `api` | Gói cũ có test chạy trên bảng cũ; thay bảng mà còn gói đó thì cây đỏ |
| 17 ticket thay vì khoảng 16 | Tên cố định và TD-29 đứng riêng |

## 2. Chạy thử khi xong

```sh
make lab-up && make migrate && make build
eval "$(make -s lab-env)"
bin/siemctl source create bastion -parser sshd
bin/siemctl token create bastion > /tmp/bastion.token
bin/siemctl rule validate content/rules
make run                                                  # cửa sổ khác

bin/loggen -url https://127.0.0.1:8444/ingest -ca-file deploy/lab/certs/ca.crt \
  -token-file /tmp/bastion.token \
  -scenario-once ssh-bruteforce -scenario-start "$(date -u +%Y-%m-%dT%H:%M:00Z)" -seed 7

bin/siemctl query -from -15m 'class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip'
# src_endpoint.ip	lan
# 42.112.160.30	38
# (stderr) đường tính: clickhouse

# token của `make run` nằm ở LAB_RUN_ENV trong Makefile
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" http://127.0.0.1:8086/v1/alerts
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" http://127.0.0.1:8086/v1/alerts/<alert_id>      # có "reason"
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" -d '{"verdict":"true_positive","note":"chặn ở tường lửa"}' \
  http://127.0.0.1:8086/v1/alerts/<alert_id>/close

bin/siemctl rule status                                    # mốc, lần chạy tốt, lỗi, khoảng hở
make e2e && make chaos POINTS=20 SEED=7
```

Kết quả ghi ở trên đã chạy trên lab ngày 25/12/2026 (cảnh báo đọc được sau 62 giây, luật chạy mỗi phút), còn `make chaos` chạy từ ticket 29.

## 3. Thiết kế

### 3.1 `query`: cú pháp và ngữ nghĩa

Gói mới `internal/query`. Không I/O, không biết ClickHouse.

```text
query    = filter { "|" ( stats | where ) }
filter   = "*" | and_expr
and_expr = or_expr { [ "AND" ] or_expr }        -- "AND" viết rõ cạnh "OR" không ngoặc: lỗi (ADR-0039)
or_expr  = unary { "OR" unary }                 -- OR buộc chặt hơn AND ngầm (ADR-0017)
unary    = "NOT" unary | "(" and_expr ")" | field op value
op       = "=" | "!=" | ">" | ">=" | "<" | "<="
value    = number | bareword | string
stats    = "stats" "count" [ "()" ] [ "as" name ] [ "by" field { "," field } ]     -- tối đa một mỗi câu
where    = "where" and_expr
```

- Từ khoá không phân biệt hoa thường. Tên trường thì có, luôn viết thường.
- `bareword`: chữ và số Unicode, cùng `_ . : / @ -`, bắt đầu bằng chữ, số hay `:`. Vì vậy `45.9.1.2`, `2001:db8::1`, `::ffff:45.9.1.2`, `đặng` không cần ngoặc.
- `string` nằm trong `"…"`. Chỉ có hai dãy thoát, `\"` và `\\`; dấu `\` khác là lỗi.
- **Chuỗi trong ngoặc kép luôn là nguyên văn.** `user.name="web*"` khớp đúng tên `web*`, mãi mãi. 3A.4 chỉ được thêm ký tự đại diện cho chữ **không** ngoặc, nên không câu nào đổi nghĩa. Hôm nay `*` trong chữ không ngoặc là lỗi "chưa hỗ trợ ký tự đại diện".
- Một chữ đứng một mình (không có phép so) là lỗi "chưa hỗ trợ tìm toàn văn".
- `where` đứng trước `stats` là thêm điều kiện lọc sự kiện. Đứng sau `stats` thì chỉ thấy các trường `by` và cột đếm.
- Cột đếm không có `as` thì tên là `count`. Tên trùng một trường `by` là lỗi.

**Trường.** Trường không có trong bảng là lỗi biên dịch, kèm gợi ý tên gần nhất.

| Trường | Kiểu | Thiếu |
|---|---|---|
| `class_uid`, `category_uid`, `activity_id`, `type_uid`, `severity_id`, `status_id` | số | luôn có |
| `truncated`, `time_suspect` | số, 0 hoặc 1 | luôn có |
| `original_size` | số | 0 là thiếu |
| `src_endpoint.port`, `dst_endpoint.port` | số | 0 là thiếu |
| `src_endpoint.ip`, `dst_endpoint.ip` | IP | `::` là thiếu |
| `user.name`, `device.hostname`, `process.name`, `process.cmd_line`, `source_id`, `parser`, `parse_error`, `raw_data` | chữ | rỗng |
| `http_request.url.url_string` (giai đoạn 3B) | chữ | rỗng |
| `http_response.code` (giai đoạn 3B) | số | 0 là thiếu |
| `query.hostname` (giai đoạn 3B, [ADR-0057](../adr/0057-hop-dong-parser-dot-c.md)): tên miền đã hỏi của sự kiện DNS | chữ | rỗng |
| `event_id` | 32 ký tự hex | luôn có |
| `src_endpoint.location.country`, `.location.city`, `.autonomous_system.name`, và của `dst_endpoint` | chữ | rỗng |
| `src_endpoint.autonomous_system.number`, `dst_endpoint.autonomous_system.number` | số | 0 là thiếu |

Tám trường GeoIP thêm ở giai đoạn 3B ([LLD 11d](11d-geoip.md) mục 3.4), do normalizer điền lúc nhận. Sự kiện nhận trước đó không có.

`time` không dùng được trong bộ lọc: khoảng thời gian là tham số riêng, để không câu nào quét cả kho vì quên nó. Hai trường HTTP được thêm khi có parser ghi chúng ([LLD 11](11-noi-dung-va-cai-dat.md) mục 3.9). `query.hostname` đọc cột `dns_query` có sẵn, thêm cùng bộ dịch Sigma ([LLD 13](13-kho-noi-dung-va-van-hanh.md) mục 3.3); thêm trường không đổi nghĩa câu nào.

**Ngữ nghĩa.** Mọi giá trị là chuỗi; thiếu là chuỗi rỗng. **Số** là chuỗi khớp `-?[0-9]+(\.[0-9]+)?` có tối đa 15 chữ số.

| Biểu thức | Giá trị trong sự kiện | Kết quả | Vì sao |
|---|---|---|---|
| `user.name=ROOT` | `root` | đúng | Gập riêng `A–Z` |
| `user.name="đặng"` | `Đặng` | sai | Không gập ngoài ASCII |
| `user.name=7` | `007` | đúng | Hai vế là số |
| `user.name=1234567890123456` | `1234567890123457` | sai | 16 chữ số: so như chữ |
| `user.name=""` | không có trường | đúng | Thiếu là rỗng |
| `user.name!=root` | không có trường | đúng | `!=` là `NOT (=)` |
| `src_endpoint.port<1024` | thiếu | sai | So thứ tự cần hai vế là số |
| `src_endpoint.port=0` | thiếu | sai | Thiếu là rỗng, không phải 0 |
| `src_endpoint.ip=::ffff:45.9.1.2` | `45.9.1.2` | đúng | Cả hai vế qua `netip`, gỡ IPv4-mapped |
| `user.name="web*"` | `web*` | đúng | Trong ngoặc là nguyên văn |
| `class_uid=abc` | | lỗi biên dịch | Trường số so với chữ |
| `src_endpoint.ip=45.9.1` | | lỗi biên dịch | Không phải địa chỉ IP |
| `src_endpoint.ip<10.0.0.0` | | lỗi biên dịch | Không so thứ tự địa chỉ |
| `user.name>abc` | | lỗi biên dịch | Không bao giờ đúng được, nên báo |
| `event_id=abc` | | lỗi biên dịch | Không phải 32 ký tự hex |
| `src_endpoint.pot=22` | | lỗi biên dịch | Gợi ý `src_endpoint.port` |
| `a=1 AND b=2 OR c=3` | | lỗi biên dịch | Kèm hai cách viết có ngoặc. `a=1 b=2 OR c=3` vẫn chạy, nghĩa là `a=1 (b=2 OR c=3)` |
| `unmapped.x=1` | | lỗi biên dịch | Chưa hỗ trợ (3A.4) |

(Các dòng có `a`, `b`, `c` là viết tắt; test dùng trường thật.)

**Kết quả.**

- `stats` đếm **`event_id` khác nhau** (ADR-0024). Nhóm theo giá trị nguyên văn: `Root` và `root` là hai nhóm, dù `user.name=root` khớp cả hai.
- Không có `by` thì luôn ra một dòng, kể cả khi đếm được 0.
- Sắp theo số đếm, lớn trước, rồi theo các cột `by` (ADR-0033).
- Mỗi nhóm kèm **bằng chứng** mà câu không phải khai: số sự kiện khác nhau, tập nguồn, giờ đầu, giờ cuối.
- Câu không có `stats` trả các cột `time`, `event_id`, `source_id`, `class_uid`, `user.name`, `src_endpoint.ip`, `raw_data`, mới nhất trước, mỗi `event_id` một dòng.
- `stats` chưa đọc hết dữ liệu thì **lỗi**. Đọc hết nhưng quá số nhóm thì trả các nhóm lớn nhất kèm cờ "chưa đủ", và số của từng nhóm vẫn đúng. Danh sách chạm trần thì trả phần đã có kèm cờ (ADR-0036 mục 3).

**Interface Go.**

```go
// Compile phân tích và kiểm câu. Lỗi luôn là *SyntaxError có vị trí byte trong câu và gợi ý.
func Compile(src string) (*Plan, error)

// Store là thứ query cần ở kho. Aggregator được để nil: khi đó mọi phép gom chạy bằng Go.
type Store struct {
	Scanner    Scanner
	Aggregator Aggregator
}

// Scanner được trả THỪA dòng, không được trả THIẾU. NewestFirst thì dòng mới hơn đến trước.
type Scanner interface {
	Scan(ctx context.Context, p ScanPlan) iter.Seq2[Row, error]
}

// Aggregator trả ok = false khi không lọc được ĐÚNG HẲN bằng kho.
type Aggregator interface {
	Aggregate(ctx context.Context, p AggPlan) (t Table, ok bool, err error)
}

// Run lọc lại mọi dòng bằng Go, gom, rồi chạy các tầng sau stats. Trả *LimitError khi stats chạm trần.
func Run(ctx context.Context, s Store, p *Plan, r TimeRange, l Limits) (Table, error)

type Table struct {
	Columns  []string
	Rows     [][]string
	Evidence []Evidence // cùng thứ tự với Rows; rỗng khi không có stats
	Partial  bool       // "chưa đủ"
	Path     string     // "clickhouse" hay "go"
}

type Evidence struct {
	Events      uint64
	Sources     []string // xếp theo tên, không trùng
	First, Last time.Time
}
```

Lỗi vượt trần của kho đi qua `*query.LimitError` (kho import `query`, không ngược lại), nên người gọi chỉ phải biết một kiểu.

`Row` mang giờ và giá trị từng trường dạng chuỗi (thiếu là rỗng). `ScanPlan.Fields` là các trường `Run` sẽ đọc: cột của kết quả, cùng trường mà bộ lọc và `by` nhắc; kho chỉ cần chọn các cột đó. Khoảng thời gian trong `ScanPlan` và `AggPlan` được làm tròn **lên** mili giây, độ chính xác của cột `time`, để tham số của kho không cắt cụt mốc.

**Một câu đi qua từng bước:**

```text
class_uid=3002 status_id=2 user.name!=admin | stats count() as lan by src_endpoint.ip | where lan >= 10

1. Compile  → lọc: AND(class_uid=3002, status_id=2, NOT(user.name="admin"))
              tầng: stats(đếm → lan, by src_endpoint.ip), where(lan >= 10)
2. Run      → Aggregator: cả ba điều kiện dịch đúng hẳn → ClickHouse gom
3. kho trả  → 45.9.1.2: 31 (bastion, 09:01:00 → 09:01:20); 10.0.0.7: 4
4. Go       → where lan >= 10: còn 45.9.1.2
              Path = "clickhouse"

Đổi user.name!=admin thành user.name!=7: "=7" không đẩy được (007 cũng khớp), nên NOT cũng không.
2. Run      → Aggregator trả ok=false → Scanner lọc class_uid, status_id; Go lọc lại, rồi gom
              Path = "go"; quá 1.000.000 dòng thì lỗi
```

### 3.2 Dịch sang ClickHouse

Nằm trong `internal/storage` (import `query`). Mỗi nút của cây cho ra hai thứ: câu SQL, và **đúng hẳn** hay chỉ **gần đúng** (trả thừa).

| Nút | SQL | Loại |
|---|---|---|
| Chữ `=`, hằng không phải số (kể cả `""`) | `lower(col) = lower({p:String})` | đúng hẳn; `lower` chỉ gập ASCII, đã thử |
| Chữ `=`, hằng là số | không đẩy | `007` phải khớp `7` |
| Chữ so thứ tự | không đẩy | |
| Số `= > >= < <=` | `col op {p:Float64}`; cổng và `original_size` thêm `AND col != 0`; `type_uid >` và `>=` thêm `AND type_uid < 1000000000000000` (số quá 15 chữ số không phải "số" với `query`) | đúng hẳn |
| Cổng hay `original_size` `=""` | `col = 0` | đúng hẳn |
| IP `=` | `col = toIPv6({p:String})`; `=""` thành `toIPv6('::')` | đúng hẳn |
| `event_id =` | `event_id = unhex({p:String})` | đúng hẳn |
| `!=` | `NOT` của `=` | như `=`, theo dòng `NOT` |
| `NOT x` | `NOT (x)` chỉ khi `x` đúng hẳn | phủ định của "thừa" là "thiếu" |
| `AND` | các nhánh đẩy được | đúng hẳn khi mọi nhánh đúng hẳn |
| `OR` | chỉ khi **mọi** nhánh đẩy được | đúng hẳn khi mọi nhánh đúng hẳn |

**Mọi hằng là tham số phía máy chủ, và tham số chuỗi phải thoát trước khi gửi:** `\` thành `\\`, tab thành `\t`, xuống dòng thành `\n`, CR thành `\r`, NUL thành `\0`. ClickHouse đọc `{p:String}` theo cú pháp `TabSeparated`; gửi thô thì `a\b` đổi nghĩa mà không lỗi ([báo cáo mục 3](../nghien-cuu/2026-12-24-do-khi-viet-lld-04.md#3-tham-số-chuỗi-của-clickhouse-phải-thoát)). Hàm thoát nằm ở `storage/chquery` và là đường duy nhất tạo tham số chuỗi: `chquery.Params` không còn là map, chỉ đặt được qua các phương thức của nó.

**Giờ tròn viết rõ (sửa 28/12/2026).** Mọi câu đọc theo khoảng `time` mang thêm điều kiện trên `toStartOfHour(time)`, vì khoá sắp xếp mở đầu bằng biểu thức đó và ClickHouse 26.8 không tự suy nó từ điều kiện trên `time`. Đo trên 5 triệu dòng một ngày: câu hỏi 15 phút đọc 191 trong 611 granule khi thiếu, 28 khi có. Điều kiện thêm không bỏ dòng nào vì `toStartOfHour` không giảm theo `time` (`TestRange_ReadsOnlyItsHours`).

**Gom** chỉ khi cả bộ lọc đúng hẳn. Hai tầng, đã chạy:

```sql
SELECT k0, count() AS n, groupUniqArray(s), min(t0), max(t1)
FROM (
    SELECT src_ip AS k0, event_id, any(source_id) AS s, min(time) AS t0, max(time) AS t1
    FROM events
    WHERE time >= {from:DateTime64(3, 'UTC')} AND toStartOfHour(time) >= toStartOfHour({from:DateTime64(3, 'UTC')})
      AND time < {to:DateTime64(3, 'UTC')} AND toStartOfHour(time) <= toStartOfHour({to:DateTime64(3, 'UTC')})
      AND class_uid = {p0:Float64} AND status_id = {p1:Float64}
    GROUP BY k0, event_id
)
GROUP BY k0
ORDER BY n DESC, k0
LIMIT {max:UInt64}                                          -- 100.001
```

Hai bản của một sự kiện có thể mang giờ khác nhau (dòng không có giờ lấy giờ nhận, mà lô gửi lại được nhận lúc khác): giờ đầu, giờ cuối lấy trên **mọi** bản, ở cả hai đường.

Không `by` thì tầng ngoài không có `GROUP BY`, và ra một dòng cả khi rỗng. Đếm chính xác cả khi tràn ra đĩa; không dùng `group_by_overflow_mode`. Xếp thứ tự cuối cùng làm ở Go cho cả hai đường, để hai đường ra cùng thứ tự. Khi quá 100.000 nhóm, hai đường có thể giữ khác nhóm **ngay ở ranh giới bằng số đếm**; kết quả đã mang cờ "chưa đủ".

**Quét** cho đường Go và cho danh sách:

```sql
SELECT time, lower(hex(event_id)), source_id, toUInt64(class_uid), user_name, src_ip, raw_data  -- theo ScanPlan.Fields
FROM events
WHERE time >= {from:DateTime64(3, 'UTC')} AND toStartOfHour(time) >= toStartOfHour({from:DateTime64(3, 'UTC')})
  AND time < {to:DateTime64(3, 'UTC')} AND toStartOfHour(time) <= toStartOfHour({to:DateTime64(3, 'UTC')}) AND <phần đẩy được>
ORDER BY time DESC, event_id DESC                           -- chỉ khi NewestFirst
LIMIT 1 BY event_id                                         -- chỉ khi NewestFirst VÀ bộ lọc đúng hẳn
LIMIT {max:UInt64}                                          -- chỉ khi bộ lọc ĐÚNG HẲN
```

Câu quét đặt `SETTINGS max_result_rows = 0`: trần 200.000 của hồ sơ tài khoản đọc áp cả lên kết quả đi theo luồng, nên sẽ chặn đường Go trước trần 1.000.000 dòng của nó. Go tự đếm và huỷ câu; trần bộ nhớ và thời gian của máy chủ vẫn giữ.

`LIMIT 1 BY` chỉ để `LIMIT` đếm sự kiện khác nhau. Bộ lọc gần đúng thì không được bỏ trùng trong kho: hai bản có thể được phân tích khác nhau, và bản kho giữ lại có thể đúng là bản không khớp; Go tự bỏ trùng sau khi lọc. Câu quét cho phép gom đọc mọi bản.

`LIMIT` trên một bộ lọc gần đúng sẽ cắt trước khi Go lọc, tức trả thiếu. Vì vậy lọc gần đúng thì không `LIMIT`: Go đọc theo dòng chảy, đủ số dòng thì huỷ câu; quá 1.000.000 dòng thì cờ "chưa đủ".

IP đọc ra là 16 byte; Go viết chữ bằng `netip.Addr.Unmap().String()`, `::` thành rỗng.

**Lỗi đọc** được phân loại như lỗi ghi:

| Mã | Thành |
|---|---|
| 516, 497 | Hạ tầng (tạm thời), có metric báo động |
| 60 | Tạm thời, như đường ghi |
| 158, 396 | `LimitError{rows}` |
| 159 | `LimitError{time}` |
| 241 | `LimitError{memory}` |
| Đường đứt, kể cả giữa một khối (driver báo bằng lỗi giải mã khối bọc `EOF`) | Tạm thời |
| Hạn của client hết, đứt kết nối | Tạm thời |

Hạn của máy chủ là 30 giây (`max_execution_time`), hạn của client 40 giây, để phân biệt câu chậm (159) với đường treo.

**Hồ sơ tài khoản đọc** (`accounts.sql`, đã chạy thử cú pháp):

```sql
ALTER SETTINGS PROFILE siem_reader SETTINGS
    readonly = 2 CONST,
    max_execution_time = 30 MIN 1 MAX 60,
    max_rows_to_read = 2000000000,
    max_memory_usage = 4000000000,
    max_bytes_before_external_group_by = 2000000000,
    max_result_rows = 200000,            -- nhóm LIMIT 100.001 phải lọt
    result_overflow_mode = 'throw';      -- thôi cắt im lặng ở 100.000 dòng
```

### 3.3 `siemctl query`

Từ giai đoạn 3A lệnh này gọi REST ([LLD 08](08-tim-kiem.md) mục 3.2): cú pháp có thêm `-url`, khoá ở `SIEM_API_KEY`, và nó không còn cần mật khẩu kho. Phần in bảng, thoát ký tự và mã thoát dưới đây vẫn đúng.

```text
siemctl query [-config path] -from <t> [-to <t>] '<câu>'      t: RFC 3339, hay tương đối như -15m, -2h
```

- Đọc bằng tài khoản `siem_reader`; mật khẩu từ `SIEM_PASSWORD_SIEM_READER`, địa chỉ từ cấu hình.
- `-to` bỏ trống là bây giờ. Cờ đứng trước câu.
- stdout: bảng ngăn bằng tab, dòng đầu là tên cột, tối đa 100 dòng. Cắt **lúc in**: `where` sau `stats` vẫn thấy mọi nhóm, không chỉ 100 nhóm lớn nhất.
- **Mọi ô được thoát:** `\`, tab, xuống dòng, và mọi ký tự mà `unicode.IsPrint` trả sai (gồm ESC, DEL, U+009B), byte không phải UTF-8 thành `\xNN`. Log do người lạ viết không được điều khiển terminal của người trực (T-42).
- stderr: `đường tính: clickhouse|go`, và `chưa đủ: …` khi có cờ.
- Thoát 1 khi kho lỗi (không in bảng nào), 2 khi câu sai, kèm dấu `^` dưới chỗ sai.

### 3.4 Cảnh báo

Gói mới `internal/alert`.

**Khoá** dùng `ids.NewAlertID` đã có: băm `install_id`, `rule_id`, các cặp (trường, giá trị) xếp theo tên trường, giờ đầu cửa sổ. Không có `rule_version`: đổi bản luật không sinh cảnh báo thứ hai cho cùng cửa sổ.

**Giá trị thực thể.** Khoá tính trên giá trị gốc. Giá trị **lưu** thì NUL và byte UTF-8 hỏng thành U+FFFD (PostgreSQL từ chối chúng, T-26), rồi cắt ở 1.024 byte, đúng ranh giới ký tự, kèm `entity_truncated`.

**Upsert** (đã chạy; từ giai đoạn 3A, lần khớp còn có thể nhập vào cảnh báo của cửa sổ khác theo thời gian nguội, [LLD 09 mục 3.6](09-vong-doi-luat.md)):

```sql
INSERT INTO siem.alerts AS a (alert_id, rule_id, rule_version, rule_name, severity, rule_query,
        entity_fields, entity_values, entity_truncated, window_start, window_end,
        event_count, first_event_time, last_event_time, source_ids)
VALUES ($1, …, $15)
ON CONFLICT (alert_id) DO UPDATE SET
    event_count      = greatest(a.event_count, excluded.event_count),
    first_event_time = least(a.first_event_time, excluded.first_event_time),
    last_event_time  = greatest(a.last_event_time, excluded.last_event_time),
    source_ids       = (SELECT array_agg(DISTINCT s ORDER BY s) FROM unnest(a.source_ids || excluded.source_ids) AS s),
    updated_at       = now()
WHERE excluded.event_count > a.event_count OR NOT excluded.source_ids <@ a.source_ids
RETURNING old.alert_id IS NULL AS created;                  -- không dòng nào: không đổi gì
```

```text
lần ghi:     12 {bastion}   31 {bastion}   31 {bastion}   20 {web01}
kết quả:     tạo            cập nhật        không chạm     thêm nguồn
số đếm:      12             31              31             31
```

**Trạng thái.** `new` → `acknowledged` → `closed`, hay `new` → `closed`. Đóng rồi không mở lại; số đếm vẫn tăng nếu dữ liệu tới muộn. Từ 3A có một chiều lùi: cảnh báo đã nhận mà thêm nguồn quay về `new` (ADR-0047, [LLD 09](09-vong-doi-luat.md) mục 3.6), nên không chỗ nào được coi trạng thái chỉ đi tới.

```sql
UPDATE siem.alerts SET status = 'acknowledged', acknowledged_at = now(), acknowledged_by = $2, updated_at = now()
WHERE alert_id = $1 AND status = 'new';
UPDATE siem.alerts SET status = 'closed', verdict = $2, note = $3, closed_at = now(), closed_sources = source_ids, updated_at = now()
WHERE alert_id = $1 AND status <> 'closed' AND ($4::text[] IS NULL OR source_ids <@ $4);   -- $4: nguồn người đóng đã thấy
-- 0 dòng: đọc lại để biết không có, đã đóng y hệt (200), đóng khác (409), hay vừa thêm nguồn (409)
```

**`reason`** dựng lúc đọc, không lưu:

```text
Luật "Dò mật khẩu SSH" (bản 1) thấy 31 sự kiện có src_endpoint.ip = 45.9.1.2, từ 2026-12-24T09:01:00Z tới
2026-12-24T09:01:20Z, trong cửa sổ 2026-12-24T09:00:00Z–2026-12-24T09:05:00Z, từ nguồn bastion. Điều kiện
của luật: class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= 10
```

(Một dòng; ở đây xuống dòng cho dễ đọc.) Giá trị chữ viết trong ngoặc kép bằng `strconv.Quote`, nên ký tự điều khiển thành `\x1b`. IP và số viết trần.

### 3.5 API

Gói mới `internal/api`, chuyển từ `internal/alertcase/api`. Target `api` thay `alert-case`.

| Đường | Trả |
|---|---|
| `GET /v1/alerts?status=&limit=&cursor=` | `{"alerts":[…],"next_cursor":"…"}`, mới tạo trước; `limit` 1–500, mặc định 50 |
| `GET /v1/alerts/{id}` | Cảnh báo, thêm `rule_query` và `reason` |
| `POST /v1/alerts/{id}/ack` | 200 kèm cảnh báo; đã nhận rồi vẫn 200; đã đóng 409 |
| `POST /v1/alerts/{id}/close` `{"verdict","note","sources"}` | 200; đóng lại y hệt vẫn 200; khác 409. `sources` tuỳ chọn (3A): các nguồn đã thấy; cảnh báo thêm nguồn ngoài đó thì 409 |

```json
{"alert_id":"5f0c…","rule_id":"do-mat-khau","rule_version":1,"rule_name":"Dò mật khẩu SSH",
 "severity":"high","status":"new","verdict":null,"note":"",
 "entity":[{"field":"src_endpoint.ip","value":"45.9.1.2"}],"entity_truncated":false,
 "window_start":"2026-12-24T09:00:00.000Z","window_end":"2026-12-24T09:05:00.000Z",
 "event_count":31,"count_incomplete":false,"first_event_time":"2026-12-24T09:01:00.000Z","last_event_time":"2026-12-24T09:01:20.000Z",
 "source_ids":["bastion"],"created_at":"2026-12-24T09:02:05.120Z","updated_at":"2026-12-24T09:02:05.120Z",
 "acknowledged_at":null,"closed_at":null}
```

- **Xác thực** (đã thay ở giai đoạn 3A bằng khoá API, [LLD 08](08-tim-kiem.md) mục 3.1): một token tĩnh ≥ 32 ký tự, so băm trong thời gian không đổi, kiểm trước mọi thứ, chỉ nghe loopback (T-25, TD-04): cấu hình từ chối địa chỉ khác, vì chưa có TLS. Cấu hình: `api.listen_addr` (mặc định `127.0.0.1:8086`), `api.token`, `api.postgres_dsn`; biến `SIEM_API_*`.
- **Con trỏ** giữ dạng cũ (hạn, vị trí, HMAC, sống 1 giờ), và HMAC thêm bộ lọc `status`, nên con trỏ của `status=new` không dùng được cho `status=closed`.
- Tham số lạ hay lặp 400; thân `close` tối đa 8 KiB, `note` 4 KiB, trường lạ 400. Ba đường của một cảnh báo không nhận tham số nào.
- `close` nhận đúng một đối tượng JSON: thiếu hay lạ `verdict`, chữ thừa sau đối tượng, `note` chứa NUL (PostgreSQL không giữ được) đều 400. `ack` không đọc thân.
- `{id}` không đúng 64 ký tự hex thường là 404, không hỏi kho. Đường lạ 404; đường đúng mà phương thức sai 405 kèm `Allow`. `HEAD` trên đường `GET` được phục vụ như `GET` không thân (`http.ServeMux` làm vậy), nên `Allow` của đường `GET` là `GET, HEAD`.
- Trong `reason`, địa chỉ IPv6 có zone (`fe80::1%eth0`) cũng nằm trong ngoặc kép: `netip` nhận mọi ký tự sau dấu `%`.
- Lỗi theo `problem+json`; thêm `urn:siem:problem:conflict`. Mọi phản hồi có `X-Content-Type-Options: nosniff` và `Cache-Control: no-store`.
- PostgreSQL chết: từng yêu cầu nhận 503 kèm `Retry-After: 5`; `/readyz` vẫn 200 (ADR-0029), thân ghi `"postgres":"down"` theo lần đọc gần nhất.

### 3.6 Gỡ `alertcase`

Làm trong cùng ticket với target `api`, vì gói cũ có test chạy trên bảng cũ:

1. Migration `00004` thay bảng (mục 4). Nó **từ chối chạy nếu bảng cũ có dòng nào**.
2. `internal/alert` và `internal/api` mới, test chuyển từ `internal/alertcase`.
3. Gỡ target `alert-case`, xoá `internal/alertcase`, khoá `alertcase.*`, luật `depguard` và dòng trong `kien-truc.md`.
4. Xoá nhóm Kafka `alert-case` trên lab. Topic `alert` giữ lại cho 3B.4. Tên nhóm `normalizer`, `event-sink` không đổi.

Không mất gì: chưa bên nào ghi topic `alert`, và trước 1.8 chưa có cảnh báo nào.

### 3.7 Tệp luật

> Từ [LLD 09 mục 3.1](09-vong-doi-luat.md), luật nằm trong PostgreSQL: tệp chỉ là hạt giống mà `siemctl migrate up` chèn vào bảng, và `jobs` đọc bảng mỗi nhịp. Khuôn tệp dưới đây vẫn đúng.

`jobs` đọc mọi `*.yaml` trong `jobs.rules_dir` (mặc định `content/rules`), theo tên tệp, lúc khởi động.

```yaml
id: do-mat-khau            # cố định; đổi id là luật mới
version: 1                 # tăng khi sửa câu truy vấn
name: Dò mật khẩu SSH
severity: high             # info | low | medium | high | critical → 1..5
mode: alert                # alert | paused
every: 1m                  # 10 giây tới 24 giờ
window: 5m                 # 1 phút tới 24 giờ, số giây chẵn
entity: [src_endpoint.ip]  # một hoặc hai trường, đúng danh sách "by" của stats
query: |
  class_uid=3002 status_id=2
  | stats count() as lan by src_endpoint.ip
  | where lan >= 10
```

- Cả chín khoá đều bắt buộc. Mỗi tệp đúng một tài liệu YAML; kiểu giá trị phải đúng, không nhận bí danh. `.yml` và thư mục con là lỗi chứ không bị lờ đi (tên mở đầu bằng `.` thì bỏ qua). `name` không chứa ký tự điều khiển. Mọi chỗ sai của mọi tệp ra cùng một lần, mỗi chỗ một dòng `tệp:dòng: khoá: sai gì`.
- Đọc nghiêm ngặt: khoá lạ là lỗi; khoá của ADR-0034 chưa chạy (`cooldown`, `technique`, `tests`…) là lỗi "chưa hỗ trợ". `mode: draft`, `record` cũng vậy (từ giai đoạn 3A cả bốn chế độ đều chạy, xem [LLD 09](09-vong-doi-luat.md) mục 3.2).
- `id` khớp `^[a-z0-9][a-z0-9-]{0,63}$`, không trùng. `name` 1 tới 200 ký tự.
- Câu phải có đúng một `stats`. `where` sau `stats` chỉ được dùng cột đếm với `>` hoặc `>=`, không đứng dưới `NOT`: số đếm của cửa sổ đang mở chỉ tăng, nên điều kiện đã đúng thì không thành sai (INV-05).
- Một tệp sai thì `jobs` **không khởi động**, thoát mã 2, nêu tệp và khoá. Với `-target=all` thì cả tiến trình không khởi động. Kiểm trước bằng `siemctl rule validate [thư mục]`, dùng đúng hàm đọc này, không cần kho nào.
- Thư mục không có luật nào cũng là lỗi: chạy mà không có luật là một điểm mù không ai thấy.
- Hai bản `jobs` phải dùng cùng tệp. Bản cầm `version` thấp hơn bảng thì **không** chạy luật đó.

Đăng ký luật, mỗi bản làm ở nhịp đầu tiên nói được với PostgreSQL:

```sql
INSERT INTO siem.rule_state (rule_id, rule_version, covered_until) VALUES ($1, $2, now())
ON CONFLICT (rule_id) DO UPDATE
SET rule_version = excluded.rule_version, disabled_at = NULL, crashes = 0, timeouts = 0, next_run_at = now()
WHERE siem.rule_state.rule_version < excluded.rule_version;
```

Luật mới bắt đầu từ bây giờ, theo giờ PostgreSQL: kho chết lúc đăng ký thì log tới sau vẫn được xét. Tăng `version` chạy lại luật đã bị ngắt, giữ nguyên mốc.

### 3.8 Vòng lập lịch và quyền chạy

`jobs` khai interface `StateStore` cho mọi việc với `rule_state`, có hiện thực PostgreSQL và bản giả cho `synctest`.

**Mỗi 5 giây:**

1. Đăng ký luật chưa đăng ký. Một lần sau khi khởi động, nếu có `instance`: bỏ hạn các quyền mang tên mình (`SET lease_until = now() WHERE lease_owner = $1 AND lease_until > now()`), vì tiến trình trước cùng tên đã chết.
2. Đọc `rule_state` cho metric.
3. Có **luật nghi** đến hạn (`crashes > 0` hoặc còn `started_at`)? Không lần chạy nào đang bay thì nhận **một** luật nghi và chạy một mình; còn lần đang bay thì không nhận gì, chờ cạn.
4. Không có: nhận luật lành, tối đa `4 − số đang chạy`. Đang chạy một luật nghi thì không nhận thêm.

```sql
-- luật lành
UPDATE siem.rule_state AS s
SET lease_owner = $4, lease_until = now() + interval '30 seconds', lease_epoch = s.lease_epoch + 1
FROM (
    SELECT rule_id FROM siem.rule_state
    -- giờ hẹn xa hơn mức có thể là đồng hồ máy vừa bị chỉnh lùi: coi là tới hạn
    WHERE EXISTS (SELECT FROM unnest($1::text[], $2::int[], $3::interval[]) AS r(id, version, every) WHERE r.id = rule_id AND r.version = rule_version
          AND (next_run_at <= now() OR next_run_at > now() + r.every + CASE WHEN crashes = 0 THEN interval '2 minutes' ELSE interval '6 hours 1 minute' END))
      AND disabled_at IS NULL AND (lease_until IS NULL OR lease_until < now())
      AND crashes = 0 AND started_at IS NULL
    ORDER BY next_run_at LIMIT $5
    FOR UPDATE SKIP LOCKED
) AS due
WHERE s.rule_id = due.rule_id
RETURNING s.rule_id, s.lease_epoch, s.covered_until;

-- luật nghi: như trên, nhưng AND (crashes > 0 OR started_at IS NOT NULL), LIMIT 1, và
--   SET …, crashes = s.crashes + (s.started_at IS NOT NULL)::int, started_at = NULL
--   RETURNING …, s.crashes, old.started_at IS NOT NULL AS crashed
```

**Lùi sau khi sập** (ADR-0041). `crashed` và `crashes ≥ 2` thì **không chạy**, trả quyền với `next_run_at = now() + lùi(crashes)`: lần 2 lùi 5 phút, lần 3 lùi 30 phút, từ lần 4 lùi 6 giờ. Lần đầu chạy lại ngay. Chạy tốt thì về 0.

**Ba chỗ quanh vòng này.**

- Trước nhịp đầu tiên ghi gì, `jobs` kiểm `siem.install` khớp cấu hình. PostgreSQL chưa trả lời thì chờ nhịp sau; nhầm database hay chưa migrate thì thoát.
- Lần chạy xong mà không trả được quyền (PostgreSQL chết) thì nhịp sau trả lại, trước khi nhận việc mới. Không làm vậy thì dấu "đang chạy" còn đó và lần nhận sau tính là một lần sập.
- Luật `paused` không được đăng ký hay nhận. Đã từng chạy rồi mới `paused` thì mốc đứng yên, và bật lại là chạy bù từ mốc đó.

**Gia hạn.** Mỗi lần chạy có một goroutine gia hạn mỗi 10 giây (`… SET lease_until = now() + interval '30 seconds' WHERE rule_id = $1 AND lease_epoch = $2 AND lease_owner = $3`). Trúng 0 dòng, hay đã 25 giây kể từ lần gia hạn tốt cuối, thì huỷ `context` của lần chạy. Mốc 25 giây là một timer riêng, không chờ câu gia hạn: PostgreSQL treo thì câu đó treo theo. Gia hạn dừng trước câu ghi, vì câu ghi tự nhả quyền.

**Panic** trong một lần chạy được `recover` ở đúng một chỗ, đầu goroutine chạy luật. Log kiểu của giá trị panic và stack, **không** log giá trị (nó có thể mang nội dung log, T-17). Đếm như một lần sập: `crashes + 1`, lùi theo bảng trên.

**Tắt êm.** Huỷ mọi lần chạy, rồi trả quyền bằng `context` riêng 5 giây (`lease_owner`, `lease_until`, `started_at` về NULL). PostgreSQL chết lúc tắt thì để nguyên; lần sau tính là một lần sập, và lần sập đầu không bị lùi.

### 3.9 Một lần chạy

```text
luật do-mat-khau, thế hệ 3, mốc M = 09:01:05

1. đánh dấu:  UPDATE rule_state SET started_at = now() WHERE rule_id AND lease_epoch = 3
              RETURNING now()                        → giờ PostgreSQL P = 09:02:05 (0 dòng: mất quyền, dừng)
2. đồng hồ:   SELECT now64(3, 'UTC') ở kho            → C = 09:02:05
              |C − P| > 5 giây?                       → không. (Có: giữ mốc, báo động, dừng)
3. khoảng:    C − M = 1 phút, không trễ              → ingest_time trong [08:59:05, 09:02:05), tức [M − 2 phút, C)
4. cửa sổ:    câu "cửa sổ bị chạm"                    → {09:00}
              câu "dòng quá cũ"                       → 0 dòng
5. tính:      query.Run(câu của luật, [09:00, 09:05))  → 45.9.1.2: 12 (bastion, 09:01:00 → 09:01:12)
6. MỘT giao dịch PostgreSQL:
     dời mốc, nhả quyền, WHERE lease_epoch = 3 AND covered_until = 09:01:05
        0 dòng → ROLLBACK: bản khác đã nhận việc, chưa ghi gì khác
     upsert cảnh báo                                  → tạo mới
     ghi khoảng hở (nếu có)                           → không có
     việc ghi thêm (outbox, 2.8)                      → chưa có
     COMMIT
```

Câu dời mốc đứng đầu để bản đã mất quyền không khoá dòng cảnh báo nào mà chủ mới đang cần. Nó cũng khoá dòng của luật tới hết giao dịch, nên lần ghi dài (hàng nghìn cảnh báo) được hạn 30 giây mà không bản nào nhận chen vào (`FOR UPDATE SKIP LOCKED`).

**Cửa sổ bị chạm** (đã chạy; lọc bằng phần đẩy được của câu, thừa vô hại):

```sql
SELECT DISTINCT intDiv(toUnixTimestamp64Milli(time), {size:Int64}) * {size:Int64} AS w
FROM events
WHERE ingest_time >= {from:DateTime64(3, 'UTC')} AND ingest_time < {to:DateTime64(3, 'UTC')}
  AND time >= {oldest:DateTime64(3, 'UTC')}                 -- C − 96 giờ
  AND toStartOfHour(time) >= toStartOfHour({oldest:DateTime64(3, 'UTC')})
  AND <phần đẩy được>
ORDER BY w;

SELECT min(time), max(time), count() FROM events            -- dòng quá cũ → khoảng hở too_old
WHERE ingest_time >= {from:…} AND ingest_time < {to:…} AND time < {oldest:…} AND toStartOfHour(time) <= toStartOfHour({oldest:…}) AND <phần đẩy được>;
```

Cửa sổ canh theo epoch: cửa sổ 5 phút bắt đầu ở 09:00, 09:05…

**Đang trễ.** `C − M > 72 giờ`: phần `[M, C − 72 giờ)` thành khoảng hở `ingest_range` lý do `catch_up_limit`, và M nhảy tới `C − 72 giờ`. `C − M > 1 giờ`: tính các cửa sổ chạm bởi `[C − 2 phút, C)` (hiện tại) **và** bởi `[M − 2 phút, M + 1 giờ)` (một khúc chạy bù), dời mốc tới `M + 1 giờ`, và đặt `next_run_at = now()`; vòng lập lịch làm thêm một nhịp ngay khi lần chạy đó xong, nên bù hết 72 giờ tính bằng giây chứ không phải 72 nhịp.

**Giao dịch ghi** (câu dời mốc đã chạy):

```sql
UPDATE siem.rule_state
SET covered_until = $4, next_run_at = now() + $5, lease_owner = NULL, lease_until = NULL, started_at = NULL,
    crashes = 0, timeouts = 0,
    last_error = CASE WHEN $6 THEN 'limit' END,      -- $6: có cửa sổ bị bỏ vì quá trần
    last_ok_at = CASE WHEN $6 THEN last_ok_at ELSE now() END
WHERE rule_id = $1 AND lease_epoch = $2 AND covered_until = $3;

INSERT INTO siem.rule_gaps (rule_id, kind, from_time, to_time, reason) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (rule_id, kind, from_time, reason) DO UPDATE SET to_time = greatest(siem.rule_gaps.to_time, excluded.to_time);
```

**Trả quyền không dời mốc** (lần chạy hỏng, panic, lùi, tắt êm):

```sql
UPDATE siem.rule_state
SET lease_owner = NULL, lease_until = NULL, started_at = NULL, next_run_at = now() + $4,
    last_error = coalesce(nullif($5, ''), last_error),
    crashes = crashes + $6::boolean::int,            -- $6: panic
    timeouts = timeouts + $7::boolean::int,          -- $7: mã 159, 241
    disabled_at = CASE WHEN $7 AND timeouts >= 2 THEN now() ELSE disabled_at END
WHERE rule_id = $1 AND lease_epoch = $2 AND lease_owner = $3
RETURNING $7 AND disabled_at IS NOT NULL;             -- true: lần này ngắt luật, log ERROR
```

`$4` là `max(C, M)`: mốc không bao giờ lùi. Mốc nằm ở tương lai, vì đồng hồ máy vừa bị chỉnh lùi, thì mỗi lần chạy xét một chu kỳ gần nhất tới khi đồng hồ đuổi kịp; bám đúng mốc thì luật mù suốt quãng đó mà vẫn báo là chạy tốt. Commit không rõ kết quả thì đọc lại `covered_until`: đã là `$4` thì xong, không thì để lần sau.

**Khi nào ghi khoảng hở, khi nào giữ mốc.** Chỉ bỏ dữ liệu khi **thử lại không thể giúp**:

| Chuyện gì | Làm gì |
|---|---|
| Đường Go quá 1.000.000 dòng, mã 158, 396 | Khoảng hở `event_window` lý do `limit` cho cửa sổ đó, đi tiếp, `last_error = 'limit'` |
| Quá 100.000 nhóm | Cảnh báo cho nhóm giữ được, khoảng hở `too_many_groups` |
| Hơn 2.000 cảnh báo một lần chạy | Ghi 2.000 nhóm đếm lớn nhất, khoảng hở `too_many_results` cho mỗi cửa sổ có nhóm bị bỏ |
| Cửa sổ cũ hơn 96 giờ; chạy bù quá 72 giờ | Khoảng hở `too_old`, `catch_up_limit` |
| Mã 159 (quá 30 giây), 241 (bộ nhớ) | **Giữ mốc**, `timeouts + 1`; 3 lần liền thì ngắt luật (`disabled_at`), báo động. Lỗi hạ tầng xen giữa không xoá số đếm |
| Kho hay PostgreSQL lỗi, hạn client hết | Giữ mốc, trả quyền, thử lại sau `min(every, 1 phút)` |
| Lỗi lập trình (`Bug`) | Giữ mốc, log ERROR, thử lại sau `max(every, 1 phút)` |

### 3.10 Tên cố định của tiến trình

Khoá mới `instance`, `^[A-Za-z0-9._-]{1,64}$`, không bắt buộc.

- **Có đặt:** `normalizer` và `event-sink` vào nhóm Kafka với `group.instance.id = instance` (kafkax thêm `InstanceID`), nên tiến trình chết rồi bật lại đọc tiếp sau khoảng 11 mili giây thay vì 44,5 giây (đã đo). `jobs` dùng nó làm `lease_owner` và nhận lại ngay quyền của mình.
- **Không đặt:** như hôm nay. `lease_owner` là tên máy kèm số tiến trình và 8 ký tự ngẫu nhiên.
- **Cái mất khi đặt:** tắt hẳn một bản thì phần việc của nó chờ hết 45 giây mới sang bản khác, vì thành viên có tên không báo rời nhóm. Hai tiến trình trùng `instance` trong cùng nhóm thì Kafka loại **bản vào trước** (`FENCED_INSTANCE_ID`): nó phải thoát và nói tên trùng.

**`franz-go` báo trùng tên thế nào** (đã thử ở ticket 26, Kafka 4.3, giao thức nhóm cổ điển). Bản vào sau không thấy lỗi nào. Bản vào trước nhận lỗi sau khoảng 12 mili giây, qua `PollFetches` và qua câu commit, rồi client **tự vào lại nhóm mãi** và lần nào cũng bị từ chối. Vì vậy `kafkax` đổi lỗi này thành `ErrDuplicateInstance` (nhóm `Bug`, `Unusable`), khác `ErrFenced` để `event-sink` không tạo lại consumer. Hệ quả: nếu trình giám sát bật lại bản đã thoát thì đến lượt nó loại bản kia, và hai bản thay nhau thoát tới khi có người sửa tên.

**`jobs` trùng tên** thì Kafka không can thiệp. Bản bật sau bỏ hạn quyền của bản kia một lần; thế hệ của quyền vẫn chặn ghi đè (INV-14), nên cái mất chỉ là việc làm thừa.

Lab đặt `instance: lab`.

### 3.11 `siemctl rule`

```text
siemctl rule validate [thư mục]        đọc tệp bằng đúng hàm của jobs; thoát 2 khi sai
siemctl rule status                    bảng luật (bản, mốc, tuổi mốc, lần tốt cuối, lỗi, ngắt, người giữ) và 20 khoảng hở mới nhất
```

`status` đọc PostgreSQL bằng DSN quản trị, như các lệnh `siemctl` khác.

### 3.12 E2E và bộ giết

`internal/e2e` chạy **tiến trình con** là chính binary test, gọi `app.Run` như `cmd/siem-go`. Thêm hai tuỳ chọn cạnh `WithKafkaDial`: `WithPostgresDial`, `WithClickHouseDial`. Đây là mọi thay đổi ở mã sản phẩm; **không** có dòng nào dành riêng cho việc giết.

**Điểm đặt tên.** Trong tiến trình con, kết nối bọc ngoài soi gói đi ra, và gửi `SIGKILL` cho chính mình ngay **trước khi** gói rời đi, hay ngay khi **câu trả lời** của nó về (khớp theo `correlation_id` với Kafka).

| Tên | Chết đúng lúc |
|---|---|
| `ingest.before-produce` | trước khi gói `Produce` rời đi |
| `ingest.after-produce` | Kafka đã xác nhận, chưa trả 200 |
| `normalizer.before-produce` | |
| `normalizer.before-commit` | đã ghi `events.norm`, chưa commit offset |
| `normalizer.after-commit` | |
| `sink.before-declare` | trước commit khai dải |
| `sink.before-insert` | đã khai dải, chưa `INSERT` |
| `sink.before-commit` | `INSERT` xong, chưa commit |
| `sink.after-commit` | |
| `jobs.after-acquire` | đã nhận quyền, chưa hỏi kho |
| `jobs.before-commit` | cảnh báo trong giao dịch, chưa `commit` |
| `jobs.after-commit` | |
| `api.during-close` | đã gửi câu đóng, chưa trả lời |

pgx mặc định chỉ gửi chữ SQL ở lần chuẩn bị đầu, nên DSN của bài thử đặt `default_query_exec_mode=exec` để soi được mọi lần.

Gói mà bộ giết (`internal/e2e/killer_test.go`) nhận ra ở từng khe:

| Điểm | Gói |
|---|---|
| `ingest.*`, `normalizer.before-produce` | yêu cầu `Produce`, hay câu trả lời mang `correlation_id` của nó |
| `normalizer.*-commit` | yêu cầu `OffsetCommit`, hay câu trả lời của nó |
| `sink.before-declare` | `OffsetCommit` mang metadata `siem-sink-batch/` |
| `sink.before-insert` | `INSERT INTO events`, sau khi đã khai dải |
| `sink.before-commit`, `sink.after-commit` | `OffsetCommit` không mang metadata, sau `INSERT` |
| `jobs.after-acquire` | byte đầu tiên gửi ClickHouse sau câu nhận quyền |
| `jobs.before-commit`, `jobs.after-commit` | `commit` của giao dịch đã ghi `siem.alerts` |
| `api.during-close` | câu trả lời của `UPDATE` đóng: đã ghi, người gọi chưa biết |

Mười điểm của đường dữ liệu và `api` ở `TestKill_Points_INV01`, ba điểm của `jobs` ở `TestRule_KillEveryStep_INV05`; cả hai mang tag `integration`. Mỗi ca: đặt điểm qua `stdin` của tiến trình con, đòi nó kết thúc bằng `SIGKILL` sau khi in đúng tên điểm, bật lại, gửi thêm một đợt, rồi kiểm ba điều bên dưới. Để không chờ nhịp một phút của luật, bài đặt `next_run_at = now()` trong `rule_state`; nhận quyền, tính và ghi vẫn đi đường thật.

**Điểm ngẫu nhiên** (`TestChaos_F15`, tag `chaos`). Điểm số `n` của hạt giống `s` chỉ sinh từ cặp `(s, n)`: tiến trình (`ingest` 30%, `normalizer`, `event-sink`, `jobs` mỗi thứ 20%, `-target=all` 10%), gói đi ra thứ k (k từ 1 tới 200), và hạn đồng hồ ngẫu nhiên dưới 10 giây. Chưa tới gói k khi hết hạn thì bài giết từ ngoài; phần lớn điểm rơi vào nhánh này. Hạn không cố định vì tải của một điểm hết sau vài giây: mọi cú giết theo đồng hồ sẽ rơi vào lúc hệ thống đứng yên. `make chaos SEED=7 FROM=412 POINTS=1` chạy lại đúng kịch bản đó. **Cùng hạt giống không cho cùng thứ tự xen kẽ**, nên có lỗi chỉ hiện đôi lần.

**Kiểu chạy.** Hai bản cài đứng cạnh nhau suốt lượt: một bản năm tiến trình riêng, một bản một tiến trình `-target=all`. Mọi tiến trình đặt `instance`. Ở điểm của `jobs` và `-target=all`, bài kéo hạn của luật về bây giờ để cú giết rơi vào giữa các lần chạy; việc đó cũng bỏ qua phần lùi sau khi sập (mục 3.9), phần đó có bài `synctest` riêng.

**Tải và đáp án.** Bài thử tự gửi các đợt dò mật khẩu, mỗi đợt một IP riêng, giờ sự kiện nằm trọn trong một cửa sổ 5 phút đã đóng, gửi lại đúng byte khi không có 200. Đợt của điểm `n` mang địa chỉ suy từ `n` và được gửi từng dòng, rải suốt hạn của điểm.

**Kiểm sau mỗi 50 điểm,** mọi đợt đã gửi từ đầu lượt: chờ nhóm Kafka đọc hết và mốc của `jobs` vượt `max(ingest_time)` trong kho; rồi:

1. Mọi dòng đã nhận 200 có trong kho (so theo số thứ tự trong dòng).
2. Mỗi đợt có **đúng một** cảnh báo.
3. Số đếm của cảnh báo bằng `uniqExact(event_id)` trong kho cho đợt đó, và bằng số dòng đã gửi (INV-02).

`make e2e` chạy bốn bài đi qua cửa người dùng: dò mật khẩu tới API; dừng ClickHouse; dừng PostgreSQL rồi khởi động lại `ingest`; bật Kafka sau các tiến trình đọc 2 phút. Lượt mỗi lần push dừng 1 phút, lượt đêm dừng 10 phút (biến `E2E_DOWNTIME`).

- Mỗi bài dựng năm tiến trình con, mỗi target một tiến trình. Log vào bằng `POST /ingest` qua bộ gửi của `loggen`, cảnh báo đọc bằng REST; đáp án (IP kẻ tấn công) lấy từ tệp đáp án của `loggen`.
- "Dừng" một kho là cắt đường từ từng tiến trình tới kho đó, bằng công tắc đặt trong tiến trình con. Không dừng container: lab dùng chung cho mọi bài đang chạy. Cái không thử được theo cách này là việc kho tự khởi động lại và phục hồi dữ liệu của nó.
- Bốn bài mang thêm tag `e2e` nên `make test-integration` không chạy chúng; CI chạy `make e2e` ở một job riêng, song song.
- Lab chưa dựng thì mỗi bài hỏng với dòng `KHÔNG CHẠY`, không bỏ qua: lượt không thử gì không được hiện màu xanh. Lượt đêm (`.github/workflows/nightly.yml`) chạy 1.000 điểm chia 4 phần song song, hạt giống theo ngày và phần, giữ log khi hỏng. Một phần 250 điểm mất 19 tới 21 phút (đo ngày 25/12/2026 trên runner GitHub, và trên máy dev 20 luồng chạy cả bốn phần cùng lúc); job CI chừng 22 phút, hạn 180 phút.

### 3.13 Quét đầu ra

Chuỗi mồi: tên người dùng, IP, mật khẩu trong dòng log, token nguồn, token API, mật khẩu trong DSN, mật khẩu ClickHouse. Nơi quét: stdout và stderr của mọi tiến trình ở mức `debug`, `/metrics`, thân mọi phản hồi lỗi, `rule_state.last_error`, `rule_gaps.reason`, và trường `error` của bản tin trong `ingest.raw.dlq`, `events.norm.dlq` (phần còn lại của bản tin giữ bản ghi gốc, đúng việc của nó). Mỗi mồi được tìm cả nguyên văn lẫn dạng base64 ở ba độ lệch, vì `slog` viết `[]byte` ra JSON thành base64. Trường `instance` của thân `problem+json` chép đường dẫn mà chính người gọi gửi, nên đúng bản chép đó được bỏ trước khi quét.

Chạy cả đường lỗi: parser panic, luật panic, kho từ chối dòng, PostgreSQL từ chối cảnh báo, PostgreSQL bị cắt, sai mật khẩu của cả hai kho. Parser panic và luật panic không tạo được từ ngoài, nên `app` có thêm `WithParser` và `WithRuleEvaluator`, chỉ test dùng, như `WithKafkaDial`. Mỗi đường lỗi phải để lại bằng chứng đã chạy (metric hay câu lỗi), không thì bài hỏng. Một ca cố ý ghi mồi ra, và bộ quét **phải** bắt được. Bài chạy trong `make e2e`.

## 4. Dữ liệu

Migration `migrations/postgres/siem/00004_canh_bao_luat.sql`, đã áp thử dưới role `siem_migrate`:

```sql
-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF to_regclass('siem.alerts') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM siem.alerts) THEN
            RAISE EXCEPTION 'siem.alerts holds rows; this migration replaces the table and would drop them';
        END IF;
    END IF;
END
$$;
-- +goose StatementEnd
DROP TABLE IF EXISTS siem.alert_signals;
DROP TABLE IF EXISTS siem.alerts;

CREATE TABLE siem.alerts (
    alert_id         text PRIMARY KEY CHECK (alert_id ~ '^[0-9a-f]{64}$'),
    rule_id          text NOT NULL,
    rule_version     integer NOT NULL,
    rule_name        text NOT NULL,
    severity         smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
    rule_query       text NOT NULL,
    entity_fields    text[] NOT NULL CHECK (cardinality(entity_fields) BETWEEN 1 AND 2),
    entity_values    text[] NOT NULL CHECK (cardinality(entity_values) = cardinality(entity_fields)),
    entity_truncated boolean NOT NULL DEFAULT false,
    window_start     timestamptz NOT NULL,
    window_end       timestamptz NOT NULL CHECK (window_end > window_start),
    event_count      bigint NOT NULL CHECK (event_count > 0),
    first_event_time timestamptz NOT NULL,
    last_event_time  timestamptz NOT NULL,
    source_ids       text[] NOT NULL CHECK (cardinality(source_ids) > 0),
    status           text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'acknowledged', 'closed')),
    verdict          text CHECK (verdict IN ('true_positive', 'false_positive', 'benign')),
    note             text NOT NULL DEFAULT '',
    acknowledged_at  timestamptz,
    closed_at        timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CHECK ((status = 'closed') = (verdict IS NOT NULL)),
    CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
CREATE INDEX alerts_recent_idx ON siem.alerts (created_at DESC, alert_id DESC);
CREATE INDEX alerts_status_idx ON siem.alerts (status, created_at DESC, alert_id DESC);

CREATE TABLE IF NOT EXISTS siem.rule_state (
    rule_id       text PRIMARY KEY,
    rule_version  integer NOT NULL,
    covered_until timestamptz NOT NULL,                  -- mốc, theo ingest_time
    next_run_at   timestamptz NOT NULL DEFAULT now(),
    lease_owner   text,
    lease_until   timestamptz,
    lease_epoch   bigint NOT NULL DEFAULT 0,
    started_at    timestamptz,                           -- còn khi đổi chủ: lần trước dừng giữa chừng
    crashes       smallint NOT NULL DEFAULT 0,
    timeouts      smallint NOT NULL DEFAULT 0,
    disabled_at   timestamptz,
    last_ok_at    timestamptz,
    last_error    text                                   -- loại lỗi, không bao giờ nội dung log
);

CREATE TABLE IF NOT EXISTS siem.rule_gaps (
    rule_id    text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('ingest_range', 'event_window')),
    from_time  timestamptz NOT NULL,
    to_time    timestamptz NOT NULL CHECK (to_time > from_time),
    reason     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, kind, from_time, reason)
);

-- Không tiến trình nào xoá cảnh báo, trạng thái luật hay khoảng hở: xoá một khoảng hở là giấu một chỗ mù.
REVOKE DELETE ON siem.alerts, siem.rule_state, siem.rule_gaps FROM siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.rule_gaps;
DROP TABLE IF EXISTS siem.rule_state;
DROP TABLE IF EXISTS siem.alerts;
```

Kho sự kiện không đổi lược đồ; chỉ hồ sơ tài khoản đọc đổi (mục 3.2).

**Cấu hình mới:** `api.listen_addr`, `api.token`, `api.postgres_dsn` (thay `alertcase.*`); `jobs.rules_dir` (`content/rules`), `jobs.clickhouse_user` (`siem_reader`), `jobs.clickhouse_password`; `instance`.

## 5. Trần

| Trần | Giá trị | Chạm thì | Số từ đâu |
|---|---|---|---|
| Câu; độ sâu; số nút; số lệnh; trường `by`; `stats` | 8 KiB; 64; 256; 25; 4; 1 | Lỗi biên dịch | LLD 01, ADR-0033 |
| Dòng Go quét mỗi câu | 1.000.000 | `stats`: lỗi. Danh sách: cờ "chưa đủ" | LLD 01; đoán |
| Số nhóm | 100.000 | Giữ nhóm lớn nhất, cờ "chưa đủ" | LLD 01 |
| Thời gian; bộ nhớ; tràn ra đĩa một câu | 30 s (client 40 s); 4 GB; 2 GB | `LimitError` | Đo ở báo cáo |
| Dòng `siemctl query` in | 100 | Cờ "chưa đủ" | Kế hoạch |
| Luật mỗi bản cài; cỡ một tệp luật | 200; 64 KiB | `jobs` không khởi động | Đoán |
| Cửa sổ; chu kỳ luật | 1 phút–24 giờ; 10 giây–24 giờ | Tệp bị từ chối | LLD 01; đoán |
| Luật chạy cùng lúc mỗi `jobs` | 4 | Luật khác chờ nhịp sau | Đoán: 4 × 4 GB là trần xấu nhất |
| Nhịp; quyền chạy; gia hạn | 5 s; 30 s; 10 s | | ADR-0027 |
| Khoảng lùi; lệch đồng hồ | 2 phút; 5 s | Không dời mốc | ADR-0027 |
| Cửa sổ cũ; chạy bù; một khúc bù | 96 giờ; 72 giờ; 1 giờ | Khoảng hở | ADR-0027; khúc 1 giờ là đoán |
| Cửa sổ mỗi lần chạy | Không trần riêng; tối đa 96 giờ / cửa sổ | Lần chạy dài, quyền được gia hạn | 45 ms mỗi cửa sổ 5 phút ở 3,6 triệu sự kiện |
| Cảnh báo mỗi lần chạy | 2.000 | Khoảng hở | ADR-0034 |
| Lần quá hạn liên tiếp | 3 | Ngắt luật, báo động | ADR-0027 |
| Lùi sau khi sập | 0; 5 phút; 30 phút; 6 giờ | | ADR-0041 |
| Giá trị thực thể lưu | 1.024 byte | Cắt, cờ | Đoán |
| API `limit`; con trỏ; thân `close`; `note` | 1–500; 1 giờ; 8 KiB; 4 KiB | 400 | |
| Kết nối syslog cùng lúc (TD-29) | 1.024, kể cả đang bắt tay | Kết nối mới chờ ở hàng đợi của hệ điều hành; `siem_syslog_connections` đứng ở 1.024 | Cùng số với cửa HTTP nhưng đếm riêng, để kết nối chưa xác thực của cửa này không lấy chỗ của cửa kia. Chung cho mọi nguồn (TD-33) |

Trần là hằng trong mã, chưa phải cấu hình.

## 6. Khi lỗi

| Tình huống | Người dùng thấy | Bên trong |
|---|---|---|
| ClickHouse chết, `siemctl query` | Lỗi, thoát 1, không bảng nào | Lỗi giữa chừng cũng vứt phần đã đọc |
| ClickHouse chết, `jobs` | Không cảnh báo mới | Giữ mốc, thử lại; sống lại thì bù; quá 72 giờ thành khoảng hở |
| PostgreSQL chết | API 503; không cảnh báo mới | Lần chạy huỷ khi hết gia hạn; `ingest` không ảnh hưởng (INV-15) |
| Sai mật khẩu ClickHouse | Lỗi hạ tầng | Offset và mốc đứng yên, báo động; không tiến trình nào dừng |
| `jobs` chết giữa lần chạy | Trễ tối đa khoảng 35 giây (đặt `instance` thì vài giây) | Bản khác hay chính nó nhận, chạy lại; khoá cảnh báo chặn trùng |
| `jobs` đứng hình rồi tỉnh | Không gì | Thế hệ cũ: ghi trúng 0 dòng (INV-14) |
| Đồng hồ lệch quá 5 giây | Cảnh báo dừng tăng | Mốc đứng, `result="clock_skew"` |
| Tệp luật sai | `jobs` không khởi động, nêu tệp và khoá | |
| Một luật làm sập `jobs` | Luật đó lùi dần; luật khác vẫn chạy | ADR-0041 |
| Một luật quá hạn 3 lần | Luật bị ngắt; `rule status` và metric báo | Tăng `version` để chạy lại |

## 7. Quan sát

| Metric | Nhãn | Ý nghĩa |
|---|---|---|
| `siem_detect_runs_total` | `rule`, `result` = `ok`, `error`, `timeout`, `limit`, `lost_lease`, `clock_skew`, `panic` | |
| `siem_detect_run_seconds` | `rule` | histogram |
| `siem_detect_mark_age_seconds` | `rule` | `now() − covered_until`, mọi bản đều xuất, đọc ở mỗi nhịp |
| `siem_detect_gaps_total` | `rule`, `reason` | |
| `siem_detect_rule_disabled` | `rule` | 0 hay 1 |
| `siem_alerts_total` | `rule`, `outcome` = `created`, `updated`, `returned` | `returned`: đã nhận mà thêm nguồn, về "mới" (ADR-0047) |
| `siem_detect_store_errors_total` | `kind` | Lần chạy hỏng vì kho sự kiện, theo loại lỗi của `chquery` (`authentication_failed`, `access_denied`, `network`…). Chỗ đặt báo động khi sai mật khẩu |
| `siem_syslog_connections` | | gauge, tính cả kết nối đang bắt tay; thay `siem_ingest_connections` của giai đoạn 0 |

Log: lần chạy ở DEBUG; khoảng hở WARN; ngắt luật ERROR; cảnh báo mới INFO kèm `rule_id`, `alert_id`. **Không log giá trị thực thể hay câu chứa nội dung log** (T-17).

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| `internal/query` (mới) | Cú pháp, kiểm, cây câu | 15 |
| `internal/query` | Bộ tính Go, `Run`, trần | 16 |
| `internal/storage`, `chquery`, `accounts.sql` | Dịch lọc, quét, thoát tham số, phân loại lỗi đọc | 17 |
| `internal/storage` | Gom hai tầng; bài so hai đường | 18 |
| `internal/siemctl` | `query` | 19 |
| `internal/alert`, `internal/api` (mới), `internal/alertcase` (xoá), `app`, `config`, migration 00004 | Target `api` thay `alert-case`: bảng mới, upsert, danh sách | 20 |
| `internal/api`, `internal/alert` | Chi tiết, `reason`, nhận, đóng | 21 |
| `internal/detect` (mới), `content/rules`, `siemctl rule validate` | Tệp luật | 22 |
| `internal/detect`, `app` | `jobs` giữ quyền, dời mốc, `rule status` | 23 |
| `internal/detect` | Tính cửa sổ, ghi cảnh báo và mốc | 24 |
| `internal/detect` | Chạy bù, khoảng hở, ngắt, sập và lùi (ADR-0041) | 25 |
| `platform/kafkax`, `config`, `detect` | Khoá `instance` | 26 |
| `internal/e2e`, `app`, `Makefile` | `make e2e`, bốn bài qua cửa thật | 27 |
| `internal/e2e` | Điểm giết đặt tên | 28 |
| `internal/e2e`, `.github/workflows/nightly.yml` | Giết ngẫu nhiên, 1.000 điểm mỗi đêm | 29 |
| `internal/ingest` | Trần kết nối syslog (TD-29) | 30 |
| `internal/e2e`, tài liệu | Quét đầu ra; đóng giai đoạn | 31 |

Cây xanh sau mỗi ticket. `make docs-check` canh bảng target và gói của `kien-truc.md`, nên ticket 20 và 22 sửa bảng đó trong cùng commit.

## 9. Test

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| Bảng ngữ nghĩa | `TestSemantics_INV08`, mỗi dòng mục 3.1 một ca | 15, 16 |
| Câu sai, câu quá to | `TestLimits_INV10_T08`; `FuzzCompile`, `FuzzRoundTrip` | 15, 16 |
| Tốc độ lọc | `BenchmarkMatch` | 16 |
| Tham số chuỗi độc | `TestFilter_ParamEscaping_INV08` trên ClickHouse thật | 17 |
| Sai mật khẩu kho khi đang ghi | `TestSink_PasswordChanged_Nano1` | 17 |
| Hai đường như nhau | `TestTwoPaths_INV08`: 10.000 câu, dữ liệu có trường thiếu, chữ hoa, `007`, Unicode, `'`, `\`, tab, trùng (cả trùng khác giờ); đáp án chuẩn là `query.Run` trên kho trong bộ nhớ, so với Go lọc trên câu quét và ClickHouse gom; in hạt giống. Quá 5 phút trong CI thì mỗi push 1.000, đêm 10.000 | 18 |
| Kho chết | `TestQuery_StoreDown_Nano12_INV06`; `siemctl` thoát 1 | 19 |
| Cảnh báo | `TestAlert_CountOnlyGrows_INV05`, `TestAlert_SourcesUnion`, `TestAlert_NulInEntity_Nano9_T26`, `TestAlert_LongEntity`, `TestConsumerGroups_Frozen` | 20 |
| API | `TestAPI_Golden_F08`, `TestAPI_EvilStrings_T04`, `TestAPI_CursorOtherFilter`, `TestAPI_CloseTwice` | 20, 21 |
| Tệp luật | `TestRuleFile_UnknownKey`, `TestRuleFile_Unsupported`, `TestRuleFile_LessThanRejected` | 22 |
| Quyền chạy | `TestLease_Synctest` (gồm nhả quyền, mất quyền, gia hạn); `TestLease_TwoInstances` trên PostgreSQL thật | 23 |
| Một lần chạy | `TestRule_LateEvents_INV07` (trễ 1 giờ, 25 giờ); `TestRule_FrozenWorker_INV14`; `TestRule_EmptyEntityStillAlerts`; `TestRule_ClockSkew10s`; `TestQuery_OneConnection_Nano24` | 24 |
| Hỏng và lùi | `TestRule_Down80h_INV06`; `TestRule_CrashBackoff_Nano14_T16`; `TestRule_InnocentNotDelayed`; `TestRule_RepeatedFailureIsVisible_Nano9`; `_T16` luật hỏng cạnh luật tốt; `TestRule_TooManyResults_T43` | 25 |
| Tên cố định | SIGKILL rồi bật lại, đọc tiếp dưới 10 giây; hai tiến trình trùng tên thì một thoát | 26 |
| Qua cửa thật | `TestE2E_BruteForce_F07`, `TestE2E_ClickHouseDown_F04`, `TestE2E_PostgresDown_INV15`, `TestE2E_KafkaStartsLate` | 27 |
| Giết | `TestKill_Points_INV01`, `TestRule_KillEveryStep_INV05` (13 điểm đặt tên); `TestChaos_F15` | 28, 29 |
| Trần syslog | Kết nối thứ n+1 chờ; đóng một thì vào | 30 |
| Đầu ra | `TestOutputs_NoCanary_F11_T17` | 31 |

Ba bài cần thời gian thật (đứng hình, khởi động Kafka muộn, giết) chạy song song với gói khác.

## 10. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| Luật chạy bằng Go trên dòng quét | Đúng nhưng đọc mọi dòng về; 3,6 triệu dòng một giờ. Gom trong kho mất 45 ms một cửa sổ |
| Một câu gom mọi cửa sổ bị chạm một lần | Nhanh hơn khi có nhiều cửa sổ, nhưng đẩy trạng thái của mọi cửa sổ vào một câu, và khó quy trần cho từng cửa sổ. Xem lại khi đo thấy chậm |
| `HAVING n >= ngưỡng` trong SQL | Ít dòng trả về hơn, nhưng thêm một chỗ hai đường có thể khác nhau. Chưa cần |
| Ghép hằng vào SQL sau khi tự thoát | Một lỗi thoát là một lỗ tiêm SQL; tham số phía máy chủ vẫn phải thoát, nhưng không thể thành mã |
| Lưu `reason` trong bảng | Sửa mẫu câu thì cảnh báo cũ giữ câu cũ; mọi mảnh đã có trong cột |
| Lùi ngay từ lần sập đầu (ADR-0034 nguyên văn) | Giết một `jobs` là luật đang chạy nghỉ 5 phút |
| Không đếm sập khi tiến trình bị giết | Không phân biệt được "bị giết" với "luật làm sập" |
| Đếm sập mà không cho luật nghi chạy một mình | Một luật xấu làm mọi luật đang chạy cùng lúc bị lùi theo |
| Luật hỏng thì bỏ qua, luật khác vẫn chạy | Một điểm mù mà người viết tưởng đang được canh. Đổi lại, sai tệp thì không khởi động: xem mục 12 |
| Điểm giết bằng proxy ngoài tiến trình | Proxy không giết được tiến trình đúng lúc: nó phải ra tín hiệu từ ngoài, và gói đã đi tiếp |
| Giết theo đồng hồ | Không chạy lại được, và hiếm khi rơi đúng khe |
| `jobs` ghi mốc ở ClickHouse (materialized view) | ADR-0006 đã bị thay; không có giao dịch cùng cảnh báo |

## 11. Nợ và việc còn mở

- **TD-15** (đợt vắt qua ranh giới cửa sổ) sinh ở đây, trả ở giai đoạn 3 cùng thời gian nguội.
- **TD-16** (luật "ít hơn N"): **đề xuất không sinh**, vì tệp luật từ chối chúng.
- **TD-30** (dòng không giờ bị gửi lại đếm ở hai cửa sổ): **đề xuất dời sang 3A.5**, khi thời gian nguội chặn cảnh báo thứ hai.
- **TD-04** không đổi ở giai đoạn này: con trỏ phân trang của API chết theo tiến trình, và hai bản `api` sau cân bằng tải không đọc được con trỏ của nhau. Trả ở giai đoạn 3A ([LLD 08](08-tim-kiem.md) mục 3.1).
- Đo khi có số thật: lần chạy bù nhiều cửa sổ; 4 luật cùng lúc trên một máy đang nhận log.

## 12. Cần ddevtk xem

Các chỗ dưới đây người viết tự chọn, hoặc khác điều đã duyệt trước đó. ddevtk chấp nhận cả chín ngày 25/12/2026.

| # | Chỗ | Được | Cái mất |
|---|---|---|---|
| A | [ADR-0041](../adr/0041-luat-lam-sap-jobs.md): lần sập đầu chạy lại ngay, luật nghi chạy một mình | Giết một `jobs` thì luật chạy lại trong khoảng 35 giây, đúng ADR-0027 | Một luật hỏng làm sập `jobs` **hai** lần trước khi bị lùi, không phải một |
| B | Tệp luật sai thì không khởi động | Không bao giờ có luật im lặng không chạy | Với `-target=all`, sai một chữ trong luật là **cả việc nhận log cũng không chạy** sau khi khởi động lại. Chạy `siemctl rule validate` trước |
| C | Luật chỉ được "ít nhất N" (`>`, `>=`) | Không báo sai trên cửa sổ đang mở | Tới giai đoạn 3 không viết được luật kiểu "máy này ngừng gửi log" |
| D | Quá hạn hay quá bộ nhớ: giữ mốc, ba lần thì **ngắt luật** | Không bỏ dữ liệu khi lỗi có thể do kho quá tải | Kho quá tải kéo dài có thể ngắt nhiều luật cùng lúc; bật lại là sửa `version` trong từng tệp |
| E | Phase này chưa có `unmapped.*`, ký tự đại diện, tìm toàn văn | Cú pháp chốt nhỏ, thêm sau không đổi nghĩa | Trường parser không biết thì chỉ tìm được bằng `raw_data=` nguyên cả dòng |
| F | `group.instance.id` chỉ khi đặt `instance` | Hai tiến trình cùng máy không đá nhau | Bản cài không đặt thì sau khi sập, `normalizer` và `event-sink` chờ 45 giây |
| G | TD-30 dời sang 3A.5 | Không làm kho tra cứu trên đường nhận | Tới 3A.5, dòng không giờ bị gửi lại có thể bị đếm ở hai cửa sổ |
| H | Thêm `siemctl rule status` và `rule validate` | Thấy được khoảng hở; kiểm luật trước khi khởi động | Thêm việc ở ticket 22, 23 |
| I | Giết ngẫu nhiên chạy lại được **kịch bản**, không phải thứ tự xen kẽ | Đơn giản, không sửa mã sản phẩm | Có lỗi đêm thấy mà máy ddevtk chạy lại không ra ngay |
