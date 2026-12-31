# LLD 08. Khoá API, tìm kiếm và ngôn ngữ truy vấn

**Trạng thái:** Đã duyệt theo uỷ quyền ddevtk ngày 27/12/2026 ([quy trình](../quy-trinh-ky-thuat.md) mục 2.4). Mục 12 ghi những chỗ người viết tự chọn.

**Thuộc giai đoạn:** [giai đoạn 3A](../ke-hoach/giai-doan-3a.md), đợt 2: các lát 3A.1c, 3A.4, 3A.6b. **Spec:** [.scratch/giai-doan-3a/spec.md](../../.scratch/giai-doan-3a/spec.md). **Ticket:** 12 tới 26 trong [.scratch/giai-doan-3a/issues/](../../.scratch/giai-doan-3a/issues/).

**Thay đổi 28/12/2026 (ticket 24):** mục 3.9 viết điều kiện giờ của câu xét trên khoá sắp xếp, nói rõ bất biến trừ dòng không ghi giờ, và thêm số đo; mục 9 thêm tên test.

**Thay đổi 28/12/2026 (ticket 23):** mục 3.8 phần câu gom viết lại theo mã: mỗi sự kiện tính một lần theo bản mới nhất, kho gom `stats`, `top`, `rare`, `timechart`, `chart`, Go tính mốc ngày; `eval` chưa đẩy được (TD-52). Mục 3.7: ô từ một ngày bắt đầu ở giây đầu tiên của ngày. Câu có hai `sort` không còn được kho xếp hộ; mục 9 thêm tên test.

**Thay đổi 28/12/2026 (ticket 22):** mục 3.8 viết lại theo mã: ba mức đúng, từng phép so được đẩy, câu danh sách đọc từng đợt, `sort` nào kho xếp hộ, `tail` vì sao không đẩy; mục 9 thêm tên test.

**Thay đổi 28/12/2026 (ticket 21):** mục 3.7 thêm những chỗ chốt khi làm sáu lệnh gom (tên cột, chọn nhóm nào khi quá trần, trần bộ nhớ 256 MiB, đường của `timechart` và `chart`, `bin`, luật chỉ dùng `stats count()`); mục 3.2 thêm mã `limit-buckets`; mục 5 và 9 thêm trần và tên test.

**Thay đổi 28/12/2026 (ticket 20):** mục 3.7 thêm những chỗ chốt khi làm tám lệnh trên từng dòng (giới hạn đối số, cờ `sort` chỉ bật khi bước sau dùng hết, trần byte của `sort` và `tail`, `stats` sau một lệnh đã bỏ bớt dòng là lỗi).

**Thay đổi 28/12/2026 (ticket 19):** mục 3.6 thêm những chỗ bảng không nói hết: đặt tên cột, `where` với hàm, `Plan` mang lệnh trước và sau `stats`, luật chưa dùng được `eval` và hàm đọc giờ.

**Thay đổi 28/12/2026 (ticket 17):** mục 3.10 viết lại theo mã: nút chỉ gửi mã cảnh báo, ba chỗ câu ra dư, điều kiện giờ tròn phải viết rõ, trang sự kiện hiện gì.

**Thay đổi 28/12/2026:** bản đầu.

Đọc [kế hoạch 3A](../ke-hoach/giai-doan-3a.md) và [ADR-0033](../adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md) trước. Kế hoạch nói **làm gì và vì sao**; tài liệu này nói **làm thế nào**, và ghi số đã đo.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` liên quan (mục 1)
- [x] 2. Phương án đã loại, kèm lý do (mục 10)
- [x] 3. Hợp đồng đã chạy thử: DDL ở mục 4 và SQL ở mục 3 đã chạy trên PostgreSQL 18.7 và ClickHouse 26.8 (mục 3.0)
- [x] 4. Trình tự có nhánh lỗi; mỗi phụ thuộc chết hoặc chậm thì sao (mục 3.3, 6)
- [x] 5. Danh tính lấy từ đâu (mục 3.1); T-54, T-55 đã vào [mô hình đe doạ](../mo-hinh-de-doa.md)
- [x] 6. Mọi trần có số và có hành vi khi chạm (mục 5)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test, gồm ca hỏng (mục 9)
- [x] 9. Chuyển đổi từ mã hiện có (mục 8)
- [x] 10. Việc còn mở không chặn mã (mục 11)
- [x] 11. Không cần ADR mới, không chọn cách yếu hơn điều đã chốt lúc grill (mục 12)

## 1. Phạm vi

**Mục tiêu:** script có khoá API của riêng nó; người trực gõ câu ở `/search`, thấy tiến độ, huỷ được, đọc kết quả, và từ một cảnh báo bấm ra đúng log gốc; đủ 16 lệnh và mọi hàm của ADR-0033 dành cho 3A; câu gom cả ngày trên 86 triệu sự kiện dưới 3 giây mà đúng từng đơn vị.

**Không làm ở đây:** bảng tra, truy vấn con, `join` (3B, giai đoạn 6); luật vào PostgreSQL (3A.5); trang quản lý khoá trên web (đợt 3); đếm nhanh ở kiểu `cluster` (giai đoạn 4).

| Mã | Đợt này giữ nó thế nào |
|---|---|
| INV-06 | Câu hỏng, kho chết, kết quả mất đều có trạng thái và lý do; không bao giờ là bảng rỗng |
| INV-08 | Bộ tính bằng Go là chuẩn; phần đẩy xuống kho có test so hai đường |
| INV-09 | Khoá API tra chủ và vai trò ở mỗi yêu cầu; kết quả lưu kèm phạm vi và kiểm lại lúc đọc |
| INV-10 | Bảng trần ở mục 5 |
| INV-11 | Mọi phép đếm theo `event_id` khác nhau; đếm dòng chỉ ở giờ đã xét (mục 3.9) |
| NFR-17 | Tìm kiếm có tài khoản ClickHouse và trần riêng (mục 3.2) |
| NFR-21 | Đẩy gom và đếm nhanh; đo bằng `make bench-search` |
| T-25, TD-04 | Token tĩnh bỏ hẳn |

## 2. Chạy thử khi xong

Kết quả là dự kiến, chưa chạy.

```sh
make lab-up && make migrate && make build && make run
eval "$(make -s lab-env)"
bin/siemctl apikey create script-1 -user admin-1 -perm events.search -expires-in 90d
# Khoá (chỉ hiện một lần): sgk_…
export SIEM_API_KEY=sgk_…
bin/siemctl query -from -15m '* | stats count() by source_id'
# source_id  count
# bastion    1204
# đường tính: clickhouse
bin/siemctl audit list -last 1          # events.search, người làm key:admin-1/script-1, nguyên câu
xdg-open http://localhost:8086/search
bin/siemctl apikey revoke script-1 -user admin-1
bin/siemctl query -from -15m '*'         # 401
```

## 3. Thiết kế

### 3.0 Đã đo ngày 28/12/2026

Trên laptop này (i7-12700H, 20 luồng, 38 GB RAM, NVMe), ClickHouse 26.8.62.8 và PostgreSQL 18.7 của lab. Dữ liệu 86,4 triệu sự kiện của một ngày, 5 nguồn, 50.000 IP, 2.000 tên người, 100.000 dòng cuối là bản trùng của 100.000 dòng đầu; dựng bằng `scripts/bench-search-data.sh load`, xoá bằng `scripts/bench-search-data.sh drop`; chiếm 9,98 GiB (124 byte một dòng). Bộ 20 câu của NFR-21 ở `test/benchsearch/queries.tsv`. "Kiểu một máy" là câu chạy với 800 MB, tràn ra đĩa từ 400 MB, 4 luồng.

**Regex (phép thử 3).** 10.000 chuỗi có dấu, 1.298 chuỗi có byte hỏng, 5.000 mẫu ngẫu nhiên. Cách dịch ở mục 3.8.

| Câu hỏi | Số | Đổi gì |
|---|---|---|
| Go và ClickHouse có cùng ý kiến chuỗi nào là UTF-8 hỏng không | Giống hệt | Lọc được dòng hỏng bằng `isValidUTF8` |
| Viết nguyên mẫu, hay bọc `(?:…)` | ClickHouse trả **thiếu** 7.667 dòng với mẫu kiểu `😀*?`: lỗi ở bộ tối ưu của nó | Bọc `(?-s)(?:MẪU)\|[^\x00-\x{10FFFF}]`: 0 dòng thiếu trên chuỗi UTF-8 đúng |
| `\B` | ClickHouse khớp giữa các byte của một chữ, Go không | Mẫu có `\B` không đẩy xuống |
| Chuỗi có byte hỏng | ClickHouse thiếu 1.200 tới 2.100 lần khớp mỗi lượt | Đẩy `match(…) OR NOT isValidUTF8(x)`; Go xét lại |

**Từ đứng một mình.** `hasToken(lower(raw_data), w)` so với bộ tách từ viết bằng Go (byte của từ là chữ, số ASCII và mọi byte từ `0x80`): 600 từ, 0 lệch, kể cả chuỗi byte hỏng. `EXPLAIN` cho thấy `hasToken` dùng chỉ mục chữ `idx_raw` (10.701 còn 8.637 granule), còn `position` và `match` thì không.

**Câu danh sách, cả ngày.**

| Dạng câu | Số | Đổi gì |
|---|---|---|
| Dạng đang có: `ORDER BY time DESC, event_id DESC LIMIT 1 BY event_id LIMIT 101` | `status_id=2`: lỗi hết bộ nhớ ở 3,73 GiB; từ `failed`: 3,60 GiB | Bỏ `LIMIT 1 BY`, Go bỏ trùng |
| `ORDER BY time DESC, event_id DESC LIMIT 300` | Lọc cột 74 ms, từ 72 ms, regex 128 ms, không khớp dòng nào 3,2 s (13 GB đọc); kiểu một máy 220 ms, 230 ms, 1,2 s | Dùng dạng này |
| Gom đúng `GROUP BY khoá, event_id` cả ngày | Theo IP: quá 30 s; kiểu một máy: hết bộ nhớ | Không dùng được ở cỡ này: phải đếm nhanh |
| Đếm dòng `GROUP BY src_ip` | 740 ms, 234 MiB; kiểu một máy 547 ms, 54 MiB | |

**Đếm nhanh** (mục 3.9).

| Câu | Số (kiểu một máy) |
|---|---|
| Tìm bản trùng của dòng mới nhận (5 phút dữ liệu) trên cả ngày | 527 ms, 55 MiB |
| Đếm theo nguồn: giờ sạch đếm dòng, giờ còn lại bỏ trùng | 774 ms, 340 MiB |
| Đếm theo IP, cùng cách | 1,36 s, 382 MiB |
| `timechart` theo giờ có lọc, cùng cách | 1,40 s, 332 MiB |

**Ghép đường ghi (phép thử 10).** Lab, 4 câu gom nặng cùng lúc, nhận khoảng 1.000 sự kiện mỗi giây, câu luật mỗi 2 giây: đỉnh bộ nhớ ClickHouse 3.198 MiB (nghỉ 639), câu luật 95% dưới 214 ms (nghỉ 19 ms), câu tìm 50% 8,3 s, không lỗi nào. ClickHouse bị ép 3 GiB, 2 câu với trần kiểu một máy: đỉnh 882 MiB, câu luật 95% dưới 25 ms (nghỉ 18 ms), đường ghi không đổi. Trần của kế hoạch giữ nguyên.

**Hợp đồng.** DDL ở mục 4 chạy hai lượt trên PostgreSQL 18.7 rồi thử quyền bằng đăng nhập thật của `siem_app`, `siem_api`. SQL nhận câu, hết quyền chạy, dọn kết quả đã chạy bằng `siem_api`. Giết PostgreSQL bằng `SIGKILL`: bảng kết quả `UNLOGGED` rỗng, bảng câu tìm còn nguyên. `jsonb` từ chối `\u0000`, nên trang kết quả lưu dạng `bytea`. Tài khoản ClickHouse thử với profile ở mục 3.2: ghi, đọc database khác, đổi `readonly`, nâng trần bộ nhớ đều bị từ chối; quá bộ nhớ ra `MEMORY_LIMIT_EXCEEDED`, quá số câu ra `TOO_MANY_SIMULTANEOUS_QUERIES`. Dòng kiểm toán mang một câu 8 KiB toàn ký tự điều khiển thành 49.230 byte JSON, vượt trần 16 KiB đang có.

### 3.1 Khoá API

**Dạng.** `sgk_` cộng 32 byte ngẫu nhiên viết base64url, 47 ký tự, như token nguồn. Kho giữ SHA-256 của cả chuỗi. Khoá hiện đúng một lần lúc tạo.

**Lệnh** (tài khoản quản trị, mỗi lệnh đổi dữ liệu một dòng kiểm toán `apikey.create`, `apikey.revoke`, vật là `<login>/<tên>`):

```text
siemctl apikey create <tên> -user <login> -perm <quyền> [-perm …] -expires-in <1h … 365d>
siemctl apikey list [-user <login>]
siemctl apikey revoke <tên> -user <login>
```

Từ chối khi: tên sai dạng `^[a-z][a-z0-9._-]{1,63}$` hay trùng trong cùng chủ; quyền mà chủ không có lúc này; không khai `-perm` hay `-expires-in`; hạn quá 365 ngày. Đơn vị `-expires-in` là `h` và `d`.

**Lúc chạy**, một câu SQL, đã chạy:

```sql
SELECT k.key_id, k.name, k.permissions, k.last_used_at, u.user_id, u.login,
       r.role_id, r.permissions, r.source_ids, r.builtin
FROM siem.api_keys k
JOIN siem.users u ON u.user_id = k.owner_id
JOIN siem.roles r ON r.role_id = u.role_id
WHERE k.token_sha256 = $1 AND k.revoked_at IS NULL AND k.expires_at > now() AND u.disabled_at IS NULL
```

`Principal` của khoá: `Actor` là `key:<login>/<tên>`, `UserID` và `Scope` là của chủ, quyền là **phần giao** của quyền ghi trên khoá và quyền hiện tại của vai trò, `TimeZone` rỗng (REST in UTC). `last_used_at` chỉ ghi khi đã cũ quá một phút, để mỗi yêu cầu không thành một lần ghi.

**HTTP.** Đường `/v1/…` có header `Authorization` thì chỉ xét khoá, sai là 401 chung một câu, không thử cookie; không có header thì xét phiên như web. PostgreSQL chết: 503, không phải 401.

**Ví dụ:** `truc-1` (vai trò `analyst`) có khoá `script-1` quyền `{events.search, alerts.read}`. Quản trị đổi `truc-1` sang `viewer`, rồi bớt nguồn còn `bastion`: yêu cầu kế của `script-1` chạy với quyền `{events.search, alerts.read}` ∩ quyền `viewer`, chỉ nguồn `bastion`. `siemctl user disable truc-1`: 401.

**Khoá ký con trỏ** dẫn xuất từ khoá bản cài: `hkdf.Key(sha256.New, installKey, nil, "siem-go cursor v1", 32)` của `crypto/hkdf`, đưa vào `HandlerConfig.CursorKey`. `api` không khởi động khi thiếu `SIEM_INSTALL_KEY`, và nói tên biến. Bản `api` nào cũng đọc được con trỏ của bản kia.

**Bỏ token tĩnh.** `api.token` và `SIEM_API_TOKEN` không còn tác dụng. Còn khai thì `api` in một dòng cảnh báo lúc khởi động: "api.token is no longer used; create a key with siemctl apikey create and remove it". `deploy/single/compose.yaml` bỏ secret đó, `up.sh` không sinh nó nữa. `git grep api_token -- . ':!docs' ':!.scratch'` rỗng. `scripts/single-check.sh` tạo người và khoá bằng `siemctl` rồi gọi `/v1/alerts`.

**Quyền theo cột trên cảnh báo** (mục 4): `siem_app` hết ghi được `verdict`, `note`, `closed_at`. Nó giữ `status`, `acknowledged_at` vì ADR-0047; hai `CHECK` đang có làm nó không đóng và không mở lại được (đã thử).

### 3.2 Câu tìm chạy nền

**Quyền mới:** `events.search` (`admin`, `analyst`, `viewer`), `audit.read` (`admin`), `searches.cancel_any` (`admin`). Vai trò không xem được nguồn `audit` thì `audit.read` không có hiệu lực, kể cả khi được tick.

**Gói mới `internal/search`** giữ vòng đời: tạo, nhận, chạy, lưu kết quả, dọn, câu đã lưu. Nó là gói duy nhất viết SQL lên `siem.searches`, `siem.search_results`, `siem.saved_searches`. Nó nhận `query.Store` từ `internal/app` (cài bằng `internal/storage`). `api` và `web` import nó. Thêm vào bảng gói của [kien-truc.md](../kien-truc.md) trong ticket 14.

**Tài khoản ClickHouse `siem_search`**, chỉ `SELECT` trên `events`. Profile do `siemctl migrate up` dựng theo `install.profile`:

| Setting | `single` | `lab`, `cluster` |
|---|---|---|
| `readonly` | 2, `CONST` | như trái |
| `max_execution_time` | 30, `MIN 1 MAX 60` (thư viện tự đặt theo hạn của context) | như trái |
| `max_memory_usage` | 800 MB, `MAX` bằng giá trị | 4 GB |
| `max_memory_usage_for_user` | 1,6 GB, `CONST` | 10 GB |
| `max_bytes_before_external_group_by`, `…_sort` | 400 MB | 2 GB |
| `max_threads` | 4 | mặc định |
| `max_concurrent_queries_for_user` | 4, `CONST` | 16 |
| `max_result_rows` | 0 (Go đếm dòng và huỷ) | như trái |

Mật khẩu: `SIEM_PASSWORD_SIEM_SEARCH` cho `migrate`, `SIEM_API_CLICKHOUSE_PASSWORD` cho `api` (`api.clickhouse_user` mặc định `siem_search`). `api` thiếu mật khẩu thì không khởi động. Bản cài một máy đang chạy: `missing-secrets.sh` sinh cả hai.

**Trạng thái.**

```text
queued ──► running ──► done ──► expired (24 giờ, hay bị đẩy khỏi trần 2 GB)
   │          ├──► failed
   │          ├──► canceled
   │          └──► queued   (quyền chạy hết hạn, lần đầu; hay api tắt êm)
   ├──► canceled  (huỷ trước khi chạy)
   └──► failed    (lúc nhận, chủ đã mất quyền)
```

**Tạo** (`POST`): biên dịch câu (sai thì 400, không ghi gì; câu mang byte NUL hay UTF-8 hỏng cũng là câu sai, có `position`, vì PostgreSQL không cất được chúng), tính `now` **một lần** rồi đổi `earliest`, `latest` thành giờ tuyệt đối, kiểm trần hàng chờ, rồi **một giao dịch**: chèn `searches` và dòng kiểm toán `events.search` (vật là mã câu tìm; `detail` có `query`, `earliest`, `latest`). Không kiểm toán được thì không có câu tìm.

**Nhận.** Mỗi `api` có semaphore (kênh dung lượng N) và một goroutine nhận; nó thức khi có câu mới ở chính bản đó và mỗi giây. Một giao dịch:

```sql
SELECT pg_advisory_xact_lock($1);  -- khoá "siem.search.claim": đếm câu đang chạy của một người mới đúng
UPDATE siem.searches SET state = 'running', lease = $2, lease_until = now() + interval '30 seconds',
       attempts = attempts + 1, started_at = coalesce(started_at, now())
WHERE search_id = (
    SELECT q.search_id FROM siem.searches q
    WHERE q.state = 'queued'
      AND (SELECT count(*) FROM siem.searches r WHERE r.state = 'running' AND r.user_id = q.user_id) < $3
    ORDER BY q.created_at, q.search_id FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING search_id, user_id, key_id, query, earliest, latest, attempts;
```

Ngay sau đó tra lại quyền của chủ (và khoá, nếu câu tạo bằng khoá). Mất quyền: `failed`, mã `access-lost`. Còn thì ghi `source_ids` (NULL là mọi nguồn) và `reads_audit` đúng như **lúc chạy**.

**Gia hạn** mỗi giây, bắt đầu **ngay sau khi nhận**, trước cả việc tra quyền chủ: một PostgreSQL treo ở bước đó cũng không giữ chỗ chạy quá hạn quyền. Lần gia hạn có hạn chót là mốc quyền (lấy trước lần gửi thành công gần nhất, theo đồng hồ đơn điệu), nên PostgreSQL treo không giữ được nó:

```sql
UPDATE siem.searches SET lease_until = now() + interval '30 seconds', rows_read = $3, rows_total = $4
WHERE search_id = $1 AND lease = $2 AND state = 'running' RETURNING cancel_requested
```

Không trả dòng nào: quyền chạy đã mất, huỷ context. `cancel_requested`: huỷ context với lý do "người dùng huỷ". Không gia hạn được liên tục 30 giây (PostgreSQL chết): huỷ. Số dòng lấy từ callback tiến độ của `clickhouse-go` (`WithProgress`), cộng dồn qua mọi câu của một lần tìm.

**Kết thúc**, một giao dịch: xoá trang cũ của câu, chèn các trang mới (luôn có trang 0, kể cả khi 0 dòng), ép trần tổng (dưới khoá `siem.search.results`, đẩy câu `done` cũ nhất thành `expired`), rồi `UPDATE … SET state = 'done' … WHERE search_id = $1 AND lease = $2 AND state = 'running'`. 0 dòng thì `ROLLBACK`. Vì vậy một bản `api` đã mất quyền không ghi đè được kết quả của bản đang chạy.

**Mã lỗi** (`error_code`, `error_detail` tiếng Anh, không có nội dung log): `limit-rows`, `limit-time`, `limit-memory`, `limit-groups`, `limit-buckets`, `store-unavailable`, `runner-lost`, `access-lost`, `internal`.

**Dọn**, lúc khởi động rồi mỗi phút ở mọi bản `api` (lặp lại vô hại):

```sql
-- quyền chạy hết hạn: api chạy nó đã chết
UPDATE siem.searches SET
    state = CASE WHEN cancel_requested THEN 'canceled' WHEN attempts >= 2 THEN 'failed' ELSE 'queued' END,
    error_code = CASE WHEN NOT cancel_requested AND attempts >= 2 THEN 'runner-lost' ELSE '' END,
    finished_at = CASE WHEN cancel_requested OR attempts >= 2 THEN now() END,
    lease = NULL, lease_until = NULL
WHERE state = 'running' AND lease_until < now();

-- kết quả quá 24 giờ, hay đẩy tổng quá trần: cũ nhất trước
WITH doomed AS (
    SELECT search_id FROM (
        SELECT search_id, finished_at, sum(result_bytes) OVER (ORDER BY finished_at DESC, search_id) AS total
        FROM siem.searches WHERE state = 'done') s
    WHERE finished_at < now() - interval '24 hours' OR total > $1
), gone AS (DELETE FROM siem.search_results WHERE search_id IN (SELECT search_id FROM doomed))
UPDATE siem.searches SET state = 'expired' WHERE search_id IN (SELECT search_id FROM doomed);

-- dòng câu tìm giữ 7 ngày; câu nguyên văn vẫn còn ở kiểm toán
DELETE FROM siem.searches WHERE created_at < now() - interval '7 days' AND state NOT IN ('queued', 'running');
```

**Tắt êm:** huỷ các câu đang chạy rồi trả chúng về `queued`, `attempts` trừ một: tắt có chủ ý không được tính là một lần chết. Câu đã có lời huỷ thì thành `canceled` chứ không chạy lại. Câu vừa đọc xong đúng lúc đang tắt vẫn được ghi kết quả.

**REST.**

| Yêu cầu | Trả |
|---|---|
| `POST /v1/searches` `{"query","earliest","latest"}` | 202 `{"search_id","state"}` và `Location`. `earliest` mặc định `-24h`, `latest` mặc định `now`; nhận đúng những dạng mốc giờ của mục 3.5. Mốc viết trong câu đè lên mốc của yêu cầu |
| `GET /v1/searches/{id}` | `state`, `query`, `earliest`, `latest`, `created_at`, `finished_at`, `rows_read`, `rows_total`, `path`, `partial`, `warnings`, `lookups[{table,version}]` (chỉ câu đọc bảng tra), `error{code,detail}` |
| `GET /v1/searches/{id}/results?cursor=` | `columns`, `rows` (mảng chuỗi), `next_cursor`, `partial`, `path`; 500 dòng một trang |
| `DELETE /v1/searches/{id}` | 204. Câu đã xong thì không làm gì |
| `GET /v1/searches/{id}/events` | SSE (mục 3.3) |
| `GET`, `POST /v1/saved-searches`; `DELETE /v1/saved-searches/{id}` | Câu đã lưu của mình |

| Lỗi | HTTP |
|---|---|
| Câu sai | 400, `position` (byte), `hint` |
| Đủ hàng chờ | 429, `Retry-After: 5` |
| Không có, của người khác, hay phạm vi nguồn đã bị thu hẹp | 404 |
| Lấy kết quả khi chưa `done` | 409, kèm `state` |
| Đã hết hạn | 410 `expired` |
| `done` mà không còn trang 0 (PostgreSQL sập) | 410 `result-lost`: "kết quả đã mất, chạy lại" |
| PostgreSQL chết | 503 |

Chỉ chủ đọc được câu tìm và kết quả của mình. `searches.cancel_any` chỉ cho **huỷ**.

**Phạm vi khi đọc:** `source_ids` NULL thì người xem phải đang xem mọi nguồn; không NULL thì tập nguồn hiện tại phải chứa mọi nguồn đó; `reads_audit` thì phải còn `audit.read`. Không đạt: 404.

**Điều kiện nguồn** đi riêng, không trộn vào câu của người dùng: xem mọi nguồn và có `audit.read` thì không thêm gì; xem mọi nguồn mà thiếu `audit.read` thì `source_id != 'audit'`; chỉ vài nguồn thì `source_id IN {ds:Array(String)}` sau khi bỏ `audit` nếu thiếu quyền; tập rỗng thì không dòng nào. So đúng từng byte, không gập hoa thường; Go kiểm lại đúng như vậy.

**Kết quả lưu:** mỗi trang là JSON `[["ô",…],…]` của 500 dòng, tối đa 10.000 dòng hay 16 MiB (chạm thì cờ `stored-rows`, `stored-bytes`). Byte không phải UTF-8 thành U+FFFD trong kết quả; trang một sự kiện đọc thẳng kho nên vẫn thấy byte thật.

**`siemctl query`** thành client của REST: khoá chỉ đọc từ `SIEM_API_KEY` (không là cờ, để không lộ qua `ps`), hỏi tới khi xong, in bảng, cờ và đường tính. Nó không còn cần mật khẩu kho nào. `up.sh`, `scripts/single-daily-check.sh`, README sửa theo.

Địa chỉ lấy theo thứ tự: `-url`, `SIEM_API_URL`, rồi `api.listen_addr` của tệp cấu hình (`-config`; mặc định của khoá này là `127.0.0.1:8086`, bản cài một máy đặt khác). Nhờ vậy trên máy chạy `api` không phải nêu địa chỉ. `http` chỉ được tới chính máy này (T-25), client không đi qua proxy và không theo chuyển hướng.

### 3.3 Tiến độ, huỷ, câu đã lưu

`DELETE`: câu `queued` thành `canceled` ngay; câu `running` đặt `cancel_requested`, bản đang chạy thấy ở lần gia hạn kế (tối đa 1 giây), huỷ context, thư viện gửi lệnh huỷ tới ClickHouse. Đích: 3 giây sau, `system.processes` không còn câu đó. Câu `UPDATE` ghi `done` có `AND NOT cancel_requested`, nên lời huỷ tới sát lúc xong vẫn thắng. Huỷ một câu đã xong hay đã huỷ: 204, không thêm dòng kiểm toán. ClickHouse treo (đã thử bằng `docker pause`) thì lần chạy chỉ thoát sau hạn đọc của thư viện, khoảng 5 giây; lời huỷ đã bền nên kết cục vẫn là `canceled`.

**SSE.** `event: progress` ngay khi mở rồi mỗi giây với `{"state","rows_read","rows_total"}` đọc từ bảng; trạng thái cuối thì gửi `event: done` và đóng. Đường này là `Passive`: trang tự nối lại nó nên nó không kéo dài phiên. Tắt `api` thì mọi luồng đóng ngay (`http.Server.RegisterOnShutdown`). Mỗi lần ghi đặt hạn ghi 5 giây bằng `http.ResponseController`: trình duyệt không đọc thì luồng bị cắt. Mỗi `api` tối đa 200 luồng (luồng thứ 201: 503); mỗi luồng tối đa 5 phút, trình duyệt tự nối lại, và lần nối đó kiểm lại phiên (INV-09).

**Câu đã lưu:** chỉ lưu tên và câu. Tối đa 100 câu một người, tên không trùng trong một người (409). Của ai người nấy thấy. Tên bỏ khoảng trắng hai đầu, 1 tới 128 byte, không ký tự điều khiển; câu được biên dịch lúc lưu (câu sai: 400). `POST` trả 201, `DELETE` trả 204, kiểm toán `search.save` (có nguyên câu) và `search.unsave`.

### 3.4 Trang web

| Đường | Quyền | Làm gì |
|---|---|---|
| `GET /search` | `events.search` | Ô câu, chọn khoảng giờ, câu đã lưu, 10 câu gần nhất của mình (bỏ câu đã xong mà nay không còn được xem). `?q=&from=&to=` chỉ điền sẵn, không chạy |
| `POST /search` | `events.search` | Tạo, 303 tới `/search/{id}`. Câu sai: trả lại trang, giữ nguyên chữ, tô đúng chỗ sai ngay trong câu. Thân tối đa 32 KiB (câu 8 KiB mã hoá kiểu form dài gấp ba) |
| `GET /search/{id}` | `events.search` | Trạng thái, tiến độ, bảng, `?cursor=` số trang (không ký: gói `search` kiểm quyền ở mọi lần đọc), cờ kèm tên trần, "đường tính", form sửa rồi chạy lại đúng khoảng đó |
| `POST /search/{id}/cancel` | `events.search` | Huỷ |
| `POST /saved-searches`, `POST /saved-searches/{id}/delete` | `events.search` | Lưu, xoá. Form lưu gửi **mã câu** và tên, máy chủ đọc câu từ kho: chữ của câu không đi vòng qua trình duyệt |
| `GET /events/{event_id}?time=` | `events.search` | Một sự kiện (mục 3.10) |

Khoảng giờ: 15 phút, 1 giờ, 24 giờ (mặc định), 7 ngày, 30 ngày, hay tự chọn (`datetime-local` theo múi giờ của bản cài). Tắt JavaScript thì `<noscript><meta http-equiv="refresh" content="2"></noscript>` làm trang tự hỏi lại; bật JavaScript thì `/static/search.js` mở `EventSource`, cập nhật `<progress>`, xong thì tải lại. Kho chết: trang tìm kiếm nói "kho sự kiện đang không trả lời", `/alerts` vẫn dùng được. Mục "Tìm kiếm" chỉ hiện khi có quyền; gõ thẳng URL thì 403.

Ba điều chốt lúc làm (ticket 16):

- **Chữ đọc từ kho hay từ địa chỉ đều qua bộ lọc ký tự giấu mặt, kể cả khi điền vào ô câu.** Chỉ chữ vừa gõ trong chính yêu cầu đó (form bị từ chối) được trả lại nguyên văn. Cái mất: câu có emoji kèm bộ chọn biến thể, khi chạy lại từ ô điền sẵn, sẽ tìm chuỗi `⟨U+FE0F⟩`.
- **Sau khi bấm Huỷ mà câu chưa dừng,** trang ghi "đang huỷ" và bỏ nút Huỷ (`search.Search.Canceling`).
- **Cột `time` của bảng in theo múi giờ của bản cài, kèm độ lệch** (ADR-0048). REST và `siemctl` vẫn trả UTC.

### 3.5 Ngôn ngữ: phép so

```text
câu      = [ "earliest=" t ] [ "latest=" t ] lọc { "|" lệnh }
lọc      = "*" | vế { [AND|OR] vế }                      (AND, OR cùng mức: lỗi, ADR-0039)
vế       = NOT vế | "(" lọc ")" | trường phép giá_trị | trường IN "(" giá_trị {"," giá_trị} ")"
         | trường ("=~"|"!~") chuỗi | trường (CONTAINS|STARTSWITH|ENDSWITH) giá_trị
         | "ioc=" giá_trị | từ | chuỗi
phép     = "=" | "!=" | ">" | ">=" | "<" | "<="
```

Trong lọc và `where`, **giá trị luôn là hằng**, như giai đoạn 1: `user.name=root` là chữ `root`.

| Viết | Nghĩa. "Thiếu" là sự kiện không có trường đó |
|---|---|
| `=`, `!=`, so thứ tự | Như ADR-0017. `!=` khớp khi thiếu |
| `f=*`, `f!=*` | Có giá trị, thiếu |
| `f=web*`, `f=srv-?` (chỉ khi không ngoặc kép) | `*` là mọi chuỗi, `?` là một ký tự (code point, byte hỏng tính một). Gập A–Z. Thiếu thì không khớp |
| `"*"` trong ngoặc kép | Chữ thường; câu trả về kèm `warnings` nhắc bỏ ngoặc |
| `f IN (a, b)` | `f=a OR f=b` |
| `ip=10.0.0.0/8` | Chỉ trường IP; dải hỏng hay trường khác là lỗi |
| `=~`, `!~` | RE2, không neo, gập A–Z; mẫu tối đa 1 KiB; mẫu hỏng là lỗi kèm vị trí. Thiếu thì `=~` sai, `!~` đúng |
| `CONTAINS`, `STARTSWITH`, `ENDSWITH` | So chuỗi con, gập A–Z. Thiếu thì sai |
| từ hay chuỗi đứng một mình | Tìm trong log gốc, gập A–Z, **nguyên từ**: hai đầu phải là đầu, cuối dòng hay một byte không phải chữ số hay chữ. `fail` không khớp `failed`; muốn chuỗi con thì `raw_data CONTAINS fail` |
| `ioc=45.9.1.2` | IP nguồn hay IP đích. `ioc=ten.mien`: `dns_query` hay từ trong log gốc. Băm: từ trong log gốc. Trường DNS trả lời, băm tệp chưa có trong kho; có thì `ioc` tìm thêm ở đó |
| `unmapped.<khoá>` | Khoá giữ nguyên dấu chấm. Giá trị theo kiểu JSON: chuỗi là chữ; số và `true`, `false` là chữ viết ra của nó; mảng là trường danh sách (`=` đúng khi một phần tử khớp, `!=` khi không phần tử nào); object hay không có là thiếu |

`earliest=`, `latest=` chỉ đứng đầu câu, đè lên `earliest`, `latest` của yêu cầu. Giá trị: `-15s`, `-15m`, `-24h`, `-7d`, `-4w`, `now`, hay RFC 3339. Đơn vị khác là lỗi kèm vị trí; lùi quá 100 năm là lỗi, để phép nhân không tràn thành một giờ trong tương lai. Khoảng là `[earliest, latest)`. Trong luật thì bị từ chối, vì cửa sổ do luật khai. `siemctl query` không đòi `-from` khi câu đã có `earliest=`.

Những chỗ bảng không nói hết (ticket 18 làm):

- **Toán tử hay từ tìm.** Chữ đứng trước `=`, `!=`, `=~`, `!~`, `CONTAINS`, `STARTSWITH`, `ENDSWITH` là vế trái. `IN` là toán tử khi theo sau là `(` hay chữ đứng trước là tên trường, vì "in" hay đứng giữa câu tiếng Anh. Còn lại là từ tìm trong log gốc; từ tìm có `*` hay `?` mà không ngoặc là lỗi, và `user.name:root` (tên trường rồi `:`) là lỗi chỉ cách viết `=`.
- **Ranh giới từ** là đầu, cuối dòng hay một byte ASCII không phải chữ, số. Byte ngoài ASCII là một phần của từ, đúng như bộ tách `splitByNonAlpha` của chỉ mục chữ (đã thử trên ClickHouse của lab ngày 28/12/2026), nên `ng` không khớp trong `đặng`.
- **Regex** viết trong ngoặc kép, chỉ `\"` được gỡ, nên `"\d+"` viết như mọi công cụ. Mẫu đã đổi chữ (mục 3.8) giữ trong cây, để kho sau này đẩy đúng mẫu mà Go khớp.
- **`IN`** không nhận đại diện hay dải IP: nối bằng `OR`. **CIDR** bị cắt bit máy; dải IPv6 không chứa địa chỉ IPv4.
- Trường `unmapped.*` chưa đứng được sau `by` (lỗi "cannot be grouped yet"; ticket 21).

Mỗi phép so mới là một nút mới của cây cú pháp; `writeExpr` in được mọi nút, và `FuzzCompile` kiểm in rồi biên dịch lại ra cùng cây. Câu của giai đoạn 1 ra đúng cây cũ.

**Trường động** (`unmapped.*`, cột do `eval`, `rex`, `stats` tạo) được cấp số `Field` từ 64 lúc biên dịch (`Plan.Extra`); giá trị nằm ở ô riêng không xuất của `Row`, mỗi ô là một danh sách, còn trường của kho vẫn là mảng `Row.Values` để vòng lọc không cấp phát. Kho đọc `unmapped_json` thô qua một cột ẩn mà câu không gọi tên được; `query` là nơi duy nhất tách JSON. (`dns_query` từng ẩn như vậy, nay là trường `query.hostname`, ADR-0057.)

### 3.6 Ngôn ngữ: `eval`, `where` và hàm

`eval tên = biểu_thức [, tên = biểu_thức]…`. Trong biểu thức của `eval` và trong tham số hàm, chữ trần là **tên trường** (kể cả `time`), chuỗi phải để trong ngoặc kép, `+ - * / %` là phép tính; bộ tách từ đổi chế độ sau `| eval`. `where` giữ văn phạm của bộ lọc, thêm lời gọi hàm làm một vế (`where is_private_ip(src_endpoint.ip)`) hay làm vế trái (`where len(user.name) > 8`).

Mọi giá trị là chuỗi, thiếu là `""`. Phép tính cần cả hai là số (ADR-0017), không thì ra thiếu; chia cho 0 ra thiếu. Điều kiện ra `"true"` hay `"false"`. So trong `eval` theo đúng quy tắc của bộ lọc. Số kết quả làm tròn 15 chữ số có nghĩa và không viết dạng mũ, nên `0.1+0.2` ra `0.3` và vẫn là số. Trộn `AND`, `OR` không ngoặc là lỗi.

| Hàm | Ghi chú |
|---|---|
| `if(đk, a, b)`, `case(đk1, v1, …[, mặc_định])`, `coalesce(a, …)`, `isnull(x)` | `case` không khớp và không có mặc định: thiếu |
| `tonumber(x)`, `tostring(x)` | Không đổi được thì thiếu, không ra 0 |
| `lower`, `upper` | Chỉ A–Z |
| `len(s)`, `substr(s, từ[, dài])` | Đếm code point, byte hỏng tính một; `từ` đếm từ 0, âm tính từ cuối |
| `replace(s, cũ, mới)`, `concat(a, …)`, `trim(s)` | `concat` bỏ qua giá trị thiếu; mọi tham số thiếu thì thiếu |
| `split(s, ngăn, i)` | Phần thứ `i` (từ 0, âm từ cuối); ngoài khoảng là thiếu |
| `match(s, "re")`, `regex_extract(s, "re"[, nhóm])`, `regex_replace(s, "re", "thay")` | Gập A–Z như `=~`; `regex_extract` lấy nhóm 1 nếu có, không thì cả khớp |
| `cidr_match("10.0.0.0/8", ip)`, `is_private_ip(ip)` | "Private" gồm RFC 1918, `fc00::/7`, loopback, link-local |
| `entropy(s)` | Shannon trên byte, bit mỗi byte |
| `base64_decode(s)`, `url_decode(s)` | Nhận cả hai bảng chữ base64, có hay không đệm; hỏng thì thiếu. `url_decode` không đổi `+` |
| `root_domain(s)` | Theo Public Suffix List (`golang.org/x/net/publicsuffix`) |
| `now()` | `now` của câu tìm |
| `strftime(t, fmt)` | `%Y %m %d %H %M %S %j %a %%`; múi giờ bản cài |
| `hour(t)`, `weekday(t)` | 0–23; 1 là thứ Hai, 7 là Chủ nhật; múi giờ bản cài |
| `date_diff(đơn_vị, từ, đến)` | `second`, `minute`, `hour`, `day`; phần nguyên của `(đến − từ) / đơn_vị` |
| `round(x[, n])`, `floor(x)`, `abs(x)` | |

Thời gian trong biểu thức là chuỗi RFC 3339 (mili giây, `Z`) hay số giây Unix. Hàm sinh chữ dài (`replace`, `concat`, `regex_replace`, `base64_decode`) cắt ở 8 KiB đúng ranh giới ký tự và gắn cờ `string-length`. Trần áp **trong lúc dựng**, không chỉ lên kết quả: `regex_replace` nở mẫu thay từng mảnh, mỗi mảnh nhắc nhiều nhất một nhóm, vì dựng cả mẫu `$0$0$0…` một lần là hàng trăm MB. Giá trị cắt ra từ một chuỗi dài hơn (`substr`, `split`, `trim`, `regex_extract`, `rex`, chỗ cắt 8 KiB) được chép sang vùng nhớ riêng: trần của bảng kết quả đếm độ dài giá trị, nên giá trị ghim cả dòng log gốc làm trần thành vô nghĩa (INV-10). Sai số tham số, sai kiểu hằng là lỗi biên dịch kèm vị trí.

`GET /help/query` là trang tra cứu lệnh và hàm, dựng từ **đúng bảng** bộ biên dịch dùng; `TestQueryDocs_MatchCode` so bảng đó với bảng ở tài liệu này.

Những chỗ bảng không nói hết (ticket 19 làm):

- **Độ buộc**, lỏng nhất trước: `OR`, `AND`, `NOT`, phép so (không nối đuôi `a=b=c`), `+ -`, `* / %`, dấu trừ đứng trước. Hằng chữ không phải số trong phép tính là lỗi biên dịch, kèm gợi ý `concat`. Điều kiện của `if`, `case` đúng khi giá trị là `"true"`.
- **Tên cột** do `eval` đặt: `^[a-z_][a-z0-9_]*$`, không trùng từ khoá hay trường của sự kiện; tối đa 50 cột một câu. Đặt lại một cột đã có (kể cả cột đếm của `stats`) thì được, cột giữ chỗ đứng. Cột do câu tạo đứng cuối bảng theo thứ tự tạo, và đứng được sau `by`.
- **Trường danh sách** (mảng trong `unmapped`): phép so đầu của biểu thức đúng khi một phần tử khớp như bộ lọc; chỗ khác giá trị là các phần tử nối bằng dấu phẩy. Khoá có ký tự ngoài chữ, số, `_`, `.` chưa gọi được trong biểu thức (dấu `-` là phép trừ); `rename` của ticket 20 là đường vòng.
- **`time`** là giờ sự kiện dạng RFC 3339, chỉ có trước `stats`.
- **Hàm trong `where`:** `tên(` phải viết liền. Vế phải của phép so là hằng, chỉ sáu phép `= != < <= > >=`; hàm trả đúng/sai đứng một mình được, hàm khác thì không. Ngoài `where` và `eval`, tên hàm viết liền `(` là lỗi chỉ cách đặt ngoặc kép, chứ không lặng lẽ thành hai từ tìm; chữ khác đứng liền `(` vẫn là từ tìm như trước. `where x` với `x` là cột do câu tạo là lỗi (`x="true"`).
- **Cây câu:** `Plan` là `Filter`, `Pre` (lệnh trên từng dòng), `Stats`, `Having`, `Post`. `where` đứng ngay sau bộ lọc hay ngay sau `stats` gộp vào `Filter`, `Having` như giai đoạn 1; chỉ `where` đứng sau `eval` là một lệnh riêng. Câu có `Pre` thì gom ở Go.
- **Đồng hồ:** `now()` là lúc đặt câu, giống nhau ở mọi lần chạy lại; múi giờ là của bản cài, cả khi đặt bằng khoá API. `Plan.At(now, zone)` gắn hai thứ đó vào một bản sao của câu.
- **Luật** chưa nhận `eval` và `now`, `hour`, `weekday`, `strftime`: bộ chạy luật tính cửa sổ từ bộ lọc và số đếm (LLD 09 quyết định ở đợt luật). Hàm khác trong `where` thì luật dùng được.

### 3.7 Ngôn ngữ: lệnh

Tối đa 25 lệnh; nhiều nhất **một** lệnh gom (`stats`, `top`, `rare`, `chart`, `timechart`). Lệnh lạ là lỗi kèm cách viết thay (`regex` → `where f =~ "…"`, `eventstats` → "có từ giai đoạn 6").

**Trên từng dòng** (tính bằng Go):

| Lệnh | Ý |
|---|---|
| `table f, …` | Chỉ giữ các cột này, đúng thứ tự |
| `fields f, …`, `fields - f, …` | Giữ, hay bỏ |
| `rename a as b, …` | Tên cũ không còn |
| `rex [field=raw_data] "mẫu (?P<tên>…)"` | Mỗi nhóm có tên thành một cột; không khớp thì thiếu. Tên nhóm trùng một trường hay cột đã có là lỗi |
| `sort [N] [+\|-]f, …` | `N` mặc định 10.000; thứ tự dưới đây |
| `head [N]`, `tail [N]` | `N` mặc định 10, trên thứ tự đang có |
| `dedup f[, g]` | Giữ dòng đầu theo thứ tự đang có; thiếu là một giá trị như mọi giá trị |
| `lookup bảng f as tên` | Thêm cột `tên.<cột>` từ bảng tra; không khớp thì thiếu. Luật tức thời cũng dùng được |

`inputlookup bảng` đứng đầu câu thay cho bộ lọc (`| inputlookup bảng`): dòng của bảng tra là dòng của câu. Cú pháp, nghĩa, quyền và số bản của hai lệnh bảng tra: [LLD 12](12-matcher-va-bang-tra.md) mục 3.10.4. Riêng bốn tên `first_seen_*` sau `lookup` đọc lịch sử lần đầu thấy chứ không đọc bảng tra, cần quyền đọc mọi nguồn: [LLD 14](14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.4.

Nhắc tới trường đã bị `fields`, `table`, `rename`, `stats` bỏ là lỗi biên dịch. Thứ tự mặc định của sự kiện: `time` giảm, rồi `event_id` giảm. Cột mặc định: `time, event_id, source_id, class_uid, user.name, src_endpoint.ip, raw_data`; danh sách tối đa 10.000 dòng.

**Thứ tự của `sort`:** giá trị thiếu luôn đứng cuối; số trước chữ, số so theo giá trị; chữ so theo bản đã hạ A–Z rồi theo byte; IP so theo 16 byte (IPv4 ở dạng bọc IPv6), đúng như cột của kho. Hết khoá mà còn bằng thì theo thứ tự mặc định, nên chạy lại ra cùng bảng. Thứ tự ba loại (số, chữ, thiếu) giữ nguyên ở cả hai chiều; "-" chỉ đảo trong từng loại.

**Chốt khi làm (ticket 20):**

- Danh sách trường ngăn bằng dấu phẩy. `sort`, `dedup` tối đa 4 trường; `N` của `sort`, `head`, `tail` từ 1 tới 10.000.
- `fields f, …` giữ đúng các cột theo thứ tự viết, như `table`. `fields - f, …` bỏ; bỏ hết cột là lỗi. `rename` một trường chưa có trong bảng thì cột mới đứng cuối.
- `rex` gập A–Z như `=~` và lấy chỗ khớp đầu; chữ lấy ra cắt từ chuỗi gốc.
- `head`, `tail`, `sort`, `dedup` đứng trước `stats` thì Go đọc mới trước và bỏ trùng theo `event_id` trước chuỗi lệnh, để `head 10` là mười sự kiện.
- `sort` không nêu `N`: cờ `sort` chỉ bật khi bước sau dùng hết 10.000 dòng mà còn dòng bị bỏ. `sort -x | head 3` không có cờ, vì ba dòng đó đúng tuyệt đối.
- `sort`, `tail` giữ dòng trong bộ nhớ nên còn bị chặn theo byte (4 lần trần byte của một kết quả, tức 64 MiB). Quá thì giữ ít dòng hơn, vẫn đúng đầu bảng (hay đúng đuôi), cờ `stored-bytes`.
- `stats` đứng sau một `sort` hay `tail` đã phải bỏ bớt dòng là lỗi `limit-rows`, không ra số thiếu (ADR-0036 mục 3).
- `stats by time` là lỗi (dùng `bin` hay `timechart`).

**Lệnh gom.** `stats phép [as tên] {, phép [as tên]} [by f, …]`, tối đa 4 trường `by`. Phép: `count`, `count(f)`, `count(eval(đk))`, `dc`, `sum`, `avg`, `min`, `max`, `first`, `last`, `values`, `p50`, `p95`, `p99`. Tên mặc định: `count`, `count_f`, `dc_user_name`, `p95_x` (dấu `.` thành `_`). Trùng tên là lỗi.

| Phép | Ý |
|---|---|
| `count(f)`, `dc`, `min`, `max`, `values` | Bỏ giá trị thiếu; `dc` theo byte, đúng tuyệt đối |
| `sum`, `avg` | Chỉ số; không có số nào thì thiếu |
| `first`, `last` | Giá trị của sự kiện **sớm nhất**, **muộn nhất** theo `time` rồi `event_id`, bỏ thiếu |
| `values` | 100 giá trị nhỏ nhất theo thứ tự khoá; hơn thì cờ `values` |
| `p50`, `p95`, `p99` | Sắp tăng, lấy phần tử thứ `floor(p × n)` đếm từ 0 (đúng `quantileExact` của ClickHouse: p50 của 1,2,3,4 là 3) |

`stats` xếp theo phép gộp **đầu tiên**, lớn trước, rồi theo các trường `by` (khác LLD 01; golden sửa trong cùng commit; luật không đổi kết quả).

**Trần nhóm 100.000:** giữ các nhóm có **khoá nhỏ nhất** (số theo giá trị, IP theo byte, chữ theo byte, thiếu đứng đầu). Cách chọn này làm được khi đọc một lượt, ra cùng kết quả ở Go và ở kho, và số của mỗi nhóm giữ lại đúng tuyệt đối. Cờ `groups`, và trang nói "không phải các nhóm lớn nhất, dùng `top`". Sau một kết quả bị cắt (`groups`, `values`), lệnh xếp hạng hay gom (`sort`, `head`, `tail`) là **lỗi** `limit-groups`; `eval`, `where`, `table` đi tiếp và mang cờ.

| Lệnh | Cột ra | Ý |
|---|---|---|
| `top [N] f [by g]`, `rare …` | `[g,] f, count, percent` | `N` mặc định 10. `count` giảm (tăng với `rare`), rồi `f`. `percent` theo tổng số sự kiện có `f` trong `g`, 2 chữ số. Quá trần nhóm: Go báo `limit-groups`, kho tính đúng |
| `bin span=5m time`, `bin span=100 f` | thay giá trị của trường | Số: `floor(x/span)×span` |
| `timechart [span=] phép [by f] [limit=12]` | `time`, mỗi đường một cột | `span` mặc định là bậc nhỏ nhất trong 1s, 10s, 1m, 5m, 15m, 30m, 1h, 3h, 6h, 12h, 1d, 7d cho tối đa 100 ô. Ô trống: `count` là 0, phép khác là thiếu. Quá 10.000 ô là lỗi |
| `chart phép over f [by g]` | `f`, mỗi giá trị `g` một cột | |

`span` dưới một ngày cắt theo mốc Unix; từ một ngày cắt ở **giây đầu tiên của ngày** theo múi giờ bản cài (7d bắt đầu thứ Hai), nên ngày đổi giờ dài 23 hay 25 giờ. Thường đó là 00:00; nơi đổi giờ lúc nửa đêm thì 00:00 có thể không tồn tại (ngày bắt đầu lúc đồng hồ nhảy) hay có hai lần (lấy lần đầu). `by f` giữ 12 giá trị có nhiều **sự kiện** nhất trên cả khoảng (bằng nhau thì theo khoá), còn lại gộp vào cột `khác`, tính cùng phép trên đúng những sự kiện đó; vì vậy với `count`, tổng các cột bằng tổng không chia.

**Chốt khi làm (ticket 21):**

- Một câu có nhiều nhất một trong năm lệnh `stats`, `top`, `rare`, `timechart`, `chart`; `bin` là lệnh trên từng dòng nên đứng cùng được.
- Tên mặc định: `count`, `count_<f>`, `<phép>_<f>`, trong đó `<f>` là chữ thường và mọi byte khác `a`–`z`, `0`–`9` thành `_` (`count_src_endpoint_port`). `count(eval(đk))` cũng tên `count`, nên đứng cạnh `count` thì phải `as`. `đk` là phép so, `AND`, `OR`, `NOT` hay hàm đúng sai.
- Phép `count` đầu tiên mang ô `count` mà luật và `where` sau `stats` đọc; phép khác có cột riêng, tính vào trần 50 cột một câu. Cột `values` là một trường danh sách, như mảng trong `unmapped`.
- Trường danh sách làm khoá `by` hay đường: sự kiện tính vào mỗi giá trị khác nhau một lần. Làm đối số phép gộp: **mọi phần tử** là một giá trị, kể cả phần tử trùng (`[5,5]` có `sum` 10).
- `stats` không `by` luôn ra một dòng, kể cả khi không sự kiện nào khớp.
- **Quá trần nhóm:** câu tìm giữ khoá nhỏ nhất như trên. Luật giữ nhóm **nhiều sự kiện nhất** (LLD 04, ADR-0036): `Limits.LargestGroups`, Go giữ mọi nhóm rồi cắt, kho xếp `n DESC`. Nhóm bị cắt mà lệnh là `top`, `rare`, `timechart`, `chart`, hay sau `stats` có `sort`, `head`, `tail`, thì lỗi `limit-groups`; `values` bị cắt chỉ chặn `sort`, `head`, `tail`.
- **Trần bộ nhớ:** khoá nhóm, mã băm 32 byte của `dc`, số của phân vị và giá trị của `values`, `min`, `max`, `first`, `last` cộng lại không quá 16 lần trần byte của một kết quả (256 MiB). Quá thì lỗi `limit-memory`, không ra số thiếu.
- **Đường của `timechart … by`, `chart … by`:** xếp theo số **sự kiện**; 12 đường (`chart` không có `limit=`; `timechart` nhận `limit` từ 1 tới 48), còn lại vào `khác`. `khác` tính phép gộp trên chính các sự kiện của nó, không cộng số của các đường; sự kiện mang hai giá trị cùng nằm ngoài chỉ tính một lần. Thiếu trường là đường `(trống)`. Tên cột lấy từ dữ liệu nên byte NUL hay không phải UTF-8 thành ký tự thay thế, cắt ở 200 byte, trùng tên thì thêm ` (2)`.
- Sau lệnh đã chia đường, tên cột phụ thuộc dữ liệu nên chỉ `where`, `sort`, `head`, `tail`, `dedup` (trên cột biết trước) đứng được. `chart … over f by g` xếp dòng theo số sự kiện giảm rồi `f`.
- Ô trống của `timechart`: `count`, `count(f)`, `count(eval)` là 0; phép khác, gồm `dc`, là thiếu.
- **`span`:** `30s`, `5m`, `2h` và bội khác của giây, phút, giờ dưới một ngày; từ một ngày chỉ `1d` hay `7d` (`1w`). `bin` cần `span=`; trên `time` chỉ một lần; trên trường số `span` là số dương; giá trị không phải số thành thiếu.
- `percent` của `top`, `rare` làm tròn 2 chữ số; một sự kiện có nhiều giá trị tính một lần vào tổng, nên tổng các `percent` có thể quá 100.
- Trang web không gắn đường dẫn sự kiện cho kết quả của lệnh gom hay sau `bin … time`: dòng không còn là một sự kiện.
- **Luật** chỉ nhận `stats count() [as tên] [by …]`, và không gom theo `unmapped.*`; dạng khác là lỗi lúc kiểm tệp luật.

### 3.8 Đẩy xuống ClickHouse

Mỗi điều kiện dịch ra một trong ba mức: **đúng hẳn**; **đúng trừ byte hỏng** (đúng trên dòng mà cột được so là UTF-8, còn dòng có byte hỏng thì kho giữ lại); **rộng hơn**. Go luôn lọc lại, nên rộng hơn chỉ tốn thời gian, còn hẹp hơn là mất dòng. `AND` đẩy những nhánh đẩy được và lấy mức yếu nhất; `OR` chỉ đẩy khi mọi nhánh đẩy được; `NOT` chỉ đẩy quanh một nhánh đúng hẳn; `!~` có dạng riêng. Danh sách được đẩy nằm ở **một** hàm, `translator.condition` trong `internal/storage/filter.go`; một phép chỉ vào đó khi có ca so hai đường xanh.

| Vế | SQL | Mức |
|---|---|---|
| `=`, `!=` trên cột chữ, hằng không phải số | `lower(cột) = lower(v)`, `NOT (…)` | đúng hẳn |
| `=`, `!=`, so thứ tự trên cột số; `=`, `!=` trên IP và `event_id` | như giai đoạn 1 | đúng hẳn |
| Cột chữ so với hằng số (`user.name=7`), so thứ tự trên cột chữ | không đẩy ("007" bằng "7" với bộ tính Go) | |
| `f=*` | `cột != ''`, `!= toIPv6('::')`, `!= 0` (cổng, `original_size`), `1` | đúng hẳn |
| `f IN (…)` | `OR` của các `=` | như `=` |
| CIDR | `cột BETWEEN toIPv6(đầu) AND toIPv6(cuối) AND cột != toIPv6('::')`; dải IPv6 trừ thêm vùng `::ffff:0.0.0.0/96` mà kho ghi IPv4 vào | đúng hẳn |
| `CONTAINS`, `STARTSWITH`, `ENDSWITH` trên cột chữ | `position(lower(cột), lower(v)) > 0`, `startsWith`, `endsWith`, `AND cột != ''` | đúng hẳn (`lower` làm từng byte) |
| `*`, `?` | `cột != '' AND (lower(cột) LIKE lower(p) OR NOT isValidUTF8(cột))`, `p` đã thoát `\ % _` | đúng trừ byte hỏng |
| `=~` | `cột != '' AND (match(lower(cột), p) OR NOT isValidUTF8(cột))` | đúng trừ byte hỏng |
| `!~` | `cột = '' OR NOT match(lower(cột), p) OR NOT isValidUTF8(cột)` | đúng trừ byte hỏng |
| Từ một token | `hasToken(lower(raw_data), lower(w))`, dùng được chỉ mục `idx_raw` | đúng hẳn |
| Cụm có dấu tách | `hasToken` từng token `AND position(lower(raw_data), lower(w)) > 0` | rộng hơn |
| `ioc=` địa chỉ | `src_ip = v OR dst_ip = v` | đúng hẳn |
| `ioc=` tên miền, mã băm | `lower(dns_query) = lower(v) OR` vế từ ở trên | đúng hẳn khi `v` là một token, không thì rộng hơn |
| `unmapped.*`, hàm trong `where`, `CONTAINS` trên IP, mẫu có `\B` | không đẩy | |

**Dịch mẫu regex.** Đọc mẫu bằng `regexp/syntax` (cờ `syntax.Perl`), hạ chữ ASCII trong hằng; lớp ký tự phủ định (có `unicode.MaxRune`: `[^…]`, `\W`, `\S`) giữ chữ thường chỉ khi chữ hoa của nó cũng trong lớp, lớp thường thì thêm chữ thường của mọi chữ hoa; in lại bằng `String()`. Go khớp mẫu đó trên chuỗi đã hạ A–Z, nên hai đường cùng một mẫu. SQL là `p` = `(?-s)(?:MẪU)|[^\x00-\x{10FFFF}]`: ClickHouse mặc định cho `.` khớp xuống dòng, Go thì không (`String()` vốn đã viết `.` thành `(?-s:.)`, tiền tố chỉ giữ cho chắc); nhánh sau không khớp gì mà tắt bộ tối ưu trả thiếu (mục 3.0).

**Câu danh sách:**

```sql
SELECT time, <cột Go cần> FROM events
WHERE time >= {from} AND time < {to} AND <nguồn> AND <lọc>
ORDER BY toStartOfHour(time) DESC, time DESC, event_id DESC, ingest_time DESC LIMIT {k}
-- có sort: <khoá sort>, time DESC, event_id DESC, ingest_time DESC
SETTINGS max_result_rows = 0, query_plan_max_limit_for_lazy_materialization = 0,
         max_block_size = 8192, max_bytes_before_remerge_sort = 100000000
```

Sửa ở ticket 25, khi `make bench-search` cho thấy `*` trên 86,4 triệu sự kiện là lỗi `limit-memory` ở kiểu một máy (ticket 22 đo với `LIMIT 300`, còn trần dòng mặc định cho `LIMIT 11.101`):

- `toStartOfHour(time)` đứng trước `time` (cả với `sort time`) không đổi thứ tự, nhưng trùng đầu khoá sắp xếp của bảng nên kho đọc theo khoá và dừng sớm.
- ClickHouse chỉ đọc cột nặng cho dòng lọt `LIMIT` khi `LIMIT` không quá 10.000 (mặc định); `0` là bỏ trần đó.
- Khối mặc định 65.000 dòng làm kho đọc cả bảng dù đọc theo khoá; 8.192 thì dừng.
- Xếp theo cột khác giờ, ClickHouse chỉ cắt về `LIMIT` dòng sau mỗi 1 GB, quá trần 800 MB; hạ còn 100 MB.

Sau khi sửa, ở trần kiểu một máy: `*` 0,3 s, từ hiếm 2,6 s, `sort -src_endpoint.port | head 11101` khoảng 6 s (chậm, không lỗi).

`time >= {from} AND time < {to}` ở đây và ở các mục dưới viết tắt cho cặp điều kiện kèm giờ tròn của `storage` (`timeFrom`, `timeBefore`; LLD 04).

- Kho không bỏ trùng (`LIMIT 1 BY event_id` hết bộ nhớ, mục 3.0); Go lọc lại và bỏ trùng theo `event_id`. Vì thiếu thì hỏi lại được, `LIMIT` áp cả khi lọc gần đúng.
- `k` đầu là số cần cộng 10% và 100. Số cần: 1.001 (trần dòng của kết quả cộng một), hay `N` của `head`, hay `N` của `sort` (của `head` đứng ngay sau nếu nhỏ hơn).
- Kho trả đúng `k` dòng, Go lấy hết mà chưa đủ thì chạy lại với `k × 10`, chặn ở 1.000.001; tổng số dòng đọc thừa không quá một phần chín đợt cuối. Với `sort` kho xếp hộ, heap đã đủ số sự kiện khác nhau thì thôi. Tới trần mà còn thì cờ `scanned-rows`.
- **`sort` kho xếp hộ** khi mọi khoá là `time`, `event_id`, cột số (trừ `type_uid`: số quá 15 chữ số được `query` coi là chữ), cột IP hay cột chữ của kho, không có `dedup` đứng trước và không có `sort` nào phía sau. `sort` sau phân thắng bằng thứ tự dòng đến, mà kho xếp hộ thì dòng đến theo khoá của `sort` đầu (bài so hai đường của ticket 23 tìm ra). Biểu thức cho đúng thứ tự ở mục 3.7: thiếu cuối ở cả hai chiều; cột chữ thì số trước chữ, số theo giá trị (`toDecimal128`, tối đa 15 chữ số), chữ theo `lower(cột)` rồi `cột`; IP theo 16 byte. Cột do `eval`, `rex`, `bin` tạo luôn nằm ở ô mới, không phải cột của kho, nên không bao giờ bị đẩy nhầm.
- `sort` giữ mỗi `event_id` một dòng là **bản đứng đầu bảng theo khoá sort**, không phải bản mới nhất, ở cả hai đường: nhờ vậy không cần tìm bản mới nhất trước khi xếp. Hai bản chỉ khác nhau khi một sự kiện gửi lại mang giờ hay parser khác. `sort` đứng trước `stats` thì khác: như mọi lệnh trước `stats`, bản trùng bị bỏ trước và giữ bản mới nhất.
- **`tail`**, `sort` kho không xếp được, và `sort` sau `dedup` đọc cả khoảng một lần. Kế hoạch 3A.4 ghi `tail` cũng là `ORDER BY … LIMIT`; làm vậy không rẻ mà đúng được, vì đọc xuôi thì gặp bản cũ trước và không biết còn bản mới hơn. Muốn sự kiện cũ nhất trên khoảng lớn thì `sort time | head N`, kho xếp hộ (TD-51).
- Đường tính của kết quả là `clickhouse` khi kho xếp hộ `sort`; câu danh sách khác là `go`, kể cả khi kho đã lọc bớt.

Đo ở lab ngày 28/12/2026, 80.000 sự kiện (95.757 dòng kể cả bản trùng), lấy lượt nhanh nhất trong ba, "trước" là cùng mã nhưng kho giấu `CanSort`:

| Câu | Dòng lên Go | Thời gian |
|---|---|---|
| `* \| sort 5 -src_endpoint.port` | 95.757 → 105 | 87 → 9 ms |
| `* \| sort user.name \| head 10` | 95.757 → 111 | 135 → 19 ms |
| `class_uid>0 \| sort -src_endpoint.ip \| head 10` | 63.498 → 111 | 101 → 10 ms |

**Mỗi sự kiện tính một lần, theo bản mới nhất.** Mọi lệnh gom, ở cả hai đường, lấy giá trị (khoá nhóm, đối số phép gộp, nguồn) ở **bản mới nhất khớp bộ lọc** của mỗi `event_id`, đúng bản mà danh sách hiện; giờ đầu, giờ cuối của bằng chứng vẫn tính trên mọi bản. "Mới nhất" là giờ sự kiện mới nhất; cùng giờ thì câu danh sách và câu gom ở Go lấy bản kho nhận sau (`ingest_time`), như trang một sự kiện, còn câu gom ở kho lấy bản bất kỳ: thêm khoá phụ làm câu gom cả ngày tràn đĩa (TD-55). Go bỏ bản cũ **trước cả chuỗi lệnh**, kể cả `where`: bản mới bị `where` bỏ thì sự kiện không được đếm, không lấy bản cũ thế vào (lỗi này tìm ra khi soát mã ngày 28/12/2026). Trước ticket 23 một sự kiện được gửi lại dưới parser khác có thể vào hai nhóm. Vì vậy Go luôn đọc mới trước, và `query.ScanPlan` bỏ trường chọn thứ tự: kho luôn xếp mới trước và luôn `LIMIT`.

**Câu gom** chạy ở kho khi cả bốn điều đúng; thiếu một thì Go gom, và quá 1.000.000 dòng đọc là lỗi `limit-rows`:

1. Trước lệnh gom chỉ có bộ lọc (gồm `where` đã nhập vào), `bin`, `table`, `fields`, `rename`.
2. Bộ lọc đúng hẳn, hay đúng trừ byte hỏng và không sự kiện khớp nào có byte hỏng ở cột được so.
3. Khoá `by`, đường và đối số phép gộp là cột của kho, `time`, `event_id`, hay đầu ô của **một** `bin` đọc thẳng cột (bin số còn đòi độ rộng nguyên). `unmapped.*` và hai `bin` chồng nhau ở Go.
4. Phép gộp là `count` (mọi dạng), `dc`, `sum`, `avg`, `min`, `max`, `first`, `last`, `p50`, `p95`, `p99`. `values` ở Go. `count(eval(đk))` chỉ khi `đk` là so một cột với một hằng (cột số với số; cột chữ `=`, `!=` với chữ) nối bằng `AND`, `OR`, `NOT`: `query.FilterOf` đổi nó thành điều kiện lọc, và phải dịch ra đúng hẳn. `sum`, `avg`, phân vị chỉ trên cột số trừ `type_uid`.

Câu SQL có ba tầng, ở `internal/storage/aggregate.go`:

```sql
SELECT <khoá>, count() AS n, groupUniqArray(source_id), min(t0), max(t1), <phép gộp>
FROM (
  SELECT event_id, t0, t1, t1 AS time, p.1 AS source_id, p.2 AS user_name        -- trả lại tên cột
  FROM (
    SELECT event_id, min(time) AS t0, max(time) AS t1,
           argMax(tuple(source_id, user_name), time) AS p                        -- bản mới nhất
    FROM events WHERE <khoảng> AND <nguồn> AND <lọc> GROUP BY event_id))
GROUP BY <khoá> ORDER BY <khoá> LIMIT {max}                                      -- max = trần nhóm + 1
```

- **Quá trần nhóm:** kho gom trọn mọi nhóm rồi mới xếp và cắt, nên số của nhóm giữ được là số đúng; không dùng `group_by_overflow_mode`. Thứ tự trước `LIMIT` là thứ tự Go cắt (ô, khoá; hay `n DESC` cho luật).
- **`top`, `rare`:** `sum(count()) OVER (PARTITION BY g)` cho tổng của nhóm, rồi `LIMIT N BY g`.
- **Đường của `timechart … by`, `chart … by`:** gom theo `(ô, khoá, đường)` giữ trạng thái của phép (`-State`), xếp hạng đường bằng `dense_rank`, rồi gộp các đường ngoài `limit` bằng `-Merge`. Một lượt đọc bảng.
- **Mốc ngày:** ô từ một ngày không do ClickHouse cắt. Go tính đầu từng ô (`AggPlan.Edges`, cùng hàm với đường Go) và kho xếp sự kiện vào mốc bằng `roundDown`. ClickHouse mang dữ liệu múi giờ riêng; lúc làm, nó và hệ điều hành đã khác nhau về Havana tháng 11/2026.
- **Byte hỏng:** câu có `like`, `=~` thêm cột `max(NOT isValidUTF8(cột))`; khác 0 thì bỏ kết quả và Go tính.
- **Trần bộ nhớ:** khoá và giá trị kho trả về không quá 16 lần trần byte của một kết quả; quá là `limit-memory`.

**Kho trả lời được nhiều hơn Go, không bao giờ khác.** Đường Go giữ trạng thái của mọi nhóm, nên `top`, `rare`, `timechart`, `chart` trên quá 100.000 tổ hợp ra `limit-groups`, và quá 1.000.000 dòng ra `limit-rows`; kho gộp và cắt tại chỗ nên trả số đúng.

**`eval` chưa đẩy được (TD-52).** Kế hoạch 3A.4 giao cho kho phép so, số học, `if`, `case`, `coalesce`, `isnull`, `round`, `floor` trong `eval`. Ticket 23 chưa làm: giá trị của `eval` là chữ (15 chữ số có nghĩa, thiếu khác rỗng, gập A–Z), mỗi phép cần một bản SQL cho đúng những luật đó. Cái mất: `eval … | stats …` trên quá 1.000.000 dòng là lỗi.

Nguồn, hằng và mốc ngày đi bằng tham số `{tên:Kiểu}`; không giá trị người dùng nào nối vào chuỗi SQL.

### 3.9 Đếm nhanh

Đếm đúng phải bỏ trùng theo `event_id`, và ở 86 triệu sự kiện gom theo `event_id` không xong trong 30 giây. Nhưng gần như mọi giờ không có bản trùng nào. Nên: **đánh dấu giờ có trùng**, và đếm dòng ở các giờ còn lại.

**Việc nền `duplicate-scan`** trong `jobs`, mỗi 5 phút, tài khoản `siem_reader` (mỗi câu 800 MB, 4 luồng):

```text
P = now64(3) của ClickHouse;  W = siem.duplicate_scan.scanned_until (chưa có: 1970)
1. giờ của dòng mới:  SELECT toStartOfHour(time), count(), countIf(time < ingest_time - 25h)
                      FROM events WHERE ingest_time >= W-60s AND ingest_time < P GROUP BY 1
2. gộp các giờ thành cụm ≤ 4 triệu dòng; mỗi cụm:
     SELECT DISTINCT arrayJoin(h) FROM (
       SELECT groupUniqArray(toStartOfHour(time)) AS h FROM events
       WHERE toStartOfHour(time) >= đầu_cụm - 26h  [AND toStartOfHour(time) <= cuối_cụm + 26h]   -- bỏ cận trên khi cụm có dòng muộn
         AND event_id IN (SELECT event_id FROM events
                          WHERE ingest_time >= W-60s AND ingest_time < P AND toStartOfHour(time) IN cụm)
       GROUP BY event_id HAVING count() > 1)
   → INSERT INTO siem.duplicate_hours … ON CONFLICT DO NOTHING
3. mọi cụm xong:  scanned_until = P
```

Lùi 60 giây vì `ingest_time` đóng dấu lúc INSERT bắt đầu còn dòng hiện ra lúc xong (tối đa 30 giây). Kho chết giữa chừng: `scanned_until` đứng yên, lần sau làm lại; đánh dấu thừa không sai gì. Quá hạn thì có sự cố như mọi việc nền khác. Lần đầu mọi dòng đều mới, nên nó xét cả kho một lượt theo cụm.

Điều kiện giờ viết trên `toStartOfHour(time)` nên kho dùng được khoá sắp xếp, và dòng trước 1970 (ClickHouse chặn giờ của chúng về 1970) vẫn nằm trong cửa sổ cùng giờ được đánh dấu. Câu 2 và `W` mới ghi trong **một** giao dịch PostgreSQL: mốc không bao giờ tiến mà thiếu giờ. `siem_app` không xoá được giờ đã đánh dấu.

**Bất biến:** sau một lượt, mọi cặp dòng cùng `event_id` mà một bên nhận trong quãng vừa xét đều có **giờ của cả hai** trong `duplicate_hours`, trừ cặp **cả hai không ghi giờ** và cách nhau quá 26 giờ. Cặp đó đường đếm nhanh không bao giờ đếm thẳng (xem dưới).

**Đo ngày 28/12/2026** (lab, một máy, ClickHouse 26.8), 3,6 triệu dòng trong một giờ, 1% trùng:

| Lượt | Thời gian | Bộ nhớ đỉnh |
|---|---|---|
| Cả 3,6 triệu dòng đều mới (bắt kịp một giờ ở 1.000 sự kiện/giây) | 1,0 đến 1,3 s | 492 MiB |
| 300.000 dòng mới (năm phút) trên nền đó | 140 ms | |

Câu kiểu luật (gom một cửa sổ 5 phút của cùng bảng) chạy một mình: p50 8 ms, cao nhất 13 ms; chạy trong khi câu xét lặp liên tục: p50 13 ms, cao nhất 17 ms.

**Lúc tìm**, khi câu gom có phép đếm, `sum`, `avg` hay phân vị, khoảng có `scanned_until` trong vòng 1 giờ, và `install.profile` không phải `cluster`:

```text
sạch_tới = giờ tròn của (scanned_until - 60s)
bẩn      = duplicate_hours trong khoảng
          + giờ có trùng liên quan dòng nhận sau scanned_until - 60s
            (cùng câu như bước 2, giới hạn trong các giờ của khoảng; không có dòng nào mới thì bỏ qua)
mới      = P' - 60s, P' là giờ kho của câu xét ngay trên
dòng đếm thẳng:  time < sạch_tới AND toStartOfHour(time) NOT IN bẩn AND time != received_at
                 AND toStartOfHour(time) NOT IN (SELECT toStartOfHour(time) FROM events WHERE ingest_time >= mới)
dòng còn lại:    bỏ trùng bằng GROUP BY event_id, lấy bản mới nhất, như khi không đếm nhanh
gom trên hợp của hai phần (UNION ALL), enable_shared_storage_snapshot_in_query = 1
```

Vế cuối của dòng đếm thẳng đóng khe hở giữa câu xét và câu gom: một bản gửi lại lọt vào đúng lúc đó làm giờ của nó đi phần bỏ trùng. Nó đọc bảng trong cùng câu và cùng một ảnh dữ liệu với hai phần kia. Câu con này đọc mọi nguồn, nhưng chỉ đổi giờ nào đi phần nào, không đưa dòng nào ra.

Không đủ điều kiện thì bỏ trùng tất cả: vẫn đúng, chỉ chậm và có thể hết bộ nhớ (lỗi `limit-memory`). Mốc đọc bằng **một** câu PostgreSQL (mốc và giờ từ cùng một ảnh). Không đọc được mốc cũng là không đủ điều kiện: `reconcile.Marks` ghi log (WARN khi PostgreSQL tạm không trả lời, ERROR khi là lỗi khác) và câu đi đường bỏ trùng. Câu xét bản trùng ở ClickHouse lỗi thì câu tìm lỗi: đường bỏ trùng hỏi cùng kho đó và nặng hơn.

**Đường tìm không thu bằng chứng.** `Events.ForSearch` chỉ giữ số sự kiện của mỗi nhóm; tập nguồn, giờ đầu, giờ cuối chỉ cảnh báo đọc. Đo ở 86,4 triệu: gom theo địa chỉ từ khoảng 5 s xuống 2,1 s khi bỏ tập nguồn, `top` theo người bớt khoảng 1 s khi bỏ hai giờ. **Cái mất:** `query.Run` không còn kiểm lại được rằng kho gom đúng phạm vi nguồn của người hỏi (đường luật vẫn kiểm); điều kiện nguồn trong câu SQL là chốt duy nhất của câu gom, giữ bằng `TestCount_FastEqualsExact_INV11`.

**Hai chỗ dễ sai kế hoạch nêu:**

- *Dòng tới sau lúc xét.* Cặp có một dòng nhận sau `scanned_until − 60s` được câu lúc tìm thấy, và giờ của **cả hai** thành bẩn cho câu đó.
- *Dòng không ghi giờ* (`time = received_at`, TD-30): hai bản của nó có thể cách nhau vài ngày, nên chúng **không bao giờ** được đếm thẳng; mọi bản nằm chung phần còn lại và bỏ trùng với nhau.

**Ví dụ.** Lô `L` gửi lúc 09:59:59, gửi lại lúc 10:00:02 vì mất câu trả lời. Dòng có giờ trong log: hai bản cùng `time`, cùng giờ 09:00 → 09:00 bị đánh dấu, câu tìm bỏ trùng giờ đó. Dòng không ghi giờ: một bản 09:00, một bản 10:00 → cả hai ở phần bỏ trùng, đếm một.

**Còn hai chỗ không kín**, ghi ở mục 11. Một: bản gửi lại lọt vào giữa câu xét và câu gom mà mang giờ sự kiện **khác** bản cũ (parser mới đọc khác) thì câu đó đếm thừa một; lượt tìm sau đúng. Hai: một dòng được hai phiên bản parser hiểu giờ khác nhau (bản này đọc được giờ, bản kia không) **và** bên gửi gửi lại sau hơn 26 giờ **và** bản mới hơn đã bị lùi về bản cũ. Khi đó con số có thể thừa một.

**Cái mất:** dòng không ghi giờ (như nhật ký journald đã chuyển) luôn đi phần chậm, nên nguồn như vậy không được lợi.

### 3.10 Từ cảnh báo tới log gốc

Nút **Xem sự kiện** trên cảnh báo là form `POST /search` chỉ gửi **mã cảnh báo**; máy chủ đọc cảnh báo theo phạm vi của người bấm (cần `alerts.read`) rồi dựng câu. Chữ của kẻ tấn công không đi một vòng qua trình duyệt, vì ô form đi qua bộ lọc ký tự giấu mặt sẽ đổi nó thành chữ khác. Câu dựng bằng `query.Narrow`: biên dịch `rule_query`, lấy bộ lọc (bỏ phần sau `stats`), thêm `trường = giá trị` cho từng thực thể, `earliest = window_start`, `latest = window_end` viết theo múi giờ của bản cài, in bằng `writeExpr` rồi biên dịch lại chính chuỗi in ra; không nối chuỗi. Sau đó là một câu tìm thường: cùng quyền, cùng trần hàng chờ, cùng dòng kiểm toán `events.search`.

Ba chỗ câu có thể ra **nhiều** hơn số trên cảnh báo, không chỗ nào ra ít hơn, và trang cảnh báo nói rõ từng chỗ:

- Thực thể có thể đã bị cắt (`entity_truncated` và giá trị dài sát trần, `alert.MayBeCut`): dùng `STARTSWITH`.
- Giá trị mang U+FFFD (byte hỏng đã thay): bỏ điều kiện đó.
- Thực thể là chữ có ký tự A–Z: `=` gập hoa thường (ADR-0017) còn `stats by` gom theo từng byte, nên "Root" và "root" là hai cảnh báo nhưng một câu (TD-50).
- Thực thể ở cột chữ mà là một số: `=` so theo số, nên "007" và "7" là hai cảnh báo nhưng một câu. Trang cảnh báo nói rõ (TD-50).

Luật không còn biên dịch được thì không có nút, chỉ có câu nói chép truy vấn để tự tra.

`/events/{event_id}?time=2026-12-20T09:03:50.123Z` đọc `WHERE toStartOfHour(time) = toStartOfHour({t}) AND time = {t} AND event_id = {id} AND <nguồn> ORDER BY ingest_time DESC LIMIT 1`. Khoá sắp xếp mở đầu bằng `toStartOfHour(time)`, nhưng ClickHouse 26.8 **không** tự suy điều kiện trên cột đó từ `time = {t}`: đo trên 200.000 dòng trải 100 giờ, thiếu dòng này kho đọc 56.192 dòng, có nó thì không quá 16.384 (`TestEvent_ReadsOnlyItsHour`). Không có `time` thì 400; mã sai dạng, không có hay ngoài phạm vi là cùng một 404; hai bản trong kho hiện một lần. Đọc một sự kiện không ghi dòng kiểm toán, như đọc trang kết quả.

Trang có log gốc, mọi trường đã chuẩn hoá (cả `query.hostname`), `unmapped`, và các cột chỉ để xem (`received_at`, `ingest_time`, `source_auth`, `parser_version`, `ocsf_version`, `http_url`, `http_status`, toạ độ hai đầu và `geo_version`; nước thành trường tìm được ở [LLD 11d](11d-geoip.md)). Mỗi giá trị gọi tên được là liên kết `/search?q=trường=giá trị` (chỉ điền sẵn, người bấm tự chạy), trừ khi giá trị có ký tự giấu mặt hay byte hỏng, câu dài hơn 2 KiB, hay câu in ra không biên dịch lại đúng một phép bằng (`query.Equals`; tên khoá `unmapped` cũng do người gửi log đặt). Ký tự điều khiển, đảo chiều, byte hỏng hiện thành `⟨U+XXXX⟩`, `⟨\xNN⟩`; NUL đổi trước khi vào mẫu vì `html/template` tự đổi nó thành U+FFFD. Trong bảng kết quả, ô giờ là liên kết tới trang sự kiện khi bảng có cả cột `time` và `event_id`.

## 4. Dữ liệu

Đã chạy hai lượt trên PostgreSQL 18.7, sau 20 migration đang có.

```sql
-- 00021_khoa_api.sql (ticket 13)
CREATE TABLE IF NOT EXISTS siem.api_keys (
    key_id       uuid        PRIMARY KEY,
    token_sha256 bytea       NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    name         text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9._-]{1,63}$'),
    owner_id     uuid        NOT NULL REFERENCES siem.users,
    permissions  text[]      NOT NULL CHECK (cardinality(permissions) > 0 AND array_position(permissions, NULL) IS NULL),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '366 days'),
    last_used_at timestamptz,
    revoked_at   timestamptz,
    UNIQUE (owner_id, name)
);
GRANT SELECT ON siem.api_keys TO siem_api;
GRANT UPDATE (last_used_at) ON siem.api_keys TO siem_api;

REVOKE UPDATE ON siem.alerts FROM siem_app;
GRANT UPDATE (status, acknowledged_at, event_count, first_event_time, last_event_time, source_ids, updated_at)
    ON siem.alerts TO siem_app;

-- 00022_tim_kiem.sql (ticket 14)
CREATE TABLE IF NOT EXISTS siem.searches (
    search_id        uuid        PRIMARY KEY,
    user_id          uuid        NOT NULL REFERENCES siem.users,
    key_id           uuid        REFERENCES siem.api_keys,
    query            text        NOT NULL CHECK (octet_length(query) <= 8192),
    earliest         timestamptz NOT NULL,
    latest           timestamptz NOT NULL CHECK (latest > earliest),
    state            text        NOT NULL DEFAULT 'queued'
                     CHECK (state IN ('queued', 'running', 'done', 'failed', 'canceled', 'expired')),
    cancel_requested boolean     NOT NULL DEFAULT false,
    attempts         smallint    NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 2),
    lease            uuid,
    lease_until      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    finished_at      timestamptz,
    source_ids       text[]      CHECK (source_ids IS NULL OR array_position(source_ids, NULL) IS NULL),
    reads_audit      boolean     NOT NULL DEFAULT false,
    rows_read        bigint      NOT NULL DEFAULT 0 CHECK (rows_read >= 0),
    rows_total       bigint      NOT NULL DEFAULT 0 CHECK (rows_total >= 0),
    path             text        NOT NULL DEFAULT '' CHECK (path IN ('', 'clickhouse', 'go')),
    partial          text[]      NOT NULL DEFAULT '{}',
    columns          text[],
    result_rows      integer     CHECK (result_rows >= 0),
    result_bytes     bigint      CHECK (result_bytes BETWEEN 0 AND 16777216),
    error_code       text        NOT NULL DEFAULT '',
    error_detail     text        NOT NULL DEFAULT '' CHECK (octet_length(error_detail) <= 2048),
    CHECK ((state = 'running') = (lease IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK (state <> 'done' OR (result_rows IS NOT NULL AND result_bytes IS NOT NULL AND columns IS NOT NULL AND finished_at IS NOT NULL)),
    CHECK (state <> 'failed' OR error_code <> '')
);
CREATE INDEX IF NOT EXISTS searches_waiting_idx ON siem.searches (created_at) WHERE state IN ('queued', 'running');
CREATE INDEX IF NOT EXISTS searches_user_idx ON siem.searches (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS searches_created_idx ON siem.searches (created_at);

-- UNLOGGED: kết quả dựng lại được bằng cách chạy lại, không đáng ghi WAL. PostgreSQL sập thì bảng rỗng.
CREATE UNLOGGED TABLE IF NOT EXISTS siem.search_results (
    search_id uuid    NOT NULL REFERENCES siem.searches ON DELETE CASCADE,
    page      integer NOT NULL CHECK (page >= 0),
    rows      bytea   NOT NULL,
    PRIMARY KEY (search_id, page)
);

CREATE TABLE IF NOT EXISTS siem.saved_searches (
    saved_id   uuid        PRIMARY KEY,
    user_id    uuid        NOT NULL REFERENCES siem.users,
    name       text        NOT NULL CHECK (name <> '' AND octet_length(name) <= 128),
    query      text        NOT NULL CHECK (query <> '' AND octet_length(query) <= 8192),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, name)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON siem.searches TO siem_api;
GRANT SELECT, INSERT, DELETE ON siem.search_results TO siem_api;
GRANT SELECT, INSERT, DELETE ON siem.saved_searches TO siem_api;

-- Dòng kiểm toán của một lần tìm mang nguyên câu; 8 KiB ký tự điều khiển thành khoảng 48 KiB JSON.
ALTER TABLE siem.audit_log DROP CONSTRAINT IF EXISTS audit_log_detail_check;
ALTER TABLE siem.audit_log ADD CONSTRAINT audit_log_detail_check CHECK (octet_length(detail) <= 65536);

-- 00023_gio_co_trung.sql (ticket 24)
CREATE TABLE IF NOT EXISTS siem.duplicate_hours (
    hour     timestamptz PRIMARY KEY CHECK (extract(epoch FROM hour) % 3600 = 0),
    found_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS siem.duplicate_scan (
    singleton     boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    scanned_until timestamptz NOT NULL
);
-- jobs ghi; không ai xoá giờ đã đánh dấu. api chỉ đọc.
GRANT SELECT, INSERT ON siem.duplicate_hours TO siem_app;
GRANT SELECT, INSERT, UPDATE ON siem.duplicate_scan TO siem_app;
GRANT SELECT ON siem.duplicate_hours, siem.duplicate_scan TO siem_api;
```

ClickHouse, `accounts.sql` thêm `siem_search` (mục 3.2); migration `0006_search_access.up.sql`: `GRANT SELECT ON ${db}.events TO siem_search`.

## 5. Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Khoá API: hạn | 1 giờ tới 365 ngày | Từ chối lúc tạo |
| Câu; lệnh; lọc | 8 KiB; 25; như LLD 04 | Lỗi biên dịch |
| Câu chạy cùng lúc mỗi `api`; mỗi người | 4; 3. Kiểu một máy: 2; 2 | Xếp hàng |
| Câu chờ: cả bản cài; mỗi người | 20; 10 | 429 |
| Một câu tìm: thời gian | 30 giây | `failed` `limit-time` |
| Bộ nhớ ClickHouse | mục 3.2 | `failed` `limit-memory` |
| Số lần chạy lại | 2 lần chạy | `failed` `runner-lost` |
| Dòng Go gom | 1.000.000 | `failed` `limit-rows` |
| Dòng Go đọc cho danh sách | 1.000.000 | Cờ `scanned-rows` |
| Nhóm | 100.000 | Cờ `groups`; lệnh xếp hạng sau đó thì lỗi |
| Trạng thái gom của một câu | 256 MiB | `failed` `limit-memory` |
| `sort`; `values`; đường `timechart`; ô thời gian | 10.000; 100; 12 + `khác`; 10.000 | Cờ; cờ; gộp; lỗi |
| Chữ một hàm sinh ra; mẫu regex hay đại diện | 8 KiB; 1 KiB | Cờ `string-length`; lỗi biên dịch |
| Cỡ chương trình regex (ước lượng trước khi biên dịch); khoá `unmapped` khác nhau | 2.000 lệnh; 100 | Lỗi biên dịch |
| Kết quả: mỗi câu; giữ; tổng | 10.000 dòng hay 16 MiB; 24 giờ; 2 GB | Cờ; `expired`; đẩy cũ nhất |
| Dòng câu tìm | 7 ngày | Xoá |
| Câu đã lưu | 100 mỗi người | 409 |
| SSE: mỗi `api`; mỗi luồng | 200; 5 phút | 503; nối lại |
| `duplicate-scan`: mỗi cụm | 4 triệu dòng, 800 MB | Lỗi thì `scanned_until` đứng yên |

## 6. Khi lỗi

| Tình huống | Người gọi thấy | Bên trong |
|---|---|---|
| ClickHouse chết | Câu `failed` `store-unavailable`; trang cảnh báo vẫn dùng được | Không ra bảng rỗng |
| ClickHouse quá số câu (`TOO_MANY_SIMULTANEOUS_QUERIES`) | Câu chạy chậm hơn | Thử lại trong hạn 30 giây |
| `api` chết khi đang chạy | Câu chạy lại ở bản khác sau 30 giây; chết hai lần thì `failed` | Tìm kiếm chỉ đọc, lặp vô hại |
| PostgreSQL chết | 503; câu đang chạy tự huỷ sau 30 giây không gia hạn được | |
| PostgreSQL sập | Kết quả cũ: 410 `result-lost` | Bảng `UNLOGGED` rỗng |
| Đĩa PostgreSQL đầy | Câu `failed` `internal` | Trần 2 GB chặn trước |
| Trình duyệt không đọc SSE | Luồng bị cắt | Hạn ghi 5 giây |
| `duplicate-scan` hỏng hơn 1 giờ | Câu gom lớn chậm hơn, có thể `limit-memory` | Bỏ trùng toàn bộ; có sự cố việc quá hạn |

## 7. Quan sát

- `siem_searches_total{state, reason}`, `siem_search_seconds` (histogram), `siem_search_waiting`, `siem_search_running`, `siem_search_rows_read_total`, `siem_sse_streams`.
- `siem_duplicate_hours_total`; độ trễ của `duplicate-scan` nằm ở `job_state` như mọi việc nền.
- Log: mã câu tìm, người, trạng thái, thời gian, số dòng, mã lỗi. **Không** ghi câu: câu có thể chứa dữ liệu; nguyên câu nằm ở kiểm toán.

## 8. Chuyển đổi từ mã hiện có

| Mã | Việc | Ticket |
|---|---|---|
| Migration 00021, `internal/auth`, `siemctl apikey`, `internal/api`, cấu hình, `deploy/single`, script | Khoá API, con trỏ, bỏ token tĩnh | 13 |
| Migration 00022, `0006` và `accounts.sql`, `internal/search`, REST, `siemctl query` | Chạy nền; quyền mới | 14 |
| `internal/search`, `internal/api` | Gia hạn, huỷ, SSE, dọn, câu đã lưu | 15 |
| `internal/web` | `/search` | 16 |
| `internal/query` | Phép so (18); `eval` và hàm (19); lệnh dòng (20); lệnh gom (21). Luật và câu cũ ra đúng kết quả cũ, golden của thứ tự `stats` sửa ở 21 | 18–21 |
| `internal/web`, `internal/query` | Trang sự kiện, nút trên cảnh báo. Làm sau 18 vì cần `STARTSWITH` | 17 |
| `internal/storage` | Câu danh sách dạng mới, đẩy lọc và `sort` | 22 |
| `internal/storage`, CI | Đẩy gom | 23 |
| Migration 00023, `internal/app` (việc nền), `internal/storage` | `duplicate-scan` | 24 |
| `internal/storage`, `test/benchsearch`, `Makefile` | Đếm nhanh, `make bench-search` | 25 |

Thứ tự làm: 13, 14, 15, 16, 18, 17, 19, 20, 21, 22, 23, 24, 25, 26. Mỗi ticket một commit, cây mã luôn xanh.

`make bench-search` chạy một `siem-go` riêng trỏ vào database `siem_bench` (PostgreSQL và ClickHouse), nhận 1.000 sự kiện mỗi giây bằng `loggen`, mỗi câu 20 lần, bỏ lần đầu.

## 9. Test

| Kiểm | Tên hoặc cách | Ticket |
|---|---|---|
| Khoá theo chủ | `TestAPIKey_FollowsOwner_INV09` | 13 |
| Con trỏ qua hai tiến trình | `TestCursor_AcrossInstances` | 13 |
| `siem_app` không đóng được cảnh báo; `api` cấp và thu khoá nhưng không sửa được khoá đã cấp (cấp từ trang web: ticket 43) | `TestRoles_AppCannotCloseAlert_T05`, `TestRoles_APIKeyRights_T54` | 13, 43 |
| Phạm vi trong câu SQL; kết quả cũ thành 404; nguồn `audit` | `TestSearch_ScopeInPlan_Nano16` | 14 |
| Luật không trễ khi 4 câu nặng | `TestSearch_DoesNotStarveRules` | 14 |
| Kho chết; kết quả mất | `TestSearch_StoreDown_INV06`, `TestSearch_ResultLost_INV06` | 14 |
| Huỷ tới ClickHouse; chủ và người khác | `TestSearch_CancelReachesClickHouse_T08`, `TestSearch_CancelOwnerOnly_Nano17` | 15 |
| Giết `api`; PostgreSQL chết; SSE chậm; hạn và trần | `TestSearch_APIKilled`, `TestSSE_SlowReader`, `TestSearch_ExpiryAndCap_INV10` | 15 |
| Trang: chuỗi độc, không JavaScript, quyền | `TestWeb_EvilStrings_T04_Search`, `TestWeb_SearchWithoutScript`, `TestWeb_SearchNeedsPermission`, `TestWeb_SearchRefused` | 16 |
| Trang sự kiện: chuỗi độc, phạm vi | `TestWeb_EvilStrings_T04_Event`, `TestWeb_EventPage_Refused`, `TestSearch_Event`, `TestEvent_ReadOne_INV11` | 17 |
| Trang sự kiện chỉ đọc giờ của nó | `TestEvent_ReadsOnlyItsHour` | 17 |
| Câu từ cảnh báo | `TestNarrow`, `TestEquals`, `TestWeb_AlertEvents` | 17 |
| Trình duyệt thật đi hết đường | `TestE2E_BrowserPath` | 17 |
| Mỗi phép so, mỗi hàm một bảng ca | `TestCompare_Semantics_INV08`, `TestCompile_Comparisons`, `TestScan_NewComparisons_INV08`; hàm: `TestEval_Functions`, `TestEval_Operators`, `TestCompile_EvalErrors`, `TestEval_ClockAndZone_ADR0048`, `TestEval_LongStrings_INV10`, `TestQueryDocs_MatchCode`; `FuzzCompile`, `FuzzRoundTrip`, `FuzzEval` | 18, 19 |
| Lệnh dòng | `TestRun_Columns`, `TestRun_Sort`, `TestRun_HeadTailDedup`, `TestRun_CommandsThenStats_INV08`, `TestRun_SortCap_INV10`, `TestRun_BufferBytes_INV10`, `TestCompile_CommandErrors`, `TestSearch_SortHeadWholeRange_Nano10`, `BenchmarkPipeline_RexSortHead` | 20 |
| Lệnh gom | `TestRun_StatsAggregations`, `TestRun_StatsPercentileIndex`, `TestRun_StatsByList`, `TestRun_TopRare`, `TestRun_Bin`, `TestRun_Timechart`, `TestRun_TimechartDays_ADR0048`, `TestRun_TimechartOthers`, `TestRun_Chart`, `TestCompile_GatherErrors`; trần: `TestRun_GroupCapKeepsSmallestKeys_INV10`, `TestRun_TruncatedThenRanked_INV10`, `TestRun_ValuesCap_INV10`, `TestRun_GatherLimits_INV10`, `TestSearch_StatsOverLimit_INV10`, `TestSearch_GatherLimitCodes_INV10`, `TestAggregate_ManyGroups_INV10` | 21 |
| Đẩy xuống | `TestCondition_INV08`, `TestLikeEscape_INV08`, `TestOrderBy_INV08`, `TestScanSQL_OrderAndLimit_INV08`, `TestScan_ListFitsInMemory_NFR21`, `TestScan_OrderAtTimeEdges`, `TestScan_TextUsesIndex` (đọc `EXPLAIN`), `TestRun_ListBatches_INV08`, `TestRun_SortPushdown_INV08`, `TestRun_SortPushdownBatches_INV08`, `TestRun_SortOneRowPerEvent_INV08` | 22 |
| Hai đường | `TestTwoPaths_Filter_INV08`, `TestTwoPaths_FilterEdges_INV08` (22); `TestTwoPaths_AllCommands_INV08` (10.000 câu, in hạt giống khi đỏ), `TestTwoPaths_TimeZone_INV08`, `TestAggregate_GroupCapKeepsWholeGroups_INV10`, `TestAggregateSQL_Pushed_INV08`, `TestRun_StatsNewestCopy_INV08`, `TestRun_AggregatorPivot_INV08`, `TestRun_AggregatorStages` (23) | 22, 23 |
| Đánh dấu giờ trùng | `TestDuplicateHours_INV11`, `TestClusters`, `TestDuplicateJob_INV11`, `TestRoles_MarkedHoursStay_INV11`, `TestJobs_MarksDuplicateHours_INV11` | 24 |
| Đếm nhanh | `TestCount_FastEqualsExact_INV11` (trùng trong một giờ, vắt hai giờ, parser đọc giờ khác, không ghi giờ, tới sau mốc, lọt giữa hai câu, mốc cũ, phạm vi nguồn), `TestTwoPaths_FastCount_INV11`, `TestMarks_INV11` | 25 |
| Đo NFR-21 | `make bench-search` | 25 |

## 10. Phương án đã loại

- **Đếm theo giờ bằng `count() = uniqExact(event_id)`** như kế hoạch phác: phải nhớ giờ nào đã cũ, và không thấy bản trùng vắt hai giờ. Tìm trùng theo `event_id` của dòng **mới** thấy cả hai, và đo 527 ms mỗi lượt.
- **Đếm nhanh lọc `event_id NOT IN (dòng mới)`**: đúng nhưng phải đọc cột `event_id` của mọi dòng, 2,2 tới 2,5 s. Đánh dấu giờ thì 0,8 tới 1,4 s.
- **Bảng `ReplacingMergeTree`, `FINAL`**: ADR-0024 đã loại.
- **Kết quả lưu bằng `jsonb`**: từ chối `\u0000`, mà log có thể có.
- **Chạy câu tìm ngay trong yêu cầu HTTP**: câu 30 giây giữ kết nối, không huỷ và không xem lại được.
- **Đẩy mọi thứ xuống kho, không có bộ tính Go**: mỗi hàm phải viết hai lần và không có chuẩn để so.
- **`search` dùng chung `siem_reader`**: một câu nặng làm luật trễ (kế hoạch 3A).
- **Con trỏ kết quả không ký**: chỉ chủ đọc được nên vô hại, nhưng con trỏ cảnh báo đã ký sẵn; một cách cho cả hai.

## 11. Nợ và việc còn mở

| Việc | Ghi |
|---|---|
| Đếm nhanh tắt ở kiểu `cluster`: bản sao chết sống lại đưa dòng mang `ingest_time` cũ (ADR-0024) | TD mới ở ticket 24; thiết kế lại ở giai đoạn 4 |
| Con số có thể thừa một khi bản gửi lại mang giờ khác lọt đúng giữa câu xét và câu gom (mục 3.9) | TD-53 |
| Câu gom của đường tìm không được kiểm lại phạm vi nguồn sau khi kho trả (mục 3.9) | TD-54 |
| Con số có thể thừa một khi lùi phiên bản parser và bên gửi gửi lại sau hơn 26 giờ (mục 3.9) | TD mới ở ticket 24 |
| Khôi phục ClickHouse bằng bản sao lưu gốc của nó giữ `ingest_time` cũ: phải xoá `siem.duplicate_scan` để xét lại | Ghi vào runbook khôi phục ở ticket 24 |
| `unmapped.*`, `rex`, hàm chữ ở Go: `stats` trên quá 1.000.000 dòng như vậy là lỗi | Đúng theo ADR-0036 |
| Trường DNS trả lời, băm tệp chưa có | `ioc` mở rộng khi parser có |

## 12. Cần ddevtk xem

Không chỗ nào cần ADR mới. Một chỗ yếu hơn trước, chọn ở ticket 25: câu gom của đường tìm không còn được kiểm lại phạm vi nguồn (TD-54, mục 3.9). Những chỗ người viết tự chọn, đổi thì nói:

1. Từ đứng một mình khớp **nguyên từ**: `fail` không ra `failed`.
2. `first`, `last` theo **giờ sự kiện**, không theo thứ tự hiện như Splunk.
3. `substr` đếm từ 0; `weekday` 1 là thứ Hai; `is_private_ip` gồm cả loopback và link-local.
4. Quá 100.000 nhóm giữ các nhóm có khoá nhỏ nhất; muốn nhóm lớn nhất thì dùng `top`.
5. Đếm nhanh làm khác kế hoạch: đánh dấu giờ có trùng theo dòng mới, không đếm lại từng giờ (mục 10).
6. Trần chờ mỗi người 10 câu, để một người không lấp hết 20 chỗ.
7. Trần `detail` của kiểm toán nâng từ 16 KiB lên 64 KiB.
