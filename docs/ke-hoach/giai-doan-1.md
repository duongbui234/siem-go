# Giai đoạn 1: Lát cắt dọc

**Trạng thái:** Grill xong hai vòng ngày 24/12/2026 (ddevtk). Nửa đầu có [LLD 03](../thiet-ke/03-nhan-log-qua-http.md) và [14 ticket](../../.scratch/giai-doan-1/issues/), ddevtk duyệt cùng ngày. Cùng ngày đã soát lại theo mã giai đoạn 0 và [đo trước](../nghien-cuu/2026-12-24-do-truoc-giai-doan-1.md). Nửa sau ở [LLD 04](../thiet-ke/04-truy-van-canh-bao-luat.md), duyệt ngày 25/12/2026. **Xong ngày 25/12/2026**, [kết quả thoát](../../.scratch/giai-doan-1/spec.md#kết-quả-thoát).

**Cần xong trước:** [giai đoạn 0](giai-doan-0.md). **ADR:** [0017](../adr/0017-ngon-ngu-truy-van-mot-ngu-nghia.md), [0021](../adr/0021-kafka-la-diem-ben.md), [0023](../adr/0023-ban-chup-nguon-va-token.md), [0024](../adr/0024-dinh-danh-on-dinh-va-doi-soat.md), [0027](../adr/0027-luat-theo-lich-nhieu-ban.md), [0029](../adr/0029-can-bang-tai-va-san-sang.md), [0031](../adr/0031-kho-clickhouse-va-nhanh-hoc.md), [0033](../adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md), [0034](../adr/0034-hanh-vi-va-tep-luat.md), [0036](../adr/0036-nam-cho-vo-truoc-khi-co-ma.md), [0037](../adr/0037-mot-engine-va-fsync.md), [0038](../adr/0038-kafka-4-3-2.md), [0039](../adr/0039-and-lan-or-phai-co-ngoac.md), [0040](../adr/0040-mot-dong-log-duoc-giu-the-nao.md). **Tag khi xong:** `v0.1.0`.

## 1. Xong thì bạn làm được gì

Bạn gửi log qua HTTP bằng token, và trong 2 phút đọc được đúng một cảnh báo qua API. Bạn hỏi kho bằng ngôn ngữ truy vấn của siem-go. Bạn giết bất kỳ tiến trình nào giữa chừng, log đã nhận 200 vẫn đủ. Chưa có web, chưa có thông báo, chưa có người dùng.

Kết quả lệnh trong cả tệp này là **dự kiến**, chưa chạy.

```sh
make lab-up && make migrate && make build
bin/siemctl source create bastion -parser sshd
bin/siemctl token create bastion > /tmp/bastion.token   # token ra stdout một lần, mã token ra stderr
make run                                                 # -target=all; mở terminal khác cho các lệnh dưới

bin/loggen -url http://127.0.0.1:8444/ingest -token-file /tmp/bastion.token \
  -scenario-once ssh-bruteforce -scenario-start "$(date -u +%Y-%m-%dT%H:%M:00Z)" -seed 7

bin/siemctl query -from -15m 'class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip'
# src_endpoint.ip   lan
# 45.9.1.2          31
# (stderr) đường tính: clickhouse

curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" http://127.0.0.1:8086/v1/alerts
# {"alerts":[{"rule_id":"do-mat-khau","severity":"high","event_count":31,"status":"new", …}],"next_cursor":""}
```

## 2. Hôm nay có gì

Mã đọc lại ngày 24/12/2026, **sau** giai đoạn 0.

| Có trong mã | Còn thiếu |
|---|---|
| `internal/ingest`: cửa syslog TLS, chứng chỉ client; hàng đợi 8 MiB mỗi nguồn, 64 MiB cả tiến trình (`publish/publish.go`) | Không có HTTP, không có token. Thiếu chứng chỉ TLS là cả target không khởi động |
| `internal/ingest/identity`, `internal/normalize/catalog`: đọc cùng một tệp YAML lúc khởi động (TD-01), gồm **lớp thời hạn bắt buộc** cho mỗi nguồn | Không thu hồi được khi đang chạy; chưa có chỗ giữ lớp thời hạn trong PostgreSQL |
| Dòng quá dài bị cắt ở `max_record_bytes` của nguồn (mặc định 64 KiB), có số đếm ở `ingest` | **Cờ `truncated` dừng ở `ingest.raw`:** sự kiện trong kho không nói nó đã bị cắt. Trái INV-10, sửa ở 1.3 |
| `internal/platform/kafkax`: producer chờ mọi bản sao, trần 64 MiB và 1.048.576 bản ghi; kiểm topic trước khi đụng dữ liệu; consumer không tự commit | Đầy thì `Produce` đứng chờ, chưa có cách "đầy thì lỗi ngay". Thành viên nhóm đọc không có tên cố định, nên bị SIGKILL thì 44,5 giây sau mới đọc lại (đã đo) |
| `internal/normalize`: ba parser viết bằng Go; panic thành thư lỗi; đầu ra quá 1 MiB thành thư lỗi **không nội dung** | Quá thời gian giữ của Kafka thì mất hẳn nội dung dòng đó; chưa bóc dòng JSON; giờ lệch chỉ gắn cờ, chưa thay giờ |
| `internal/sink`: khai dải offset, ghi, commit; giết giữa chừng ghi lại đúng dải | Mã 516 (sai mật khẩu ClickHouse) chưa có trong bảng phân loại, nên bị coi là lỗi lập trình và làm tiến trình dừng |
| `internal/storage/chquery`: `Insert` và `Query` có tham số phía máy chủ | Lỗi đọc chỉ bọc bằng `fmt.Errorf` nên bị coi là lỗi lập trình; hồ sơ tài khoản đọc cắt ở 100.000 dòng mà không báo (`result_overflow_mode='break'`) |
| `internal/alertcase`: `GET /v1/alerts`, token tĩnh, con trỏ phân trang có ký; đọc topic `alert` | Không ai ghi topic `alert`; chưa có đóng cảnh báo, chưa có luật nào |
| `cmd/loggen`: bốn kịch bản, seed, syslog TLS, tệp đáp án | Không gửi HTTP; tệp đáp án chưa có IP của kẻ tấn công |
| `internal/app`: `-target`, `-target=all`, `/readyz` trả JSON, `siem_dependency_up`. `siemctl migrate` tạo cả topic | `detection-scheduler` là khung rỗng; `siemctl` chưa có lệnh nào khác; chưa có `make run` |
| `internal/e2e`: chạy nguyên chương trình trong test; giết `normalizer` đúng khe giữa ghi và commit bằng cách chen vào kết nối Kafka, không sửa mã sản phẩm | Chưa qua HTTP, chưa tới cảnh báo, chưa giết ngẫu nhiên |

## 3. Làm và không làm

**Làm:** một đường từ HTTP tới cảnh báo, với các chỗ mà thêm sau là phải đổi dữ liệu: quyền chạy có số thế hệ, nguồn của cảnh báo, khoá của tệp luật, ngữ nghĩa truy vấn.

**Không làm ở đây:**

- Đối soát, báo nguồn im, bảng `outbox`, gửi thông báo: 2.1, 2.6, 2.8.
- Dừng nhận khi hàng đợi đầy 90%: 2.2. Tới lúc đó, kho chết lâu hơn hạn lưu của Kafka là mất log đã nhận. Đây là chỗ yếu có thật của `v0.1.0`.
- Người dùng, quyền: 3A.1. Tới lúc đó API dùng một token tĩnh (TD-04).
- Tìm kiếm chạy nền, lệnh truy vấn khác: 3A.4. Tín hiệu, ngoại lệ, thời gian nguội, luật trong PostgreSQL: 3A.5. Web: 3A.6. HEC, OTLP, syslog UDP: 3A.7.
- Parser khai báo: 3B.1. Luật tức thời: 3B.4. Hạn mức sự kiện mỗi giây: 3C.2. Tắt không rớt yêu cầu nào sau cân bằng tải: 3C.3.

## 4. Đi theo một ví dụ

Lô `b-7` có 12 dòng đăng nhập hỏng từ `45.9.1.2`. Kafka đứng hình đúng lúc đó, nên lô được gửi hai lần.

```text
1. loggen gửi lúc 09:01:12: POST /ingest, Idempotency-Key: b-7, 12 dòng, 1,6 KB
   → SHA-256(token) tra trong bản chụp ở bộ nhớ → nguồn "bastion". Không hỏi PostgreSQL
   → còn chỗ theo byte không?                    → còn; giữ 1,6 KB, rồi mới đọc thân
   → 12 bản ghi, event_id e1…e12 = băm(install_id, "bastion", "b-7", số dòng, nội dung)
   → giao cho producer, chờ Kafka xác nhận       → 10 giây không có trả lời

2. ingest trả 503, Retry-After: 3                → nghĩa là "không biết", không phải "chưa ghi"
   producer còn cầm bản ghi                      → 1,6 KB vẫn tính là đang giữ

3. Kafka tỉnh: 12 bản ghi vào partition 4, offset 100–111; giờ mới trả 1,6 KB. Không ai chờ kết quả nữa

4. loggen gửi lại 09:01:26, cùng mã b-7, cùng nội dung
   → event_id vẫn là e1…e12                      → vào partition 9, offset 40–51, được xác nhận
   → 200 {"batch":"b-7","accepted":12}

5. normalizer: nguồn "bastion" → parser sshd      → 24 sự kiện lớp 3002, status_id 2 (hỏng)
6. event-sink ghi kho                            → 24 dòng, 12 event_id khác nhau

7. jobs, nhịp 09:02:05, giữ quyền luật "do-mat-khau", thế hệ 3, mốc cũ 09:01:05
   → dòng vào kho từ 08:59:05 chạm cửa sổ nào?   → 09:00–09:05
   → tính lại TRỌN cửa sổ đó, ClickHouse gom     → đếm event_id khác nhau: 12. Đếm dòng sẽ ra 24, sai
   → where lan >= 10                             → còn một dòng: 45.9.1.2
   → một giao dịch PostgreSQL:
       upsert cảnh báo                           → chưa có khoá này: tạo, 12 lần, nguồn {bastion}
       dời mốc, WHERE lease_epoch = 3            → trúng 1 dòng: COMMIT
       (0 dòng: có bản khác giữ quyền rồi        → ROLLBACK; nhánh này không chạy)

8. nhịp 09:03:05: lùi 2 phút nên chạm lại đúng cửa sổ đó → vẫn 12, upsert không đổi gì, vẫn một cảnh báo
```

## 5. Các lát, theo thứ tự làm

Mã khối giữ theo kế hoạch cũ. Thứ tự làm khác ở một chỗ: 1.9 chia hai nửa. Đổi tên trước 1.3 thì khỏi đẻ khoá cấu hình rồi đổi lại; gỡ `alertcase` ngay sau 1.7 vì hai bên cùng muốn tên bảng `siem.alerts`.

| Khối | Lát | Cần trước | Ticket dự kiến |
|---|---|---|---|
| 1.1 | Nguồn và token trong PostgreSQL, `siemctl source`, `siemctl token` | 0.1 | 2 |
| 1.2 | Bản chụp nguồn và token | 1.1 | 3 |
| 1.9a | Đổi tên target (LLD 03 làm đầu tiên) | 0.7 | 1 |
| 1.3 | `POST /ingest`, TLS cho 8444 | 1.2, 1.9a, 0.2 | 7 |
| 1.4 | `loggen` gửi HTTP | 1.3 | 1 |
| 1.5 | Ngôn ngữ truy vấn bản nhỏ | không | 2 |
| 1.6 | Dịch sang ClickHouse, `siemctl query` | 1.5, 0.3 | 3 |
| 1.7 | Cảnh báo và API | 0.2 | 2 |
| 1.9b | Gỡ `alertcase` | 1.7 | 1 |
| 1.8 | Luật theo lịch | 1.6, 1.7 | 4 |
| 1.10 | E2E và bộ giết tiến trình | 1.4, 1.8 | 3 |
| 1.11 | Quét đầu ra | 1.10 | 1 |

Tổng khoảng 30 ticket: 14 của nửa đầu (1.1 tới 1.4 và 1.9a, LLD 03), khoảng 16 của nửa sau (LLD 04).

### 1.1 Nguồn và token

- **Việc:** ba bảng và các lệnh quản trị. Token chỉ hiện một lần; kho chỉ giữ SHA-256.
- **Chỗ chạm:** mới `internal/source`, `migrations/postgres/siem/`; sửa `internal/siemctl`.
- **Hợp đồng:**

```sql
CREATE TABLE siem.storage_classes (                                        -- migration chèn sẵn lớp 0, 90 ngày (ADR-0026)
    class smallint PRIMARY KEY CHECK (class BETWEEN 0 AND 7), retention_days integer NOT NULL CHECK (retention_days BETWEEN 7 AND 10000)
);
CREATE TABLE siem.sources (
    source_id text PRIMARY KEY CHECK (source_id ~ '^[a-z][a-z0-9-]{1,31}$' AND source_id NOT IN ('audit', 'findings', 'smoke')),
    parser text NOT NULL, timezone text NOT NULL DEFAULT 'UTC', created_at timestamptz NOT NULL DEFAULT now(),
    storage_class smallint NOT NULL DEFAULT 0 REFERENCES siem.storage_classes
);
CREATE TABLE siem.source_identities (                                      -- danh tính mạnh: token, chứng chỉ
    sha256 bytea PRIMARY KEY CHECK (octet_length(sha256) = 32), source_id text NOT NULL REFERENCES siem.sources,
    kind text NOT NULL CHECK (kind IN ('token', 'cert')),
    created_at timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz  -- thu hồi là đánh dấu, không xoá dòng
);
```

- **Lệnh:**
  - `siemctl source create <id> -parser <tên> [-tz <múi giờ>] [-class <lớp>]`, `source list`. Parser không có trong binary hoặc múi giờ sai thì từ chối ngay.
  - `siemctl token create <nguồn>`: token ra stdout, gồm `sgo_` và 32 byte ngẫu nhiên viết bằng base64url (47 ký tự). Mã token, là 12 ký tự hex đầu của băm, ra stderr.
  - `siemctl token list`, `token revoke <mã>`. `list` chỉ hiện mã, nguồn, ngày.
  - `siemctl source cert add <nguồn> -file <chứng chỉ client>`, `cert list`, `cert revoke <mã>`: cùng bảng, `sha256` là vân tay chứng chỉ (câu G1-2).
- `storage_classes` dời từ 2.3 lên đây: từ giai đoạn 0, không có lớp thời hạn thì `normalizer` không tính được `expires_at`. Lệnh đổi số ngày vẫn ở 2.3.
- Khoá `allowed_channels` của tệp YAML bỏ đi: có token thì vào bằng HTTP, có chứng chỉ thì vào bằng syslog TLS.
- **Khi hỏng:** PostgreSQL chết thì lệnh lỗi, thoát mã 1, không in token. Commit không rõ kết quả thì in cảnh báo "token này có thể chưa dùng được", vì không đọc lại được.
- **Test:** `TestTokenCreate_OnlyHashStored_T05` quét cả database, không thấy token; `TestTokenRevoke_AmbiguousID` hai token trùng 12 ký tự đầu thì lỗi, không tự chọn; `TestSourceCreate_ReservedNames`.
- **Bài học Go:** `crypto/rand`, `crypto/sha256`, lỗi sentinel và `%w`. `errors.Is` giống `instanceof` nhưng nhìn xuyên qua mọi lớp bọc.
- **Xong khi:** hai lệnh `source create`, `token create` ở mục 1 chạy được, và `token list` hiện đúng một dòng.

### 1.2 Bản chụp nguồn và token

- **Việc:** gói dùng chung `snapshot`: mỗi 5 giây đọc số phiên bản, khác thì đọc **cả** bảng, kiểm, đổi con trỏ, ghi đĩa. `ingest` dùng cho token, `normalizer` dùng cho parser, múi giờ và lớp thời hạn ([ADR-0023](../adr/0023-ban-chup-nguon-va-token.md)). Cửa syslog TLS tra vân tay chứng chỉ ở cùng bản chụp. Trả TD-01.
- **Chỗ chạm:** mới `internal/snapshot`; sửa `internal/source`, `internal/ingest/identity`, `internal/normalize/catalog` (bỏ hai bộ đọc YAML), `internal/app`, `.golangci.yml`.
- **Hợp đồng:**

```sql
CREATE TABLE siem.config_versions (
    kind text PRIMARY KEY,               -- 'sources'; 3B.1 thêm 'parsers', 3B.4 thêm 'rules'
    version bigint NOT NULL,             -- tăng trong cùng giao dịch với mỗi lần sửa
    confirmed bigint NOT NULL DEFAULT 0  -- phiên bản được phép mất quá nửa số dòng
);
```

```go
// Holder giữ một bản chụp. Get không khoá, gọi được từ nhiều goroutine; ok = false: chưa có bản nào.
func (h *Holder[T]) Get() (value *T, age time.Duration, ok bool)
func (h *Holder[T]) Run(ctx context.Context) error // vòng làm mới, chặn tới khi ctx huỷ

// Directory là thứ duy nhất ingest biết về nguồn; app đưa hiện thực vào (F-20).
// Verdict: Unsure (503), Known, Rejected (401). LLD 03 mục 3.4.
type Directory interface { Lookup(kind Kind, sha256 [32]byte) (sourceID string, v Verdict) }
```

- **Năm điều phải đúng từ đầu:**
  - Số phiên bản và bảng đọc trong **một** giao dịch `REPEATABLE READ`. So bằng "khác", không so bằng "lớn hơn": khôi phục PostgreSQL từ bản sao lưu làm số lùi lại. Mỗi 60 giây vẫn đọc cả bảng dù số không đổi, để ai sửa tay trong `psql` cũng có hiệu lực.
  - Phép kiểm "mất quá nửa" đếm **cả dòng đã thu hồi**. Nếu chỉ đếm token còn sống thì bản cài có một token sẽ không bao giờ thu hồi được nó: 1 còn 0 trông y như bảng bị xoá.
  - Chưa từng có bản nào mà bảng rỗng: `/readyz` 503 và yêu cầu nhận 503, không phải 401. 401 làm người gửi bỏ log.
  - Kết nối syslog sống nhiều ngày, nên chỉ tra lúc bắt tay thì thu hồi chứng chỉ không có tác dụng. `ingest` tra lại ở mỗi bản ghi: quá 10 giây sau khi thu hồi thì không bản ghi nào được nhận nữa, và kết nối bị đóng.
  - Bản chụp mang `install_id`; khác cấu hình thì `ingest` không khởi động (0.1 đã hẹn phần này).
- **Lệnh và cấu hình:** `siemctl source confirm` (nhận bản mất quá nửa); `siemctl token block --local <mã>` và `unblock --local` (sửa tệp chặn khẩn trong `state_dir`, `ingest` đọc lại mỗi 5 giây; dùng khi PostgreSQL chết). Khoá mới: `state_dir`.
- **Khi hỏng:**
  - PostgreSQL chết lúc chạy: dùng bản đang có, quá 15 phút thì báo động, vẫn nhận. Chết lúc khởi động: đọc tệp trong `state_dir`, `/readyz` 200. Tệp hỏng: bỏ tệp, báo động, chờ PostgreSQL.
  - Token lạ: bản chụp dưới 60 giây thì 401, cũ hơn thì 503.
  - Bảng rỗng hoặc mất quá nửa: giữ bản cũ, báo động.
  - Đĩa của máy không ghi được: `/readyz` 503 theo ADR-0029, nhưng yêu cầu tới vẫn được trả lời.
- **Test:** `TestSnapshot_StartWithPostgresDown_INV15`; `TestSnapshot_EmptyTable_T33`; `TestSnapshot_RevokeLastToken_INV09`; `TestSnapshot_RevokeWithin10s_INV09` với đồng hồ giả, và chạy thật với ba tiến trình; `TestSnapshot_LocalBlock_T31` khi PostgreSQL dừng; `TestSyslog_RevokedCertClosesOpenConn_INV09`; `TestSnapshot_VersionGoesBack`; `TestSnapshot_CorruptFile_T33`. `TestSnapshot_ReleasesConnection_Nano19` (ca nano số 19, `LISTEN` ăn hết kết nối): siem-go hỏi định kỳ, không dùng `LISTEN`, nên thử điều tương đương: pool chỉ có **một** kết nối, giữa hai lần hỏi nó phải rảnh cho việc khác.
- **Bài học Go:** `atomic.Pointer`, generics với một tham số kiểu, `time.Ticker` và `select` cùng `ctx.Done()`, `testing/synctest`. Đổi con trỏ nguyên tử giống gán lại một biến trong Node, nhưng Node chỉ có một luồng nên không phải nghĩ.
- **Xong khi:** `docker compose stop postgres`, khởi động lại `ingest`, gửi một lô vẫn 200 (kiểm bằng test tích hợp).

### 1.3 `POST /ingest`

- **Việc:** cửa HTTP nhận NDJSON (mỗi dòng một bản ghi), hoặc một mảng JSON (mỗi phần tử một bản ghi, câu G1-13). `ingest` chỉ tách, tính `event_id`, ghi Kafka; **không** đọc nội dung bản ghi. `normalizer` mở phong bì JSON và lo thời gian sai.
- **Chỗ chạm:** sửa `internal/ingest` (tệp HTTP mới), `internal/platform/kafkax`, `internal/normalize`, `internal/contract`, `Makefile` (`make run`).
- **Hợp đồng:**

```text
POST /ingest        một header Authorization: Bearer sgo_…  (hai header: 401)
Idempotency-Key: tối đa 128 ký tự in được. Không có thì cổng tự sinh, và siem_ingest_batches_without_key_total tăng
200 {"batch":"b-7","accepted":12}      mọi bản ghi của lô đã được Kafka xác nhận; có dòng bị cắt thì thêm "truncated":1
lỗi: application/problem+json (RFC 9457), type = urn:siem:problem:<loại>
```

| Mã | Khi nào |
|---|---|
| 400 | Thân không có dòng nào khác trống; `Idempotency-Key` sai dạng; mảng JSON hỏng (không dòng nào được ghi) |
| 401 | Token thiếu, sai, đã thu hồi, bị chặn khẩn. Cùng một câu trả lời |
| 413 | Thân trên 4 MiB hoặc trên 10.000 dòng. Không dòng nào được ghi |
| 415 | Có `Content-Encoding` (T-23) |
| 429 | **Nguồn này** đang có quá 8 MiB trong các yêu cầu chưa trả lời; kèm `Retry-After` |
| 503 | Hết chỗ của cả tiến trình; Kafka không xác nhận trong 10 giây; chưa có bản chụp; đang tắt. `Retry-After` ngẫu nhiên 1–5 giây |

Khác LLD 01 cũ: 429 chỉ còn là lỗi của nguồn (ADR-0029), và bỏ trường `unparsed`, vì `ingest` không chạy parser nên không biết dòng nào không hiểu. Mã lô có trong phản hồi và trong log của `ingest`, nên tính lại được `event_id` (T-24). Dòng dài quá 256 KiB: giữ 256 KiB đầu, gắn cờ `truncated`, `event_id` băm trên cả dòng gốc. **Cái mất:** phần đuôi của dòng đó; có số đo theo nguồn ([ADR-0040](../adr/0040-mot-dong-log-duoc-giu-the-nao.md)). Cờ đi tới tận kho bằng một trường mới ở `NormalizedEvent` và một cột mới, cho cả syslog. Khoá `max_record_bytes` theo nguồn bỏ đi, trả TD-26.

- **Bốn chỗ dễ sai với producer**, đọc từ mã `franz-go` 1.22.4 ([`Produce`](https://pkg.go.dev/github.com/twmb/franz-go@v1.22.4/pkg/kgo#Client.Produce), [`TryProduce`](https://pkg.go.dev/github.com/twmb/franz-go@v1.22.4/pkg/kgo#Client.TryProduce)):
  - Bản ghi đã gửi mà chưa có trả lời thì thư viện **không** cho huỷ, vì không biết broker đã ghi chưa. Handler phải tự đặt đồng hồ 10 giây rồi trả 503.
  - Handler thoát không có nghĩa là bộ nhớ được trả. Chỗ của **tiến trình** chỉ trả khi Kafka trả lời bản ghi cuối; chỗ của **nguồn** trả khi handler thoát. Lẫn hai thứ này thì Kafka nghẽn vài phút là hết bộ nhớ.
  - Không đưa `context` của yêu cầu vào `Produce`. Trong một khối, chỉ `context` của bản ghi đầu được xét, nên một client bỏ đi có thể làm hỏng lô của người khác.
  - Bộ đệm producer đầy thì `Produce` **đứng chờ**, không báo lỗi. Trần số bản ghi đã nâng lên 1.048.576 ở 0.5 nên trần byte chạm trước, nhưng handler vẫn không được đứng chờ. Dùng `TryProduce`: đầy thì lỗi ngay, handler trả 503.
- **Dòng làm sự kiện phình quá 1 MiB.** Dòng 256 KiB toàn byte điều khiển vừa `ingest.raw`, nhưng viết thành `\u0001` trong JSON thì phình thành 1,5 MiB. Từ 0.5, `normalizer` không nghẽn nữa mà ghi thư lỗi chỉ có vị trí; quá thời gian giữ của Kafka thì mất nội dung. Sửa ở đây: nó thành Base Event giữ bản gốc (`parse_error = too_big`), vì bản gốc tối đa 256 KiB luôn vừa. Thư lỗi không nội dung chỉ còn cho ca Base Event cũng quá to.
- **Phần của `normalizer`:**
  - Dòng JSON do bộ chuyển log bọc: parser đọc chữ được đưa phần trong `message` hoặc `log`, parser đọc JSON được đưa cả đối tượng; `raw_data` luôn là cả dòng đã nhận ([ADR-0040](../adr/0040-mot-dong-log-duoc-giu-the-nao.md)). Khoá ngoài vào `unmapped` với tiền tố `envelope.`; chúng không đổi được nguồn, parser hay thời gian.
  - Thời gian lệch quá +15 phút hoặc −365 ngày: dùng `received_at`, gắn `time_suspect`, giữ giờ gốc trong sự kiện (T-28). Mã hiện tại chỉ gắn cờ, ở +1 giờ và số ngày giữ của nguồn.
  - Nguồn chưa thấy trong bản chụp (token vừa cấp, `ingest` thấy trước): làm mới ngay, chờ tối đa 10 giây, rồi mới thành Base Event `unknown_source` ở lớp thời hạn 0. Chỉ chờ lâu khi PostgreSQL chết đúng lúc đó. Bản ghi không có khoá nên rải mọi partition: lúc chờ thì cả `normalizer` đứng. Mã hiện tại đẩy thẳng vào topic lỗi.
- **Khi hỏng:** Kafka chết: 503 trong tối đa 10 giây, `/readyz` vẫn 200. PostgreSQL, ClickHouse chết: không ảnh hưởng. SIGTERM: ngừng nhận, trả lời nốt lô đang chờ, đẩy hết producer, thoát dưới 30 giây. Khai `ingest.tls_cert` và `ingest.tls_key` (dùng chung cho hai cửa) thì cổng 8444 chạy TLS và được nghe địa chỉ ngoài; không khai mà địa chỉ nghe khác loopback thì tiến trình thoát mã 2 (T-21, câu G1-5). Cửa syslog TLS thành tuỳ chọn: không khai thêm `ingest.client_ca` thì không mở, `ingest` vẫn chạy.
- **Test:**
  - `TestIngest_200OnlyAfterAllAcks_INV01`: 11 trên 12 bản ghi được xác nhận thì vẫn 503.
  - `TestIngest_KafkaStalled60s_INV10`: Kafka đứng 60 giây, không yêu cầu nào treo quá 11 giây, bộ nhớ không vượt trần.
  - `TestIngest_ErrorsAreOurs_Nano4` (ca nano số 4): mọi lỗi phía mình ra 503 kèm `Retry-After`; không 500; không 401 khi chưa có bản chụp.
  - `TestNormalize_DottedKeyClash_Nano3` (ca nano số 3): một dòng có cả `"a.b"` và `a: {b}`; chỉ dòng đó bị xử lý riêng, cả lô vẫn vào.
  - `TestNormalize_OversizedEvent_INV04`: dòng 256 KiB toàn byte 0x01, partition vẫn chạy tiếp.
  - `TestIngest_PlainNonLoopbackRefused_T21`, `TestIngest_TLSNonLoopback_T21`; `TestIngest_LongLineFlagReachesStore_INV10`: từ HTTP và từ syslog.
  - `TestIngest_BodyClaimsOtherSource_INV03_T01`; `TestIngest_SameKeyOtherContent_T32`: cả hai sự kiện đều tìm thấy; `TestIngest_SlowBody_T22`; `TestIngest_OneNoisySource_T03`; `TestNormalize_WrongClock_T28`; mỗi trần của mục 6 một ca; `TestIngest_JSONArray_INV01`: mảng 500 phần tử ra 500 sự kiện, mảng đứt giữa chừng ra 400 và không dòng nào vào Kafka; `FuzzSplitLines`, `FuzzSplitArray`; `BenchmarkIngest` làm mốc đầu cho F-05.
- **Bài học Go:** `net/http` và middleware (giống middleware của NestJS, nhưng chỉ là hàm bọc hàm), `context`, `http.MaxBytesReader`, `defer`, đếm xác nhận bằng channel và `select`.
- **Xong khi:** `curl --data-binary @lo.ndjson` ra 200, và `siemctl query` ở 1.6 thấy đủ dòng.

### 1.4 `loggen` gửi HTTP

- **Việc:** thêm đích HTTP. Gặp 429, 503 hoặc mất kết nối thì chờ theo `Retry-After`, rồi gửi lại **đúng mã lô và đúng từng byte** cũ. Mã 4xx khác thì dừng với lỗi.
- **Chỗ chạm:** sửa `cmd/loggen`, `internal/loggen`.
- **Hợp đồng:** cờ `-url`, `-token-file` (đọc từ tệp vì tham số dòng lệnh hiện trong danh sách tiến trình), `-scenario-once`, `-scenario-start`, `-resend N` (gửi mỗi lô N lần). Tệp đáp án thêm `src_ip` và số dòng đã nhận 200. Mã lô là UUID mới mỗi lần chạy, nên chạy lại cùng `-seed` vẫn là sự kiện mới.
- **Khi hỏng:** quá 15 phút vẫn không gửi được thì thoát mã 1 và in số lô chưa nhận 200.
- **Test:** `TestHTTPSender_RetriesSameBytes_INV11`: máy chủ giả trả 503 hai lần, ba thân nhận được giống hệt nhau; `TestHTTPSender_StopsOn401`.
- **Bài học Go:** `http.Client`, dùng lại kết nối, vì sao phải đọc hết và đóng thân phản hồi. `fetch` không bắt bạn nghĩ tới việc này.
- **Xong khi:** `loggen … -resend 3` xong, số `event_id` khác nhau trong kho bằng số dòng loggen đã sinh.

### 1.5 Ngôn ngữ truy vấn bản nhỏ

- **Việc:** viết bảng ngữ nghĩa trước, rồi bộ tách từ, bộ phân tích, bộ tính bằng Go cho lọc, `stats`, `where`. Không I/O, không biết ClickHouse.
- **Chỗ chạm:** mới `internal/query`.
- **Hợp đồng:**

```text
query    = filter { "|" ( stats | where ) }          filter = "*" | and_expr
and_expr = or_expr { [ "AND" ] or_expr }             "AND" viết rõ cạnh "OR" không ngoặc: lỗi (ADR-0039)
or_expr  = unary { "OR" unary }                      unary  = "NOT" unary | "(" and_expr ")" | field op value
op       = "=" | "!=" | ">" | ">=" | "<" | "<="      where  = "where" and_expr
stats    = "stats" "count" [ "()" ] [ "as" tên ] [ "by" field { "," field } ]
```

```go
func Compile(src string) (*Plan, error)                                              // lỗi luôn có vị trí byte trong câu
func Run(ctx context.Context, s Scanner, p *Plan, r TimeRange, l Limits) (Table, error) // chạm trần: *LimitError
```

| Biểu thức | Sự kiện | Kết quả |
|---|---|---|
| `user.name=ROOT` | `root` | Đúng. Chỉ gập A–Z; `"đặng"` không khớp `Đặng` |
| `user.name=7` | `007` | Đúng. Hai vế là số, tối đa 15 chữ số, thì so theo số |
| `user.name!=root` | không có trường | Đúng. `!=` là phủ định của `=` |
| `src_endpoint.port=0` | không có cổng | Sai. Thiếu là rỗng, không phải 0 |
| `src_endpoint.pot=22` | | Lỗi biên dịch, gợi ý `src_endpoint.port` |
| `a=1 AND b=2 OR c=3` | | Lỗi biên dịch, kèm hai cách viết có ngoặc. `a=1 b=2 OR c=3` vẫn chạy, nghĩa là `a=1 (b=2 OR c=3)` |
| `user.name=web*` | | Lỗi "chưa hỗ trợ ký tự đại diện", để 3A.4 thêm vào mà không câu nào đổi nghĩa |

- **Quy tắc kết quả:**
  - `stats` xếp theo phép gộp đầu tiên, lớn trước, rồi theo các cột `by` (ADR-0033, khác LLD cũ).
  - Đếm theo `event_id` khác nhau. Danh sách không có `stats` cũng bỏ dòng trùng.
  - `stats` chưa đọc hết dữ liệu thì **lỗi**. Đọc hết nhưng quá số nhóm thì trả các nhóm giữ được kèm cờ "chưa đủ", và số của từng nhóm phải đúng: chọn khoá trước rồi mới gom, không dùng `group_by_overflow_mode='any'`. Danh sách chạm trần thì trả phần đã có kèm cờ (ADR-0036 mục 3).
  - Mỗi nhóm kèm **bằng chứng** mà câu không phải khai: số sự kiện khác nhau, tập nguồn, giờ đầu, giờ cuối. 1.7 cần nó, và như vậy tệp luật không cần khoá nói cột nào là số đếm.
- **Khi hỏng:** câu sai trả lỗi có vị trí. Câu quá dài, quá sâu bị từ chối trước khi chạy.
- **Test:** `TestSemantics_INV08`, mỗi dòng bảng trên và mỗi quy tắc của ADR-0017 một ca; `TestLimits_INV10_T08`; `FuzzCompile` không panic; `FuzzRoundTrip`: in cây ra chữ rồi phân tích lại ra đúng cây đó; `BenchmarkMatch`.
- **Bài học Go:** lexer, parser đệ quy, interface đóng và type switch (gần với discriminated union của TypeScript, nhưng trình biên dịch không nhắc nhánh thiếu; `exhaustive` của linter nhắc thay), fuzz.
- **Xong khi:** `go test ./internal/query -run Semantics` xanh, và bảng ngữ nghĩa trong LLD khớp bảng ca test.

### 1.6 Dịch sang ClickHouse, `siemctl query`

- **Việc:** kho lọc và gom khi dịch được trọn; không thì kho lọc phần dịch được, Go lọc lại và gom.
- **Chỗ chạm:** sửa `internal/storage` (dịch, quét, gom, phân loại lỗi), hồ sơ tài khoản đọc trong `migrations/clickhouse/accounts.sql`, `internal/siemctl`.
- **Hợp đồng:** `query` khai hai interface nhỏ, `storage` cài:

```go
// Scanner được trả THỪA dòng, không được trả THIẾU. Aggregator trả ok = false khi không dịch trọn được.
type Scanner interface { Scan(ctx context.Context, p ScanPlan) iter.Seq2[Row, error] }
type Aggregator interface { Aggregate(ctx context.Context, p AggPlan) (t Table, ok bool, err error) }
```

- **Cách dịch:** mỗi nút của câu cho ra hai thứ: câu SQL, và "đúng hẳn hay chỉ gần đúng". Cả câu đúng hẳn thì giao cho ClickHouse gom. `NOT` của một nút gần đúng thì **không** đẩy xuống, vì phủ định của "thừa" là "thiếu". Hằng luôn là tham số phía máy chủ. Mỗi kết quả ghi đã đi đường nào.
- **Lệnh:** `siemctl query -from <t> [-to <t>] '<câu>'`: bảng ngăn bằng tab, tối đa 100 dòng; đường tính và cờ "chưa đủ" ra stderr. Thoát mã 1 khi kho lỗi, 2 khi câu sai.
- **Khi hỏng:** kho lỗi giữa lúc đọc thì vứt phần đã đọc và trả lỗi. Lỗi đọc được phân loại như lỗi ghi: 516 (sai mật khẩu) và 497 (thiếu quyền) là lỗi hạ tầng, giữ offset và báo động; 396, 158 là chạm trần. Đổi `result_overflow_mode` sang `throw`.
- **Test:**
  - `TestTwoPaths_INV08`: 10.000 câu ngẫu nhiên trên dữ liệu ngẫu nhiên có trường thiếu, chữ hoa, số viết dạng `007`, Unicode, `'`, `\`, tab, dòng trùng; hai đường ra cùng kết quả. In hạt giống khi hỏng.
  - `TestSink_PasswordChanged_Nano1` (ca nano số 1): đổi mật khẩu ClickHouse khi đang ghi; offset đứng yên, tiến trình không vứt lô, trả lại mật khẩu thì ghi tiếp.
  - `TestQuery_StoreDown_Nano12_INV06` (ca nano số 12): kho lỗi, kể cả lỗi giữa chừng, thì ra lỗi, không ra bảng rỗng.
  - `TestQuery_OneConnection_Nano24` (ca nano số 24): pool chỉ có một kết nối, câu truy vấn và một lần chạy luật vẫn xong. `depguard` cấm `internal/query` import `clickhouse-go`, `internal/storage`.
- **Bài học Go:** `iter.Seq2` (gần với `async function*`, nhưng đồng bộ và người gọi `break` thì hàm phải tự dọn), interface nhỏ ở phía dùng.
- **Xong khi:** lệnh `siemctl query` ở mục 1 in đúng, và `-run TwoPaths` xanh trên ClickHouse thật.

### 1.7 Cảnh báo và API

- **Việc:** ghi cảnh báo mà lặp lại không sinh trùng, đọc và đóng qua REST. Khối 0.1 đã chuyển bảng cũ của `alertcase` vào schema `siem`, nên tên `siem.alerts` có chủ. Ticket đầu gỡ target `alert-case` và thay bảng cũ trong cùng commit. Bảng đó luôn rỗng: chưa ai ghi topic `alert`.
- **Chỗ chạm:** mới `internal/alert`, `internal/api` (chép lại phần xác thực, con trỏ, che lỗi từ `internal/alertcase/api`), target `api`.
- **Hợp đồng:**

```sql
CREATE TABLE siem.alerts (
    alert_id text PRIMARY KEY CHECK (alert_id ~ '^[0-9a-f]{64}$'),
    rule_id text NOT NULL, rule_version integer NOT NULL, rule_name text NOT NULL, severity smallint NOT NULL,
    rule_query text NOT NULL,                                       -- câu truy vấn lúc tạo, cho câu "vì sao"
    entity_fields text[] NOT NULL, entity_values text[] NOT NULL,   -- một hoặc hai trường
    window_start timestamptz NOT NULL, window_end timestamptz NOT NULL, event_count bigint NOT NULL,
    first_event_time timestamptz NOT NULL, last_event_time timestamptz NOT NULL,
    source_ids text[] NOT NULL,                                     -- mọi nguồn góp vào; 3A.1 cần để lọc quyền
    status text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'acknowledged', 'closed')),
    verdict text, note text NOT NULL DEFAULT '',                    -- true_positive | false_positive | benign
    acknowledged_at timestamptz, closed_at timestamptz,             -- báo cáo ở 6.5 cần; không điền lại được
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((status = 'closed') = (verdict IS NOT NULL)), CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
CREATE INDEX ON siem.alerts (created_at DESC, alert_id DESC);       -- thứ tự của GET /v1/alerts, có ở bảng cũ
```

- Upsert chỉ đổi dòng khi số đếm **tăng**; `source_ids` lấy hợp của cũ và mới. Cảnh báo đã đóng không tự mở lại, số đếm vẫn tăng.
- `source_ids` có từ ngày đầu vì cảnh báo cũ không điền lại được: ca nano số 16 (3A.1) cấm hiện cảnh báo cho người không được xem đủ mọi nguồn.
- NUL và byte hỏng thay bằng U+FFFD trước khi ghi, vì [PostgreSQL không lưu được ký tự mã 0](https://www.postgresql.org/docs/18/datatype-character.html). `alert_id` tính trên giá trị gốc.

| Yêu cầu | Trả |
|---|---|
| `GET /v1/alerts?status=&limit=&cursor=` | Mới nhất trước, `limit` 1–500. Tham số lạ là 400 |
| `GET /v1/alerts/{id}` | Một cảnh báo, thêm trường `reason` |
| `POST /v1/alerts/{id}/ack` | Đã nhận rồi: 200. Đã đóng: 409 |
| `POST /v1/alerts/{id}/close` với `{"verdict":"true_positive","note":"…"}` | Lặp lại y hệt: 200. Khác kết luận: 409 |

Xác thực như mã hiện có: một token tĩnh từ 32 ký tự trở lên, so băm, chỉ loopback (T-25, TD-04). `reason` ghép từ khuôn, không dùng AI (ý 9 của báo cáo AiSOC):

```text
Luật "Dò mật khẩu SSH" (bản 1) thấy 31 sự kiện có src_endpoint.ip = 45.9.1.2, từ 09:01:00 tới 09:01:20 UTC,
trong cửa sổ 09:00–09:05, từ nguồn bastion. Điều kiện của luật: class_uid=3002 status_id=2 | stats … | where lan >= 10
```

- **Khi hỏng:** PostgreSQL chết: từng yêu cầu 503, `/readyz` vẫn 200 (ADR-0029). Commit không rõ kết quả: gọi lại `ack` hay `close` với cùng nội dung là an toàn.
- **Test:** `TestAlert_NulInEntity_Nano9_T26` (ca nano số 9): giá trị có U+0000 vẫn ra cảnh báo; nửa sau của ca này, luật hỏng liên tiếp thì đỏ, nằm ở 1.8. `TestAlert_CountOnlyGrows_INV05`: ghi 12, 31, 31, 20 ra 31; `TestAlert_SourcesUnion`; `TestAPI_Golden_F08`; `TestAPI_EvilStrings_T04`: trả JSON kèm `nosniff`; `TestAPI_CursorOtherFilter`: con trỏ của `status=new` không dùng được cho `status=closed`.
- **Bài học Go:** giao dịch `pgx`, `ON CONFLICT … DO UPDATE … WHERE`, `http.ServeMux` có mẫu đường dẫn, golden test.
- **Xong khi:** `curl` ở mục 1 trả JSON khớp golden, đóng một cảnh báo hai lần ra 200 rồi 200.

### 1.8 Luật theo lịch

- **Việc:** target `jobs` đọc luật từ tệp YAML, giữ quyền chạy từng luật, tính lại cửa sổ vừa có dữ liệu mới, ghi cảnh báo và mốc trong một giao dịch. Quyền chạy và số thế hệ có từ đầu dù mới chạy một bản, vì thêm sau là đổi lược đồ và đổi giao dịch.
- **Chỗ chạm:** mới `internal/detect`, `content/rules/do-mat-khau.yaml`; sửa `internal/app`. Quyền chạy nằm trong `detect`, 2.1 tách ra.
- **Hợp đồng:**

```yaml
id: do-mat-khau            # cố định; đổi id là luật mới. 3A.5 và 3B.7 khớp theo khoá này
version: 1
name: Dò mật khẩu SSH
severity: high             # info | low | medium | high | critical
mode: alert                # alert | paused; draft và record có ở 3A.5
every: 1m                  # chu kỳ chạy, bắt buộc
window: 5m
entity: [src_endpoint.ip]  # một hoặc hai trường, phải trùng với "by" của stats
query: |
  class_uid=3002 status_id=2
  | stats count() as lan by src_endpoint.ip
  | where lan >= 10
```

Khoá đặt tên từ bây giờ để 3A.5, 3B.7 chỉ thêm khoá, không đổi. Khoá của ADR-0034 mà giai đoạn này chưa chạy (`cooldown`, `technique`, `tests`…) là **lỗi "chưa hỗ trợ"**, không phải bị bỏ qua: luật khai nguội 60 phút mà không có nguội là nói dối người viết.

```sql
CREATE TABLE siem.rule_state (
    rule_id text PRIMARY KEY, rule_version integer NOT NULL,
    covered_until timestamptz NOT NULL,             -- mốc, theo giờ của ClickHouse
    next_run_at timestamptz NOT NULL,               -- hỏng thì lùi dần ở đây, không quay vòng mỗi 5 giây
    lease_owner text, lease_until timestamptz, lease_epoch bigint NOT NULL DEFAULT 0,
    started_at timestamptz, crashes smallint NOT NULL DEFAULT 0,     -- còn started_at khi đổi chủ: lần trước sập
    timeouts smallint NOT NULL DEFAULT 0, disabled_at timestamptz,   -- 3 lần liền thì ngắt; tăng version thì chạy lại
    last_ok_at timestamptz, last_error text         -- loại lỗi, không bao giờ có nội dung log
);
CREATE TABLE siem.rule_gaps (
    rule_id text NOT NULL, kind text NOT NULL CHECK (kind IN ('ingest_range', 'event_window')),
    from_time timestamptz NOT NULL, to_time timestamptz NOT NULL, reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (rule_id, kind, from_time, reason)
);
```

- **Một lần chạy** theo đúng bốn bước của ADR-0027 (mục 4, bước 7). Thêm bốn điều ADR chưa nói:
  - Chạy xong thì nhả quyền trong chính giao dịch dời mốc. Giữ luôn thì tới 3C.4, `jobs` nào lên trước ôm hết luật.
  - Bảng `outbox` tạo ở 2.8. Giao dịch ở đây nhận một danh sách "việc ghi thêm", hôm nay rỗng, để 2.8 không phải sửa lại chỗ này.
  - Đang trễ thì mỗi lần chạy tính cửa sổ hiện tại trước, rồi chạy bù **một khúc 1 giờ** và dời mốc. Không chia khúc thì ngừng 72 giờ là một giao dịch phủ 864 cửa sổ của luật 5 phút, hỏng là làm lại từ đầu.
  - Luật mới bắt đầu từ giờ hiện tại, không nhìn lại. **Cái mất:** thêm luật sau khi bị tấn công thì phải tự hỏi bằng `siemctl query`. Xem lại ở 3A.5, khi có chế độ "chỉ ghi nhận".
- **Khi hỏng:**
  - ClickHouse hoặc PostgreSQL chết: giữ mốc, thử lại; sống lại thì tính bù. Ngừng quá 72 giờ thì phần quá hạn thành khoảng hở.
  - Hết quyền giữa chừng: huỷ `context` của lần chạy; ghi muộn bị `lease_epoch` chặn. Commit không rõ kết quả: đọc lại `covered_until` rồi mới quyết.
  - `stats` chưa đọc hết, quá số nhóm, hoặc quá 2.000 cảnh báo một lần chạy: khoảng hở `limit`, luật đỏ, tính cửa sổ kế. Ca thứ hai vẫn cảnh báo cho các nhóm giữ được; ca thứ ba vẫn ghi 2.000 thực thể nhiều sự kiện nhất.
  - Luật làm sập tiến trình: `started_at` còn đó, nên lần sau lùi 5 phút, 30 phút, rồi 6 giờ. Luật khác vẫn chạy.
  - Giờ ClickHouse lệch giờ PostgreSQL trên 5 giây: không dời mốc, báo động.
- **Test:** `TestRule_LateEvents_INV07` (trễ 1 giờ, 25 giờ); `TestRule_Down80h_INV06`: 8 giờ đầu thành khoảng hở; `TestRule_FrozenWorker_INV14`: SIGSTOP 60 giây rồi cho chạy tiếp, lần ghi bị từ chối; `TestRule_KillEveryStep_INV05`; `TestRule_CrashBackoff_Nano14_T16` (ca nano số 14); `TestRule_RepeatedFailureIsVisible_Nano9` (nửa sau ca số 9); `TestRule_EmptyEntityStillAlerts` (ADR-0036 mục 2); `TestRule_ClockSkew10s`; `TestRuleFile_UnknownKey`; `TestLease_Synctest` với đồng hồ giả, gồm cả "chạy xong thì nhả quyền".
- **Bài học Go:** `FOR UPDATE SKIP LOCKED` ([PostgreSQL ghi rõ](https://www.postgresql.org/docs/18/sql-select.html) nó hợp với bảng kiểu hàng đợi), huỷ `context` khi mất quyền, `recover` ở đúng một chỗ, `testing/synctest`.
- **Xong khi:** chạy các lệnh ở mục 1, trong 2 phút có đúng một cảnh báo.

### 1.9 Đổi tên target, bỏ `alertcase`

- **Việc:** 1.9a, làm trước 1.3: `ingest-gateway` thành `ingest`, `detection-scheduler` thành `jobs`. 1.9b, làm sau 1.7: gỡ `alertcase`.
- **Chỗ chạm:** sửa `internal/app`, `internal/platform/config`, `deploy/`, `docs/kien-truc.md`; xoá `internal/alertcase`.
- **Hợp đồng:** khoá cấu hình theo tên mới: `ingest.listen_addr` thành `ingest.syslog_tls_addr`, thêm `ingest.http_addr` (`127.0.0.1:8444`), `alertcase.*` thành `api.*`. Không giữ tên cũ, vì chưa ai cài.
- **Tên nhóm Kafka không đổi:** `normalizer`, `event-sink`. Đổi là thành nhóm mới, đọc lại từ đầu topic, và tới 72 giờ log vào kho thêm một lần. Tên nhóm là hằng trong gói, không suy từ tên target.
- **Thứ tự xoá ở 1.9b.** Nhóm của `alertcase` là `alert-case`, đọc topic `alert`. Chưa ai ghi topic đó, nên bỏ nhóm này không mất gì; 3B.4 tạo nhóm mới tên `jobs`.

1. Ở 1.7: gỡ target `alert-case` khỏi `internal/app/targets.go`, thay bảng cũ. Từ đây không ai đọc topic `alert`; topic giữ lại cho 3B.4.
2. Ở 1.7: `internal/api` qua mọi test chuyển từ `internal/alertcase/api`.
3. Xoá gói `internal/alertcase`; xoá nhóm `alert-case` trên lab, để số đo "đọc trễ" không báo nhầm.
4. Bỏ các dòng tên cũ trong bảng target và dòng `alertcase` trong bảng gói của `kien-truc.md`; `make docs-check` canh.

- **Khi hỏng:** giữa bước 1 và bước 2 không có API đọc cảnh báo. Không ai mất gì, vì trước 1.8 chưa có cảnh báo nào.
- **Test:** `TestConsumerGroups_Frozen`: so tên nhóm với danh sách cứng; `TestTargets_MatchArchitectureDoc_F10`; nâng từ mã giai đoạn 0 lên trên lab đang có offset, không dòng nào bị đọc lại.
- **Bài học Go:** refactor theo lỗi biên dịch, `go list` để xem ai còn import một gói.
- **Xong khi:** `bin/siem-go -list-targets` in đúng `ingest normalizer event-sink jobs api`, và `grep -r alertcase internal` rỗng.

### 1.10 E2E và bộ giết tiến trình

- **Việc:** chạy tiến trình thật, gửi qua HTTP, đọc cảnh báo qua API, giết bằng SIGKILL. Từ khối này trở đi, tính năng chỉ gọi là xong khi có test đi qua **cửa người dùng thật sự gọi** (ý 1 của AiSOC).
- **Chỗ chạm:** sửa `internal/e2e` (đang có, chạy chương trình ngay trong test); thêm tuỳ chọn chen vào kết nối ClickHouse và PostgreSQL ở `internal/app`, như `WithKafkaDial`; mới `.github/workflows/nightly.yml`.
- **Hợp đồng:** `make e2e`, `make chaos POINTS=20 SEED=7`. Khi hỏng, in một dòng chạy lại được: `make chaos SEED=7 FROM=412 POINTS=1`. Hai kiểu chạy: năm tiến trình riêng, và một tiến trình `-target=all`; kiểu sau là kiểu cài một máy, giết nó là giết mọi thứ cùng lúc.
- **Thời gian một lượt 1.000 điểm**, tính tay, chưa đo cả lượt. Phần lớn là chờ thành viên đã chết hết hạn phiên Kafka. Đã đo: mặc định 44,5 giây, đặt `group.instance.id` cố định thì khoảng 11 mili giây.
  - Giữ như mã hiện tại: khoảng 4,7 giờ nếu tuần tự.
  - Đặt tên cố định, và `jobs` nhận lại ngay quyền chạy mang tên mình (thế hệ vẫn tăng, INV-14): khoảng 1,5 giờ. `ingest` 300 điểm × 5 giây; `normalizer`, `event-sink`, `jobs` mỗi thứ 200 điểm × 10 giây, giết chồng lên nhau; `-target=all` 100 điểm × 15 giây.
- **Tên cố định cho thành viên nhóm đọc** cũng dùng ở bản thật: tiến trình sập rồi bật lại đọc tiếp ngay thay vì trễ 45 giây. **Cái mất:** tắt hẳn một bản thì partition của nó chờ hết 45 giây mới sang bản khác, vì thành viên có tên không báo rời nhóm; và hai bản trùng tên thì đá nhau, nên tên phải lấy từ cấu hình.
- **Khi hỏng:** lab không dựng được thì lượt đó ghi "không chạy", không ghi "xanh".
- **Test:**
  - `TestE2E_BruteForce_F07`: đúng một cảnh báo, IP khớp tệp đáp án.
  - `TestE2E_ClickHouseDown_F04`, `TestE2E_PostgresDown_INV15`: lượt đêm dừng 10 phút, mỗi lần push dừng 1 phút.
  - `TestE2E_KafkaStartsLate` (ý 4 của AiSOC): bật `normalizer`, `event-sink` trước, bật Kafka sau 2 phút; log chảy mà không ai khởi động lại gì. Trong lúc chờ, `siem_dependency_up` của Kafka (0.6) phải là 0.
  - `TestChaos_F15`: sau mỗi 50 điểm, đợi yên, rồi so: dòng nào đã nhận 200 cũng có trong kho, mỗi đợt tấn công đúng một cảnh báo, số đếm của cảnh báo bằng số sự kiện trong kho (INV-02).
- **Bài học Go:** `os/exec`, tín hiệu, nhóm tiến trình, `t.Cleanup`, `math/rand/v2` có hạt giống.
- **Xong khi:** `make chaos POINTS=20` xanh, và một lượt 1.000 điểm xanh.

### 1.11 Quét đầu ra

- **Việc:** gửi log có chuỗi mồi, rồi tìm chuỗi đó ở mọi nơi nó không được có mặt.
- **Chỗ chạm:** `internal/e2e`.
- **Hợp đồng:** mồi gồm tên người dùng, IP, mật khẩu trong dòng log, token nguồn, token API, DSN, mật khẩu ClickHouse. Nơi quét: stdout và stderr của mọi tiến trình ở mức `debug`, `/metrics`, thân mọi phản hồi lỗi, cột `last_error`, `reason` của khoảng hở.
- **Khi hỏng:** đường lỗi là chỗ hay lộ nhất, nên lượt quét chạy cả khi parser panic, kho từ chối dòng, PostgreSQL từ chối giá trị, sai mật khẩu.
- **Test:** `TestOutputs_NoCanary_F11_T17`; một ca cố ý in mồi ra log phải làm test đỏ, để biết bộ quét có chạy thật.
- **Bài học Go:** `slog.LogValuer`, method trên kiểu riêng để giá trị tự che.
- **Xong khi:** `make e2e` có bước quét và ca cố ý kia chứng minh nó bắt được.

## 6. Trần

| Trần | Giá trị | Chạm thì sao | Số từ đâu |
|---|---|---|---|
| Thân một lô; số dòng | 4 MiB; 10.000 | 413 | T-23 |
| Một dòng, cả HTTP lẫn syslog | 256 KiB | Cắt, cờ `truncated` tới tận kho | ADR-0040; con số là đoán |
| Đang xử lý của một nguồn | 8 MiB | 429 | LLD 01; đoán, đo ở 1.3 |
| Đang giữ của cả `ingest`, tới khi Kafka trả lời | 64 MiB, mỗi dòng tính thêm 512 byte | 503 | Đoán, đo ở mục 8. Cùng cỡ trần producer của 0.5 |
| Chờ Kafka xác nhận | 10 giây | 503 | Đoán |
| Header; đọc cả yêu cầu | 5 giây và 16 KiB; 30 giây | Cắt kết nối | T-22 |
| Sự kiện ghi vào `events.norm` | 900 KB | Base Event `too_big` | Dưới trần 1 MiB một bản ghi của mọi topic (0.5) |
| Bản chụp: làm mới; token lạ thành 503; báo động | 5 giây; 60 giây; 15 phút | Mục 1.2 | ADR-0023 |
| Câu truy vấn; độ sâu; số nút; số lệnh; trường `by` | 8 KiB; 64; 256; 25; 4 | Lỗi biên dịch | LLD 01, ADR-0033 |
| Go quét một câu | 1.000.000 dòng | `stats`: lỗi. Danh sách: cờ "chưa đủ" | LLD 01; đoán |
| Số nhóm; thời gian; bộ nhớ một câu | 100.000; 30 giây; 4 GB | Lỗi | LLD 01; đã đo: 86,4 triệu mã khác nhau vừa trần khi tràn ra đĩa |
| Cửa sổ; chu kỳ của luật | 1 phút–24 giờ; 10 giây–24 giờ | Luật bị từ chối | LLD 01; đoán |
| Cảnh báo mỗi lần chạy | 2.000 | Khoảng hở | Theo số của ADR-0034 |
| Cửa sổ cũ; chạy bù; một khúc chạy bù | 96 giờ; 72 giờ; 1 giờ | Khoảng hở | ADR-0027; khúc 1 giờ là đoán |

Trần là hằng trong mã, chưa phải cấu hình. Mỗi núm vặn là một tổ hợp phải test.

## 7. Bài thử để thoát giai đoạn

| # | Bài thử | Cách chạy | Đạt khi | Mã |
|---|---|---|---|---|
| 1 | Một đợt dò mật khẩu: HTTP vào, API ra | `make e2e` | Đúng một cảnh báo, đúng IP | F-07, NFR-13 |
| 2 | Dừng ClickHouse 10 phút khi đang gửi | `make e2e`, lượt đêm | Mọi lô vẫn 200; bật lại thì kho đủ | F-04, INV-01 |
| 3 | Dừng PostgreSQL 10 phút và khởi động lại `ingest` | `make e2e`, lượt đêm | Vẫn 200 | `_INV15`, F-20 |
| 4 | Giết ở 1.000 điểm ngẫu nhiên | Chạy đêm, hạt giống mới mỗi đêm | 0 sự kiện mất, 0 cảnh báo trùng | F-15, NFR-05, INV-05, INV-11 |
| 5 | Đường tính Go và đường ClickHouse | `go test -run TwoPaths` | 10.000 câu ngẫu nhiên ra cùng kết quả | `_INV08` |
| 6 | Kafka đứng 60 giây | `make test-integration` | Không yêu cầu nào treo; 503 kèm `Retry-After`; `/readyz` 200 | INV-01, T-03 |
| 7 | Thu hồi token với ba tiến trình `ingest` | `make test-integration` | 401 ở cả ba trong 10 giây | `_INV09`, T-31 |
| 8 | Quét đầu ra | `make e2e` | Không thấy mồi | F-11, T-17 |
| 9 | Một luật hỏng, một luật tốt | `make test-integration` | Luật tốt vẫn ra cảnh báo | `_T16`, NFR-17 |

Năm dòng đầu là điều kiện thoát của kế hoạch cũ. Bốn dòng sau là điều các ADR đã hứa cho giai đoạn này.

## 8. Rủi ro, và việc phải thử trước khi viết LLD

| Câu hỏi | Cách thử | Kết quả nào đổi thiết kế |
|---|---|---|
| Kafka đứng thì `franz-go` giữ bản ghi và bộ nhớ thế nào? | **Đã đo [24/12/2026](../nghien-cuu/2026-12-24-do-khi-viet-lld-03.md)**, đứng 65 giây | Giữ im lặng, không báo lỗi bản ghi nào; tỉnh lại thì xác nhận hết trong 0,7 giây. Không đổi thiết kế |
| Trần 64 MiB tốn bao nhiêu RAM thật? | **Đã đo 24/12/2026** | Không quá 1,05 lần số đã tính, ở cả ba cỡ dòng. Giữ 512 byte |
| Đếm khác nhau chính xác tốn bao nhiêu RAM ở 24 giờ? | **Đã đo 24/12/2026** | `uniqExact` cần 5,1–6,9 GiB, quá trần. Gom hai tầng có tràn ra đĩa: 2,1 GiB, 9,7 giây, số đúng. Dùng cách này, không phải nới ADR-0024 |
| Một broker, `flush.messages=1`, gom 20 ms: bao nhiêu lô mỗi giây? | **Đã đo 24/12/2026** | 1 client: 37 lô; 8: 208; 32: 528. Chỉ client gửi nối đuôi là dưới ngưỡng 50: mẫu cấu hình phải dặn gom lô lớn hoặc gửi song song |
| Đặt `group.instance.id` cố định thì consumer bị SIGKILL quay lại nhanh hơn 45 giây không? | **Đã đo 24/12/2026** | Có: khoảng 11 mili giây. Dùng cho bản thật, và 1.10 ngắn lại (mục 1.10) |
| IP ở cột kiểu IPv6 đọc ra có giống chữ của `netip` không? | **Đã đo 24/12/2026** | Không, với IPv4 nhúng và `::1.2.3.4`. `storage` đọc 16 byte rồi để Go viết ra chữ |
| 10.000 câu so hai đường mất bao lâu trong CI? | Chạy thử 1.000 câu trên runner | Quá 5 phút: mỗi lần push chạy 1.000 câu, đủ 10.000 ở lượt đêm |

Rủi ro đã biết, chấp nhận ở giai đoạn này:

- **Giết tiến trình không phải là mất điện.** SIGKILL để nguyên bộ nhớ đệm của hệ điều hành, nên F-15 không chứng minh gì về fsync. Câu được phép nói chỉ là "khi một tiến trình bị giết".
- **Dòng không có giờ mà gửi lại** thì mang hai `received_at`, có thể rơi vào hai cửa sổ và được đếm một lần ở mỗi cửa sổ. Hiếm, chỉ với nguồn không ghi giờ; ghi vào sổ nợ khi làm 1.3.
- **Một broker, một kho.** Hỏng đĩa là mất. Tới 2.3 và 2.4 mới có bản xuất và sao lưu.

## 9. Câu cần chốt khi grill

### Đã chốt từ trước, không hỏi lại

**G1-1. Parser của một nguồn được chọn ở đâu?** `normalizer` tra trong bản chụp của nó. [ADR-0023](../adr/0023-ban-chup-nguon-va-token.md) đã ghi vậy, và từ giai đoạn 0 nó còn phải tra lớp thời hạn ở cùng chỗ. **Cái mất:** nguồn vừa tạo đúng lúc PostgreSQL chết làm cả `normalizer` đứng tối đa 10 giây.

### Vòng 1: đã chốt (ddevtk, 24/12/2026)

| Câu | Chốt | Đã loại | Cái mất |
|---|---|---|---|
| **G1-2.** Danh tính của cửa syslog TLS | Vân tay chứng chỉ vào cùng bảng với token, `source_identities`; bỏ hai bộ đọc YAML | Giữ YAML tới 3A.7: TD-01 là nợ đỏ. Tắt cửa syslog: bỏ phần đã chạy | Thêm một ticket |
| **G1-3.** `a AND b OR c` | `AND` viết rõ đứng cạnh `OR` mà không có ngoặc là lỗi: [ADR-0039](../adr/0039-and-lan-or-phai-co-ngoac.md) | Giữ nguyên ADR-0017, hoặc theo SQL: đều có người hiểu ngược mà không ai báo | Câu chép từ Splunk có `AND` lẫn `OR` phải thêm ngoặc |
| **G1-4.** Token lộ | Hỏi mỗi 5 giây, chặn trong 10 giây; bản chụp cũ vẫn nhận, quá 15 phút thì báo động | Quá 24 giờ thì trả 503: mất log của mọi nguồn không có đệm. Hỏi mỗi giây: lỗi một lần là trễ hẹn | 10 giây log giả cho nguồn đó; dài hơn nếu PostgreSQL chết mà không ai chạy lệnh chặn khẩn |
| **G1-5.** TLS cho cổng 8444 | Có chứng chỉ thì bật TLS và nghe được địa chỉ ngoài; không có thì chỉ loopback | Đợi 3A.6: máy khác không gửi HTTP được | Một ticket nhỏ; thay chứng chỉ phải khởi động lại; chưa có gì nhắc trước khi hết hạn |
| **G1-6.** ClickHouse gom `stats` | Làm ngay ở 1.6, gom hai tầng, tràn ra đĩa | Để tới 3A.4: `stats` không lọc quá 17 phút là chạm trần | Thêm một ticket; hai đường phải khớp nhau; câu 24 giờ mất khoảng 10 giây |
| **G1-7.** Cảnh báo giữ gì | Số đếm, nguồn, giờ đầu và cuối, câu truy vấn lúc đó | Chép 5 dòng log: log thô nằm ở kho thứ hai. Chép 20 `event_id`: thành mã chết khi log hết hạn | Sau 90 ngày chỉ còn con số và câu "vì sao" |
| **G1-8.** Điểm giết | Khoảng 12 điểm đặt tên mỗi lần push, 1.000 điểm ngẫu nhiên mỗi đêm; điểm đặt tên nằm ở kết nối mạng, không thêm dòng nào vào mã sản phẩm | Chỉ một trong hai kiểu | Điểm không chạm mạng không đặt tên được, phải có test riêng |
| **G1-11.** Dòng quá dài | Giữ 256 KiB đầu, trả 200 kèm `truncated`, cờ đi tới kho; một trần cho cả hai cửa: [ADR-0040](../adr/0040-mot-dong-log-duoc-giu-the-nao.md) | 413 cả lô: gửi lại mãi vẫn 413. Bỏ riêng dòng đó: trái ADR-0029 | **Phần đuôi của dòng đó, dù đã trả 200** (ddevtk đồng ý riêng); không nguồn nào nâng riêng được lên 1 MiB |
| **G1-12.** Log bị bọc JSON | Parser quyết định có bóc hay không; `raw_data` luôn là cả dòng đã nhận: [ADR-0040](../adr/0040-mot-dong-log-duoc-giu-the-nao.md) | Cứ có `message` là bóc: log JSON của ứng dụng bị xé. Khai theo nguồn: quên khai là hỏng hết | Vài chục tới vài trăm byte mỗi dòng, trước khi nén |

### Vòng 2: đã chốt (ddevtk, 24/12/2026)

| Câu | Chốt | Đã loại | Cái mất |
|---|---|---|---|
| **G1-9.** Đợt tấn công vắt qua hai cửa sổ | Cửa sổ rời nhau; ghi TD-15, trả ở giai đoạn 3 cùng thời gian nguội | Cửa sổ gối nhau ngay: một đợt ra 5–6 cảnh báo khi chưa có nguội, và tính lại nhiều gấp năm | Điểm mù ở ranh giới: 8 lần lúc 09:04:40 và 8 lần lúc 09:05:10 không ra cảnh báo nào. README phải nói ra |
| **G1-10.** 1.000 điểm chạy ở đâu | GitHub Actions, lịch đêm, vài phần song song; ca hỏng chạy lại trên máy ddevtk bằng dòng lệnh in sẵn | Máy ddevtk: đêm tắt máy là đêm không thử | Lỗi chỉ hiện trên máy nhanh thì runner không thấy; GitHub [tự tắt lịch sau 60 ngày](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows) repo không có hoạt động |
| **G1-13.** Cả lô là một mảng JSON (câu mới, tìm ra sau vòng 1) | Nhận mảng: `Content-Type: application/json` và thân mở đầu bằng `[` thì mỗi phần tử là một log, giữ nguyên từng byte | Trả 400 kèm hướng dẫn: ai cũng vấp lần đầu, và bộ chuyển log thường bỏ luôn lô bị 400 | Nửa ticket ở 1.3; mảng hỏng giữa chừng thì cả lô bị từ chối; thêm một chỗ đọc byte do người lạ gửi, phải có fuzz |

Vì sao có G1-13: với cấu hình JSON mặc định, [Vector](https://vector.dev/docs/reference/configuration/sinks/http/) và [Fluent Bit](https://docs.fluentbit.io/manual/data-pipeline/outputs/http) gửi `[{…},{…}]` trên một dòng. Tách theo dòng thì 500 log thành một dòng, bị cắt ở 256 KiB, mà vẫn trả 200. Đo thử `encoding/json` tách 10.000 phần tử, 2 MB, hết 12 mili giây.

Không còn câu nào mở cho giai đoạn 1.

### Chỗ yếu đã chấp nhận (ddevtk, 24/12/2026)

| Chỗ yếu | Cái mất | Hết khi |
|---|---|---|
| Chưa ngừng nhận khi Kafka sắp đầy | Kho chết lâu hơn thời gian Kafka giữ log thì mất log đã trả 200 | 2.2 |
| Một Kafka, một kho, chưa sao lưu | Hỏng đĩa là mất dữ liệu | 2.3, 2.4 |
| API dùng một token chung (TD-04) | Không biết ai đã đóng cảnh báo | 3A.1 |
| Luật mới không xét log cũ | Thêm luật sau khi bị tấn công thì phải tự truy vấn | Xem lại ở 3A.5 |
| Tên cố định cho thành viên nhóm Kafka | Tắt hẳn một bản thì phần việc của nó chờ 45 giây. Đổi lại, tiến trình sập rồi bật lại thì nhận việc gần như ngay | Không đổi |
| Dòng không ghi giờ mà bị gửi lại | Có thể bị đếm ở hai cửa sổ | Ghi vào sổ nợ khi làm 1.3 |

## 10. Được phép nói

"Log đã nhận không mất khi một tiến trình bị giết."

Chỉ nói sau khi bài thử số 4 xanh. Chưa nói gì về mất điện, mất đĩa hay mất máy.
