# Kiến trúc siem-go

**Trạng thái:** Đã duyệt (ddevtk, 22/12/2026). Thay bộ HLD, LLD 06-x và mô hình C4 của sản phẩm đa tenant cũ.

siem-go nhận log, chuẩn hoá về [OCSF](adr/0002-ocsf-mo-hinh-su-kien.md), lưu, tìm kiếm, chạy luật và quản lý cảnh báo cho **một** tổ chức. Nó là bản dựng lại nano bằng Go để học Go ([ADR-0011](adr/0011-dung-lai-nano-de-hoc-go.md)).

Tài liệu này nói hình dạng chung và các bất biến. Chi tiết từng phần nằm ở LLD trong [thiet-ke/](thiet-ke/), thứ tự làm nằm ở [plan.md](plan.md). Khi khác nhau, ADR thắng.

## 1. Bức tranh chung

Hình vẽ trạng thái sau lát cắt đầu (bước 1). Nét đứt là phần của bước sau.

```mermaid
flowchart LR
    G["loggen, curl<br/>(nguồn log)"]
    U["Người dùng<br/>curl, siemctl"]

    subgraph P["Một tiến trình siem-go -target=all"]
        I["ingest<br/>POST /ingest"]
        J["jobs<br/>bộ lập lịch luật"]
        A["api<br/>/v1/alerts"]
        W["web (bước 6)"]
    end

    CH[("ClickHouse<br/>siem.events")]
    PG[("PostgreSQL<br/>nguồn, token, mốc, cảnh báo")]

    G -- "NDJSON + token" --> I
    I -- "token → nguồn" --> PG
    I -- "một INSERT cho nhiều yêu cầu" --> CH
    J -- "cửa sổ nào có dòng mới? quét dòng" --> CH
    J -- "mốc, khoảng hở, cảnh báo" --> PG
    U -- "Bearer token" --> A
    A --> PG
    U -. "tìm kiếm (bước 2)" .-> A
    U -.-> W
```

Một binary có ba target ([ADR-0005](adr/0005-mot-binary-nhieu-target.md) còn hiệu lực). `-target=all` chạy cả ba trong một tiến trình; tách ra ba tiến trình cũng chạy đúng, vì chúng chỉ gặp nhau ở ClickHouse và PostgreSQL.

## 2. Một sự kiện đi từ nguồn tới cảnh báo

Máy `bastion-01` bị dò mật khẩu từ `45.9.1.2`. Đây là đường đi của lần thử thứ 12, lúc 09:01:10.

```text
1. Nguồn gửi
   POST /ingest   Authorization: Bearer sgo_…
   {"message":"<85>1 2026-12-22T09:01:10.120Z bastion-01 sshd 4211 - - Failed password for root from 45.9.1.2 port 51234 ssh2"}

2. ingest: token → nguồn
   SHA-256(token) có trong siem.source_tokens, chưa thu hồi      → source_id = "bastion", parser = "sshd"

3. ingest: giữ chỗ                                               → còn chỗ, đọc thân (hết chỗ thì 429, không đọc)

4. normalize: parser sshd                                        → class_uid 3002, status_id 2 (hỏng)
                                                                    user.name "root", src_endpoint.ip "45.9.1.2"
   rồi ghi trường hệ thống                                       → event_id, source_id, received_at

5. Bộ gom lô: chờ tối đa 200 ms, một INSERT cho mọi yêu cầu      → ClickHouse ghi xong, đã fsync
                                                                    ingest_time = 09:01:10.420 (giờ của ClickHouse)

6. ingest trả 200 {"accepted":1,"unparsed":0}                    → từ đây sự kiện không được mất

7. jobs, nhịp 09:01:30: "dòng mới thuộc cửa sổ nào?"             → cửa sổ 09:00–09:05
   chạy luật trên cả cửa sổ:
     class_uid=3002 status_id=2                                  → 12 dòng
     | stats count() as lan by src_endpoint.ip                   → 45.9.1.2 → 12
     | where lan >= 10                                           → còn 1 dòng

8. Cảnh báo: khoá = băm(luật, "45.9.1.2", 09:00)                 → chưa có → tạo, event_count = 12

9. Nhịp 09:02:30: cùng cửa sổ, giờ có 31 dòng                    → cùng khoá → event_count = 31, vẫn một cảnh báo
```

## 3. Target và gói

<!-- kien-truc-check đọc hai bảng dưới. Cột cuối: "có", "mới (NN)" là ticket NN sẽ tạo, "gỡ (NN)" là ticket NN sẽ xoá. -->

### 3.1 Target

| Target | Việc | Trạng thái |
|---|---|---|
| `ingest` | Cửa nhận: xác thực token, chuẩn hoá, gom lô, ghi kho | mới (01) |
| `jobs` | Bộ lập lịch: tìm cửa sổ có dữ liệu mới, chạy luật, ghi cảnh báo | mới (01) |
| `api` | REST cho người dùng; bước 6 thêm web | mới (01) |
| `ingest-gateway` | Của kiến trúc Kafka | gỡ (01) |
| `normalizer` | Của kiến trúc Kafka | gỡ (01) |
| `event-sink` | Của kiến trúc Kafka | gỡ (01) |
| `detection-scheduler` | Của kiến trúc Kafka, chưa có mã | gỡ (01) |
| `alert-case` | Của kiến trúc Kafka | gỡ (01) |

### 3.2 Gói trong `internal/`

| Gói | Việc | Trạng thái |
|---|---|---|
| `ocsf` | Kiểu sự kiện OCSF. Không phụ thuộc gói nào khác | mới (02) |
| `ids` | Định danh tất định: `event_id`, khoá cảnh báo | có |
| `normalize` | Bản ghi thô → `ocsf.Event`. Không I/O, không lỗi | có |
| `source` | Nguồn và token: SQL lên `siem.sources`, `siem.source_tokens` | mới (04) |
| `ingest` | Handler HTTP, giữ chỗ, bộ gom lô; `framing` để dành cho syslog | có |
| `query` | Ngôn ngữ truy vấn: biên dịch, ngữ nghĩa lọc, bộ chạy. Không I/O | mới (09) |
| `storage` | `chquery`: cửa duy nhất tới ClickHouse. `chstore`: `Append`, `Scan`, `Touched` | có |
| `alert` | Cảnh báo: khoá, upsert, trạng thái; SQL lên `siem.alerts` | mới (11) |
| `detect` | Tệp luật, chạy một cửa sổ, bộ lập lịch, mốc, khoảng hở | mới (12) |
| `api` | REST: xác thực, định tuyến, con trỏ phân trang | mới (11) |
| `app` | Ghép target, vòng đời tiến trình, cổng quản trị | có |
| `platform` | Cấu hình, log, sức khoẻ, phân loại lỗi, PostgreSQL, trợ giúp test | có |
| `contract` | Mã lỗi công khai của API | có |
| `loggen` | Sinh log giả và kịch bản tấn công | có |
| `siemctl` | Thân của CLI quản trị | có |
| `sink` | Event Sink đọc Kafka. Phần kiểm dòng chuyển sang `storage/chstore` | gỡ (02) |
| `alertcase` | Alert & Case cũ. Phần kho và API chuyển sang `alert`, `api` | gỡ (11) |
| `tenant` | Định danh tenant | gỡ (11) |

### 3.3 Chiều phụ thuộc

Mũi tên nghĩa là "import". Mọi mũi tên đi xuống; không có vòng.

```mermaid
flowchart TB
    APP[app] --> IN[ingest]
    APP --> DE[detect]
    APP --> API[api]
    APP --> CS[storage/chstore]
    APP --> SRC[source]
    APP --> AL[alert]
    IN --> NO[normalize]
    IN --> SRC
    DE --> Q[query]
    DE --> AL
    API --> AL
    CS --> Q
    CS --> CQ[storage/chquery]
    CS --> OC[ocsf]
    NO --> OC
    AL --> ID[ids]
    IN --> ID
```

`platform`, `contract` dùng được ở mọi nơi nên không vẽ. Ba luật giữ hình này, kiểm bằng `depguard` (F-01, F-02):

1. `query` không biết kho là gì. `chstore` import `query` để dịch điều kiện, không phải ngược lại.
2. `ingest`, `detect`, `api` không import `storage`. Chúng khai interface nhỏ của mình; `app` đưa `*chstore.Store` vào.
3. Chỉ `storage/chquery` import thư viện ClickHouse.

Người quen NestJS: `app` đóng vai module gốc, nhưng việc "tiêm phụ thuộc" chỉ là truyền tham số cho hàm `New`. Không có container, không có decorator. Kiểu `*chstore.Store` không khai nó thoả interface nào; trình biên dịch tự kiểm khi `app` truyền nó vào.

## 4. Bất biến

Mã `INV-xx` cố định, ghi trong tên test (`TestIngest_KillAfter200_INV01`). Số trùng với B1–B10 trong [báo cáo nano](nghien-cuu/2026-12-22-nano-dung-lai-bang-go.md), mục 2.13.

| Mã | Bất biến | Giữ bằng | Test | Có từ |
|---|---|---|---|---|
| INV-01 | Trả 200 nghĩa là đã bền | Chờ INSERT xong, bảng bật fsync | `kill -9` ngay sau 200, bật lại, đếm đủ | Ticket 08, 14 |
| INV-02 | Cảnh báo và tín hiệu chỉ từ sự kiện đã bền | Bộ lập lịch chỉ đọc kho | Kho lỗi thì không có cảnh báo; luật tức thời kiểm riêng ở bước 4 | Ticket 13 |
| INV-03 | Danh tính kết nối quyết định nguồn, nội dung thì không | Nguồn chỉ đến từ token ([ADR-0012](adr/0012-nguon-tu-danh-tinh-ket-noi.md)) | Thân tự khai `source_id` khác | Ticket 06 |
| INV-04 | Không hiểu thì giữ, không bỏ | Parser lỗi, dòng hỏng, dòng bị kho từ chối đều thành Base Event có bản gốc | Gửi rác, đọc lại `raw_data` | Ticket 05, 06 |
| INV-05 | Chạy lại luật không sinh cảnh báo thứ hai | Khoá tất định và upsert ([ADR-0018](adr/0018-tinh-lai-cua-so-bi-cham.md)) | Chạy cùng cửa sổ hai lần | Ticket 11, 12 |
| INV-06 | Mất độ phủ thì phải thấy được | Bảng `rule_gaps`, metric, log WARN | Ngừng lâu hơn hạn chạy bù | Ticket 13 |
| INV-07 | Lỗi hạ tầng giữ mốc; lỗi dữ liệu bỏ qua có dấu vết | Phân loại lỗi bằng `errclass`, không bằng chuỗi | PostgreSQL lỗi giữa nhịp | Ticket 13 |
| INV-08 | Một định nghĩa ngữ nghĩa lọc; kho được trả thừa, không được trả thiếu | Go luôn lọc lại ([ADR-0014](adr/0014-kho-sau-interface-hep.md), [ADR-0017](adr/0017-ngon-ngu-truy-van-mot-ngu-nghia.md)) | So kết quả có và không đẩy điều kiện | Ticket 09, 10 |
| INV-09 | Thu quyền có hiệu lực ở yêu cầu kế tiếp | Không cache token | Thu hồi giữa hai yêu cầu | Ticket 06 |
| INV-10 | Cái gì cũng có trần; chạm trần thì báo | Bảng trần ở mỗi LLD | Mỗi trần một ca test | Mọi ticket |

## 5. Khi một phần chết

| Chuyện gì | Người gửi log thấy | Bên trong | Khi sống lại |
|---|---|---|---|
| ClickHouse dừng | 503 kèm `Retry-After` | Không có 200 giả. `jobs` giữ mốc | `jobs` tính bù từ mốc cũ |
| ClickHouse chậm | Chờ lâu hơn, rồi 429 khi hết chỗ | Giữ chỗ theo byte, không phình bộ nhớ | Tự hết |
| PostgreSQL dừng | 503 (không tra được token) | `jobs` giữ mốc; API trả 503 | Như trên |
| `kill -9` siem-go | Mất kết nối, không có 200 | Yêu cầu đang chờ chưa được hứa gì; có thể đã ghi | Người gửi gửi lại, có thể trùng (TD-14) |
| SIGTERM | Yêu cầu đang xử lý vẫn được trả lời | `/readyz` 503, ngừng nhận, ghi nốt lô, đóng kết nối, trong 30 s | |
| `jobs` ngừng dưới 24 giờ | Không ảnh hưởng | Mốc đứng yên trong PostgreSQL | Tính bù mọi cửa sổ đã nhận dòng mới |
| `jobs` ngừng quá 24 giờ | Không ảnh hưởng | Phần quá hạn thành khoảng hở, log WARN, metric | Tính bù 24 giờ gần nhất |
| Parser panic | 200, dòng đó tính vào `unparsed` | `recover` cho riêng dòng đó, log ERROR không kèm nội dung | |
| Luật vượt trần dòng | Không ảnh hưởng | Cửa sổ đó thành khoảng hở, luật chạy tiếp cửa sổ sau | |
| Mất điện máy chạy ClickHouse | Kết nối đứt | Lô đã trả 200 đã fsync | ClickHouse tự khôi phục |

## 6. Yêu cầu còn giữ

Các mã khác của bộ NFR cũ (NFR-01, 02, 06–12, 14–16, 18) không còn mục tiêu và không được dùng lại. Thông lượng được đo và ghi lại, không đặt đích.

| Mã | Mức | Đo bằng |
|---|---|---|
| NFR-03 | Nhận 200 rồi thì truy vấn thấy ngay sự kiện đó | E2E đọc lại ngay sau 200 |
| NFR-04 | Luật theo lịch: từ lúc nhận tới cảnh báo p95 ≤ 2 phút | E2E với nhịp mặc định 60 s |
| NFR-05 | 0 sự kiện mất sau 200 | F-04 |
| NFR-13 | Kịch bản của `loggen` có trong bộ hồi quy: đúng một cảnh báo cho mỗi đợt, đúng IP | F-07 |
| NFR-17 | Luật hỏng không chặn luật khác và không chặn việc nhận log | Test `_T16` |

Fitness check chạy tự động:

| Mã | Kiểm gì | Ở đâu |
|---|---|---|
| F-01 | Chiều phụ thuộc giữa các gói | `depguard` trong `make lint` |
| F-02 | Chỉ `storage/chquery` nói chuyện với ClickHouse | `depguard` |
| F-04 | Số sự kiện đã báo nhận bằng số dòng trong kho | E2E, ticket 14 |
| F-05 | Parser và bộ chạy truy vấn không chậm đi quá 10% | Benchmark, từ bước 2 |
| F-07 | Đúng một cảnh báo cho kịch bản hồi quy | E2E, ticket 14 |
| F-08 | Hợp đồng JSON của API không vỡ | Golden test của phản hồi, ticket 06, 11 |
| F-09 | Phụ thuộc không có lỗ hổng đã biết | `make vuln` |
| F-10 | Bảng target và bảng gói ở mục 3 khớp mã | `scripts/kien-truc-check.sh` |
| F-11 | Nội dung log và bí mật không lọt ra log, metric | Ticket 15 |

F-03 (đọc chéo tenant), F-06 (50.000 EPS) và F-12 (đối soát qua Kafka) đã bỏ; mã không dùng lại.

## 7. Quyết định nền

| Câu hỏi | ADR |
|---|---|
| Phạm vi | [0011](adr/0011-dung-lai-nano-de-hoc-go.md) |
| Mô hình sự kiện | [0002](adr/0002-ocsf-mo-hinh-su-kien.md) |
| Nguồn lấy từ đâu | [0012](adr/0012-nguon-tu-danh-tinh-ket-noi.md) |
| Khi nào trả 200, trạng thái ở đâu | [0013](adr/0013-bo-kafka-ghi-ben-roi-moi-200.md), [0016](adr/0016-mot-schema-postgresql.md) |
| Kho | [0001](adr/0001-clickhouse-kho-su-kien.md), [0014](adr/0014-kho-sau-interface-hep.md) |
| Truy vấn | [0017](adr/0017-ngon-ngu-truy-van-mot-ngu-nghia.md) |
| Luật theo lịch, luật tức thời | [0018](adr/0018-tinh-lai-cua-so-bi-cham.md), [0015](adr/0015-luat-tuc-thoi-tren-duong-nhan.md) |
| Đóng gói, nội dung, web | [0005](adr/0005-mot-binary-nhieu-target.md), [0008](adr/0008-goi-noi-dung-co-chu-ky.md), [0019](adr/0019-web-html-template.md) |

## 8. Tài liệu và comment cũ

Mã Go hiện có còn nhiều comment dạng "LLD 06-5 mục 3.2" hay "HLD mục 9". Chúng trỏ tới tài liệu đã gỡ. Ticket nào sửa tệp thì sửa luôn comment của tệp đó. Muốn đọc bản cũ:

```bash
git log --diff-filter=D --format=%h -1 -- docs/03-kien-truc-backend.md   # in ra commit đã xoá tệp, ví dụ abc1234
git show abc1234^:docs/03-kien-truc-backend.md                          # nội dung ngay trước khi xoá
```

Kế hoạch cũ `.scratch/phase-0` và `.scratch/phase-1` cũng đã xoá (22/12/2026) và đọc lại theo cùng cách.
