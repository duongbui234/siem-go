# Kiến trúc siem-go

**Trạng thái:** Đã duyệt (ddevtk, 23/12/2026), gồm các chỗ sửa ở [ADR-0036](adr/0036-nam-cho-vo-truoc-khi-co-ma.md), [0037](adr/0037-mot-engine-va-fsync.md), [0038](adr/0038-kafka-4-3-2.md).

siem-go nhận log, chuẩn hoá về [OCSF](adr/0002-ocsf-mo-hinh-su-kien.md), lưu, tìm kiếm, chạy luật và quản lý cảnh báo cho **một** tổ chức. Mục tiêu là một SIEM cài xong là dùng được, thiết kế để mất một máy bất kỳ vẫn chạy và không mất log đã nhận ([ADR-0020](adr/0020-san-pham-ha-mot-to-chuc.md)).

Tài liệu này nói hình dạng chung và các bất biến. Chi tiết từng phần ở LLD trong [thiet-ke/](thiet-ke/), thứ tự làm ở [plan.md](plan.md), tên bảng, topic, khoá và cổng dùng chung ở [ke-hoach/README.md](ke-hoach/README.md#3-hợp-đồng-dùng-chung). Khi khác nhau, ADR thắng.

**Đọc nhanh:** mục 1 và 2 cho bức tranh, mục 5 cho câu "nếu X chết thì sao", mục 4 cho những điều không bao giờ được sai.

## 1. Bức tranh chung

Hình vẽ là kiểu cài ba máy. Bản 1.0 chạy và thử trọn hình này trên **một máy**, mỗi "máy" là một nhóm container; ba máy thật là giai đoạn 7. Hôm nay repo mới có một phần: xem cột Trạng thái ở mục 3.

```mermaid
flowchart TB
    SRC["Nguồn log<br/>Fluent Bit, Vector, syslog, curl"]
    USER["Người trực<br/>trình duyệt, API"]
    LB["Cân bằng tải × 2<br/>một địa chỉ IP ảo"]

    subgraph GO["Một binary Go, nhiều target, không giữ trạng thái"]
        ING["ingest × 3"]
        NORM["normalizer × 2+"]
        SINK["event-sink × 2+"]
        MATCH["matcher × 2<br/>luật tức thời"]
        JOBS["jobs × 2<br/>luật theo lịch, đối soát,<br/>lưu trữ, gửi thông báo"]
        API["api × 2<br/>REST và web"]
    end

    subgraph BEN["Điểm bền: vào tới đây mới trả 200"]
        K[("Kafka: 3 broker, 3 controller<br/>3 bản sao, ít nhất 2 bản đồng bộ")]
    end

    subgraph KHO["Nơi giữ trạng thái"]
        CH[("ClickHouse × 2, Keeper × 3<br/>sự kiện")]
        PG[("PostgreSQL: 1 chính, 2 dự phòng<br/>luật, mốc, cảnh báo, người dùng")]
        OBJ[("Kho đối tượng<br/>Parquet, sao lưu")]
    end

    DOG["Chuông canh<br/>ngoài hệ thống"]

    SRC --> LB
    USER --> LB
    LB --> ING
    LB --> API
    ING -- "ingest.raw" --> K
    K -- "ingest.raw" --> NORM
    NORM -- "events.norm" --> K
    K -- "events.norm" --> SINK
    K -- "events.norm" --> MATCH
    MATCH -- "alert" --> K
    K -- "alert" --> JOBS
    SINK --> CH
    JOBS --> CH
    JOBS --> PG
    API --> CH
    API --> PG
    PG -. "bản chụp nguồn, token" .-> ING
    CH -- "Parquet" --> OBJ
    PG -- "sao lưu" --> OBJ
    JOBS -. "nhịp đều" .-> DOG
```

**Ba ý giữ cả hình này đứng được:**

1. **Chỉ một chỗ phải bền ngay: Kafka.** Mọi thứ sau nó chết được, chậm được, và đọc lại được trong 72 giờ ([ADR-0021](adr/0021-kafka-la-diem-ben.md)).
2. **Các target Go không giữ gì của riêng mình.** Chết là thay. Thứ cần nhớ nằm ở Kafka (offset), PostgreSQL (mốc, quyền chạy) hoặc ClickHouse (sự kiện). Bản chụp trên đĩa của `ingest` chỉ là bản sao để khởi động nhanh.
3. **Lặp lại vô hại, thiếu thì tự tìm ra.** Hệ phân tán nào cũng có lúc làm hai lần hoặc nghĩ mình đã làm mà chưa. Định danh ổn định lo nửa đầu, đối soát lo nửa sau ([ADR-0024](adr/0024-dinh-danh-on-dinh-va-doi-soat.md)).

**Hai kiểu cài** ([ADR-0030](adr/0030-ba-mien-loi-hai-kieu-cai.md)): ba máy như hình trên, hoặc một máy với mọi target trong một tiến trình (`-target=all`, [ADR-0005](adr/0005-mot-binary-nhieu-target.md)) cùng một Kafka, một ClickHouse, một PostgreSQL. ClickHouse dùng cùng loại bảng và cùng fsync ở mọi kiểu cài; bản một máy chạy Keeper ngay trong nó ([ADR-0037](adr/0037-mot-engine-va-fsync.md)). Kiểu một máy **không** chịu được mất máy, và nói rõ điều đó ở lúc khởi động, ở `/readyz` và trên web.

Người quen NestJS: mỗi target giống một microservice, `K` giống BullMQ nhưng bản ghi không biến mất sau khi đọc, nên nhiều nhóm đọc độc lập được cùng một luồng.

## 2. Một sự kiện đi từ nguồn tới cảnh báo

Máy `bastion-01` bị dò mật khẩu từ `45.9.1.2`. Đây là đường đi của lô chứa lần thử thứ 12, lúc 09:01:10.

```text
1. Fluent Bit gửi
   POST /ingest   Authorization: Bearer sgo_…   Idempotency-Key: b-7
   500 dòng, dòng 12: "<85>1 2026-12-22T09:01:10.120Z bastion-01 sshd 4211 - - Failed password for root from 45.9.1.2 …"
                                                 → cân bằng tải chọn ingest ở máy B

2. ingest: SHA-256(token) tra trong bản chụp ở bộ nhớ
                                                 → source_id = "bastion". Không hỏi PostgreSQL

3. ingest: giữ chỗ theo byte                     → còn chỗ, đọc thân. Hết chỗ: 503, chưa đọc gì

4. ingest: event_id của dòng 12                  → băm("siem-v2","http", bản cài, "bastion","b-7", 12, băm(dòng))
   ghi ingest.raw, acks=all                      → bản chính ở A, bản đồng bộ ở B và C

5. ingest trả 200 {"accepted":500}               → từ đây mất một máy bất kỳ không mất lô b-7

6. normalizer (nhóm riêng): parser sshd          → class_uid 3002, status_id 2 (hỏng),
                                                    user.name "root", src_endpoint.ip "45.9.1.2"
   tra GeoIP trong bộ nhớ                        → ghi thêm quốc gia và nhà mạng của 45.9.1.2 (giai đoạn 3)
   ghi events.norm, xong mới commit offset       → chết ở giữa: bản khác ghi lại, cùng event_id

7. event-sink: khai báo dải [18.390.000, 18.392.000) trong metadata của offset
   INSERT vào ClickHouse với token của dải       → ingest_time = 09:01:12 (giờ của ClickHouse)
   commit offset                                 → chết ở giữa: bản khác ghi lại đúng dải cũ, token cũ

8. matcher (nhóm riêng, cùng lúc với 7): 0 luật tức thời khớp

9. jobs-2 giữ quyền chạy luật "do-mat-khau", nhịp 09:01:30:
   dòng mới từ mốc trước chạm cửa sổ nào?        → 09:00–09:05
   chạy cả cửa sổ:
     class_uid=3002 status_id=2                  → 12 event_id khác nhau
     | stats count() as lan by src_endpoint.ip   → 45.9.1.2 → 12
     | where lan >= 10                           → còn 1 dòng

10. jobs xét ngoại lệ, ghi tín hiệu vào events.norm (nguồn "findings"), rồi mở một giao dịch PostgreSQL:
    cảnh báo, dòng outbox, mốc mới
    khoá = băm(bản cài, luật, "src_endpoint.ip", "45.9.1.2", 09:00)
                                                 → chưa có, và không cảnh báo nào của địa chỉ này đang nguội → tạo, event_count = 12

11. jobs gửi email từ outbox                     → "bastion-01: 12 lần đăng nhập hỏng từ 45.9.1.2"

12. Nhịp 09:02:30: cùng cửa sổ, giờ 31 event_id  → cùng khoá → event_count = 31, vẫn một cảnh báo, không email mới

13. Việc đối soát, 09:05: mọi offset trong dải ở bước 7 có ở cả hai bản sao ClickHouse?
                                                 → đủ; verified_to đi tiếp. Thiếu thì đọc bù từ Kafka
```

Ba mốc thời gian khác nhau, không bao giờ trộn: `time` (lúc sự việc xảy ra, lấy từ log), `received_at` (lúc `ingest` nhận), `ingest_time` (lúc vào kho, giờ của ClickHouse). Cửa sổ của luật tính theo `time`; câu hỏi "có gì mới" tính theo `ingest_time`.

## 3. Target và gói

<!-- kien-truc-check đọc hai bảng dưới. Cột cuối: "có", "mới (NN)" là giai đoạn NN của plan.md sẽ tạo, "gỡ (NN)" là giai đoạn NN sẽ xoá. -->

### 3.1 Target

| Target                  | Việc                                                                                                                               | Chết thì                              | Trạng thái |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- | ------------ |
| `ingest`              | Cửa nhận: HTTP, syslog; danh tính, hạn mức, ghi `ingest.raw`. Đổi tên từ `ingest-gateway`                              | Cân bằng tải chuyển sang bản khác | có          |
| `normalizer`          | `ingest.raw` → parser → `events.norm`                                                                                         | Bản khác nhận partition              | có          |
| `event-sink`          | `events.norm` → ClickHouse                                                                                                       | Như trên                              | có          |
| `matcher`             | Luật tức thời: `events.norm` → topic `alert`                                                                                | Như trên                              | có          |
| `jobs`                | Việc nền có quyền chạy có hạn: luật theo lịch (ghi tín hiệu vào `events.norm`), ghi cảnh báo từ topic `alert`, đối soát, xuất Parquet, gửi outbox, gom bảng "lần đầu thấy" | Bản khác nhận quyền trong 35 giây  | có          |
| `api`                 | REST và web cho người dùng                                                                                                      | Cân bằng tải chuyển sang bản khác | có          |

### 3.2 Gói trong `internal/`

| Gói          | Việc                                                                                                              | Trạng thái |
| ------------- | ------------------------------------------------------------------------------------------------------------------ | ------------ |
| `ids`       | Định danh tất định: `event_id`, khoá cảnh báo, token khối ghi                                           | có          |
| `ingest`    | Cửa nhận HTTP và syslog (TLS, và TCP, UDP không mã hoá theo địa chỉ đã khai), ghi Kafka; đếm lô theo nguồn, địa chỉ lạ, gói UDP theo phút và lần chạm hạn mức trong bộ nhớ. Gói con `quota` giữ hạn mức byte mỗi giây của từng nguồn; hạn mức và số bản đang sống tới qua `ingest.Policy` mà `app` nối ([LLD 15b](thiet-ke/15b-nhip-song-va-han-muc.md) mục 3.4)     | có          |
| `source`    | Nguồn, token, chứng chỉ, địa chỉ syslog đã khai và địa chỉ lạ trong PostgreSQL; đọc cả bảng cho bản chụp; hạn mức byte của từng nguồn; số lô theo ngày; số gói UDP và số lần chạm hạn mức theo phút; tên việc và chi tiết kiểm toán của nguồn | có          |
| `snapshot`  | Bản chụp có phiên bản: đọc cả bảng, kiểm, đổi nguyên tử, lưu đĩa. Dùng cho nguồn, parser, luật | có          |
| `normalize` | Bản ghi thô → sự kiện OCSF. Hàm thuần nằm riêng, không I/O; dựng cả tín hiệu (Detection Finding) và bản sao của dòng kiểm toán; che bí mật trước khi parser đọc. Gói con `decl` chạy tệp parser (đọc gói gốc `content` để `include` parser đi kèm), `parsers/winevent` đọc XML sự kiện Windows, `parsers/{jsonrec,kv,csvrec,cef,leef}` đọc JSON, `k=v`, CSV, CEF và LEEF vào một bảng trường chung, `gate` chạy sáu cổng kiểm parser; cho biết trường cốt lõi (`core`) mà mỗi parser khai | có          |
| `retention` | Quy tắc hạn giữ log: sự kiện hết hạn lúc nào, kho có giữ đúng số ngày đã khai không. Không I/O | có          |
| `sink`      | Khai báo dải offset, gom lô, ghi kho; ghi lại cùng dải thì không nhân đôi                               | có          |
| `query`     | Ngôn ngữ truy vấn: biên dịch, ngữ nghĩa lọc, bộ tính bằng Go. Không I/O                                | có          |
| `storage`   | Cửa duy nhất tới ClickHouse: ghi, quét, giao phép gom, hỏi độ phủ, giữ bản sao bảng tra thành dictionary, đếm theo nguồn cho việc canh định dạng (tên khoá lấy từ log chỉ ra dưới dạng băm)  | có          |
| `detect`    | Luật theo lịch: bảng luật và phiên bản trong PostgreSQL, tệp luật (kiểm, chạy mẫu, làm hạt giống, `rule diff` và `rule sync`), cửa sổ bị chạm, quyền chạy, mốc, tín hiệu, sức khoẻ của luật; đường của luật tức thời từ lần khớp tới cảnh báo (ngoại lệ, tín hiệu, cộng dồn), bản tin sức khoẻ của `matcher` thành khoảng hở, và việc `matcher-check` canh hai nhóm đọc; dò lùi: chạy lại luật tức thời tra danh sách tải trên 30 ngày sự kiện khi danh sách có mục mới, đọc bảng tra qua interface `RetroLists` mà `app` nối vào `lookup` ([ADR-0062](adr/0062-do-lui-khi-danh-sach-co-muc-moi.md), [LLD 14](thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.6); lần đầu thấy: việc `first-seen` gom tên miền, IP đích, băm tệp và cặp người dùng với địa chỉ thành một bảng ở kho qua interface `SeenStore` mà `app` nối vào `storage` ([ADR-0061](adr/0061-lan-dau-thay-bang-va-lenh-lookup.md), LLD 14 mục 3.2); luật theo lịch đọc bảng đó chỉ xét sự kiện việc gom đã đi qua | có          |
| `alert`     | Cảnh báo: khoá, thời gian nguội, upsert, trạng thái (đã nhận mà thêm nguồn thì về "mới")                  | có          |
| `api`       | REST: xác thực, định tuyến, con trỏ phân trang, và `RuleDesk`, `ExceptionDesk`, `SourceDesk`: mọi việc trên luật (kể cả xem kho luật đi kèm và thêm từng luật từ đó, với cổng rời nháp của luật Sigma), ngoại lệ và nguồn mà REST và trang cùng dùng; khai `SourceStore` để không import `source`; `HealthDesk` dựng trang sức khoẻ theo phạm vi người xem, khai `HealthStore` để không import `lease`, `monitor`, `reconcile` | có          |
| `reconcile` | Đối soát offset với kho, đọc bù từ Kafka, canh mốc đứng, đánh dấu giờ có bản trùng                                                    | có          |
| `archive`   | Xuất Parquet đã mã hoá, bản kê                                                                                 | có          |
| `recovery`  | Sao lưu PostgreSQL bằng pgBackRest, phiếu khôi phục, khôi phục thử hằng tuần                                       | có          |
| `notify`    | Kênh gửi (email, Telegram, Slack, Teams, webhook), hộp thư chờ (outbox), dọn tin cũ và nhịp chuông canh. `monitor` và `detect` báo tin qua hàm mà `app` nối vào | có          |
| `lease`     | Quyền chạy có hạn: tên người giữ, gia hạn, dừng khi mất quyền, lùi dần sau khi sập; vòng việc nền và bảng `job_state` | có    |
| `live`      | Số bản đang sống của `ingest`, `normalizer`, `jobs`: ghi nhịp vào `siem.instances` mỗi 5 giây, đếm nhịp trong 15 giây, tăng ngay mà giảm muộn, giữ số cũ khi PostgreSQL chết ([LLD 15b](thiet-ke/15b-nhip-song-va-han-muc.md) mục 3.1, 3.2). Chỉ `app` import nó, rồi trao cho target một hàm trả số: mức đầy của hàng đợi nhân với số đó khi mất số đo | có |
| `monitor`   | Sự cố của chính siem-go: gom từ các việc nền, mở, đóng; sự kiện thử; canh hàng đợi, đĩa, nguồn im, hạn chứng chỉ, syslog UDP mất gói, nguồn chạm hạn mức (việc `quota-check`), nguồn đổi định dạng hay lệch giờ (việc `format-check`, LLD 11e; kho đếm, luật và trang do `app` đưa vào)              | có          |
| `match`     | Khớp luật tức thời trên từng sự kiện của `events.norm` bằng bộ tính của `query`, ghi tín hiệu vào topic `alert`, chờ Kafka xác nhận rồi mới commit; ngắt riêng luật panic hay quá CPU, chặn số tín hiệu mỗi phút, và báo cả hai cùng phần Kafka đã xoá trước khi đọc | có          |
| `rulesample` | Chạy mẫu của luật qua đúng đường sản phẩm: dòng thô qua parser đi kèm (`normalize`), dạng dòng của kho (`match.EventRow`), cả dòng của bản sao kiểm toán; bảng của `test_tables` qua `lookup`, kèm phép đổi bản bảng thành `query.LookupTable` mà `app` dùng chung. `siemctl` và `app` đưa vào chỗ `detect` khai là `Runner` ([LLD 11c](thiet-ke/11c-tep-luat-va-git.md) mục 3.7) | có |
| `lookup` | Bảng tra: đọc tệp CSV, chuẩn hoá khoá, đóng thành một bản không sửa được, tra dải CIDR hẹp nhất hay khoá chính xác, ghi và đọc PostgreSQL, quyết bản nào phải có trong kho sự kiện và đưa nó xuống qua interface `Warehouse` mà `app` nối vào `storage` ([LLD 12](thiet-ke/12-matcher-va-bang-tra.md) mục 3.10). Danh sách tải IP xấu công khai (mục 3.11): tải, kiểm, ghép thành bảng `ip_xau` ở `jobs`, bật trên web hay `siemctl`; giữ những bản mà dò lùi còn đọc | có |
| `enrich` | Tra GeoIP và nhà mạng cho `normalize`: nạp hai tệp MMDB, đọc bằng `enrich/mmdb`, nhớ đệm theo bản ghi ([LLD 11d](thiet-ke/11d-geoip.md)). Không gọi mạng | có |
| `geoupdate` | Tải hai tệp GeoIP của DB-IP mỗi tháng qua `platform/egress`, kiểm rồi mới đổi tên đè; chạy trong `normalizer` khi `enrich.geoip.download` bật, và trong `siemctl content update geoip` ([LLD 11d](thiet-ke/11d-geoip.md) mục 6) | có |
| `content` | Nội dung người vận hành thêm: parser (biên dịch thử, ghi PostgreSQL, bản chụp) và trang dashboard người dùng (chỉ nó viết SQL lên `siem.dashboards`; bộ kiểm tiêm vào; web và `siemctl content import` cùng ghi qua nó); luật từ tệp do `detect` giữ. Nội dung đi kèm nằm trong binary ở gói gốc `content/`, nên nâng cấp không đè bản của người dùng | có          |
| `sigma` | Dịch luật Sigma sang câu truy vấn và tệp luật của siem-go, kèm lý do khi không dịch được; đọc kho SigmaHQ đã ghim từ một `fs.FS` và đếm số dịch được ([LLD 13](thiet-ke/13-kho-noi-dung-va-van-hanh.md) mục 3.3, 3.4). Bảng nguồn log là dữ liệu nhúng trong gói. Không mạng, không kho; `siemctl content report` và kho luật của `api` gọi nó | có |
| `coverage` | Trang độ phủ ATT&CK: bảng ATT&CK rút gọn, việc nền `field-seen` ghi trường đã thấy vào PostgreSQL, và phép tính ba trạng thái từ luật đang chạy ([ADR-0059](adr/0059-truong-da-thay-cho-trang-do-phu.md), [LLD 13](thiet-ke/13-kho-noi-dung-va-van-hanh.md) mục 3.6). Chỉ nó viết SQL lên `siem.field_seen`; kho sự kiện nhìn qua interface `app` đưa vào | có |
| `dashboard` | Trang từ tệp YAML, ô, biến, kết quả dùng chung theo quyền và làn chạy riêng. Mỗi ô là một truy vấn đi qua `search.Reader`, không có đường đọc riêng, trừ ô `seen` của trang hồ sơ: nó tra bảng lần đầu thấy qua interface `SeenReader` mà `storage` cài, và đòi quyền đọc mọi nguồn ([LLD 14](thiet-ke/14-do-lui-lan-dau-thay-parser-cuoi-trang-tu-tao.md) mục 3.5). Bảng kết quả do `web` vẽ thành SVG. Trang người dùng tự tạo ([ADR-0063](adr/0063-trang-nguoi-dung-tu-tao.md)): ai xem, sửa, chép, chia sẻ, xuất, nhập, xoá được quyết ở đây, kho do `app` nối. Ô `viz: attack` không có câu: gói chỉ đánh dấu nó, `web` vẽ lưới độ phủ từ bàn đọc của `api` | có |
| `search`    | Tìm kiếm chạy nền: hàng chờ, chạy, kết quả lưu, phạm vi nguồn, cả lần thử luật (hàm tính do `app` nối). Chỉ nó viết SQL lên ba bảng `searches` | có          |
| `auth`      | Người dùng, vai trò, mật khẩu, phiên đăng nhập, khoá API; `Directory` là việc quản trị của trang web, giữ luật "không cấp thứ mình không có"; mã hai lớp TOTP, bước chờ mã và mã khôi phục; tài khoản khẩn cấp (báo ra ngoài qua hàm mà `app` nối vào); đăng nhập qua nhà cung cấp OIDC (lượt, vai trò theo nhóm). Gói con `auth/oidcclient` nói chuyện với nhà cung cấp và kiểm ID token; `auth` chỉ thấy interface `Provider`, `app` nối hai bên | có |
| `audit`     | Bản ghi kiểm toán chỉ thêm, móc chuỗi băm; mọi thao tác đổi dữ liệu ghi một dòng cùng giao dịch; lần bị từ chối được ghi có trần; đọc có lọc và kiểm chuỗi cho trang; một bước chép từng dòng ra bản sao theo một mốc (`app` bọc nó thành việc nền), so bảng với bản sao, lời khai khôi phục. Nơi bản sao nằm do `app` nối vào | có |
| `web`       | Trang HTML dựng ở máy chủ, tệp CSS và JS nhúng trong binary. Gọi cùng gói Go với REST: trang cảnh báo, sự kiện, tìm kiếm, bảng số (dashboard, hình SVG tính bằng Go), luật, kho luật đi kèm, ngoại lệ, nguồn, parser (thử rồi lưu), sức khoẻ, kênh thông báo, quản trị người và kiểm toán. Kênh thì khai interface riêng, không import `notify` | có          |
| `casework`  | Vụ việc                                                                                                          | mới (06)    |
| `connector` | Kéo log từ dịch vụ đám mây, có mốc bền và quyền chạy | mới (06) |
| `report` | Báo cáo PDF và CSV theo lịch | mới (06) |
| `parsergen` | Sinh nháp parser YAML từ dòng chưa hiểu, không cần AI | mới (06) |
| `mcp` | Công cụ cho agent AI bên ngoài; chỉ gọi REST của `api` | mới (06) |
| `app`       | Ghép target, vòng đời tiến trình, cổng quản trị; cài `api.SourceStore` trên `source.Store`, `api.ParserStore` trên `content.ParserStore`, sáu cổng và đường chuẩn hoá, `web.Channels` trên `notify` và `api.HealthStore` trên các hàm đọc của `lease`, `monitor`, `reconcile`, `detect`, ghi số lô, địa chỉ lạ và số gói UDP của `ingest` và hạn chứng chỉ mà `ingest`, `api` đang dùng; nguồn kèm trường cốt lõi và những luật, trang đang đọc một trường cho `format-check`; bộ đọc topic `alert` của `jobs` (giải bản ghi, giao cho `detect`, commit) | có          |
| `e2e`       | Bài thử đi hết đường, gồm bài cần nhiều tiến trình. Chỉ có tệp test                                                   | có          |
| `platform`  | Cấu hình, log, sức khoẻ, phân loại lỗi, Kafka (gồm việc nhận ra phần bị xoá trước khi nhóm đọc), PostgreSQL, S3, phép tính trên dải offset, múi giờ của bản cài, TLS (đọc lại chứng chỉ khi đang chạy), trần số kết nối của các cổng và địa chỉ thật của người gửi sau máy cân bằng tải đã khai (`clientaddr` cho HTTP, `proxyproto` đọc header PROXY v2 cho hai cửa syslog, T-30), trợ giúp test | có          |
| `contract`  | Mã lỗi công khai của API, `Scope` và hằng của topic `alert`| có          |
| `loggen`    | Sinh log giả và kịch bản tấn công; gửi qua syslog TLS hay `POST /ingest`                                    | có          |
| `siemctl`   | Thân của CLI quản trị                                                                                          | có          |
| `installer` | Thân của `siemctl install`, `upgrade` và tiếp quản: kiểm máy, dò dữ liệu cũ, dựng bản cài kiểu một máy bằng Docker Compose, đổi bản có quay lui, và nửa trên máy chủ của `doctor`. Docker và phép đo máy đi qua interface; không nối vào kho, việc cần kho thì chạy `siemctl` trong image | có          |

Ngoài `internal/` còn ba gói chỉ chứa tệp nhúng và không import gói nào của siem-go: `migrations` (lược đồ), `deploy/collectors` (bốn tệp cấu hình mẫu của collector, `web` hiện chúng ở trang nguồn) và `deploy` (`compose.yaml`, các tệp nó gắn và mẫu unit systemd, `installer` chép ra thư mục cài).

### 3.3 Chiều phụ thuộc

Mũi tên nghĩa là "import". Mọi mũi tên đi xuống; không có vòng.

```mermaid
flowchart TB
    APP[app] --> IN[ingest]
    APP --> NO[normalize]
    APP --> SI[sink]
    APP --> MA[match]
    APP --> DE[detect]
    APP --> RE[reconcile]
    APP --> AR[archive]
    APP --> RV
    APP --> API[api]
    APP --> ST[storage]
    APP --> SN[snapshot]
    APP --> LV[live]
    APP --> SR[source]
    SR --> SN
    NO --> EN[enrich]
    APP --> EN
    APP --> GU[geoupdate]
    CTL --> GU
    GU --> EN
    NO --> RT[retention]
    APP --> RT
    CTL --> RT
    CTL --> LK
    SR --> RT
    ST --> RT
    MA --> ID
    MA --> Q[query]
    MA --> LK[lookup]
    DE --> Q
    DE --> AL[alert]
    DE --> LE[lease]
    RE --> LE
    AR --> LE
    AR --> RE
    RV[recovery] --> AR
    RV --> LE
    APP --> MO[monitor]
    MO --> LE
    MO --> ID
    APP --> NT[notify]
    NT --> LE
    CTL --> MO
    CTL --> NT
    CTL --> RV
    API --> AL
    API --> SE[search]
    API --> AU[auth]
    API --> AD[audit]
    APP --> AD
    API --> DE
    API --> SG
    AU --> AD
    AD --> LE
    APP --> WEB[web]
    WEB --> API
    WEB --> AU
    WEB --> AL
    WEB --> SE
    WEB --> Q
    CTL --> AU
    CTL --> AD
    API --> DB[dashboard]
    API --> COV[coverage]
    APP --> COV
    COV --> LE
    COV --> Q
    DB --> SE
    DE --> LK
    SE --> LK
    LK --> SN
    EN --> SN
    APP --> CO[content]
    CTL --> SG[sigma]
    SG --> Q
    SE --> Q
    SE --> AU
    SE --> AD
    ST --> Q
    AL --> ID[ids]
    SI --> ID
    IN --> ID
    DE --> ID
    APP --> CH["storage/chquery"]
    ST --> CH
    SI --> CH
    CTL[siemctl] --> SR
    CTL --> ST
    CTL --> CH
    CTL --> Q
    CTL --> DE
    CTL --> NO
    CTL --> LE
    CTL --> IS[installer]
    CTL --> RE
    CTL --> AR
    CTL --> CO
```

`platform` và `contract` dùng được ở mọi nơi nên không vẽ. `storage/chquery` vẽ riêng vì `sink` ghi thẳng qua lớp bọc client đó mà không qua gói `storage`. `siemctl` là gốc ghép thứ hai, như `app`: lệnh quản trị gọi thẳng các gói, không qua `api`.

Bảy luật giữ hình này, kiểm bằng `depguard` (F-01, F-02, F-20):

1. `ingest` không import `pgx`, `source`, `snapshot`, `storage`. Nó chỉ biết một interface "token hay chứng chỉ này là của nguồn nào"; `app` nối bản chụp và tệp chặn khẩn vào. `normalize` cũng vậy, và `snapshot` không import `pgx`. Chỉ `app` import `live`; ai cần số bản đang sống thì nhận một hàm trả số. Đây là cách máy canh INV-15.
2. Chỉ `storage/chquery` import thư viện ClickHouse; chỉ `platform/kafkax` import `franz-go`, gói khác dùng `kafkax.Record`. Ngoại lệ là `platform/errclass`, vì nó đọc mã lỗi của Kafka, và mã test. Chỉ `platform/s3x` import `minio-go`, kể cả trong test, và gói đó không có hàm xoá (T-34).
3. `query` không biết kho là gì. `storage` import `query` để dịch điều kiện, không phải ngược lại. `sigma` cũng chỉ import `query`, không gọi mạng.
4. `detect`, `api`, `reconcile`, `archive`, `sink`, `monitor` không import `storage`. Chúng khai interface nhỏ của mình; `app` đưa hiện thực vào. `detect` và `monitor` cũng không import `notify`, cùng cách đó.
5. `match` không import `ingest`, `storage`, `sink` hay `detect`: `app` đưa vào phép giải bản ghi và tập luật đã biên dịch.
6. `enrich`, `sigma` và `parsergen` không gọi mạng. Việc tải tệp đi qua một bộ chặn địa chỉ nội bộ (`platform/egress`, T-37) và nằm ở nơi cần tệp: `geoupdate` chạy trong `normalizer`, vì tệp GeoIP phải ở trên máy tra nó ([ADR-0051](adr/0051-normalizer-tu-tai-tep-geoip.md), còn đề xuất); `lookup` tải danh sách ở `jobs`.
7. Không gói nào import `hoc/` ([ADR-0031](adr/0031-kho-clickhouse-va-nhanh-hoc.md)).

Người quen NestJS: `app` đóng vai module gốc, nhưng việc "tiêm phụ thuộc" chỉ là truyền tham số cho hàm `New`. Không có container, không có decorator. Kiểu trong `storage` không khai nó thoả interface nào; trình biên dịch tự kiểm khi `app` truyền nó vào.

## 4. Bất biến

Mã `INV-xx` cố định, ghi trong tên test (`TestIngest_KillAfter200_INV01`). INV-01 đến INV-10 trùng số với B1–B10 trong [báo cáo nano](nghien-cuu/2026-12-22-nano-dung-lai-bang-go.md), mục 2.13; INV-11 trở đi là của phần HA.

| Mã    | Bất biến                                                                                                                | Giữ bằng                                                                                                                                                                                     | Test                                                                 | Có từ giai đoạn |
| ------ | ------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- | ------------------- |
| INV-01 | Trả 200 nghĩa là đã bền: ở ít nhất hai broker (kiểu ba máy), đã fsync (kiểu một máy)                      | `acks=all`, `min.insync.replicas=2`, tiến trình từ chối topic sai cấu hình ([ADR-0021](adr/0021-kafka-la-diem-ben.md))                                                                | Giết ở điểm ngẫu nhiên, tắt broker, đếm đủ | 1; ba máy: 7 |
| INV-02 | Cảnh báo chỉ sinh từ sự kiện đã bền                                                                              | `matcher` đọc `events.norm`, `jobs` đọc kho                                                                                                                                          | Bản ghi chưa vào Kafka thì không có cảnh báo                 | 1, 3                |
| INV-03 | Danh tính kết nối quyết định nguồn, nội dung thì không                                                          | Token, chứng chỉ, hoặc cổng và địa chỉ đã khai ([ADR-0023](adr/0023-ban-chup-nguon-va-token.md))                                                                                      | Thân tự khai `source_id` khác                                   | 1                   |
| INV-04 | Không hiểu thì giữ, không bỏ                                                                                        | Parser lỗi thì thành Base Event có bản gốc; bản ghi kho từ chối vào topic lỗi                                                                                                       | Gửi rác, đọc lại `raw_data`                                   | Có sẵn            |
| INV-05 | Chạy lại luật không sinh cảnh báo thứ hai                                                                          | Khoá tất định và upsert ([ADR-0027](adr/0027-luat-theo-lich-nhieu-ban.md))                                                                                                                 | Giết giữa lần chạy, chạy hai bản                               | 1                   |
| INV-06 | Mất độ phủ thì phải thấy được                                                                                   | Bảng khoảng hở, sức khoẻ luật, `verified_to`, cờ "kết quả có thể thiếu"                                                                                                          | Ngừng lâu hơn hạn chạy bù; bản sao trễ                       | 1                   |
| INV-07 | Lỗi hạ tầng giữ mốc; lỗi dữ liệu bỏ qua có dấu vết                                                            | Phân loại lỗi bằng `errclass`, không bằng chuỗi                                                                                                                                       | PostgreSQL, ClickHouse lỗi giữa nhịp                              | 1                   |
| INV-08 | Một câu truy vấn có một nghĩa, dù tính ở Go hay ở ClickHouse, kể cả khi có tra bảng | Bộ tính bằng Go là chuẩn; kho được trả thừa, không được trả thiếu ([ADR-0017](adr/0017-ngon-ngu-truy-van-mot-ngu-nghia.md), [ADR-0031](adr/0031-kho-clickhouse-va-nhanh-hoc.md)) | So hai đường trên dữ liệu ngẫu nhiên                         | 1                   |
| INV-09 | Thu quyền có hạn biết trước: người dùng ở yêu cầu kế tiếp; token nguồn trong 10 giây khi PostgreSQL sống | Phiên tra PostgreSQL mỗi yêu cầu; bản chụp làm mới mỗi 5 giây                                                                                                                        | Thu hồi, đếm giây                                                | 1, 3                |
| INV-10 | Cái gì cũng có trần; chạm trần thì báo, không cắt im lặng                                                     | Bảng trần ở mỗi LLD                                                                                                                                                                        | Mỗi trần một ca                                                   | Mọi giai đoạn    |
| INV-11 | Một sự kiện tính một lần, dù gửi, xử lý hay ghi bao nhiêu lần                                                 | `event_id` ổn định; đếm theo `event_id` khác nhau ([ADR-0024](adr/0024-dinh-danh-on-dinh-va-doi-soat.md))                                                                             | Gửi lại; giết `normalizer`, `event-sink` giữa ghi và commit | 0                   |
| INV-12 | Offset đã commit thì sự kiện phải có trong kho; thiếu thì tự phát hiện và bù                                | Việc đối soát                                                                                                                                                                              | Xoá tay một khối                                                  | 2                   |
| INV-13 | Kiểu ba máy: không lời hứa nào dựa vào một máy                                                                  | Mọi hệ có ba miền lỗi ([ADR-0030](adr/0030-ba-mien-loi-hai-kieu-cai.md))                                                                                                                   | Cắt từng máy | 7 |
| INV-14 | Bản mang thế hệ cũ không ghi được trạng thái                                                                    | `lease_epoch` trong điều kiện `WHERE`                                                                                                                                                   | Dừng hình 60 giây rồi cho chạy tiếp                            | 1                   |
| INV-15 | Đường nhận log chỉ phụ thuộc Kafka                                                                                 | Bản chụp trong bộ nhớ và trên đĩa; `depguard`                                                                                                                                        | Dừng PostgreSQL và ClickHouse, khởi động lại `ingest`        | 1                   |

## 5. Khi một phần chết

Hành vi mong đợi của kiểu **ba máy**. Trừ dòng ghi "đã đo", đây là thiết kế, chưa phải kết quả; giai đoạn 3 và 4 biến các dòng "một tiến trình" thành số đo, giai đoạn 7 biến các dòng "một máy".

| Cái gì chết                                | Người gửi log và người dùng thấy                                                                                      | Mất gì                                                | Hồi phục                                                                                                                      |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| 1 cân bằng tải                             | Nghẽn khoảng 4 giây                                                                                                        | HTTP: không. UDP: mọi gói trong lúc đó            | Bản kia nhận địa chỉ ảo                                                                                                   |
| 1 `ingest`                                  | Vài yêu cầu lỗi, người gửi gửi lại                                                                                   | HTTP: không. Syslog: phần còn trên đường truyền | Tự động                                                                                                                      |
| Kafka nghẽn hoặc mất 2/3 broker            | **503 kèm `Retry-After`**; tìm kiếm và cảnh báo cũ vẫn xem được                                            | Không, nếu nguồn có đệm. Syslog: có              | Bật lại một broker                                                                                                           |
| 1 broker                                      | Chậm vài giây                                                                                                              | Không                                                  | Tự động                                                                                                                      |
| 2/3 controller                                | Chưa thấy gì, cho tới khi có broker hỏng thêm                                                                          | Không                                                  | Bật lại một controller                                                                                                       |
| 1 `normalizer`, `event-sink`, `matcher` | Phần của nó trễ khoảng 45 giây                                                                                          | Không                                                  | Nhóm Kafka chia lại partition                                                                                                 |
| 1 bản sao ClickHouse, khởi động lại      | Tìm kiếm chạy tiếp                                                                                                        | Không                                                  | Tự chép bù                                                                                                                   |
| 1 bản sao ClickHouse, mất hẳn đĩa        | Luật theo lịch có thể đứng (lỗi 369) cho tới khi bỏ bản sao chết                                                   | Vài giây cuối trong kho; Kafka còn                  | Runbook: đọc bù, rồi `SYSTEM DROP REPLICA`. **Đã đo 22/12/2026** ([ADR-0025](adr/0025-clickhouse-hai-ban-sao.md)) |
| Cả 2 bản sao                                | Vẫn nhận 200. Không tìm được, luật giữ mốc                                                                          | Không, trong 72 giờ                                   | Bật lại; `event-sink` chạy bù; luật tính bù                                                                            |
| 2/3 Keeper                                    | Vẫn nhận 200, vẫn tìm được; sự kiện mới chưa vào kho (**đã đo**: INSERT treo tới hết hạn)             | Không, trong 72 giờ                                   | Bật lại                                                                                                                       |
| PostgreSQL chính                             | Đăng nhập và sửa luật lỗi 30–45 giây. **Vẫn nhận 200**                                                       | Không                                                  | Bản dự phòng lên thay                                                                                                       |
| PostgreSQL chết hẳn                         | Vẫn nhận 200; luật theo lịch dừng, luật tức thời vẫn khớp, cảnh báo chờ trong Kafka; không đăng nhập được | Không; thu hồi token phải dùng tệp chặn khẩn     | Bật lại, luật tính bù                                                                                                      |
| 1 `jobs`                                    | Luật nó giữ trễ khoảng 35 giây                                                                                          | Không                                                  | Hết hạn quyền, bản kia nhận                                                                                                |
| 1 `jobs` đứng hình rồi tỉnh            | Không thấy gì                                                                                                              | Không                                                  | Lần ghi muộn bị từ chối (INV-14)                                                                                           |
| Kho đối tượng                             | Không thấy gì; tìm quá 30 ngày lỗi                                                                                     | Không, trong 72 giờ                                   | Xuất bù theo dải offset                                                                                                      |
| Hàng đợi đầy 90%                         | `events.norm` đầy: `normalizer` dừng, `jobs` thôi ghi tín hiệu và giữ mốc của luật. `ingest.raw` đầy: 503                                                        | Không: phần chưa vào kho không bị xoá            | Xuống dưới 80% thì chạy lại                                                                                               |
| Tệp GeoIP hỏng, nguồn danh sách xấu trả lỗi hoặc rỗng | Sự kiện mới thiếu vị trí, hoặc luật dùng danh sách cũ; trang sức khoẻ báo đỏ | Không | Giữ bản tốt cuối cùng, tải lại ở nhịp sau (T-36) |
| Bản chụp cấu hình rỗng hoặc hỏng       | Không thấy gì; có báo động                                                                                             | Không                                                  | Giữ bản cũ (T-33)                                                                                                            |
| Parser panic                                  | 200; dòng đó thành Base Event                                                                                             | Không                                                  |                                                                                                                                 |
| **1 máy bất kỳ**                     | Gộp các dòng thiểu số ở trên, dưới 2 phút                                                                           | **Không mất log đã nhận 200**                | Tự động; hết dự phòng tới khi máy về                                                                                   |
| **2 máy**                              | 503                                                                                                                           | Không, nếu máy còn lại nguyên vẹn                | Cần người                                                                                                                    |
| Cả 3 mất điện cùng lúc                  | Dừng                                                                                                                         | **Có thể mất vài giây cuối đã nhận 200** | Ngoài lời hứa, trừ khi bật `flush.messages=1`                                                                            |
| Cả địa điểm                              | Dừng                                                                                                                         | Tối đa 1 giờ                                         | Dựng lại từ sao lưu, tối đa 8 giờ                                                                                        |

**Vì sao mất hai máy thì từ chối.** Trả 200 lúc đó là hứa dựa trên một bản. Người gửi có đệm sẽ giữ log và gửi lại; nhận bừa thì họ xoá đệm.

**Kiểu một máy:** mọi dòng "1 bản" thành "dừng tới khi khởi động lại". Log đã nhận 200 còn nguyên sau khi tiến trình chết hay mất điện, và **mất nếu hỏng đĩa**, trừ phần đã xuất ra kho đối tượng. Keeper nhúng mất dữ liệu thì bảng thành chỉ đọc: vẫn tìm được, Kafka đệm phần ghi, chờ người chạy lệnh sửa.

**Tắt có chủ ý (SIGTERM):** `/readyz` 503, `ingest` và `api` vẫn nhận thêm 8 giây (kiểu một máy: 0), ngừng nhận, xử lý nốt, đẩy hết, thoát; dưới 30 giây ([ADR-0029](adr/0029-can-bang-tai-va-san-sang.md), [LLD 15c mục 3.5](thiet-ke/15c-dia-chi-nguoi-gui-va-cach-tat.md)).

## 6. Yêu cầu và cách đo

### Mức phục vụ

Đo trong cửa sổ 28 ngày. Trước khi có số đo, đây là đích, không phải lời hứa.

| Mã    | Mức                                                                                                         | Đo bằng                                                                 | Từ giai đoạn   |
| ------ | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------- | ----------------- |
| NFR-03 | Nhận 200 rồi, 99% sự kiện tìm thấy được trong 60 giây                                              | Sự kiện thử gửi đều mỗi 10 giây                                   | 2                 |
| NFR-04 | Có cảnh báo: luật theo lịch 99% trong chu kỳ luật cộng 60 giây; luật tức thời 99% trong 30 giây | Sự kiện thử khớp một luật thử                                      | 2, 3              |
| NFR-05 | 0 sự kiện mất sau 200, khi mất một tiến trình (1.0) và khi mất một máy (giai đoạn 7) | Đối soát, F-04, F-13 | 1, 7 |
| NFR-13 | Mỗi đợt tấn công của `loggen`: đúng một cảnh báo, đúng IP                                     | F-07                                                                      | 1                 |
| NFR-17 | Luật hỏng không chặn luật khác, không chặn nhận log                                                 | Test `_T16`                                                             | 1, 3              |
| NFR-19 | Nhận log sẵn sàng 99,9% (hỏng tối đa 40 phút trong 28 ngày)                                          | Tỉ lệ yêu cầu không phải 5xx, đo ở cân bằng tải và từ ngoài | 2; công bố ở 7 |
| NFR-20 | 99,5% cửa sổ của luật được tính, không thành khoảng hở                                           | Bảng khoảng hở                                                         | 2                 |
| NFR-21 | Tìm 24 giờ gần nhất: 95% dưới 3 giây, 99% dưới 10 giây                                             | Bộ 20 câu mẫu ở 1.000 EPS                                             | 3                 |
| NFR-22 | Mất một máy: không mất dữ liệu, chạy lại trong 2 phút | F-19 | 7 |
| NFR-23 | Mất địa điểm: mất tối đa 1 giờ, chạy lại trong 8 giờ                                             | F-18, bấm giờ                                                           | 2, 5              |
| NFR-24 | 1.000 EPS đều, đỉnh 3.000 trong 1 giờ, khi đang thiếu một máy                                       | Thử tải trên ba máy thật | 7 |
| NFR-25 | Tìm ngay 3 tháng, truy lại 12 tháng, giữ theo yêu cầu 24 tháng                                       | Test vòng đời dữ liệu với đồng hồ giả                           | 4                 |
| NFR-26 | Nâng và lùi một phiên bản khi đang chạy: 0 yêu cầu lỗi, 0 mất                                    | F-17                                                                      | 3                 |
| NFR-27 | Nguồn ngừng gửi thì báo trong 10 phút (chỉnh được theo nguồn)                                     | Tắt một nguồn thử                                                     | 2                 |

NFR-01, 02, 06–12, 14–16, 18 của bộ cũ đã bỏ; mã không dùng lại. UDP nằm ngoài NFR-05: không ai ở phía nhận sửa được gói rơi trên đường.

### Fitness check

| Mã  | Kiểm gì                                                                                  | Ở đâu                            |
| ---- | ------------------------------------------------------------------------------------------ | ----------------------------------- |
| F-01 | Chiều phụ thuộc giữa các gói                                                         | `depguard` trong `make lint`    |
| F-02 | Chỉ `storage/chquery` nói chuyện với ClickHouse, chỉ `platform/kafkax` với Kafka, chỉ `platform/s3x` với kho đối tượng | `depguard`                        |
| F-04 | Số sự kiện đã 200 bằng số `event_id` khác nhau trong kho                         | E2E                                 |
| F-05 | Đường nóng không chậm đi quá 10%                                                   | `make bench`, so tay (TD-31)     |
| F-07 | Đúng một cảnh báo cho kịch bản hồi quy                                             | E2E                                 |
| F-08 | Hợp đồng không vỡ: protobuf qua `buf breaking`, JSON của API qua golden            | `make proto`, test                |
| F-09 | Phụ thuộc không có lỗ hổng đã biết                                                | `make vuln`                       |
| F-10 | Bảng target và bảng gói ở mục 3 khớp mã                                            | `scripts/kien-truc-check.sh`      |
| F-11 | Nội dung log và bí mật không lọt ra log, metric                                      | Test quét đầu ra                 |
| F-13 | Đối soát: số offset thiếu bằng 0                                                     | Metric và E2E, từ giai đoạn 2   |
| F-14 | Topic sai cấu hình thì tiến trình từ chối chạy                                     | Test tích hợp, giai đoạn 0      |
| F-15 | Giết tiến trình ở 1.000 điểm ngẫu nhiên, lặp lại được bằng hạt giống       | Chạy đêm, từ giai đoạn 1      |
| F-16 | Phá ngẫu nhiên: giết, dừng hình, cắt mạng, đầy đĩa, lệch giờ                 | Chạy đêm, từ giai đoạn 4      |
| F-17 | Hai phiên bản liền nhau chạy lẫn được, nâng rồi lùi                             | CI, từ giai đoạn 3               |
| F-18 | Khôi phục vào hệ trống, so với bản kê                                              | Mỗi tuần, từ giai đoạn 2       |
| F-19 | Cắt từng máy khi đang tải đỉnh                                                      | Ba máy thật, giai đoạn 7 |
| F-20 | `ingest` không phụ thuộc PostgreSQL và ClickHouse                                    | `depguard` và test dừng hai hệ |
| F-21 | Mỗi luật và parser đi kèm đạt mẫu của nó, có tác giả; luật có mã ATT&CK | CI, từ giai đoạn 3 |
| F-22 | Mọi tệp trong `content/` có giấy phép nằm trong danh sách cho phép | CI, từ giai đoạn 3 |

F-03, F-06, F-12 đã bỏ; mã không dùng lại.

### Cỡ máy

Ước lượng: 1 KB mỗi dòng log, bản chuẩn hoá 2,5 KB, Kafka nén 4 lần và ba bản sao, ClickHouse nén 6 lần, đĩa đầy tối đa 70%. **Phải đo lại bằng log thật trước khi mua đĩa.** Đo thử bằng log giả ngày 23/12/2026: Kafka nén 3 đến 5 lần ở 1.000 EPS, nhưng gần như không nén ở 8 EPS. Lúc cài, siem-go tính dung lượng Kafka theo [số đo đó](nghien-cuu/2026-12-23-do-truoc-giai-doan-0.md#3-byte-trên-đĩa-kafka), không theo bảng này.

| Tải đều | `ingest.raw` 72 giờ | `events.norm` 72 giờ | Mỗi broker | ClickHouse nóng, 2 bản | Lạnh  | Parquet 12 tháng |
| ---------- | ---------------------- | ----------------------- | ----------- | ------------------------ | ------ | ----------------- |
| 1.000 EPS  | 0,28 TB                | 0,69 TB                 | 0,32 TB     | 1,2 TB                   | 1,7 TB | 5,3 TB            |
| 3.000 EPS  | 0,83 TB                | 2,1 TB                  | 0,97 TB     | 3,7 TB                   | 5,2 TB | 16 TB             |
| 10.000 EPS | 2,8 TB                 | 6,9 TB                  | 3,2 TB      | 12 TB                    | 17 TB  | 53 TB             |

Cột Kafka cao hơn 3,5 lần con số trong báo cáo nghiên cứu, vì báo cáo chỉ tính một topic, còn ở đây cả hai topic cùng phải giữ 72 giờ.

Thời gian đuổi kịp sau khi kho chết: chết `T` giờ, sức ghi gấp `m` lần tải thì cần `T / (m − 1)` giờ. Sức ghi gấp 3, chết 10 giờ thì 5 giờ sau mới đuổi kịp. Vì vậy `event-sink` và `normalizer` phải chịu được ít nhất 3 lần tải đều.

## 7. Quyết định nền

| Câu hỏi                             | ADR                                                                                                                                  |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Phạm vi, thế nào là 1.0, so với nano | [0020](adr/0020-san-pham-ha-mot-to-chuc.md) |
| Mô hình sự kiện                   | [0002](adr/0002-ocsf-mo-hinh-su-kien.md)                                                                                              |
| Khi nào trả 200                     | [0021](adr/0021-kafka-la-diem-ben.md)                                                                                                 |
| Nguồn lấy từ đâu, token ở đâu | [0023](adr/0023-ban-chup-nguon-va-token.md)                                                                                           |
| Trùng và thiếu                     | [0024](adr/0024-dinh-danh-on-dinh-va-doi-soat.md)                                                                                     |
| Kho sự kiện                         | [0001](adr/0001-clickhouse-kho-su-kien.md), [0025](adr/0025-clickhouse-hai-ban-sao.md), [0031](adr/0031-kho-clickhouse-va-nhanh-hoc.md) |
| Lưu lâu dài, sao lưu              | [0026](adr/0026-tang-luu-tru-va-sao-luu.md)                                                                                           |
| Truy vấn                             | [0017](adr/0017-ngon-ngu-truy-van-mot-ngu-nghia.md)                                                                                   |
| Lệnh và hàm của truy vấn | [0033](adr/0033-lenh-va-ham-cua-ngon-ngu-truy-van.md) |
| Luật là gì, tệp luật | [0034](adr/0034-hanh-vi-va-tep-luat.md) |
| AI | [0035](adr/0035-ai-qua-mcp.md) |
| Luật, parser, GeoIP, IP xấu, dashboard đi kèm | [0032](adr/0032-cai-xong-la-dung-duoc.md) |
| Luật tức thời, luật theo lịch    | [0022](adr/0022-luat-tuc-thoi-doc-kafka.md), [0027](adr/0027-luat-theo-lich-nhieu-ban.md)                                              |
| PostgreSQL                            | [0016](adr/0016-mot-schema-postgresql.md), [0028](adr/0028-postgresql-ba-may.md)                                                       |
| Cân bằng tải, kiểu cài           | [0029](adr/0029-can-bang-tai-va-san-sang.md), [0030](adr/0030-ba-mien-loi-hai-kieu-cai.md)                                             |
| Đóng gói, gói có chữ ký, web | [0005](adr/0005-mot-binary-nhieu-target.md), [0008](adr/0008-goi-noi-dung-co-chu-ky.md), [0019](adr/0019-web-html-template.md)          |

**Cố ý không có:** Redis (PostgreSQL đủ cho quyền chạy và outbox), máy chủ quản lý lược đồ (protobuf trong repo và `buf breaking` đủ cho một binary), service mesh, nhiều shard, tự co giãn. Mỗi thứ là một hệ nữa phải vận hành, và ở 1.000–3.000 EPS chưa thứ nào giải một vấn đề đang có.

## 8. Tài liệu và comment cũ

Mã Go hiện có còn nhiều comment dạng "LLD 06-5 mục 3.2" hay "HLD mục 9". Chúng trỏ tới tài liệu đã gỡ ngày 22/12/2026. Phần nói về Kafka trong đó phần lớn vẫn đúng; phần nói về tenant thì không. Ticket nào sửa tệp thì sửa luôn comment của tệp đó. Muốn đọc bản cũ:

```bash
git log --diff-filter=D --format=%h -1 -- docs/03-kien-truc-backend.md   # in ra commit đã xoá tệp, ví dụ abc1234
git show abc1234^:docs/03-kien-truc-backend.md                          # nội dung ngay trước khi xoá
```

Kế hoạch cũ `.scratch/phase-0` và `.scratch/phase-1` cũng đã xoá (22/12/2026) và đọc lại theo cùng cách.
