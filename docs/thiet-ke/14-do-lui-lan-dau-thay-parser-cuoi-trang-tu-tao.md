# LLD 14: dò lùi, "lần đầu thấy", parser cuối, trang tự tạo

**Trạng thái:** Đã duyệt theo uỷ quyền (ddevtk, 27/12/2026). ADR-0061 tới 0064 chấp nhận ngày 31/12/2026, nên các phần dựa trên chúng làm được. Chỗ yếu hơn ở mục 12 mà không ADR nào nêu (log nhiều dòng, băm tệp) chưa được duyệt riêng.

**Thuộc giai đoạn:** 3B, đợt D ([kế hoạch](../ke-hoach/giai-doan-3b.md) mục 3B.2, 3B.6, 3B.8).

**Ticket:** 52 (tài liệu này), 53 (dò lùi), 54, 55 ("lần đầu thấy"), 56, 57 (parser), 58, 59 (trang).

**Thay đổi 30/12/2026:** bản đầu.

**Thay đổi 30/12/2026 (ticket 57):** mục 3.8 viết theo mã.

**Thay đổi 31/12/2026 (ticket 56, IIS và PostgreSQL):** mục 3.7 viết theo mã; thêm T-94.

**Thay đổi 31/12/2026 (ADR-0064):** mục 3.3: đích băm và `sysmon` 1.2.0 đã có mã; cột kho và trường tìm kiếm còn ở ticket 54.

**Thay đổi 30/12/2026 (ticket 56, phần MySQL):** mục 3.7 và 11 viết theo mã.

**Thay đổi 31/12/2026 (ticket 53):** mục 3.6, 4.1, 5, 6, 7, 9, 11 và 12 viết theo mã.

**Thay đổi 31/12/2026 (ticket 58):** mục 3.9 và 4.1 viết theo mã. Thêm cột `summary` (để liệt kê trang không đọc tệp nào); `siem_api` chỉ sửa được các cột nội dung và việc chia sẻ.

**Thay đổi 31/12/2026 (ticket 54):** mục 3.2, 3.3, 4.2, 5, 6, 7, 9 và 11 viết theo mã. Khác bản đầu: mốc ghi vào PostgreSQL trước dòng `_since/_init`; quyền nằm ở migration 0012 chứ không ở `accounts.sql`; hạn một câu gom đặt bằng context; `first-seen-stalled` do `rule-check` báo.

## Tiêu chí đủ thiết kế

| # | Câu | Ở đâu |
|---|---|---|
| 1 | Mục tiêu, `INV`, `NFR` | Mục 1 |
| 2 | Phương án đã loại | Mục 10 |
| 3 | Hợp đồng đã chạy thử | Mục 4.4: DDL trên PostgreSQL 18.7, DDL và SQL trên ClickHouse 26.8.62.8, regex của parser trên `regexp` của Go, [phép thử 8](../nghien-cuu/2026-12-30-thi-nghiem-8-gom-lan-dau-thay.md). Chưa thử: định dạng của IIS, PostgreSQL, MySQL, Docker, Kubernetes, CloudTrail trên log thật |
| 4 | Trình tự có nhánh lỗi | Mục 3.2, 3.6, 3.9, 6 |
| 5 | Danh tính và mối đe doạ | Mục 4.3; T-89 tới T-93 |
| 6 | Trần có số | Mục 5 |
| 7 | Số đo và log | Mục 7 |
| 8 | Kế hoạch test gồm đường hỏng | Mục 9 |
| 9 | Đường chuyển đổi giữ cây xanh | Mục 8 |
| 10 | Câu còn mở không chặn | Mục 11 |
| 11 | Không còn gì cần ddevtk | **Chưa**: bốn ADR và mục 12 |

## 1. Phạm vi

Làm: dò lùi cho danh sách IP xấu; bảng "lần đầu thấy", lệnh `lookup` trên nó, ô hồ sơ; parser IIS, PostgreSQL, MySQL, Docker, Kubernetes audit, AWS CloudTrail; trang người dùng tự tạo, chia sẻ, xuất và nhập.

Không làm: dò lùi cho bảng người dùng tự tải lên; luật tức thời dùng "lần đầu thấy"; ghép log nhiều dòng; liên kết công khai; ghi trang qua REST.

Phải giữ:

- INV-03: nguồn lấy từ danh tính kết nối.
- INV-04: parser không hiểu thì dòng vẫn vào kho.
- INV-05: dò lùi chạy lại không sinh cảnh báo hay tín hiệu thứ hai.
- INV-08: luật tính lại cửa sổ cũ ra cùng kết quả.
- INV-10: mọi thứ có trần.
- INV-15: danh sách tải hỏng không làm dừng việc khác.
- NFR-04 (thông lượng): không việc nào ở đây thêm bước vào đường ghi.
- F-21, F-22: mẫu và giấy phép của nội dung đi kèm.

**Giả định về việc làm song song** (soát với `main` tại `53598cd`: ticket 32 với `siem.feed_tables`, `siem.lookup_load_feed` dọn bản cũ quá 1 giờ và bảng `ip_xau`, trường `query.hostname`, khoá `test_tables` của [ADR-0060](../adr/0060-mau-cua-luat-tra-bang.md) đã có ở đó):

| Giả định | Sai thì |
|---|---|
| Ticket 39 cho bộ đọc `json`, `split_array`, `keeps`, `when` danh sách đúng [ADR-0057](../adr/0057-hop-dong-parser-dot-c.md) và [LLD 13](13-kho-noi-dung-va-van-hanh.md) mục 3.1 | Mục 3.7, 3.8 theo mã thật |
| Ticket 46, 47 cho `viz: attack`, biến `required`, `content/profiles/` | Mục 3.5, 3.9 theo mã thật |
| Migration lấy số trống tiếp theo lúc làm (`migrations/postgres/siem/` sau `00055`, ClickHouse sau `0011`) | |

## 2. Chạy thử khi xong

```sh
# 53: chuyển luật ket-noi-ip-xau sang cảnh báo; gửi một kết nối từ 203.0.113.7 (giờ cách đây ba ngày); rồi để
#     danh sách tải có thêm địa chỉ đó. Sau khoảng 10 phút, web → Cảnh báo: một dòng "phát hiện muộn".
# 54, 55:
loggen -kind dns -once 20 …                       # vài phút sau bảng first_seen có dòng
#   tìm: class_uid=4003 | lookup first_seen_domain query.hostname as fs | where fs.known="yes" | table query.hostname, fs.age
# 56, 57:
siemctl parser list                               # đủ mọi parser của ADR-0032, mỗi cái 6/6 cổng
curl … --data-binary @cloudtrail-50-ban-ghi.json  # 50 sự kiện
# 58, 59: web → Dashboard → Tạo trang (hai ô), Chia sẻ, Xuất, Xoá, Nhập.
```

## 3. Thiết kế

### 3.1 "Lần đầu thấy": bảng và khoá (ticket 54)

Một bảng cho cả bốn loại (DDL ở mục 4.2):

| `kind` | `key` | `first_seen` | `last_seen` |
|---|---|---|---|
| `domain`, `dst_ip`, `file_hash`, `user_ip` | khoá | giờ nhận sớm nhất | giờ nhận muộn nhất |
| `_since` | `_init` | mốc đầu của việc gom | lần chạy cuối |
| `_since` | `_ready` | lúc gom bù xong | lần chạy cuối |
| `_since` | tên loại | giờ nhận sớm nhất có khoá của loại đó | lần gom cuối |
| `_gap` | tên loại | lúc bảng bắt đầu đầy | lúc cuối còn đầy |

Khoá tính **trong ClickHouse**, bằng một hàm Go duy nhất dựng biểu thức (`storage.seenKey(kind)`), dùng chung cho việc gom và cho câu tra; lệch nhau là mọi thứ thành "mới".

| Loại | Biểu thức (rỗng là không có khoá) |
|---|---|
| `domain` | `lower`, bỏ một dấu chấm cuối (đúng `KeyDomain` của bảng tra) |
| `dst_ip` | `''` khi là `::`, không thì `toString(dst_ip)` (IPv4 ra dạng `::ffff:a.b.c.d`) |
| `file_hash` | `file_sha256` |
| `user_ip` | `''` khi thiếu một trong hai, không thì `lower(user_name)`, byte `0x1f`, `toString(src_ip)` |

Mọi khoá cắt còn 512 byte bằng cùng biểu thức đó.

Vì sao có `_since` theo loại: nguồn DNS thêm vào sau một năm thì ngày đầu mọi tên miền đều "chưa có dòng". Lịch sử của **loại đó** mới bắt đầu, nên trả "chưa biết" 14 ngày là đúng.

### 3.2 Gom: việc `first-seen` (ticket 54)

`jobs`, `lease.Job{Name: "first-seen", Period: 1 phút}`. Mốc ở `siem.seen_state` (PostgreSQL). Mã việc ở `internal/detect` (`seen.go`), SQL ở `internal/storage`, chạy bằng tài khoản `siem_lookup_writer` sẵn có (`storage.OpenLookups`): không thêm bí mật nào.

```mermaid
sequenceDiagram
    participant J as jobs (first-seen)
    participant P as PostgreSQL
    participant C as ClickHouse
    J->>P: đọc seen_state
    J->>C: now64(3), và còn dòng _since/_init không
    alt chưa có mốc, hay mất bảng (khôi phục)
        J->>P: started_at = live_mark = backfill_before = M0
        J->>C: ghi _since/_init = M0
    end
    opt đã quá một giờ từ lần đếm trước
        J->>C: đếm dòng theo loại
    end
    J->>C: gom ingest_time trong [live_mark − 2 phút, min(now, live_mark + 10 phút))
    J->>C: ghi _since của từng loại trong lô
    J->>P: live_mark = đầu trên
    opt đã đuổi kịp và chưa gom bù xong
        loop tối đa 30 giây mỗi lượt
            J->>C: gom received_at trong một lát, từ mới về cũ
            J->>P: backfill_before = đầu dưới của lát
        end
    end
    J->>C: một câu ghi lại _init, _ready (khi xong), _gap (khi đầy), chỉ khi _init còn
```

Một lần gom một lát là **hai câu** `INSERT … SELECT` (mục 4.2): khoá trước, `_since` sau. Chết giữa hai câu thì `_since` chưa lùi, tức chỉ "chưa biết" lâu hơn. Gom trùng không đổi `min`, `max`. Mỗi câu mang một `insert_deduplication_token` mới: không có nó, ClickHouse bỏ khối trùng nội dung đã ghi trước đó, kể cả khi dòng cũ đã bị người vận hành xoá.

**Thứ tự lúc đặt lại mốc** là PostgreSQL rồi mới ClickHouse. Ngược lại thì chết giữa hai lần ghi để lại một bảng mới có `_init` cạnh mốc cũ, và phần lịch sử đã mất không bao giờ được gom lại.

- **Đồng hồ** là của ClickHouse: `ingest_time` do nó đặt.
- **Lát quá to:** câu khoá lỗi vì hết giờ (60 giây, hạn của context ở Go: hồ sơ `siem_lookup_writer` khoá `max_execution_time = 300 CONST`, câu không tự đặt được) hay hết nhớ, hoặc ghi từ 200.000 dòng trở lên (có thể đã cắt), thì chia đôi lát và gom lại hai nửa, tới sàn 10 giây. Số dòng ghi lấy từ gói tiến độ của ClickHouse. Ở sàn mà ghi đủ trần thì nhận phần đã cắt và đếm; ở sàn mà vẫn hết giờ hay hết nhớ thì lượt lỗi, mốc đứng. Lát gom bù bắt đầu từ 1 giờ.
- **Chạy tiếp ngay** (`Again`) chỉ khi phần mới còn tụt sau giờ kho. Gom bù đi mỗi phút 30 giây, không chiếm kho liên tục.
- **Gom bù** dừng ở `max(M0 − 90 ngày, min(received_at) của events)`. 90 ngày là điều G3B-8 nói: khôi phục từ bản lưu 90 ngày thì lịch sử còn 90 ngày. Ở 1.000 EPS đầy 90 ngày, gom bù mất khoảng nửa ngày; trong lúc đó mọi loại trả "chưa biết" (chưa có `_ready`), nên kết quả không đổi giữa hai lần tính và không có "mới" giả.
- **Mất bảng:** `seen_state` còn mà `_since/_init` mất thì xoá mốc, làm lại từ đầu. Chỉ lượt đặt lại mốc tạo ra `_init`; câu ghi mốc cuối mỗi lượt có điều kiện "bảng còn `_init`". Nhờ vậy bảng bị xoá **giữa** một lượt đang gom thì lượt đó không dựng lại `_init`, `_ready` trên bảng rỗng, và lượt sau vẫn thấy mất.
- **Bỏ qua** `source_id` `findings`, `audit`.
- **Trần:** mỗi giờ đếm dòng theo loại (số đếm nằm trong `job_state.detail` cho lượt sau và bản `jobs` khác). Loại nào quá 100 triệu thì thôi ghi khoá **của loại đó**, ghi `_gap`, mở mục báo `first-seen-full`. Hết đầy (TTL bỏ phần cũ, hay người vận hành `ALTER TABLE … DROP PARTITION`) thì gom tiếp; sự kiện nhận trong quãng đầy, cộng 14 ngày, vẫn là "chưa biết".

**Luật theo lịch chờ việc gom.** Luật có `lookup first_seen_*` chỉ đọc sự kiện có `ingest_time < live_mark`: bộ chạy lấy đầu trên là `min(đầu trên thường, live_mark)`, **và** câu tính lại từng cửa sổ cũng mang mốc đó (`query.Plan.IngestedBefore`, thành `ScanPlan.IngestBefore`, `AggPlan.IngestBefore`; kho phải lọc đúng). Không có nửa sau thì một cửa sổ bị chạm đếm cả sự kiện chưa gom, tuổi của chúng tính ra nhỏ hơn thật tới bằng độ rộng cửa sổ. Sự kiện bị bỏ được đếm ở lượt sau, khi mốc gom đã qua nó. Mốc luật mới hơn `live_mark`, hay chưa có `seen_state`, thì lượt đó không xét gì và mốc đứng. Đếm lại cảnh báo đã đóng không chặn: nó đếm mọi sự kiện kho đang có. Nhờ vậy `age` không phụ thuộc việc gom nhanh hay chậm, kể cả khi `jobs` chạy bù sau lúc chết. Cái giá: trễ thêm tới khoảng hai phút (G3B-8 đã nhận "tới khoảng ba phút"). Việc gom đứng thì luật loại này đứng theo; quá 15 phút thì mở mục báo `first-seen-stalled`, quá `maxCatchUp` thì thành khoảng hở như mọi luật. Mục đó do việc `rule-check` mở, từ `seen_state.live_mark`: chính việc gom lỗi liên tục thì không ghi được sự cố nào của mình, còn câu này chỉ cần PostgreSQL. (Phần luật chờ mốc là ticket 55.)

### 3.3 Cột băm tệp (ticket 54)

| Chỗ | Thêm |
|---|---|
| `ocsf.File` | `Hashes []Fingerprint` (`algorithm` "SHA-256", `algorithm_id` 3, `value` chữ thường) |
| `event.proto` `Columns` | `string file_sha256 = 13`; lấy của `file`, không có thì của `process.file` |
| ClickHouse `events` | `file_sha256 String DEFAULT ''` |
| Trường tìm | `file.hashes.sha256` (`KindString`), thêm vào bảng cột của `storage` và `archive`; bản lưu cũ khôi phục ra chuỗi rỗng |
| Parser | đích `file.hashes.sha256`, `process.file.hashes.sha256`, `as: sha256` (ADR-0064) |

`sysmon` lên 1.2.0 (và `windows`, lên 1.3.0, vì `include` nó): ca `sysmon-tien-trinh` (sự kiện 1) ghi `process.file.hashes.sha256` từ `Hashes` và `unmapped.Hashes` **vẫn còn**, vì luật Sigma đọc nó: trường đọc bằng `as: sha256` không tính là đã chép. Bốn ca còn lại của parser (3, 11, 13, 22) không mang băm. Vậy hôm nay "băm tệp" là băm của **chương trình được chạy**, và chỉ khi Sysmon cấu hình SHA-256.

### 3.4 Lệnh `lookup first_seen_*` (ticket 55)

```text
lookup first_seen_domain    query.hostname           as fs
lookup first_seen_dst_ip    dst_endpoint.ip          as fs
lookup first_seen_file_hash file.hashes.sha256       as fs
lookup first_seen_user_ip   user.name, src_endpoint.ip as fs
```

Chỉ đúng những trường đó, đúng thứ tự đó: khoá của bảng gom từ các cột này, nên tra bằng trường khác luôn ra "mới". Ra `fs.known` và `fs.age` (nghĩa ở ADR-0061).

```text
# Lịch sử tên miền có từ 01/12. Sự kiện nhận lúc 30/12 10:00:00:
query.hostname   first_seen trong bảng      fs.known  fs.age
example.com      02/12 08:00                yes       2426400     # 28 ngày 2 giờ
moi.example      (chưa có dòng)             yes       0
""               —                          (trống)   (trống)     # không có khoá
# cùng sự kiện nếu lịch sử mới có từ 25/12: known = no, age trống; "fs.age < 86400" không khớp
```

**`internal/query`:**

- `Lookup` thêm `Seen SeenKind` (0 là bảng thường). `TableNames()` không kể, `Bind` bỏ qua, `Lookup.apply` **không làm gì** (giá trị do kho điền; chỉ bản sao của `StubSeen` tự điền). `MaxLookups` (4) đếm cả chúng.
- Chỉ đứng trước `stats`. `inputlookup first_seen_*` là lỗi. `lookup.Store.Publish` (cửa ghi duy nhất) và `siemctl content import`, `siemctl lookup load` từ chối tên bảng bắt đầu bằng `first_seen_`.
- `Run` và `Matches` trả `ErrNeedAllSources` khi câu có lệnh này mà `Sources` không phủ mọi nguồn (`only` rỗng, `except` chỉ gồm `findings`, `audit`). API và web trả 403 kèm câu đó ngay lúc đặt câu (`search.Create`) và lúc thử lùi một luật (`RuleDesk.Test`), cả hai ghi kiểm toán là bị từ chối; ô dashboard hiện "cần quyền mọi nguồn" (`needs-all-sources`). Phạm vi của người đặt hẹp lại sau khi đặt thì câu hỏng với `access-lost`. Đếm lại cảnh báo đã đóng chỉ đọc các nguồn của cảnh báo, qua `query.CountingSources`: đó là phạm vi đếm của hệ thống, không phải quyền của một người.
- `ScanPlan` thêm `Seen []SeenLookup` (kho **phải** làm, khác `Lookups` chỉ để đọc ít hơn), `Row` thêm `Seen []SeenValue{Known string; Age int64; HasAge bool}`; `scan()` chép vào cột của câu. `AggPlan` chở cùng thông tin trong danh sách lookup. Cả hai thêm `IngestBefore` (mục 3.2).

**`internal/storage`:** mỗi lệnh thêm một `LEFT JOIN` và hai biểu thức (câu đầy đủ ở mục 4.2). `age` có thêm dạng số, nên `fs.age < 86400` lọc ngay ở kho. Đẩy được phép gộp thì dùng slot như `lookupsql.go`; không thì đường Go đọc `Row.Seen` (ví dụ `count(eval(fs.age < 86400))`: kho không chứng được hai đường giống nhau). Hai đường ra cùng kết quả (test so).

**Mẫu của luật (F-21, ADR-0060).** `first_seen_*` không phải bảng tra: không khai trong `test_tables` (khai thì lỗi như bảng câu không tra). `Lookup.apply` không điền gì, nên `detect.RunSamples` chạy mẫu trên `plan.StubSeen()`, bản sao của kế hoạch mà lệnh seen trả `known="yes"`, `age=0` khi mọi trường khoá khác rỗng, để trống khi thiếu khoá. Kho giả trong bộ nhớ của test khác dùng cùng bản sao đó. Vì vậy mẫu chỉ chứng bộ lọc và khoá; ngưỡng `fs.age` do test tích hợp của kho chứng.

### 3.5 Luật, tìm kiếm, hồ sơ (ticket 55)

`checkShape`:

- Luật tức thời (và `matcher`) từ chối: `a "realtime" rule cannot use "lookup first_seen_…": it needs history; write kind: scheduled`.
- Luật theo lịch: `Pre` được có lệnh `lookup first_seen_*` và `where` đứng sau nó; mọi lệnh khác như cũ. `Post` vẫn phải rỗng.

```yaml
# content/rules/ten-mien-moi.yaml (ticket 55), mode: record
kind: scheduled
query: >-
  class_uid=4003 query.hostname=* | lookup first_seen_domain query.hostname as fs
  | where fs.age < 86400 | stats count() by device.hostname, query.hostname
```

Ba luật đi kèm thêm ở ticket 55, cả ba `mode: record` (chưa có số liệu kêu nhầm, G3B-11); cửa sổ 10 phút, chu kỳ 1 phút và mẫu theo khuôn luật theo lịch của ticket 33:

| Tệp | Câu |
|---|---|
| `ten-mien-moi.yaml` | như trên |
| `ip-dich-moi.yaml` | `class_uid=4001 dst_endpoint.ip=* NOT (<dải riêng, loopback, link-local, CGNAT, multicast, IPv4 và IPv6>) \| lookup first_seen_dst_ip dst_endpoint.ip as fs \| where fs.age < 86400 \| stats count() by src_endpoint.ip, dst_endpoint.ip` |
| `dang-nhap-ip-moi.yaml` | `class_uid=3002 status_id=1 user.name=* src_endpoint.ip=* \| lookup first_seen_user_ip user.name, src_endpoint.ip as fs \| where fs.age < 86400 \| stats count() by user.name, src_endpoint.ip` |

**`ip-dich-moi` lọc bằng dải địa chỉ, không bằng `dst_endpoint.location.country=*`** (bản trước của mục này). Nước chỉ có khi bản cài bật GeoIP và địa chỉ có trong bộ dữ liệu; thiếu một trong hai thì luật im mà không báo gì, và mẫu dòng thô của F-21 không chạy được vì bộ chạy mẫu không thêm GeoIP. Không dùng `is_private_ip()`: hàm trong `where` không đẩy xuống kho.

**Đăng nhập hỏng cũng làm một cặp thành cũ.** Khoá `user_ip` gom từ mọi sự kiện mang đủ hai trường (ADR-0061 nói "cặp (người dùng, IP)", không nói đăng nhập được), nên `dang-nhap-ip-moi` im khi địa chỉ đó đã thử sai từ hơn một ngày trước; `ip-dich-moi` cũng vậy với một kết nối từng bị chặn (T-99). Muốn chỉ tính đăng nhập được thì phải thêm loại khoá, tức đổi hợp đồng bằng một ADR mới. Ô hồ sơ người vì vậy gọi là "địa chỉ đi cùng tên này".

Mỗi luật có ít nhất hai mẫu `match` và hai mẫu `no_match` là dòng log thô (ADR-0034, ADR-0060), trong đó một `no_match` cùng parser, cùng lớp sự kiện với một `match`.

Lab có "đồng hồ giả" bằng một dòng `_since` lùi 15 ngày, câu lệnh ở [deploy/lab/README.md](../../deploy/lab/README.md):

```sql
INSERT INTO siem.first_seen VALUES ('_since', 'dst_ip', now64(3) - INTERVAL 15 DAY, now64(3));
```

**Hồ sơ.** Định dạng trang thêm ô `seen: {kind: dst_ip|user_ip, var: <tên biến required>}` thay cho `query`; `viz: table`. Chỉ `dashboard.LoadProfiles` nhận ô này, và chỉ `content/profiles/` đọc bằng nó; `Load`, `Parse` (trang bảng số, sau này trang tự tạo) từ chối. `dashboard.Service` đọc qua interface `SeenReader` do `storage` cài, **không** qua `search.Reader`: đây là tra khoá, không đọc sự kiện; `query.SeenHistory` là kiểu chung của hai gói. Đòi quyền mọi nguồn, kiểm trước khi đọc.

| Hồ sơ | Ô | Nội dung |
|---|---|---|
| IP | `seen: {kind: dst_ip, var: v}` | lần đầu, lần cuối **là đích** (`key = toString(toIPv6(ip))`) |
| Người | `seen: {kind: user_ip, var: v}` | 50 IP đi cùng tên đó (cả đăng nhập hỏng), mới thấy lần đầu đứng trước (`startsWith(key, lower(người) \|\| '\x1f')`) |
| Máy | ô câu thường | "Tên miền mới máy này hỏi": `class_uid=4003 device.hostname=$v \| lookup first_seen_domain query.hostname as fs \| where fs.age < 86400 \| stats count() by query.hostname \| sort -count \| head 10` |

Dưới ô `seen`: "Lịch sử từ <ngày>." hay "Đang gom lịch sử." (`_ready` chưa có), thêm "Chỉ hiện 50 địa chỉ mới nhất." khi bị cắt, và một câu nói lần đầu của vài giá trị có thể muộn hơn thật khi loại đó từng có dòng `_gap`. `last_seen` chỉ hiện ở đây.

### 3.6 Dò lùi (ticket 53)

`jobs`, `lease.Job{Name: "retro-match", Period: 1 phút}`, mã ở `internal/detect` (`retro.go`). Chỉ cho bảng trong `siem.feed_tables`. `detect` không import `lookup`: nó khai `RetroLists` (danh sách bảng cùng bản đang chạy; bảng ở một bản cho trước; bản đang chạy của bảng khác), `internal/app` (`retro.go`) cài trên `lookup.Store`.

**Trạng thái** (`siem.retro_state`, một dòng mỗi bảng, tạo lúc thấy bảng lần đầu): `scanned_version` là bản đã dò xong (0: chưa dò, tức bảng rỗng); `target_version` là bản đang dò.

1. `target_version` trống và bản đang dùng (`siem.lookups.version`) lớn hơn `scanned_version`: đặt `target_version`, `target_ready_at = now()`, `target_from` = `lookup_versions.created_at` của bản đó.
2. Chờ tới `target_ready_at + 10 phút`: để `matcher` đã dùng bản mới, và để người vừa bật danh sách kịp chuyển luật sang cảnh báo (G3B-9).
3. Chụp `rule_ids`: luật tức thời ở `record` hay `alert`, biên dịch được, điều kiện chạy được trên một sự kiện, có `lookup` bảng đó, và không đang bị ngắt (`disabled_at`, hay `last_error` là lỗi ngắt của `matcher`). Không luật nào: đứng chờ, mốc giữ nguyên, lượt sau xét lại; nhờ vậy luật bật sau đó vẫn được dò. Có bản mới hơn trong lúc chờ thì đổi đích sang nó (chờ lại 10 phút), để khoảng giờ được dò không cũ đi. `range_end = target_ready_at + 10 phút`.
4. Bước `i` = luật `i / 30`, ngày `i % 30`, khoảng `[range_end − (ngày+1)×24h, range_end − ngày×24h)` theo giờ sự kiện, như ô tìm kiếm. Mới nhất trước.
5. Xong 30 × số luật bước: `scanned_version = target_version`, xoá `target_*`, ghi `finished_at`. Bản mới hơn (nếu có) được dò ở lượt sau, so với bản vừa xong: mỗi mục được tìm đúng một lần dù danh sách đổi giữa chừng.

**Một bước:**

```text
luật giữa chừng đã hỏng          → rule_gap "rule_broken" cho ngày đó, đi tiếp
luật đã gỡ, tạm dừng, về nháp,
    hay không còn tra bảng       → bỏ qua, không ghi gì: đó là ý người vận hành
planV  = luật, bảng đó bind bản target          # pushdown dictGet bản target
planW  = luật, bảng đó bind bản scanned         # 0: bảng RỖNG cùng cột, không phải "không có bảng"
query.MatchesExcept(store, planV, planW, khoảng, readable(luật), trường, 1.000.000, yield)
    # yield: khớp planV và KHÔNG khớp planW; planW chạy trên bản sao của dòng, trước khi planV ghi cột
tín hiệu = đúng hàm của đường tức thời (thực thể, thực thể rỗng, ngoại lệ đang hiệu lực), mã InstantSignalID
    mang Lookups (bản target) và FeedHits = planV.Hits(dòng, bảng danh sách tải), như matcher (ADR-0056)
mỗi 5.000 tín hiệu: bỏ cái đã có trong siem.rule_signals, gom theo thực thể
mỗi thực thể: số tín hiệu được viết = 100 − event_count của cảnh báo đã có (không âm), mới nhất trước
ghi tín hiệu vào Kafka, mỗi đợt 2.000
một giao dịch: khoá retro_state (steps_done, target phải chưa đổi), khoá rule_state của luật (khi có gì để ghi),
    khoảng hở, saveSignals, số khớp của luật, Record từng cảnh báo (mode alert, không bị ngoại lệ) và tin báo,
    steps_done = i + 1
```

Chết trước khi commit thì làm lại cả bước: tín hiệu cùng mã (kho gộp), cảnh báo chưa được ghi. Đã commit thì bước sau. Đó là INV-05. Sự kiện mà đường tức thời ghi dấu chen vào giữa lúc đọc và lúc commit được `saveSignals` báo là đã có, và bị trừ khỏi số đếm.

`planW` cho bản 0 phải là bảng rỗng: coi "chưa có bản" là "không khớp câu nào" sẽ làm luật phủ định ("không nằm trong danh sách") báo mọi sự kiện ở lần dò đầu.

Cảnh báo muộn **không** đi qua lọc `ModeSince` của đường thường (lọc đó ngăn một luật vừa bật báo chuyện cũ; dò lùi chính là báo chuyện cũ). Chế độ lúc ghi và ngoại lệ thì vẫn theo.

Sổ `rule_signals` giữ **32 ngày** (trước là 8): không thì một địa chỉ rời danh sách rồi quay lại sẽ bị báo muộn cho sự kiện đã báo chín ngày trước. Chỉ sự kiện **có tín hiệu** mới được nhớ: phần vượt trần 100 của một cảnh báo muộn không để dấu, nên địa chỉ rời danh sách rồi quay lại trong 30 ngày thì phần đó được đếm lại, thành một cảnh báo muộn của bản mới. `saveSignals` gửi cả lô trong một lượt đi về (`pgx.Batch`), cho cả đường thường.

**Cảnh báo** (`alert.Firing` thêm `RunKind`):

| Trường | Giá trị |
|---|---|
| `RunKind` | `backmatch`; `Record` không tìm cảnh báo để nhập vào, mã đích là `NewAlertID(…, WindowStart)` |
| `WindowStart`, `WindowEnd` | `target_from`, `range_end` |
| `EventCount`, giờ đầu, cuối, nguồn | của phần mới trong bước; `Additive = true` |
| `Cooldown` | 0 |

Câu `candidates` thêm `run_kind = 'live'` vào nhánh tìm theo thực thể, để cảnh báo thường không nhập vào cảnh báo muộn. `MarkIncomplete` và `MarkFromGaps` cũng chỉ chạm cảnh báo `live`: cửa sổ của cảnh báo muộn không nói gì về sự kiện của nó.

**Người đọc thấy gì.** Web: nhãn "phát hiện muộn" ở danh sách, hồ sơ và chi tiết; chi tiết ghi chú rằng "Xem sự kiện" dùng danh sách **hiện tại**. Câu lý do (web và REST) nói "phát hiện muộn khi dò lại log đã lưu theo danh sách cập nhật lúc …" thay cho "trong cửa sổ …". REST luôn có `run_kind`. Thân webhook chỉ có `run_kind` ở cảnh báo muộn (vắng nghĩa là `live`), để thân của cảnh báo thường không đổi một byte; tiêu đề và thân tin mở đầu bằng "Phát hiện muộn".

**Giữ bản cũ.** Câu dọn trong `lookup/store.go` và `siem.lookup_load_feed` thêm `AND NOT EXISTS (SELECT 1 FROM siem.retro_state r WHERE r.table_name = v.name AND v.version IN (r.scanned_version, r.target_version))`, và `wanted()` kể cả hai bản đó, nên dictionary và dòng ClickHouse của chúng còn (ADR-0054).

**Nhường làn.** Kho riêng cho việc này (`storage.Events.Background`) đặt `max_threads = 1`, `max_execution_time = 60`; mỗi lúc một câu. Trước mỗi bước: có luật theo lịch đang bật và chưa bị ngắt mà giờ hẹn qua hơn 30 giây thì dừng lượt, phút sau đi tiếp. Một lượt chạy tối đa 50 giây rồi trả `Again`.

**Chạm trần:**

- Quá 1.000.000 dòng khớp `planV` trong một ngày: `rule_gap` lý do `limit` cho phần cũ nhất, đi tiếp.
- Quá 2.000 cảnh báo của một (luật, bản): thực thể sau đó bị bỏ, `rule_gap` lý do `limit`.
- Câu chạm trần thời gian hay bộ nhớ của kho: lượt lỗi và làm lại; lần thứ ba liền (đếm trong bộ nhớ của tiến trình) thì bỏ ngày đó thành `rule_gap` lý do `limit`. Không bỏ thì một ngày quá lớn chặn mọi ngày, mọi luật và mọi bản danh sách sau.

Ticket 53 thêm luật đi kèm cho **đích**, vì `ket-noi-ip-xau` chỉ xét nguồn:

```yaml
# content/rules/ket-noi-toi-ip-xau.yaml, mode: record, entity: [src_endpoint.ip]
query: dst_endpoint.ip=* | lookup ip_xau dst_endpoint.ip as xau | where xau.nguon=*
```

Mẫu và `test_tables` của nó theo khuôn `ket-noi-ip-xau.yaml`.

### 3.7 Parser IIS, PostgreSQL, MySQL (ticket 56)

Chung: tệp `content/parsers/<id>.yaml`, `version: 1.0.0`, sáu cổng, mỗi ca khai `keeps`, mẫu viết tay theo tài liệu định dạng và log của máy mình đã thay tên, ghi nguồn và giấy phép. **Trường chép vào chỗ OCSF mà ô tìm không đọc được thì chép thêm vào `unmapped.<tên gốc>`** (như `sysmon`). Định dạng viết nhiều dòng: **chỉ đọc dòng đầu**, tài liệu của parser nói rõ.

**`iis`** — `read: [syslog]`, dạng W3C mặc định của IIS 10 (15 cột), giờ UTC.

```text
2026-12-30 02:41:15 10.0.0.5 GET /login.aspx ReturnUrl=%2f 443 CORP\alice 198.51.100.7 Mozilla/5.0+(…) - 200 0 0 15
^(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (?P<sip>\S+) (?P<method>[A-Z]+) (?P<stem>\S+) (?:-|(?P<query>\S+)) (?P<port>\d+) (?:-|(?P<user>\S+)) (?P<cip>\S+) (?:-|(?P<ua>\S+)) (?:-|(?P<ref>\S+)) (?P<status>\d{3}) \d+ \d+ \d+\s*$
```

| Ca | Khi (`msg`) | Lớp | Ghi |
|---|---|---|---|
| `chu-thich` | `prefix: "#"` | `drop` | |
| `yeu-cau` | regex trên | 4002, `activity: {from: method, as: http_method}` | `time` (`ts`, `time_utc`), `severity_id` 1, `dst_endpoint.ip`/`port`, `src_endpoint.ip`, `user.name` (`user`, `basename`), `http_request.http_method`, `.url.url_string` (`stem`, `append: {from: query, sep: "?"}`), `.user_agent`, `.referrer`, `http_response.code`, `device.hostname` (`host`), `metadata.product.name` IIS; chép thêm `unmapped.cs_method`, `unmapped.cs_username`, `unmapped.cs_user_agent`, `unmapped.cs_referer` |

Trang cấu hình cột khác thì dòng thành Base Event; người dùng chép parser và sửa. Đích không khớp regex là `syntax`, nên việc canh định dạng sẽ kêu.

**`postgresql`** — `read: [syslog]`, log `stderr` với `log_line_prefix` mặc định `'%m [%p] '`, của Debian `'%m [%p] %q%u@%d '`, hay thêm `%h` sau đó. Đặt `TS` = `(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?(?: (?:[A-Z]{2,5}|[+-]\d\d(?::?\d\d)?))?)` và `PFX` = `^TS \[\d+\] (?:[^\s@:"]*@[^\s@:"]* )?(?:(?:(?P<ip><địa chỉ>)|\[local\]|(?P<may>[A-Za-z0-9._-]+)) )?`, với `<địa chỉ>` = `\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+`. `[local]` là `%h` của Unix socket, `may` là `%h` khi `log_hostname = on`.

| Ca, **đúng thứ tự này** | Regex | Lớp, trạng thái |
|---|---|---|
| `dang-nhap-hong` | `PFX FATAL:  password authentication failed for user "(?P<user>.+)"$` | 3002, `activity` 1, `status_id` 2, `severity_id` 2 |
| `dang-nhap-hong-ten-la` | `^TS \[\d+\] .*FATAL:  password authentication failed for user "(?P<user>.+)"$` | như trên, không địa chỉ |
| `dang-nhap-duoc` | `PFX LOG:  connection authorized: user=(?P<user>\S+) database=(?P<db>\S+)(?: (?:application_name=\|SSL enabled \(\|GSS \().*)?$` | 3002, `status_id` 1; `unmapped.database` |
| `ket-noi` | khi có `host` (header syslog), và `PFX LOG:  connection received: host=(?:(?P<cip><địa chỉ>)\|(?P<may>[^\s\[]\S*))(?: port=(?P<cport>\d+))?$` | 4001, `activity` 1; `src_endpoint`, `dst_endpoint.hostname` = `host` |
| `dong-khac` | `^TS \[\d+\] ` | 0, `set.time` từ `ts` (ADR-0065) |
| `dong-tiep` | `^\t` | 0 |

Bốn chỗ khác bản thiết kế đầu, đều do đọc log thật của PostgreSQL 18.7 và chạy cổng:

- Tên đăng nhập của ca hỏng lấy **tham lam** (`.+`), không phải `[^"]*`: PostgreSQL không thoát dấu nháy, nên một tên chứa `"` lọt khỏi ca hỏng.
- Đuôi của ca được chỉ nhận đúng những gì máy chủ nối sau tên database, và `database=` là bắt buộc (xem T-94 dưới). Cái mất: đăng nhập được với tên người hay tên database có dấu cách thì là "chưa có lớp".
- `ket-noi` đòi header syslog: OCSF đòi `dst_endpoint` cho 4001 và cổng 3 kiểm điều đó; log không nêu máy của mình. Cái mất: dòng trần "connection received" là "chưa có lớp", địa chỉ chỉ còn trong log gốc.
- `PFX` nhận thêm `[local]` và tên máy của `%h`, không thì mọi đăng nhập được qua socket hay với `log_hostname = on` rơi khỏi ca.

**T-92** (tên người trong câu báo): thứ tự ca và tiền tố chặt giữ, đã thử bằng log thật (`TestPostgres_ForgedSuccess_T92`). **T-94** (mới, đã đo): PostgreSQL **không thoát** tên đăng nhập và tên database trong `log_line_prefix`, nên với `%u` hay `%d`, người **chưa đăng nhập** gửi tên có ký tự xuống dòng là viết ra một dòng log giả, dài tới 63 byte cộng phần thật dính sau. Đuôi chặt của ca được và `$` của ca kết nối chặn dòng giả đăng nhập được và kết nối (`TestPostgres_ForgedLine_T94`); **không chặn được** một lần đăng nhập hỏng có giờ do kẻ đó chọn, tức là rải được lần thử ra ngoài cửa sổ của luật. Biện pháp đầy đủ là `jsonlog`, hay bỏ `%u`, `%d` khỏi prefix; tài liệu trong tệp parser nói vậy.

**`postgresql-json`** — `read: [syslog, json]`, `log_destination = jsonlog` (PostgreSQL 15 trở lên), **khuyên dùng**: không lẫn dòng, không chèn được dòng, có `remote_host`. Cùng các ca, điều kiện trên `message` (`password authentication failed for user "`, `connection authorized: user=`, `connection received: host=`). Ca hỏng đòi `error_severity` = `FATAL` (SQL của người dùng không nâng được tới đó); ca được và ca kết nối đòi `LOG` và **không có `context`** (dòng `RAISE LOG` của PL/pgSQL mang nó, đã đo). Mỗi ca đăng nhập có hai biến thể: `remote_host` khớp `<địa chỉ>` thì ghi `src_endpoint.ip`, không (`[local]`, tên máy) thì không. `user.name` từ `user`; `time` từ `timestamp`. `ket-noi` cũng đòi `host`. Ca cuối `{field: error_severity, exists: true}` lớp 0, `set.time`.

**`mysql`** — `read: [syslog]`, error log và general query log của MySQL 8, giờ RFC 3339.

| Ca | Khi | Lớp |
|---|---|---|
| `loi-dang-nhap` | `^(?P<ts>\d{4}-\d\d-\d\dT\S+) \d+ \[\w+\] \[MY-\d+\] \[\w+\] Access denied for user '(?P<user>[^']*)'@'(?:(?P<ip><địa chỉ>)\|(?P<host>[^']*))'(?: \(using password: (?:YES\|NO)\))?$` | 3002, `status_id` 2 |
| `chung-tu-choi` | `^(?P<ts>…T\S+)\s+\d+ Connect\s+Access denied for user '…'@'…'(…)?$` | 3002, `status_id` 2 |
| `chung-vao` | `^(?P<ts>…T\S+)\s+\d+ Connect\s+(?P<user>[^@\s']+)@(?:(?P<ip>…)\|(?P<host>\S+)) on (?P<db>\S*)(?: using .*)?$` | 3002, `status_id` 1 |
| `chung-cau` | `^(?P<ts>…T\S+)\s+\d+ (?:Query\|Quit\|Init DB\|Prepare\|Execute\|Close stmt)(?:\s.*)?$` | 0 |
| `loi-khac` | `^\d{4}-\d\d-\d\dT\S+ \d+ \[\w+\] ` | 0 |

`host` không phải địa chỉ (`localhost`) vào `src_endpoint.hostname` (nhóm regex tên `ten`, vì `host` là máy gửi của header).

Tên đăng nhập trong ba ca đăng nhập lấy **tham lam** (`(?P<user>.*)`, ca vào được là `.+`), không phải `[^']*` như bảng: MySQL không thoát dấu nháy, nên với `[^']*` một tên chứa `'` làm dòng hỏng lọt khỏi ca hỏng và dò mật khẩu thoát mọi luật đăng nhập. Phần đuôi do máy chủ viết và `$` buộc chỉ còn một cách tách (`TestMySQL_ForgedName_T92`).

Dòng trần của hai log mở đầu bằng giờ ISO nên bộ đọc `syslog` đoán là rsyslog rồi báo hỏng; nay dòng không có `<PRI>` mà header không đọc được thì coi là không có header (LLD 11 mục 3.3).

`host` không phải địa chỉ không kiểm được bằng gì hơn: MySQL ghi tên phân giải ngược của máy gọi.

 Slow log (nhiều dòng) **không đọc**. General log **không thoát** ký tự xuống dòng trong câu SQL, nên người chạy được SQL viết được dòng giả (T-92, chấp nhận; khuyên dùng error log với `log_error_verbosity = 3`, không bật general log để canh đăng nhập).

### 3.8 Parser Docker, Kubernetes audit, CloudTrail (ticket 57)

**`docker`** — `read: [syslog, json]`, đầu ra của `docker events --format '{{json .}}'` (dạng của Docker 29 không còn `status`, `id`, `from`).

| Ca | Khi | Lớp | Ghi |
|---|---|---|---|
| `chay-lenh` | `Type` eq `container`, `Action` regex `^exec_start: (?P<lenh>.+)$` | 1007, `activity` 1 | `process.cmd_line` (`lenh`), `time` (`timeNano`), `device.hostname` (`host`) |
| `su-kien` | `Type` và `Action` exists | 6003, `activity` 99 | `time`, `device.hostname` |
| `dong-container` | `stream` in `[stdout, stderr]`, `log` exists | 0 | log của container theo driver `json-file`; mang **giờ nhận** |

Chỉ `exec_start`: Docker ghi cả `exec_create` lẫn `exec_start` cho một lần `docker exec`, đọc cả hai thành tiến trình thì mỗi lệnh đếm hai lần. `Type`, `Action`, `Actor.*` ở `unmapped`.

**`kubernetes-audit`** — `read: [syslog, json]`, `split_array: items` (một dòng một sự kiện, hay một `EventList`).

| Ca, đúng thứ tự | Khi | Lớp 6003, `activity` 99 |
|---|---|---|
| `loi` | `auditID` exists, `responseStatus.code` regex `^[45]` | `status_id` 2, `severity_id` 2 |
| `duoc` | `auditID` exists, `responseStatus.code` regex `^[123]` | `status_id` 1, `severity_id` 1 |
| `chua-ro` | `auditID` exists | không `status_id` |

Ghi: `time` (`requestReceivedTimestamp`), `user.name` (`user.username`), `src_endpoint.ip` (địa chỉ đầu của `sourceIPs`, `split: {by: '"', take: 1}`, `as: ip`; mảng rỗng thì bỏ; cả mảng ở `unmapped.sourceIPs`), `http_request.url.url_string` (`requestURI`), `.user_agent` (`userAgent`, chép thêm `unmapped.userAgent`), `http_response.code`, `device.hostname` (`host` của header syslog), `metadata.product.name` Kubernetes. `verb`, `objectRef.*`, `impersonatedUser.username` ở `unmapped`.

**`cloudtrail`** — `read: [syslog, json]`, `split_array: Records`.

| Ca, đúng thứ tự | Khi | Lớp |
|---|---|---|
| `console-hong-root`, `console-duoc-root` | `eventName` eq `ConsoleLogin`, `responseElements.ConsoleLogin` eq `Failure` / `Success`, `userIdentity.type` eq `Root` | 3002, `activity` 1, `user.name` là hằng `root` |
| `console-hong`, `console-duoc` | như trên, không xét loại danh tính | 3002, `activity` 1 |
| `api-loi-ip`, `api-loi` | `errorCode`, `eventName`, `eventSource` exists; bản `-ip` đòi `sourceIPAddress` khớp dạng địa chỉ | 6003, `activity` 99, `status_id` 2 |
| `api-ip`, `api` | `eventName`, `eventSource` exists; như trên | 6003, `status_id` 1 |

Hỏng thì `severity_id` 2, được thì 1. Ghi: `time` (`eventTime`), `user.name` (`userIdentity.userName`), `src_endpoint.ip` (ca có địa chỉ; `AWS Internal` hay tên dịch vụ thì không), `service.name` (`eventSource`), `.user_agent`, `metadata.product.name` CloudTrail; chép thêm `unmapped.sourceIPAddress`, `unmapped.eventSource`, `unmapped.userAgent`.

**Cỡ, đo ngày 30/12/2026** trên 14.198 bản ghi của `splunk/attack_data` (Apache-2.0, không chép vào repo): trung vị 1.118 byte, p99 1.621, lớn nhất 4.502. `ingest` cắt dòng ở 256 KiB, tức khoảng 230 bản ghi cỡ trung vị, nên trần dòng chạm trước trần 1.000 phần tử; phần sau chỗ cắt là mất. Tệp lấy từ S3 (một dòng nhiều MB) phải tách trước khi gửi (`jq -c '.Records[]'`). Cả 14.198 bản ghi đọc được, không bản nào rơi ngoài ca.

**Sigma** (`internal/sigma/logsources.yaml`): `{product: aws, service: cloudtrail}` → `parser="cloudtrail"`; `{product: kubernetes, service: audit}`, có và không `category: application` → `parser="kubernetes-audit"`. Cả hai qua thẳng; bộ dịch nhận tên có dấu chấm cho nguồn qua thẳng không phải XML (LLD 13 mục 3.3). Trường parser chuyển vào cột thì khai ở `fields` (`userIdentity.userName`, `user.username`, `requestURI`, `responseStatus.code`) hay `unsearchable` (giờ). Trường nằm trong mảng, và phép so cả một đối tượng đã tách, khai `unsearchable`: dịch thẳng là ra luật câm. Dịch được thêm 62 luật trên 71; tổng 2.948 trên 3.053. `TestLogsources_CloudFieldsSearchable` đòi mọi trường của mọi mẫu hoặc khớp được, hoặc được nói là không tìm được.

### 3.9 Trang tự tạo: lưu, sửa, quyền (ticket 58)

Bảng `siem.dashboards` (mục 4.1). `source` là YAML cùng định dạng trang đi kèm, đã chuẩn hoá bằng `yaml.Marshal` của `pageFile` khi lưu từ form, giữ nguyên chữ khi nhập tệp.

- Kho: `content.DashboardStore` (chỉ PostgreSQL). Bộ kiểm trang tiêm vào (`PageCheck`, như cổng của `ParserStore`): kho gọi nó ở mỗi lần ghi và lấy từ đó cột `name` và `summary` (số ô, các biến), nên liệt kê trang không đọc tệp nào. Đo ngày 31/12/2026 với 1.000 trang 62 KiB: đọc và giải mã mọi tệp tốn 1,6 s và 673 MB cấp phát mỗi lần mở danh sách; đọc tóm tắt tốn 0,5 ms và 0,6 MB (không tính đường truyền PostgreSQL).
- Quyết quyền và nối với trang đi kèm: `dashboard.Service`, nhận interface `UserPages` mà `app` cài (`internal/app/dashboardpages.go`): đổi trang và ghi kiểm toán trong cùng một giao dịch. `api` chia hai interface: `Dashboards` (đọc, REST dùng) và `DashboardEditor` (ghi, chỉ web).
- Trang của người dùng chỉ nhận `viz` `number|line|bar|table|map` (danh sách cho phép, nên cách vẽ mới của trang đi kèm không tự mở cho người dùng), không biến `required`. Bảng tra trong câu vẫn bị từ chối cho tới khi ticket 55 mở `lookup first_seen_*`.
- `dashboard.ParseUser` là `Parse` cộng hai giới hạn trên. Lỗi có chỗ: `PanelError{Index int; Field string; Err error}`, `VarError{Index int; Err error}`, để web đặt câu báo cạnh đúng ô.
- Trang **đã lưu** được đọc khoan dung: khoá lạ bị bỏ qua, biến sai bị bỏ, ô không còn biên dịch được mang `Broken` và hiện lỗi `bad-panel`; các ô khác vẫn chạy (mục 6).

**Form không JavaScript.** `GET/POST /dashboards/new`, `/dashboards/{id}/edit`. Trường: `name`, `refresh`, `var.N.name|label|field`, `panel.N.title|viz|query|of|w|h`, `vars_count`, `panels_count`, `revision`, `action`. `action` là `save`, `add-panel`, `remove-panel.N`, `up.N`, `down.N`, `add-var`, `remove-var.N`. Mọi `action` khác `save` chỉ dựng lại form từ giá trị đã gửi, không lưu, không báo lỗi. Thân giới hạn 256 KiB (64 KiB YAML mã hoá URL).

```text
save → pageFile → yaml.Marshal → dashboard.ParseUser
         lỗi: dựng lại form, câu báo cạnh ô/biến, mã 422
       → UPDATE … WHERE page_key = $1 AND owner_id = $2 AND revision = $3
         0 dòng: trang đã được sửa ở chỗ khác → 409, giữ chữ người dùng vừa gõ và số bản cũ
         PostgreSQL không ghi được (cả dòng kiểm toán) → 503, giữ chữ
```

Nút "Lưu" đứng đầu form, vì phím Enter trong một ô nhập bấm nút đầu tiên. `vars_count`, `panels_count` bị chặn ở một quá trần: đủ để lúc lưu báo "quá nhiều", không đủ để một form giả bắt dựng hàng triệu mục. Form sửa mở từ tệp đã lưu đi qua bộ lọc ký tự giấu mặt và cảnh báo khi trang có ký tự đó; chữ vừa gõ được trả lại nguyên (như ô sửa luật).

**Chép** (`POST /dashboards/{id}/copy`): từ trang đi kèm, trang chia sẻ hay trang của mình; mã mới, `id` = mã mới, tên thêm " (bản chép)", cắt ở ranh giới ký tự. Trang dùng cách vẽ hay biến mà trang người dùng không có thì không chép được. **Xoá**: `POST /dashboards/{id}/delete`.

Quyền (ADR-0063):

| Việc | Ai |
|---|---|
| Liệt kê, xem trang đi kèm, trang chia sẻ, trang của mình | `events.search` |
| Tạo, chép, nhập | `events.search` |
| Sửa, chia sẻ, xuất trang riêng | chủ trang |
| Xoá | chủ trang, `users.write` |
| Bỏ chia sẻ trang người khác; thấy tên trang riêng của người khác | `users.write` |
| Trang riêng của người khác | 404 cho mọi người, kể cả `users.write` |

Ghi còn đòi một người thật (`UserID`), vì trang có chủ. Trang đi kèm không sửa, không xoá được. Trang người khác chia sẻ mà người xem sửa thì 403; trang riêng của người khác thì 404.

Mọi lần tạo, sửa, xoá, chia sẻ ghi kiểm toán `dashboard.*` với mã trang, tên, SHA-256 và câu của các ô (cắt theo trần chi tiết sẵn có). Kiểm toán không ghi được thì không lưu, như các đường ghi khác.

### 3.10 Chia sẻ, xuất, nhập (ticket 59)

- `POST /dashboards/{id}/share` (`shared=true|false`, chữ khác là 400). Chỉ chủ bật được; chủ hay người có `users.write` tắt được. Trang không chủ không tắt được (409): không ai còn mở được nó, nên chỉ xoá. Đã đúng trạng thái thì không ghi gì. Chia sẻ không tăng `revision` và không đổi `updated_at`, nên form sửa đang mở vẫn lưu được và "Sửa lần cuối" vẫn là giờ đổi nội dung. Tắt chia sẻ trang của người khác thì về danh sách (trang đó không còn mở được với người tắt). Số trên trang chia sẻ tính theo quyền người xem, vì ô là câu tìm thường; cache đã khoá theo phạm vi nguồn.
- `GET /dashboards/{id}/export`: `Content-Disposition: attachment; filename="<id trong YAML>.yaml"` (`id` đã qua regex của trang; không qua thì dùng mã trang), thân là `source` đúng từng byte. Ai mở được trang thì xuất được; trang đi kèm cũng xuất được.
- `GET/POST /dashboards/import`: form multipart, một tệp ở phần `file`, tối đa 64 KiB (thân tối đa 68 KiB, quá là 413), đọc theo luồng nên không có tệp tạm. **Luôn tạo trang mới** của người nhập, chưa chia sẻ, dù `id` trùng trang nào. Chữ của tệp được giữ nguyên (cả chú thích), nên xuất lại ra đúng tệp đã nhập. Tệp sai là 422 kèm lý do; quá trần số trang là 409.
- REST: `GET /v1/dashboards` kể thêm trang thấy được (`owner`, `shared`, `mine`); `GET /v1/dashboards/{id}` chạy được trang người dùng; `GET /v1/dashboards/{id}/source` trả `application/yaml`, cùng quyền như xem. Không có đường ghi.
- `siemctl content import` (ticket 45) nhận thêm `dashboards/*.yaml`: tạo hay cập nhật **trang chia sẻ không chủ** có cùng khoá `id` (cột `file_id`, duy nhất giữa các trang không chủ). Tệp đổi thì thay nội dung, giữ mã trang cũ và tăng `revision`; y hệt thì không ghi gì; trang riêng của người dùng cùng `id` không bị đụng. Mọi tệp được kiểm trước khi ghi tệp nào (cùng bước một của ticket 45); hai tệp cùng `id` là lỗi. Luật, parser và trang ghi trong một giao dịch, mỗi trang đổi một dòng `dashboard.create` hay `dashboard.update`. Lệnh dùng tài khoản quản trị nên không cần cấp thêm quyền. Không có lệnh `content export`: xuất làm trên web hay REST. Trang bỏ khỏi thư mục không bị xoá.
- Người qua được quyền của đường mà việc đòi là chủ trang (sửa, xoá, chia sẻ trang của người khác) nhận 403 và để một dòng "bị từ chối" trong kiểm toán, có trần như mọi dòng loại đó. Trang riêng của người khác thì 404 và không ghi.
- Không có liên kết công khai: mọi đường ở trên đòi đăng nhập.

Trang đi kèm không được mang mã bắt đầu bằng `u-`, hay mã `new`, `import` (test).

### 3.11 Chia việc song song

| Ticket | Đụng | Chờ |
|---|---|---|
| 53 | `detect`, `alert`, `lookup`, `query` (`MatchesExcept`), `web`, `api` | 32 trên `main` |
| 54 | `storage`, `detect` (`seen.go`), `ocsf`, `proto`, `sink`, `decl` (`sha256`), migration | 52 |
| 55 | `query`, `storage`, `detect` (`checkShape`, đầu trên), `dashboard` (`seen`) | 47, 54 |
| 56 | `decl` (giờ, `append`), `content/parsers` | 39 |
| 57 | `content/parsers`, `sigma/logsources.yaml` | 39; phần Sigma chờ 43, 44 |
| 58, 59 | `dashboard`, `content`, `web`, `api`, `siemctl`, migration | 46; phần `content import` chờ 45 |

53 và 54 đụng `internal/detect` ở tệp khác nhau. `decl` có ba ticket thêm (54, 56, 57): ai vào sau rebase.

## 4. Dữ liệu

### 4.1 PostgreSQL

```sql
ALTER TABLE siem.alerts ADD COLUMN run_kind text NOT NULL DEFAULT 'live' CHECK (run_kind IN ('live', 'backmatch'));

CREATE TABLE siem.retro_state (
    table_name      text PRIMARY KEY REFERENCES siem.feed_tables (name),
    scanned_version bigint NOT NULL DEFAULT 0 CHECK (scanned_version >= 0),
    target_version  bigint CHECK (target_version > scanned_version),
    target_ready_at timestamptz,
    target_from     timestamptz,
    range_end       timestamptz,
    rule_ids        text[] NOT NULL DEFAULT '{}',
    steps_done      int NOT NULL DEFAULT 0 CHECK (steps_done >= 0),
    alerts          int NOT NULL DEFAULT 0 CHECK (alerts >= 0),
    events          bigint NOT NULL DEFAULT 0 CHECK (events >= 0),
    finished_at     timestamptz,
    CHECK ((target_version IS NULL) = (target_ready_at IS NULL) AND (target_version IS NULL) = (target_from IS NULL))
);
GRANT SELECT, INSERT, UPDATE ON siem.retro_state TO siem_app;
GRANT SELECT ON siem.retro_state TO siem_api;

CREATE TABLE siem.seen_state (
    only_row        boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    started_at      timestamptz NOT NULL,
    live_mark       timestamptz NOT NULL,
    backfill_before timestamptz NOT NULL,
    backfill_done   boolean NOT NULL DEFAULT false
);
GRANT SELECT, INSERT, UPDATE, DELETE ON siem.seen_state TO siem_app;

CREATE TABLE siem.dashboards (
    page_key   text PRIMARY KEY CHECK (page_key ~ '^u-[0-9a-f]{16}$'),
    owner_id   uuid REFERENCES siem.users (user_id),
    shared     boolean NOT NULL DEFAULT false,
    revision   int NOT NULL DEFAULT 1 CHECK (revision >= 1),
    file_id    text NOT NULL CHECK (file_id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),   -- khoá "id" trong tệp
    name       text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 128),
    source     text NOT NULL CHECK (octet_length(source) <= 65536),
    summary    jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (owner_id IS NOT NULL OR shared)
);
CREATE INDEX dashboards_owner ON siem.dashboards (owner_id);
CREATE UNIQUE INDEX dashboards_ownerless_file ON siem.dashboards (file_id) WHERE owner_id IS NULL;
GRANT SELECT, INSERT, DELETE ON siem.dashboards TO siem_api;
GRANT UPDATE (shared, revision, file_id, name, source, summary, updated_at) ON siem.dashboards TO siem_api;
```

### 4.2 ClickHouse

```sql
ALTER TABLE ${db}.events ADD COLUMN IF NOT EXISTS file_sha256 String DEFAULT '' CODEC(ZSTD(1));

CREATE TABLE IF NOT EXISTS ${db}.first_seen (
    kind       LowCardinality(String),
    key        String,
    first_seen SimpleAggregateFunction(min, DateTime64(3, 'UTC')),
    last_seen  SimpleAggregateFunction(max, DateTime64(3, 'UTC'))
) ENGINE = ReplicatedAggregatingMergeTree('/clickhouse/tables/{shard}/${db}/first_seen', '{replica}')
PARTITION BY toYear(last_seen)
ORDER BY (kind, key)
TTL toStartOfYear(last_seen) + INTERVAL 2 YEAR
SETTINGS storage_policy = 'siem_hot', ttl_only_drop_parts = 1,
         fsync_after_insert = 1, fsync_part_directory = 1, min_rows_to_fsync_after_merge = 1;
```

Quyền nằm trong migration 0012 cạnh bảng, không ở `accounts.sql` (tệp đó chạy trước khi bảng có, và không cấp quyền bảng nào):

```sql
GRANT SELECT(source_id, received_at, ingest_time, user_name, src_ip, dst_ip, dns_query, file_sha256) ON ${db}.events TO siem_lookup_writer;
GRANT SELECT, INSERT ON ${db}.first_seen TO siem_lookup_writer;
GRANT SELECT ON ${db}.first_seen TO siem_search;
```

Gom một lát (live: điều kiện trên `ingest_time`; gom bù: trên `received_at`). `KHOA_*` là biểu thức của mục 3.1.

```sql
INSERT INTO ${db}.first_seen
SELECT kv.1, kv.2, min(received_at), max(received_at)
FROM (SELECT received_at, arrayJoin([('domain', KHOA_domain), ('dst_ip', KHOA_dst_ip),
                                     ('file_hash', KHOA_file_hash), ('user_ip', KHOA_user_ip)]) AS kv
      FROM ${db}.events
      WHERE ingest_time >= {from} AND ingest_time < {to} AND source_id NOT IN ('findings', 'audit'))
WHERE kv.2 != ''
GROUP BY kv.1, kv.2
ORDER BY kv.1, count() DESC, kv.2
LIMIT 200000 BY kv.1
SETTINGS max_threads = 2, max_memory_usage = 1000000000, max_bytes_before_external_group_by = 500000000,
         optimize_functions_to_subcolumns = 0;

INSERT INTO ${db}.first_seen
SELECT '_since', s.1, assumeNotNull(s.2), now64(3, 'UTC')
FROM (SELECT arrayJoin([('domain', minIfOrNull(received_at, KHOA_domain != '')),
                        ('dst_ip', minIfOrNull(received_at, KHOA_dst_ip != '')),
                        ('file_hash', minIfOrNull(received_at, KHOA_file_hash != '')),
                        ('user_ip', minIfOrNull(received_at, KHOA_user_ip != ''))]) AS s
      FROM ${db}.events WHERE <cùng điều kiện>)
WHERE s.2 IS NOT NULL
SETTINGS max_threads = 2, optimize_functions_to_subcolumns = 0;
```

Cả hai câu mang `insert_deduplication_token` mới đặt ở phía client, và hạn 60 giây của context. `LIMIT` là tham số, để bài thử đặt trần nhỏ. Các dòng mốc (`_init`, `_ready`, `_gap`) ghi chung một câu `INSERT … SELECT` từ mảng tham số, mỗi lượt một phần.

**`optimize_functions_to_subcolumns = 0` là bắt buộc.** ClickHouse 26.8 đổi `dns_query != ''` thành đọc `dns_query.size`, và tài khoản chỉ có quyền theo cột bị từ chối "cần SELECT trên cả bảng". Bỏ dòng này rồi cấp quyền cả bảng thì tài khoản ghi đọc được mọi dòng log gốc.

Tra trong câu (một lệnh `first_seen_domain`; `R` là `received_at`):

```sql
… FROM (SELECT …, KHOA_domain AS k0 FROM ${db}.events WHERE <lọc và khoảng của câu>) AS e
LEFT JOIN (SELECT key, toNullable(min(first_seen)) AS first FROM ${db}.first_seen
           WHERE kind = 'domain' AND key IN (SELECT KHOA_domain FROM ${db}.events WHERE <cùng lọc và khoảng>)
           GROUP BY key) AS f0 ON f0.key = e.k0
CROSS JOIN (SELECT if(countIf(key = '_ready') = 0, NULL, minIfOrNull(first_seen, key = 'domain')) AS since
            FROM ${db}.first_seen WHERE kind = '_since' AND key IN ('_ready', 'domain')) AS s0
CROSS JOIN (SELECT minOrNull(first_seen) AS gap_from, maxOrNull(last_seen) AS gap_to
            FROM ${db}.first_seen WHERE kind = '_gap' AND key = 'domain') AS g0
-- known: if(k0 = '', '', if(isNull(since) OR e.received_at < since + INTERVAL 14 DAY
--          OR (NOT isNull(gap_from) AND e.received_at >= gap_from AND e.received_at < gap_to + INTERVAL 14 DAY), 'no', 'yes'))
-- age:   if(known = 'yes', dateDiff('second', least(coalesce(f0.first, e.received_at), e.received_at), e.received_at), NULL)
```

Hồ sơ người: `SELECT splitByChar('\x1f', key)[2], min(first_seen), max(last_seen) … WHERE kind = 'user_ip' AND startsWith(key, …) GROUP BY key ORDER BY min(first_seen) DESC LIMIT 50`.

### 4.3 Danh tính và biên tin cậy

| Mã | Đe doạ | Biện pháp |
|---|---|---|
| T-89 | Người chỉ xem vài nguồn hỏi `first_seen_*` để biết điều đã xuất hiện ở nguồn khác | Đòi quyền xem mọi nguồn, ở `Run`, `Matches`, ô hồ sơ |
| T-90 | Trang do một người viết chạy bằng quyền người khác; trang riêng bị người khác đọc hay sửa; chữ trong trang thành mã | Ô là câu tìm thường theo quyền người xem; 404 cho trang riêng của người khác; CSRF; `html/template` |
| T-91 | Dội tên miền, tên đăng nhập ngẫu nhiên làm phình `first_seen` và làm mọi thứ thành "mới" | Trần mỗi lát và mỗi loại, khoá cắt 512 byte, mục báo khi đầy, đầy thì "chưa biết" chứ không "mới"; đường ghi không chạm |
| T-92 | Kẻ tấn công đặt tên đăng nhập hay câu SQL giả một dòng đăng nhập thành công | Thứ tự ca và tiền tố chặt ở `postgresql`; tên tham lam, neo cuối dòng; general log của MySQL không thoát xuống dòng: chấp nhận, tài liệu khuyên error log |
| T-94 | Người chưa đăng nhập viết dòng log giả qua tên đăng nhập, tên database có xuống dòng trong `log_line_prefix` của PostgreSQL | Đuôi chặt của ca được, `$` của ca kết nối; khuyên `jsonlog`. Còn lại: đăng nhập hỏng với giờ tự chọn (mục 3.7) |
| T-93 | Danh sách tải độc hay sai làm dò lùi sinh bão cảnh báo | Luật đi kèm ở `record`; 2.000 cảnh báo mỗi (luật, bản); trần cỡ danh sách sẵn có; làn nền nhường luật |

Người gửi log không đổi được mốc "lần đầu": mọi mốc theo `received_at`, do `ingest` đặt.

### 4.4 Đã chạy thử (30/12/2026)

| Thứ | Kết quả |
|---|---|
| DDL PostgreSQL ở 4.1 trên 18.7 (bảng cha giả), câu dọn bản có `NOT EXISTS` | Chạy; bản đang trỏ được giữ; hai `CHECK` của `dashboards` từ chối đúng |
| DDL `first_seen`, cột `file_sha256`, gom, `_since`, câu tra, hồ sơ người trên ClickHouse 26.8.62.8 | Chạy; `known`, `age` đúng với bốn sự kiện giả |
| Quyền theo cột của tài khoản gom | Đỏ khi để `optimize_functions_to_subcolumns` mặc định, xanh khi đặt 0 |
| Regex của `iis`, `postgresql`, `mysql`, `docker`, địa chỉ của `cloudtrail` trên `regexp` của Go | Đúng ca trên 22 dòng mẫu viết tay, gồm dòng giả qua tên đăng nhập |
| Log `stderr` và `jsonlog` của PostgreSQL 18.7 thật (container riêng, 31/12/2026): đăng nhập, tên lạ, tên có xuống dòng, `RAISE LOG` | `log_line_prefix` không thoát xuống dòng (T-94); `jsonlog` thoát; `%h` của socket là `[local]` |
| [Phép thử 8](../nghien-cuu/2026-12-30-thi-nghiem-8-gom-lan-dau-thay.md), 101,7 triệu khoá | Gom 3 phút ở 3.000 EPS 0,8 tới 1,8 giây; tra 1.000 khoá 0,4 tới 0,75 giây. **Gom mỗi phút** |

## 5. Trần

| Thứ | Trần | Quá thì |
|---|---|---|
| Lát gom; một loại trong một lát | 10 phút; 200.000 khoá | Chia đôi tới 10 giây; ở sàn thì bỏ khoá ít gặp nhất, đếm |
| Khoá mỗi loại trong `first_seen` | 100 triệu (khoảng 3,2 GiB) | Thôi ghi loại đó, `_gap`, `first-seen-full` |
| Khoá `first_seen` | 512 byte | Cắt |
| Một câu gom | 60 giây (hạn của context) | Chia đôi lát; ở sàn thì lượt lỗi |
| Gom bù | 90 ngày; 30 giây mỗi lượt | Lượt sau đi tiếp |
| `lookup` trong một câu | 4 (kể cả `first_seen_*`) | Lỗi câu |
| Dò lùi: khoảng; một bước | 30 ngày; 1 ngày của 1 luật, 1.000.000 dòng khớp | `rule_gap` lý do `limit` |
| Dò lùi: cảnh báo; tín hiệu mỗi cảnh báo | 2.000 mỗi (luật, bản); 100 | `rule_gap`; chỉ cộng số |
| Dò lùi: một câu quét; chạm trần của kho | 60 giây, 1 luồng; 3 lần liền | Lượt lỗi và làm lại; rồi `rule_gap` cho cả ngày |
| Một lượt `retro-match` | 50 giây, 1 câu | `Again` |
| Hồ sơ người | 50 IP | Ghi "chỉ 50 địa chỉ mới nhất" |
| Trang | 64 KiB, 20 ô, 10 biến; 100 mỗi người, 1.000 cả bản cài (đếm dưới `pg_advisory_xact_lock`) | Từ chối lúc lưu, nói trần nào |
| Thân form trang; tệp nhập | 256 KiB; 64 KiB | 413 |
| Dòng log | 256 KiB (sẵn có) | Cắt; JSON cụt thành Base Event |

## 6. Khi lỗi

| Hỏng | Người dùng thấy | Hệ thống |
|---|---|---|
| ClickHouse chậm hay chết lúc gom | Luật `first_seen` đứng chờ; tìm kiếm trả số cũ của bảng | Lượt lỗi, mốc không tiến, mục báo như mọi việc nền và `first-seen-stalled` sau 15 phút |
| `jobs` chết | Bản khác (hay lần chạy lại) đi tiếp từ mốc | Gom trùng vô hại |
| Khôi phục từ bản lưu (mất `first_seen`) | "chưa biết" tới khi gom bù xong | Phát hiện mất `_init`, làm lại |
| `first_seen` đầy | "chưa biết" cho loại đó; dòng đỏ ở sức khoẻ | Thôi ghi loại đó |
| `jobs` chết ngày thứ 12 của dò lùi | Không có gì | Chạy tiếp từ bước đã commit |
| Kafka chết lúc dò lùi | Như mọi tín hiệu | Không commit bước, làm lại |
| PostgreSQL chết | Dò lùi, gom, lưu trang dừng; trang đi kèm vẫn xem được | Thử lại |
| Luật bị sửa hay tắt giữa lúc dò | Bước sau dùng bản đang chạy; tắt thì bỏ qua luật đó; sửa thành hỏng thì khoảng hở "luật hỏng" | |
| Một ngày quá lớn với kho | Khoảng hở của luật và sự cố `rule-uncovered:` | Thử ba lần rồi bỏ ngày đó, đi tiếp |
| Danh sách tải lỗi | Không bản mới, không dò | INV-15 |
| Hai người sửa một trang | Người lưu sau nhận 409, chữ còn nguyên | `revision` |
| Ô của trang đã lưu không biên dịch được ở bản siem-go mới | Riêng ô đó hiện lỗi | Trang vẫn mở, sửa được |

## 7. Quan sát

- Số đo: `siem_first_seen_runs_total{outcome}`, `siem_first_seen_lag_seconds`, `siem_first_seen_keys{kind}`, `siem_first_seen_truncated_total`, `siem_first_seen_backfill_days`; `siem_retro_steps_total{outcome}`, `siem_retro_events_total`, `siem_retro_alerts_total`, `siem_retro_pending_steps`.
- `job_state.detail`: mốc gom, gom bù tới đâu; dò lùi ghi bảng, bản, số bước đã xong, số luật và lý do đang đứng (`version`, `rule`, `lane`). Trang sức khoẻ hiện hai thứ đó; dò lùi là mục "Dò lùi" ("ngày N/30, luật K/M"), chỉ có khi một lượt đang dở. "Lần đầu thấy" là mục riêng (đã gom tới giờ nào, gom bù xong chưa, loại đang đầy), có từ lượt tốt đầu tiên.
- Log: tên bảng, bản, id luật, con số, mã lỗi. **Không** khoá, không địa chỉ, không tên người, không câu của trang.

## 8. Chuyển đổi từ mã hiện có

- Migration chỉ thêm. Bản N−1 đọc được: cột mới có mặc định.
- `Columns.file_sha256` là trường mới số 13; `event-sink` cũ bỏ qua.
- Thứ tự trong một ticket: migration → mã đọc → mã ghi. Mỗi ticket xanh riêng.
- Lần nâng cấp đầu: `first-seen` tự gom bù; dò lùi thấy `scanned_version = 0` nên **dò mọi mục đang có** của `ip_xau` một lần (bản cài đã bật danh sách nhận một đợt cảnh báo muộn nếu luật ở `alert`). README của bản phát hành nói điều này.
- `candidates` thêm điều kiện `run_kind`: cảnh báo cũ là `live`, không đổi cách gộp.
- Luật và trang đã có chạy không đổi.

## 9. Test

| Ticket | Test | Đường hỏng |
|---|---|---|
| 53 | `TestRetro_ThreeDaysAgo` (cả 100 tín hiệu trên 150 sự kiện và dòng danh sách đi theo tín hiệu); `TestRetro_Once_INV05`; `TestRetro_Lane`; `TestRetro_NotMergedWithLive`; `TestRetro_SkipsSignalled`; `TestRetro_ModeAndException`; `TestRetro_StoreLimit_INV10`; `TestLookup_KeepsRetroVersions`; `TestMatchesExcept`, `TestMatchesExcept_Unbound`; `TestEvents_Background`; nhãn và chữ: `TestReason_Backmatch`, `TestCompose_Backmatch`, `TestWeb_BackmatchLabel`, `TestWeb_Health_Retro` | Chết trước commit sau khi đã ghi Kafka; kho chạm trần; đang phải nhường làn. **Chưa có bài:** luật tắt hay hỏng giữa chừng, bản mới đến giữa lúc đang dò, trần 2.000 cảnh báo, trần 1.000.000 dòng |
| 54 | `TestFirstSeen_Recompute_INV08` (gom lại, cả sau khi xoá mốc, ra cùng số); `TestFirstSeen_ReceiveTime` (giờ log giả); `TestFirstSeen_GathersNewEvents`; `TestFirstSeen_SplitsLargeSlice`; `TestFirstSeen_Restored` (mất bảng, rồi nạp lại sự kiện cũ); `TestFirstSeen_LostMidRun` (mất bảng giữa một lượt); `TestFirstSeen_FullKind_T91`; `TestFirstSeen_Runner` (báo cáo và số đo qua vòng việc nền); `TestFirstSeen_StalledIssue`; `TestSeenTable_Keys`; `TestAccounts_SeenWriterCannotReadRaw`; `TestSeen_NoMaterializedView`; `TestColumns_FileSHA256`; `TestWeb_Health_FirstSeen` | ClickHouse lỗi giữa hai câu (`TestFirstSeen_FailsBetweenStatements`). **Chưa có bài:** câu gom hết giờ hay hết nhớ thật (chỉ thử đường chia đôi vì đạt trần dòng) |
| 55 | `TestFirstSeen_Unknown14d`; `TestFirstSeen_Recompute_INV08_Rule`; `TestSeenLookup_KeysAndStates`, hai đường gộp (ClickHouse, Go) ra cùng bảng; `TestSeenLookup_IngestedBefore`; `TestSeenLookup_NeedsAllSources_T89` và cùng mã đó ở tìm kiếm, API, thử lùi, ô hồ sơ; `TestRule_RealtimeRejectsSeen`, `TestRule_ScheduledSeen`; `TestRunSamples_SeenLookup` (khoá thiếu thì không khớp; `test_tables` khai bảng seen là lỗi); `TestScheduler_WaitsForSeenMark`; `TestRule_Recount_SeenCountsClosed`; `TestPublish_ReservedName`; `TestLoadProfiles_Seen`, `TestSeenPanel`, `TestProfile_Seen` | Việc gom đứng hay chưa chạy; mốc gom không đọc được; người bị giới hạn nguồn |
| 56, 57 | Sáu cổng; test bảng từng ca; `TestPostgres_ForgedSuccess_T92`; `TestProcess_CloudTrail50`; `TestDecl_SHA256_Skips`; golden của parser cũ không đổi | Dòng cụt 256 KiB; `EventList` 1.001 phần tử |
| 58 | `TestDashboard_Limits`; `TestDashboard_PanelError`; `TestDashboard_CSRF`; `TestDashboard_Revision409`; `TestDashboard_Audited`; `TestBuiltinPageIDs_Reserved` | PostgreSQL lỗi lúc lưu |
| 59 | `TestDashboard_ViewerRights`; `TestDashboard_PrivatePageHidden_T90`; `TestDashboard_ExportImportRoundTrip`; `TestSiemctl_ImportDashboards_AllOrNothing` | Tệp hỏng, quá cỡ |

Fuzz: `dashboard.Parse` (đã có đường fuzz của `query`), bộ đọc giờ mới của `decl`.

## 10. Phương án đã loại

- **Materialized view trên `events`:** ghi thử lại có thể lệch (G3B-8), lỗi ở view làm hỏng đường ghi.
- **TTL theo dòng trên `first_seen`:** dòng cũ mang mốc đầu có thể bị xoá trước khi gộp với dòng mới, nên khoá quen thành "mới".
- **Dictionary cho `first_seen`:** 100 triệu khoá trong RAM.
- **`known = yes` ngay trong lúc gom bù:** hai lần tính cùng cửa sổ ra khác, và khoá chỉ thấy trước 60 ngày sẽ là "mới".
- **Luật không chờ mốc gom:** `jobs` chạy bù sau lúc chết sẽ coi khoá thấy từ hôm qua là mới.
- **Dò lùi theo khoá; đưa lại qua `matcher`:** ADR-0062.
- **Ghi cảnh báo dò lùi một lần sau khi quét đủ 30 ngày:** đúng một lần ghi, nhưng phải giữ kết quả tạm trong một bảng nữa, và người trực không thấy gì cho tới khi xong.
- **Đẩy `NOT khớp bản cũ` xuống ClickHouse:** phải bind hai bản của một bảng trong một câu; lọc ở Go đủ rẻ vì chỉ còn sự kiện đã khớp bản mới.
- **Parser bằng Go cho IIS, PostgreSQL:** ADR-0064.
- **Trang tự tạo bằng JSON từ JavaScript:** web không dùng JavaScript cho form.

## 11. Nợ, còn mở

Đề xuất vào sổ (người ghép đánh số):

- Trần 100 triệu khoá mỗi loại của `first_seen` là hằng số; đầy thì người vận hành phải bỏ phần bằng tay (TD-135).
- Dò lùi chỉ cho danh sách tải; bảng người dùng tải lên và luật bật sau không được dò (TD-130).
- `first_seen_*` không dùng được cho người bị giới hạn nguồn.
- Mẫu của luật không chứng được ngưỡng `fs.age` (ADR-0061); ngưỡng do test của kho chứng.
- Lịch sử băm tệp không gom bù.
- Khôi phục PostgreSQL về bản cũ (hay mất `seen_state` mà bảng còn) làm `_ready` cũ còn đó trong lúc gom bù lại: giá trị chỉ xuất hiện trong quãng chưa gom lại có thể bị coi là mới tới khi gom bù đi qua quãng đó (TD-136).
- Hạn 60 giây của một câu gom do context ở Go giữ, và đường chia đôi khi hết giờ chưa thử với kho quá tải thật (TD-137).
- Log nhiều dòng (PostgreSQL, MySQL slow log, stack trace của container) chỉ đọc dòng đầu.
- Log container `json-file` mang giờ nhận.
- `rule_signals` giữ 32 ngày cho mọi luật, trong khi chỉ luật tra danh sách cần (TD-131).
- Ngày chạm trần ba lần bị bỏ, không chia nhỏ (TD-132). Sự kiện tới `matcher` muộn hơn 10 phút có thể được dò lùi đếm thành "phát hiện muộn" (TD-133). Tốc độ dò trên kho cỡ thật chưa đo (TD-134).
- Định dạng của sáu parser chưa thử trên log thật.

Đã đóng ở ticket 56: `syslog.Detect` có nuốt đầu dòng MySQL (mục 3.7); mẫu PostgreSQL lấy từ 18.7 thật chạy trong container thử. IIS chưa thử với máy thật (TD-126).

## 12. Cần ddevtk xem

**Bốn ADR:** 0061, 0062, 0063, 0064.

**Yếu hơn hay khác điều đã chốt:**

| Chỗ | Đã chốt | Ở đây | Cái mất |
|---|---|---|---|
| Dò lùi | "Mục mới trong danh sách thì tìm trong 30 ngày" (ADR-0032) | Chỉ danh sách tải, chỉ qua luật đang bật lúc dò | Bảng tự tải lên và luật bật sau không được dò |
| Dò lùi, ngày quá lớn | Không nói | Ba lần chạm trần của kho thì bỏ ngày đó | Cả ngày của luật đó không được dò; có khoảng hở và sự cố nói ra |
| `run_kind` ở webhook | "Cảnh báo thêm `run_kind`" (ADR-0062) | Chỉ có mặt ở cảnh báo muộn; vắng nghĩa là `live` | Bên nhận phải hiểu trường vắng |
| Lịch sử "lần đầu thấy" | Không nói hạn | Quên khoá vắng từ trước đầu năm ngoái; trần 100 triệu khoá mỗi loại | Khoá cũ lại là "mới"; dội khoá làm một loại thành "chưa biết" |
| `lookup` như bảng tra khác (ADR-0034) | Ai tìm được là dùng được | Đòi quyền mọi nguồn | Người bị giới hạn nguồn không dùng được |
| Độ trễ luật | "Tới khoảng ba phút" (G3B-8) | Luật chờ mốc gom | Trong hạn đã chốt; gom đứng thì luật đứng |
| Log nhiều dòng | Ticket 56 | Chỉ dòng đầu; slow log không đọc | Mất phần sau của câu, của lỗi |
| Người dùng trong CloudTrail | Không nói | `user.name` chỉ khi bản ghi có `userName` | Phiên mượn vai và lời gọi API của tài khoản gốc không vào hồ sơ người, không gom được theo người (TD-120) |
| Trang | ADR-0032 | Không ghi qua REST, không chia sẻ theo người | Tự động hoá phải dùng `siemctl content import` |
| Băm tệp | "Băm tệp" (ADR-0034) | Chỉ có từ Sysmon sự kiện 1 | Băm của tệp được tạo, xoá, nạp không có |
| Cảnh báo | `run_kind = BACKMATCH` (kế hoạch) | Viết thường `backmatch` | Không |
