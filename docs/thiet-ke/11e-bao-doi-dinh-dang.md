# LLD 11e. Báo khi nguồn đổi định dạng hay lệch giờ (ticket 36)

**Trạng thái:** đủ tiêu chí, làm theo uỷ quyền ngày 27/12/2026 (LLD do Claude viết).

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md) mục 3B.1. **Nền:** [LLD 06](06-bao-dong-va-thong-bao.md) (sự cố của chính siem-go), [LLD 11](11-noi-dung-va-cai-dat.md) mục 3.2 (`core`) và 3.4 (parser người dùng). **ADR:** [0032](../adr/0032-cai-xong-la-dung-duoc.md), [0050](../adr/0050-base-event-khong-phai-luc-nao-cung-loi.md).

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` (mục 1)
- [x] 2. Phương án đã loại (mục 8)
- [x] 3. Hợp đồng đã chạy thử: SQL đếm, băm khoá và đọc giờ gốc trên ClickHouse 26.8 của lab (mục 2)
- [x] 4. Trình tự có nhánh lỗi (mục 4)
- [x] 5. Danh tính lấy từ đâu: nguồn là `source_id` mà `ingest` gán từ token hay chứng chỉ, không lấy từ log; `T-83` (mục 9)
- [x] 6. Trần có số và hành vi khi chạm (mục 6)
- [x] 7. Metric và log (mục 7)
- [x] 8. Kế hoạch test (mục 10)
- [x] 9. Chuyển đổi từ mã hiện có (mục 11)
- [x] 10. Việc còn mở, không chặn mã (mục 12)
- [x] 11. Không chỗ nào phải hỏi riêng: không đổi REST, lược đồ sự kiện, cú pháp truy vấn, tệp luật hay chiều phụ thuộc; không trái ADR nào

## 1. Phạm vi

**Mục tiêu:**

- Một nguồn đổi định dạng log thì có một sự cố, kể cả khi parser vẫn "đọc được" và chỉ lặng lẽ mất một trường.
- Sự cố nói trường nào mất và luật, trang nào đang dùng nó.
- Giờ của nguồn lệch từ 30 phút so với giờ nhận thì có một sự cố (chuyển từ ticket 10, ca nano 23).
- Báo một lần khi vào trạng thái, một lần khi ra. INV-06: kho không trả lời thì không đóng và không mở gì.

**Không làm:**

- Không tự sửa parser, không tự đoán định dạng mới.
- Không đếm lại quá khứ: bản cài mới bắt đầu đếm từ lúc chạy (TD-98).
- Không gom nhiều nguồn cùng đổi thành một sự cố (TD-99).

## 2. Hợp đồng đã chạy thử (ClickHouse 26.8.62, lab, 30/12/2026)

```sql
reinterpretAsInt64(cityHash64('session_id'))                                    -- -7909936138262016750
arraySort(arrayMap(k -> reinterpretAsInt64(cityHash64(k)), JSONExtractKeys('{"b":"1","a":"2"}')))  -- hai số, đã sắp
JSONExtractKeys('')                                                             -- []
JSONHas('{"process":{"file":{"path":"x"}}}','process','file','path')            -- 1
toStartOfFiveMinutes(toDateTime64('2026-12-30 10:07:59.999',3,'UTC'))           -- 2026-12-30 10:05:00, kiểu DateTime('UTC')
coalesce(parseDateTime64BestEffortOrNull(JSONExtractString(j,'metadata','original_time'),3,'UTC'), time)  -- giờ ghi trong log
```

## 3. Cái gì được đếm

`jobs` đếm theo nguồn, mỗi khoảng 5 phút của `ingest_time` (giờ của kho, nên dòng vào muộn rơi vào khoảng mới chứ không vào khoảng đã đếm):

| Số | Định nghĩa |
|---|---|
| `events` | mọi dòng |
| `unparsed` | `parse_error != ''` |
| `expected` | `class_uid != 0 OR parse_error != ''`: dòng mà trường cốt lõi được đòi |
| `classified` | `class_uid != 0` |
| `core[f]` | dòng trong `expected` có trường `f`, với mọi `f` trong `core` của parser |
| `strange` | dòng có ít nhất một khoá `unmapped` lạ (mục 3.2) |
| `skewed` | dòng có `\|giờ ghi trong log − received_at\| ≥ 30 phút` |
| `skew_seconds` | trung vị độ lệch (có dấu) của các dòng `skewed` |

"Giờ ghi trong log" là `metadata.original_time` khi `time_suspect = 1` (giờ đó đã bị thay bằng giờ nhận), còn lại là `time`.

### 3.1 Trường cốt lõi

Mẫu số là `expected`, không phải `events`: ADR-0050 cho phép dòng đọc được mà chưa có lớp (thông báo `Connection closed` của `sshd`), và tính chúng vào mẫu số thì một đợt đổi thành phần lưu lượng cũng thành "mất trường".

Nhưng một parser có ca bắt mọi thứ ở lớp 0 (`winevent`) thì định dạng đổi làm mọi dòng thành lớp 0 không lỗi, `expected` về 0 và không trường nào còn được xét. Vì vậy có thêm một trường ngầm `class_uid`, mẫu số là `events`: nguồn vốn xếp lớp trên 90% số dòng mà tụt dưới 50% thì báo. Nguồn vốn nhiều dòng không lớp thì không bao giờ đạt 90% nên trường ngầm này không kêu.

Trường `f` ứng với cột nếu có (`user.name` → `user_name`, `src_endpoint.ip` → `src_ip`, `http_response.code` → `http_status`…), `unmapped.x` → `JSONHas(unmapped_json, 'x')`, còn lại `JSONHas(ocsf_json, …đường dẫn theo dấu chấm)`. Tên trường đi vào câu SQL bằng tham số.

### 3.2 Khoá lạ

Khoá `unmapped` là chữ lấy từ log, nên **tên khoá không rời ClickHouse**: câu đếm chỉ trả `cityHash64` của từng khoá, gom theo "hình" (tập khoá của một dòng) cùng số dòng. `jobs` giữ, cho mỗi nguồn, tập băm đã biết và lần đầu thấy.

- 200 dòng đầu của một nguồn (và 200 dòng đầu sau khi đổi parser) là lúc **học**: mọi khoá được ghi là đã biết từ trước, `strange = 0`.
- Sau đó, khoá lạ là khoá chưa biết, hay mới biết chưa quá một giờ (tính từ đầu khoảng đang đếm). Nhờ thế một khoá mới đi cùng mọi dòng còn "lạ" đủ lâu để tỉ lệ một giờ tăng lên.
- Một dòng lạ đơn lẻ không báo: tỉ lệ phải tăng 30 điểm (mục 4.2).
- Nguồn đang ở trạng thái đổi thì không học thêm, để sự cố không tự đóng.
- Nguồn đã có 500 khoá thì tín hiệu này tắt cho nguồn đó: khoá sinh theo từng dòng (mã yêu cầu làm khoá) không nói gì về định dạng.

## 4. Một lượt của việc `format-check`

Việc nền mới, mỗi 5 phút, thử lại sau 1 phút khi lỗi.

```text
đọc báo cáo lượt trước (mốc đã đếm tới) và giờ của kho
end  = giờ kho trừ 1 phút, làm tròn xuống 5 phút      # 1 phút: dòng hiện ra trễ tối đa 30 giây sau ingest_time
from = max(mốc cũ, end − 1 giờ)                        # lỡ nhiều hơn một giờ thì bỏ phần cũ
nguồn = mọi nguồn còn hoạt động, kèm dấu parser và core của nó
với mỗi khoảng 5 phút trong [from, end): hỏi kho hai câu (số đếm, hình khoá)
trong một h.Tx (INV-14):
    khoá dòng trạng thái của từng nguồn (FOR UPDATE)
    bỏ trạng thái của nguồn không còn hoạt động
    nguồn đổi parser → mục 4.3
    ghi số đếm (ghi đè theo (nguồn, khoảng), nên đếm lại không cộng đôi) và khoá mới
    cộng giờ vừa qua và bảy ngày trước, xét (mục 4.2), ghi trạng thái
    xoá số đếm quá 8 ngày và khoá không thấy 8 ngày
trả sự cố từ trạng thái của mọi nguồn (kể cả khi lượt này không có khoảng mới)
```

**Nhánh lỗi:** ClickHouse hay PostgreSQL không trả lời → lượt lỗi, không ghi gì, sự cố giữ nguyên (INV-06), mốc không dời nên khoảng đó được đếm ở lượt sau. Đọc luật hay trang lỗi → vẫn báo, câu báo ghi "không đọc được danh sách luật". Mất quyền giữa chừng → `h.Tx` từ chối.

### 4.1 Hai cửa sổ

- **Giờ vừa qua:** các khoảng có `bucket ≥ end − 1 giờ`.
- **Mốc:** các khoảng trong `[end − 7 ngày − 1 giờ, end − 1 giờ)` **không** đánh dấu `suspect`.

Khi nguồn vào trạng thái đổi: mốc lúc đó được **đóng băng** vào trạng thái, các khoảng của giờ vừa qua và mọi khoảng sau đó mang `suspect`, khoá mới thấy trong giờ qua bị quên. Không đóng băng thì sau bảy ngày parser vẫn hỏng mà mốc đã thành "hỏng là bình thường" và sự cố tự đóng.

### 4.2 Ngưỡng có trễ

| Tín hiệu | Vào khi | Ra khi | Đủ mẫu |
|---|---|---|---|
| Trường cốt lõi | mốc > 90% và giờ < 50% | giờ ≥ 80% | `expected` ≥ 20 (`events` với `class_uid`) |
| Dòng không hiểu | giờ ≥ mốc + 30 điểm | giờ < mốc + 15 điểm | |
| Dòng khoá lạ | giờ ≥ mốc + 30 điểm | giờ < mốc + 15 điểm | |
| Giờ lệch | giờ ≥ 80% **và** khoảng mới nhất ≥ 80% | giờ < 50% | `events` ≥ 20 |

Ba tín hiệu đầu còn đòi giờ vừa qua và mốc cùng có ≥ 200 dòng; thiếu thì trạng thái là **"chưa đủ mẫu"** và giữ nguyên đang đổi hay không: nguồn im không phải là nguồn đã sửa (việc đó của `source-silent:`). Ngưỡng ra khác ngưỡng vào, nên một tỉ lệ lượn quanh 50% báo đúng một lần.

Ra khỏi trạng thái đổi khi **mọi** tín hiệu đã vào đều đạt ngưỡng ra. Trường đã mất phải về ≥ 80%; trường mà parser mới không còn khai là `core` thì thôi đòi.

Giờ lệch đứng riêng: khoá sự cố riêng, không cần mốc (múi giờ khai sai là sai từ dòng đầu). Đòi thêm khoảng mới nhất để một đợt bộ chuyển log gửi bù ngắn không kêu; đợt bù dài hơn một giờ vẫn kêu, và câu đó đúng theo nghĩa đen: các dòng ấy đã lỡ cửa sổ của luật.

### 4.3 Đổi parser

Dấu của parser là `tên@phiên bản` với parser đi kèm, `tên@băm nội dung tệp` với parser người dùng.

- Nguồn **không** đang đổi mà dấu khác: bỏ số đếm và khoá của nó, mốc dựng lại từ đầu. Đầu ra đã đổi thì mốc cũ không còn nghĩa.
- Nguồn **đang** đổi: giữ mốc đóng băng (sửa parser chỉ đóng sự cố khi số thật sự về), bỏ khoá để học lại theo parser mới.

Tệp parser người dùng không còn biên dịch được (chỉ xảy ra sau khi nâng cấp, và đã có sự cố gấp `parser:`) thì không đọc được `core` của nó, nên tín hiệu trường cốt lõi của nguồn đó tắt, sự cố chỉ vì trường mất cũng đóng, cho tới khi tệp được sửa.

Định dạng mới là đúng (ứng dụng được nâng cấp, không cần sửa parser) thì người vận hành chạy `siemctl source accept-format <nguồn>`: xoá trạng thái, số đếm và khoá của nguồn, ghi một dòng kiểm toán `source.accept_format`. Lượt sau sự cố đóng và mốc dựng lại.

## 5. Hợp đồng

### 5.1 Bảng (migration PostgreSQL 00053)

| Bảng | Khoá | Ghi bởi | `siem_api` |
|---|---|---|---|
| `siem.source_format_stats` | `(source_id, bucket)` | `jobs` (`siem_app`) | không |
| `siem.source_format_keys` | `(source_id, key_hash)` | `jobs` | không |
| `siem.source_format_state` | `source_id` | `jobs`; `siemctl` xoá | đọc, cho trang Nguồn |

### 5.2 Sự cố

- `format-drift:<nguồn>`: trường mất (giờ % / mốc %), tỉ lệ dòng không hiểu và khoá lạ khi chúng là lý do; tối đa 8 luật đang chạy (chế độ `record` hay `alert`) và 8 trang đang đọc trường mất. Trường ngầm `class_uid` không đem đi tìm (gần như luật nào cũng đọc nó); khi không trường khai nào mất (chỉ mất lớp, dòng không hiểu hay khoá lạ tăng) thì tìm theo cả `core` của parser. Danh sách là mọi thứ đang đọc trường đó, không lọc theo lớp sự kiện của nguồn.
- `source-clock:<nguồn>`: phần trăm dòng lệch và trung vị độ lệch (`+7h` là khai sai múi giờ).

Cả hai nhẹ. Câu báo chỉ có tên nguồn, tên parser, tên trường do parser khai, id luật, id trang và con số: không có tên khoá lạ hay nội dung log nào (T-17).

### 5.3 Chỗ người xem

- Trang Nguồn thêm cột định dạng: "chưa đủ mẫu", "ổn", "đã đổi: …", "giờ lệch …". REST `GET /api/v1/sources` **không** đổi.
- `siemctl source health` thêm cột cùng chữ đó.

## 6. Trần

| Trần | Số | Chạm thì |
|---|---|---|
| Đếm bù sau khi `jobs` ngừng | 1 giờ (12 khoảng) | phần cũ hơn không đếm; mốc có lỗ |
| Hình khoá mỗi nguồn mỗi khoảng | 50 | hình hiếm hơn không tính là lạ |
| Khoá đã biết mỗi nguồn | 500 | tín hiệu khoá lạ tắt cho nguồn đó |
| Trường cốt lõi khác nhau trong một câu đếm | 256 | trường xếp sau không được đếm |
| Giữ số đếm và khoá | 8 ngày | xoá |
| Luật, trang trong một câu báo | 8 mỗi loại | ghi "…" |
| Dòng kết quả của một câu | 200.000 (trần của `siem_reader`) | lượt lỗi, thành `job-late:format-check` |

## 7. Metric và log

Không thêm số đo. `job_state` của `format-check` ghi mốc đã đếm và số nguồn đã xét; việc chết thì có `job-late:format-check` như mọi việc nền. Số sự cố ở `siem_issues_open`. Trạng thái từng nguồn, kèm giờ xét, ở `siemctl source health`.

## 8. Phương án đã loại

| Phương án | Vì sao loại |
|---|---|
| `normalizer` đếm lúc chuẩn hoá và xuất số đo | Mất số khi khởi động lại, mỗi bản đếm một phần, và `normalizer` không được biết nguồn khác nhau ra sao. Kho đã có mọi thứ cần đếm |
| Đếm bảy ngày thẳng từ ClickHouse mỗi lượt | Quét bảy ngày mỗi 5 phút; số đếm 5 phút trong PostgreSQL nhỏ hơn mấy bậc |
| Trả tên khoá `unmapped` về `jobs` | Đưa chữ lấy từ log vào PostgreSQL và có thể vào tin báo |
| Mốc trượt cả khi đang đổi | Parser hỏng tự thành bình thường sau bảy ngày và sự cố tự đóng |
| Ngưỡng vào và ra bằng nhau | Tỉ lệ lượn quanh ngưỡng sinh một chuỗi tin |
| Gói `monitor` tự gọi `detect` và `dashboard` để tìm ai dùng trường | `monitor` chỉ được biết `lease` và `platform`; `app` đưa hàm vào |

## 9. Đe doạ

`T-83`: kẻ gửi được log dưới danh tính một nguồn làm nhiễu (dòng rác để sinh sự cố) hay làm mù (trộn dòng định dạng cũ để trường không tụt dưới 50%, đổi định dạng thật chậm để thành mốc, sinh khoá ngẫu nhiên để tắt tín hiệu khoá lạ). Chi tiết và phần chịu: `docs/mo-hinh-de-doa.md`.

## 10. Kế hoạch test

| Bài | Ở đâu | Chứng minh |
|---|---|---|
| `TestFormatDrift_CoreGone` | `monitor`, đơn vị | trường cốt lõi từ trên 90% xuống dưới 50% thì vào, không cần khoá lạ hay dòng hỏng |
| `TestFormatDrift_NoFlap` | `monitor`, đơn vị | chuỗi giờ lượn quanh ngưỡng: đúng một lần vào, một lần ra |
| `TestFormatDrift_FrozenBaseline`, `TestSourceClock_Hysteresis`, `TestStrangeLines` | `monitor`, đơn vị | mốc đóng băng, ngưỡng của giờ lệch, học khoá và trần khoá |
| `TestFormatJob_*` | `monitor`, integration (PostgreSQL) | ghi đè khi đếm lại, mở và đóng đúng một sự cố, kho lỗi thì giữ, nguồn bỏ thì đóng, câu báo có luật và trang |
| `TestFormatCounts` | `storage`, integration | từng số đếm trên ClickHouse thật |
| `TestDecl_NaiveTime` | `app`, integration (PostgreSQL, ClickHouse, `normalizer` thật) | giờ không múi đọc theo múi của nguồn; khai sai múi thì `source-clock:` mở |
| `siemctl source accept-format` | `siemctl`, integration | xoá đúng nguồn đó và có dòng kiểm toán |
| Diễn tập `doi-dinh-dang` | `e2e` (`make alarm-drill`) | log thật đổi định dạng thì có tin, gửi lại đúng thì sự cố đóng |

## 11. Chuyển đổi

Chỉ thêm bảng và việc nền. Bản cài đang chạy: sau `siemctl migrate up`, `jobs` bắt đầu đếm một giờ gần nhất; nguồn được xét sau khi mốc đủ 200 dòng.

## 12. Việc còn mở, không chặn mã

- TD-98: không đếm bù quá khứ.
- TD-99: không gom sự cố đổi định dạng của nhiều nguồn.
- Ticket 39 (bộ đọc JSON) sẽ làm tín hiệu khoá lạ có nhiều việc hơn; ngưỡng 30 điểm cần đo lại trên log JSON thật.
