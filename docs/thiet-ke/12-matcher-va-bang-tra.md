# LLD 12: `matcher`, bảng tra và danh sách tải

**Trạng thái:** Phần `matcher` (mục 3.1 tới 3.9) đã duyệt theo uỷ quyền (ddevtk, 27/12/2026): đủ mười câu đầu của tiêu chí. Phần bảng tra trong PostgreSQL và Go (mục 3.10.1, 3.10.2, ticket 29) làm xong. Phần ClickHouse (mục 3.10.3, ticket 31) làm xong theo [ADR-0052](../adr/0052-hai-tai-khoan-clickhouse-cho-bang-tra.md). Danh sách tải (mục 3.11, ticket 32) làm xong theo [ADR-0056](../adr/0056-danh-sach-tai-jobs-ghi-bang-qua-ham-hep.md). Dấu "đếm thiếu" trên cảnh báo (mục 3.7, [ADR-0055](../adr/0055-canh-bao-mang-dau-dem-thieu.md)) làm xong ngày 30/12/2026.
**Thuộc giai đoạn:** 3B, đợt B ([kế hoạch](../ke-hoach/giai-doan-3b.md) mục 3B.4, 3B.5).
**Ticket:** 25 (tài liệu này), 26 tới 28 (`matcher`), 29 tới 32 (bảng tra, danh sách tải).

## Tiêu chí đủ thiết kế

| # | Câu | Ở đâu |
|---|---|---|
| 1 | Mục tiêu, `INV`, `NFR` | Mục 1 |
| 2 | Phương án đã loại | Mục 11 |
| 3 | Hợp đồng đã thử trên đúng phiên bản | Mục 2 (ClickHouse 26.8.62.8); hợp đồng Kafka và PostgreSQL thử bằng test integration của ticket 26 tới 28 |
| 4 | Sơ đồ tuần tự có nhánh lỗi | Mục 3.1, 7 |
| 5 | Danh tính và mối đe doạ | Mục 5 |
| 6 | Trần có số và điều xảy ra khi chạm | Mục 6 |
| 7 | Số đo và log | Mục 8 |
| 8 | Kế hoạch test gồm đường hỏng | Mục 10 |
| 9 | Đường chuyển đổi giữ cây xanh | Mục 9 |
| 10 | Câu còn mở không chặn | Mục 12 |
| 11 | Không còn gì cần ddevtk | Chưa, cho phần bảng tra (mục 12) |

## 1. Phạm vi

`matcher` đọc `events.norm`, khớp luật không nhớ trạng thái, ghi tín hiệu vào `alert`; `jobs` đọc `alert` và đi chung đường cảnh báo với luật theo lịch (ADR-0022, ADR-0036 mục 5).

Phải giữ: INV-02 (chỉ commit sau khi tín hiệu đã bền), INV-05 (đọc lại không sinh cảnh báo thứ hai), INV-06 (không bỏ sót im lặng: mọi chỗ không xét thành khoảng hở hay sự cố), INV-08 (`matcher` và kho cùng tập khớp), INV-10 (mọi thứ có trần), NFR-04 (cảnh báo trong 30 giây), NFR-17 (luật hỏng không làm chậm đường nhận).

Ngoài phạm vi: lệnh `lookup` chạy trong luật (ticket 30), `dataset: signals`, "lần đầu thấy", luật có trạng thái.

## 2. Đã chạy thử

Chạy trên lab ngày 30/12/2026, ClickHouse 26.8.62.8, database tên ngẫu nhiên, đã xoá database và tài khoản tạo ra.

**Phép thử 2: `ip_trie` với cột `IPv6` chứa IPv4, một triệu dòng.**

- Tiền tố viết dạng IPv4 (`10.1.2.3/32`) khớp đúng cột `IPv6` đang giữ `::ffff:10.1.2.3`, khớp dải hẹp nhất qua các tầng /8, /16, /24, /32. Dạng `::ffff:172.16.0.0/108` cũng khớp. **Không cần** phương án "ghi tiền tố dạng `::ffff:`" của kế hoạch.
- ClickHouse tính mọi thứ trong **một** không gian 128 bit: `::/0`, `::/64`, `::ffff:0:0/96` cũng khớp địa chỉ IPv4. Địa chỉ `::` (bảng `events` dùng cho "không có IP") khớp `::/0`. Hai hệ quả bắt buộc ở mục 3.10: cây Go tính trên cùng không gian đó, và câu SQL không tra địa chỉ `::`.
- 1.000.000 tiền tố (IPv4 và IPv6 lồng nhau): `element_count` 1.000.000, `bytes_allocated` 63,5 MiB, nạp 3,2 giây. 200.000 địa chỉ hỏi so với phép tính tham chiếu bằng Go: **0 chỗ khác** (108.147 lần khớp); 200.000 `dictGet` trong một câu hết 36 ms.
- RAM dưới 1 GB nên **giữ G3B-7** (mỗi bản của mỗi bảng một dictionary).

```sql
CREATE DICTIONARY db.d (prefix String, v String)
PRIMARY KEY prefix
SOURCE(CLICKHOUSE(QUERY 'SELECT key AS prefix, vals[1] AS v FROM db.lookup_rows WHERE name=\'x\' AND version=1'
                  USER 'u' PASSWORD 'p'))
LAYOUT(IP_TRIE) LIFETIME(0);
SELECT dictGetOrDefault('db.d', 'v', tuple(ip_col), '-') FROM t;
```

**Phép thử 3: DDL có phải ghi mật khẩu không, tài khoản đọc cần quyền gì.**

- **Phải ghi.** Không có `USER` thì nguồn đăng nhập bằng `default` (không có ở bản cài) và lỗi `AUTHENTICATION_FAILED`; có `USER` không mật khẩu cũng vậy. Chạy được với tài khoản `HOST LOCAL` chỉ có `SELECT ON db.lookup_rows`.
- Mật khẩu hiện `[HIDDEN]` ở `SHOW CREATE` và `system.tables`, không vào `query_log` hay log máy chủ, nhưng **nằm rõ trong một tệp metadata trên đĩa**.
- Đổi mật khẩu tài khoản nguồn: dictionary đã nạp vẫn trả lời; `SYSTEM RELOAD` lỗi; sau `DETACH`/`ATTACH` (giống khởi động lại) `dictGet` lỗi. **Đổi mật khẩu phải tạo lại mọi dictionary.**
- Named collection không dùng được: tài khoản quản trị của lab không có quyền `CREATE NAMED COLLECTION`, muốn có phải sửa cấu hình máy chủ.
- Tài khoản đọc cần `dictGet`, kể cả khi đã có `SELECT ON db.*`. `GRANT dictGet ON db.*` cấp được trước khi dictionary tồn tại và áp cho chúng; chạy được với `readonly = 2`; lần `dictGet` đầu tự nạp; tài khoản đọc không đọc được bảng nguồn.
- Tài khoản phát hành cần `SELECT, INSERT ON db.lookup_rows`; `CREATE DICTIONARY, DROP DICTIONARY, dictGet ON db.*`; `SELECT ON system.dictionaries`. `SYSTEM RELOAD DICTIONARY` chỉ cấp được ở `*.*` (cấp ở database làm hỏng cả câu `GRANT`) nên không dùng: nạp bằng một `dictGet`.

**Đo lại trên mã thật (ticket 26).** Số "1.000 luật, 8 micro giây mỗi sự kiện" ở kế hoạch 3B là đo nháp, mã thật không đạt. `BenchmarkSet_Match` (1.000 luật "đuôi là, chứa" không giới hạn lớp, i7-12700H, một nhân): 554 µs và 1.008 lần cấp phát mỗi sự kiện khi dùng nguyên bộ tính của câu tìm, vì mẫu `*` đi qua regex và mỗi luật hạ chữ hoa lại từ đầu. Thêm đường tắt `HasPrefix`/`HasSuffix`/`Contains` cho mẫu chỉ có `*` ở đầu hay cuối (fuzz so với regex) và nhớ bản hạ chữ theo dòng: **59 µs, 10 lần cấp phát**. Tức khoảng 17.000 sự kiện mỗi giây một nhân với 1.000 luật, một nửa với 2.000 luật; luật có điều kiện `class_uid` rẻ hơn vì chỉ thử trên lớp đó.

## 3. Thiết kế

### 3.1 Đường đi

```mermaid
sequenceDiagram
    participant EN as events.norm
    participant M as matcher
    participant A as alert
    participant J as jobs
    participant PG as PostgreSQL
    PG-->>M: bản chụp luật (chỉ đọc, làm mới mỗi 5 giây)
    loop mỗi lô tới 500 bản ghi
        EN->>M: Poll
        M->>M: khớp, ngắt luật hỏng, áp trần
        M->>A: Signal và RuleHealth, chờ xác nhận
        alt Kafka không nhận
            M->>M: thử lại, không commit (đang tắt thì thoát, đọc lại sau)
        else đã bền
            M->>EN: commit offset (metadata: giờ bản ghi cuối)
        end
    end
    A->>J: Poll
    J->>PG: ngoại lệ, định nghĩa và chế độ của luật, tín hiệu đã ghi
    J->>EN: tín hiệu thành sự kiện Detection Finding, chờ xác nhận
    alt hàng đợi đầy 90% hay Kafka hỏng
        J->>J: không commit, thử lại cả lô
    end
    J->>PG: một giao dịch: tín hiệu, cảnh báo, hộp thư chờ, khoảng hở
    J->>A: commit offset
```

Chết ở bất cứ mũi tên nào thì lô được đọc lại: `signal_id` và mã cảnh báo tính từ dữ liệu nên ra như cũ (INV-05).

### 3.2 Tệp luật `kind: realtime`

```yaml
id: log-cleared
version: 1
name: Nhật ký Security bị xoá
severity: high
mode: record
kind: realtime          # mặc định scheduled
window: 5m              # tuỳ chọn: khoảng gộp cảnh báo, mặc định 5m
entity: [device.hostname]
query: class_uid=1003 device.hostname=* | where process.name != "backup.exe"
```

- `every`, `step`, `wait` bị từ chối: luật chạy trên từng sự kiện nên không có chu kỳ.
- `window` là khoảng gộp: sự kiện cùng thực thể trong cùng khoảng vào một cảnh báo, canh theo epoch như cửa sổ của luật theo lịch. Khoá cảnh báo dùng đầu khoảng (ADR-0036 mục 5).
- `entity` như luật khớp từng sự kiện hôm nay: một hay hai trường, hoặc `[event_id]`.
- Câu chỉ được có bộ lọc, `where`, `eval` (và `lookup` khi ticket 30 có). `stats`, `sort`, `rex`, `head`, `table`, "lần đầu thấy" bị từ chối lúc lưu, kèm câu bảo đổi sang `kind: scheduled`. Hàm đọc giờ (`now`, `hour`…) và `earliest`, `latest` bị từ chối như mọi luật.
- Khoá `tests` chạy cả `where` và `eval`; "thử trên dữ liệu cũ" đọc kho bằng cùng bộ lọc rồi chạy `where`, `eval` bằng Go.
- Nguồn `findings` không bao giờ được xét; nguồn `audit` chỉ khi câu nêu đích danh `source_id=audit` (T-68), như luật theo lịch.

Luật theo lịch không đổi gì. Bộ chạy theo lịch bỏ qua luật `realtime` (trừ luật hỏng, để lỗi của nó vẫn hiện ở trang sức khoẻ).

### 3.3 Bảng luật, trần và bản chụp

- `siem.rules` thêm cột `realtime boolean NOT NULL DEFAULT false`, đặt ở mọi đường ghi. Luật cũ đều là theo lịch nên mặc định đúng.
- Trần: luật theo lịch 200 (như cũ); luật tức thời **đang bật** (`record`, `alert`) 2.000; tổng luật tức thời kể cả nháp và tạm dừng 4.000. Bật, tạo, sửa, gieo hay `rule sync` vượt trần thì bị từ chối, và thư mục luật vượt trần không qua `rule validate`. Một lần ghi chỉ bị từ chối khi làm **tăng** một số đang vượt: bảng lỡ lố (hai người ghi cùng lúc) thì vẫn sửa và tạm dừng bớt được.
- `siem.config_versions` thêm loại `rules`, tăng bằng trigger trên `siem.rules` (hoãn tới lúc commit, để hai giao dịch ghi không khoá chéo nhau). Trigger thay vì sửa từng đường ghi: đường ghi mới không quên được.
- `matcher` giữ bản chụp (ADR-0023) gồm luật tức thời đang bật, lưu xuống `state_dir`, nên khởi động được khi PostgreSQL chết. Cỡ để kiểm "bảng teo" là **tổng số dòng của bảng luật** (không bao giờ giảm), không phải số luật tức thời: tắt nửa số luật là việc bình thường. Kết nối của `matcher` chỉ chạy giao dịch `READ ONLY` (ADR-0022).
- Tập luật đổi **nguyên bản ở ranh giới lô**. Luật không biên dịch được thì bỏ qua riêng nó; bộ chạy theo lịch ghi lỗi của nó vào sức khoẻ.

### 3.4 Hợp đồng topic `alert`

Khoá, header và thân:

| `kind` (header) | Khoá | Thân (protobuf, `siem.alert.v1`) |
|---|---|---|
| `signal` | `signal_id` (16 byte) | `Signal{install_id, rule_id, rule_version, event}`; `event` là nguyên văn bản ghi `events.norm` |
| `rule_health` | `rule_id` | `RuleHealth{install_id, rule_id, rule_version, state, reason, from, to, dropped, retry_at, event_from, event_to}`; `state`: `disabled`, `resumed`, `truncated`, `lost`. `event_from`, `event_to` chỉ có ở `truncated`: giờ sự kiện sớm nhất và muộn nhất của những sự kiện đã bỏ, kín hai đầu (ADR-0055) |

Thân mang cả sự kiện thay vì chỉ thực thể để `jobs` xét ngoại lệ (đọc được mọi trường) và tính thực thể bằng đúng hàm của luật theo lịch. Sự kiện đã bị chặn 900 KB ở `normalizer` nên bản ghi dưới 1 MiB. Chỉ thêm trường, không đổi nghĩa.

`jobs` không tin khoá hay thân hơn mức cần: tự tính lại `signal_id`; kiểm `install_id`; `(rule_id, rule_version)` phải có trong `rule_versions`; sự kiện qua cùng phép kiểm của `event-sink`. Bản ghi hỏng thì đếm, ghi log mã lỗi (không nội dung) và bỏ qua, để một bản ghi không chặn cả topic. Bản ghi của bản cài khác thì dừng tiến trình.

### 3.5 `matcher`: vòng đọc và phép khớp

- Target riêng `matcher` (có trong `-target=all`), consumer group `matcher`, đọc từ đầu khi chưa có offset. Nhiều bản chia partition: thêm bản là tăng được và một bản chết thì bản khác đọc tiếp.
- Mỗi lô: lấy tập luật hiện tại; đọc tới 500 bản ghi (chờ tối đa 1 giây để còn gửi nhịp `rule_health`); giải bằng cùng phép kiểm của `event-sink` (bản ghi mà sink đẩy vào DLQ thì `matcher` bỏ qua); khớp; ghi `alert`; **chờ xác nhận của mọi bản ghi**; commit offset.
- Một dòng cho mọi luật: `match.EventRow` viết sự kiện thành đúng dạng chữ mà kho đưa lên (cổng 0 và `::` là thiếu, IPv4 ánh xạ gỡ về IPv4, giờ cắt tới mili giây), rồi chính bộ tính của `query` chạy bộ lọc, `where`, `eval`. Một bài test đi qua mọi trường của bảng trường: thêm trường vào `query` mà quên `EventRow` thì đỏ (INV-08).
- Luật xếp sẵn theo lớp OCSF: điều kiện `class_uid=…` hay `IN` nằm ở tầng `AND` ngoài cùng quyết định luật vào lớp nào; không có thì luật xét mọi lớp.

### 3.6 Ngắt riêng một luật

**Panic.** Mỗi lần khớp một luật nằm trong một hàm riêng có `recover` (chỗ `recover` thứ ba của dự án, quy-tac-code §3). Log ERROR gồm mã luật, phiên bản, kiểu của giá trị panic và stack, **không** giá trị (nó có thể mang nội dung log); đếm `siem_record_panics_total{stage="match"}`. Đo trên 1.000 luật (`BenchmarkBreaker_Match`, i7-12700H): phần `recover`, đếm và lấy mẫu thêm 7 tới 9 µs mỗi sự kiện. Một `recover` cho cả vòng lặp rẻ hơn nhưng phải tự nối lại vòng sau luật panic; chưa đáng.

**CPU.** Đo từng luật trên 1 trong 64 sự kiện. Lần đo quá 1 ms được đo lại ngay và lấy số nhỏ hơn: phép khớp không có tác dụng phụ, còn một lần GC hay mất CPU không rơi vào cả hai lần. Thời gian ước lượng (tổng đo × 64) cộng theo **phút của `received_at`**; quá 3 giây (5% một nhân) thì ngắt. Tính theo phút của log chứ không theo đồng hồ treo tường: khi đọc bù, một phút thật xử lý nhiều phút log, và đếm theo đồng hồ sẽ ngắt cả luật lành.

**Thử lại** sau 5 phút, 30 phút, rồi 6 giờ một lần (như ADR-0034). Chạy yên một giờ thì đếm lại từ đầu; phiên bản mới của luật xoá bộ đếm, và luật đang bị ngắt mà bị thay hay gỡ thì gửi `resumed` để quãng của nó đóng lại. Trạng thái ngắt ở trong bộ nhớ của từng bản `matcher`: khởi động lại thì thử lại (và ngắt lại nếu vẫn hỏng).

**Trần tín hiệu.** Mỗi luật mỗi phút `received_at`: 1.000 tín hiệu đầu đi hết, sau đó chỉ nhận thực thể chưa thấy trong phút đó, tới 2.000. Thực thể nhận theo băm 64 bit có hạt giống ngẫu nhiên mỗi tiến trình; không có giá trị thực thể nào thì mỗi sự kiện là một thực thể. Phần bỏ được đếm và báo bằng `rule_health{truncated}` mang khoảng `[giờ nhận của sự kiện bỏ đầu tiên, của sự kiện bỏ cuối]`, số đã bỏ cộng dồn, và quãng **giờ sự kiện** của phần bỏ (hai mốc mỗi phút mỗi luật, không giữ thực thể). Trần tính trên mỗi bản `matcher` (TD-87).

**Nhịp báo.** Luật đang bị ngắt gửi `disabled` mỗi phút, `to` là giờ hiện tại; bật lại thì gửi `resumed`. `jobs` không cần biết bản nào còn sống để khoảng hở đúng.

### 3.7 `jobs` đọc `alert`

Consumer group `alerts`; lô tới 500 bản ghi; nhiều bản `jobs` chia partition. `jobs` cần topic `alert` lúc khởi động như ba topic kia.

1. Giải bản ghi (mục 3.4). Bản ghi loại lạ hay hỏng thì đếm (`siem_alert_records_total`) và bỏ qua; của bản cài khác thì dừng tiến trình, không commit.
2. Gom theo (luật, bản), bỏ lần khớp lặp của cùng một sự kiện. Định nghĩa lấy từ `rule_versions` đúng bản trong tín hiệu (tên, mức độ, câu, thực thể, khoảng gộp, thời gian nguội); **chế độ** và `mode_since` lấy từ `siem.rules` lúc xử lý, nên đổi từ `alert` về `record`, tạm dừng hay nháp thì tín hiệu còn trong hàng vẫn được ghi mà không kêu. Luật đã gỡ thì đếm `removed_rule` và bỏ; bản không có hay không đọc được thì đếm `unknown_rule` và log một lần.
3. Theo từng luật: đọc ngoại lệ đang bật; dựng tín hiệu bằng đúng hàm thực thể và chặn của luật theo lịch (thực thể rỗng thì thực thể là `event_id`, mỗi sự kiện một cảnh báo); khoảng gộp canh theo epoch bằng mili giây; bỏ cái đã ghi (`rule_signals`); ghi phần còn lại vào `events.norm` thành Detection Finding. Đường ghi này là đúng đường của luật theo lịch nên dừng ở 90% hàng đợi; khi đó không commit, lùi rồi thử lại.
4. Một giao dịch PostgreSQL cho mỗi luật: khoá dòng `rule_state` của luật (tạo nếu chưa có) để hai bản `jobs` không ghi chen nhau; ghi `rule_signals` (biết cái nào **mới**); với từng (thực thể, khoảng gộp) cộng **số tín hiệu mới** vào cảnh báo (khác luật theo lịch, vốn đếm lại cả cửa sổ trong kho: ở đây kho có thể chưa nhận sự kiện); thời gian nguội và chế độ như luật theo lịch (khoảng kết thúc trước `mode_since` không kêu); đưa tin vào hộp thư chờ cùng giao dịch. Lần khớp chỉ bị coi là chặn khi mọi tín hiệu **mới trong lô** của nó bị chặn; luật theo lịch xét cả cửa sổ.
5. Commit offset, chỉ khi mọi luật trong lô đã ghi xong. Chết giữa 3 và 5 thì đọc lại: tín hiệu ghi lại cùng mã, cùng phiên bản (kho giữ một), cảnh báo không cộng thêm vì tín hiệu không còn mới.

Vì dấu trong `rule_signals` là thứ chặn đếm đôi, việc dọn chỉ xoá dòng mà **cả** `window_end` lẫn `created_at` đã cũ hơn 32 ngày (8 ngày trước ADR-0062; dò lùi ở LLD 14 mục 3.6 cần 30): sự kiện của luật tức thời có thể mang giờ rất cũ, xoá theo `window_end` thôi thì đọc lại sẽ cộng thêm lần nữa.

Một lỗi lặp lại mãi của một luật (không phải hạ tầng) giữ cả lô không commit: không mất gì, nhưng tín hiệu của luật khác ở cùng partition cũng chờ (TD-89). Sự cố `alerts-stuck` (mục 3.8) là chỗ thấy việc đó.

`merged_windows` của luật tức thời chỉ đếm khoảng bắt đầu sau sự kiện cuối của cảnh báo; sự kiện tới muộn rơi vào khoảng cũ hơn không được đếm, tức đếm thiếu chứ không đếm thừa (TD-88).

Bản tin `rule_health` chỉ được nhận khi trạng thái đi đúng với lý do trong danh sách đóng và hai mốc giờ đọc được; ngoài ra là bản ghi hỏng. Mọi khoảng hở của nó là loại `ingest_range` (giờ kho nhận):

| Trạng thái | Khoảng hở | `rule_state` |
|---|---|---|
| `disabled` | `matcher_panic` hay `matcher_cpu`, nới tới giờ của mỗi nhịp | `last_error`, `error_since`, `last_run_at` (là nhịp) |
| `resumed` | nới tới giờ bật lại | xoá `last_error` nếu vẫn là lý do đó |
| `truncated` | `rate_limit`, cột `dropped` giữ số lớn nhất, `event_from` và `event_to` chỉ rộng ra | `partial_at` |
| `lost` | `events_lost` | `partial_at` |

Quãng giờ sự kiện thiếu một đầu, ngược hay không đọc được thì bỏ riêng quãng, vẫn ghi khoảng hở. Ghi lại cùng bản tin không đổi gì (khoá khoảng hở, `least` và `greatest`). Khoảng hở ghi bất kể phiên bản; `disabled` và `resumed` chỉ đổi `last_error` khi phiên bản trong bản tin là bản đang chạy, để bản tin cũ còn trong hàng không đánh dấu hỏng một luật đã sửa. Luật không có hay đã gỡ thì đếm và bỏ.

#### Dấu "đếm thiếu" trên cảnh báo (ADR-0055)

Luật chạm trần thì cảnh báo của nó mang `alerts.count_incomplete`. API trả `count_incomplete`; trang cảnh báo và tin báo thêm dòng "Số sự kiện có thể thiếu: luật chạm trần tín hiệu.". Dấu chỉ bật, không có đường tắt.

`jobs` đánh dấu từ cả hai phía, nên bản tin và tín hiệu tới trước sau đều được:

| Lúc | Việc | Mã |
|---|---|---|
| Nhận `truncated` | Cất khoảng hở; quãng giờ sự kiện vừa có hay vừa rộng ra thì đánh dấu mọi cảnh báo của luật giao với quãng | `Realtime.report`, `alert.Store.MarkIncomplete` |
| Mở hay gộp cảnh báo của luật tức thời | So với quãng giờ sự kiện của mọi khoảng hở đã cất, trước khi đọc lại để báo tin | `PostgresState.record`, `alert.Store.MarkFromGaps` |

Cả hai phía khoá dòng `rule_state` của luật trước khi làm. Hai bản `jobs` cầm hai partition vì vậy không cùng lúc "chưa thấy nhau" (`TestRealtime_CountIncompleteRace_INV10`).

**Quãng một cảnh báo phủ** không phải chỉ cửa sổ đã tạo ra nó: cảnh báo còn nhận các cửa sổ gộp vào trong thời gian nguội. Gọi `e` là thời gian nguội (`quiet_until - window_end`) làm tròn lên số nguyên cửa sổ, quãng phủ là `[window_start - e, window_end + e)`, nới thêm cho đủ `first_event_time` và `last_event_time`. Phía sớm cần cho log tới muộn và cho ca cửa sổ đầu tiên bị trần cắt mất. Hệ quả: với thời gian nguội mặc định 1 giờ, cảnh báo bắt đầu tới 1 giờ sau sự kiện bị bỏ cũng mang dấu. Đó là đánh dấu thừa, thứ ADR-0055 chấp nhận.

**Giá.** Đo ngày 30/12/2026 trên lab, một máy:

- `MarkIncomplete` xét mọi cảnh báo chưa mang dấu của luật: khoảng 3 µs mỗi dòng (100.000 cảnh báo: 0,3 giây). Lúc ngập mỗi lô của `matcher` làm quãng rộng ra một lần, nên `Report` gộp các bản tin cùng khoảng hở trong một lô trước khi ghi (`mergeTruncated`): `jobs` càng tồn thì gộp càng nhiều.
- `MarkFromGaps` gộp các quãng bị bỏ của luật thành một `tstzmultirange` một lần cho cả câu: dưới 100 ms cho 500 cảnh báo và 10.000 khoảng hở. Viết bằng `EXISTS` thì mất 6 tới 13 giây, và thêm chỉ mục không giúp.

**Còn sót** ở ba chỗ, đều không có cách biết thực thể hay quãng từ dữ liệu đang giữ:

- Bản `matcher` cũ (đang nâng cấp) không gửi quãng; bản `jobs` cũ nhận quãng thì bỏ.
- Đổi `window` hay `cooldown` của luật giữa lúc đang ngập: quãng phủ tính theo cửa sổ và thời gian nguội ghi trên từng cảnh báo, không theo bản đang chạy.
- Tin báo đã xếp trước khi bản tin "bị cắt" tới thì không có dòng đếm thiếu, và không có tin thứ hai (TD-101). Trang cảnh báo và API thì đúng.

Một thực thể **chưa** có cảnh báo nào mà mọi sự kiện đều bị bỏ thì không có gì để mang dấu; chỗ đó thấy ở khoảng hở và sự cố `rule-uncovered:`.

### 3.8 Canh luật tức thời

Việc nền `rule-check` (mỗi phút, có lease):

- tạo dòng `rule_state` cho luật tức thời đang bật, và đặt `covered_until = now()`; với luật tức thời, mốc này nghĩa là "lần gần nhất thấy luật chạy được";
- luật tra một bảng hay một cột không còn (mục 3.10.4) được bộ đọc luật trả ở dạng hỏng, như luật không biên dịch được: bộ lập lịch ghi `query-error`, mốc đứng yên, quá 6 phút thì sự cố trễ. Chạy được trở lại thì quãng từ mốc tới lúc đó thành khoảng hở `rule_broken` và lỗi được xoá (INV-06);
- luật vừa bật lại sau tạm dừng hay nháp (`resumed_at` mới hơn mốc) thì ghi khoảng hở `paused` từ mốc cũ tới `resumed_at` (INV-06);
- không xét "chạy trễ" (không có chu kỳ); thay vào đó luật đang có `last_error` (bị ngắt) là sự cố gấp `rule-matcher:<mã>`;
- `last_error` của luật tức thời không còn nhịp 5 phút thì xoá: bản `matcher` giữ nó đã chết;
- khoảng hở `rate_limit` tính vào sự cố "không phủ hết" như `too_many_entities`.

Việc nền `matcher-check` (mỗi phút, có lease): một partition mà offset đã commit của group `matcher` đứng 5 phút trong khi còn bản ghi chưa đọc thì mở sự cố gấp `matcher-stuck`; cùng phép kiểm cho group `alerts` trên topic `alert` mở `alerts-stuck`. Đây là chỗ bắt được "mọi `matcher` đã chết", thứ mà không việc nào khác thấy vì `event-sink` vẫn chạy, và "`jobs` kẹt ở một lô". Chậm mà vẫn tiến thì chỉ thấy ở số đo lag. Partition nhóm chưa commit lần nào thì không canh. Trí nhớ ở trong tiến trình, và bỏ khi việc không chạy quá 2 phút: một nhóm rảnh cả quãng đó, vừa có việc, trông y như kẹt.

Trang sức khoẻ: luật tức thời không có trạng thái "chưa chạy lần nào", không hiện lỗi hay lần ngắt của bộ lập lịch còn sót từ lúc nó chạy theo lịch (trừ `query-error`, lỗi của chính đường tức thời), và không có khoảng "đang hỏng" tính từ mốc (khoảng đó đã nằm trong `rule_gaps`).

### 3.9 Phần chưa đọc bị xoá

Cả hai consumer commit offset kèm metadata là giờ của bản ghi cuối đã xử lý. `kafkax.Consumer` nhớ offset kế tiếp nó chờ ở mỗi partition (từ offset đã commit lúc được giao, rồi theo những bản đã đưa ra); bản ghi đầu của một lần đọc có offset **lớn hơn** số đó nghĩa là phần giữa đã bị Kafka xoá trước khi đọc (`TakeLost`). `matcher` gửi `rule_health{lost}` cho mọi luật tức thời đang bật, trước khi commit; `jobs` tự ghi khoảng hở `alert_lost` cho chúng. Khoảng là từ giờ trong metadata (không có thì một mili giây trước đầu kia) tới giờ của bản ghi đầu còn lại.

Không bắt được: nhóm nghỉ lâu tới mức Kafka xoá cả offset (mặc định 7 ngày) hoặc topic bị tạo lại (TD-85).

### 3.10 Bảng tra

Ticket 29 làm PostgreSQL, khớp bằng Go và lệnh `siemctl lookup`; ticket 31 đưa bảng xuống ClickHouse (mục 3.10.3).

#### 3.10.1 Một bản và PostgreSQL (ticket 29)

```sql
siem.lookups (name text PRIMARY KEY, kind text CHECK (kind IN ('ip','domain','hash','text')),
              version bigint, created_at timestamptz);                     -- version trỏ bản đang chạy
siem.lookup_versions (name text, version bigint, state text CHECK (state IN ('loading','ready','rejected')),
              rows int, columns text[], sha256 bytea, body bytea, reject_reason text, created_at timestamptz,
              PRIMARY KEY (name, version));                                 -- một bản là một dòng, không sửa
```

- **Tệp vào:** CSV, dòng đầu là tên cột, cột đầu là khoá, dòng `#` là ghi chú, BOM bị bỏ. Ô không được chứa ký tự điều khiển.
- **Thân một bản:** dòng tên cột rồi các dòng đã chuẩn hoá, xếp theo khoá, cột cách nhau bằng tab, nén gzip. Vì ô không có ký tự điều khiển nên không cần thoát gì. `sha256` tính trên bản **chưa nén** nên không phụ thuộc thư viện nén. Mỗi bản tự mang tên cột, nên đổi cột giữa hai bản được; lệnh nạp nêu cột bị mất.
- **Chuẩn hoá khoá lúc nạp:**
  - `ip`: địa chỉ hay CIDR qua `netip`; IPv4 ánh xạ gỡ về IPv4; từ chối bit thừa sau độ dài dải, và dải IPv6 chứa trọn `::ffff:0:0/96` (`::/0` tới `::/80`) vì nó khớp mọi IPv4 (phép thử 2).
  - `domain`: chữ thường ASCII, bỏ một dấu chấm cuối; từ chối `*`, dấu chấm đầu, hai chấm cuối (cất vào thì không bao giờ khớp) và chữ ngoài ASCII (viết punycode).
  - `hash`: hex, chữ thường.
  - `text`: chữ thường ASCII, nên khớp không phân biệt hoa thường như phép `=` của ô tìm (ddevtk chốt 30/12/2026, thay câu "so chính xác" của kế hoạch 3B.5). Cái mất: `inputlookup` và cột khoá của `lookup` in chữ thường.
  - Bản đã cất mang khoá chưa đúng dạng thì không đọc được, câu lỗi bảo nạp lại, thay vì nạp được mà dòng đó không bao giờ khớp.
  - Hai dòng cùng khoá sau chuẩn hoá là lỗi.
- **Ô rỗng** được cất; lúc tra nó sẽ được coi như thiếu trường (ticket 30), vì `dictGetOrDefault(..., '')` không phân biệt được hai thứ (INV-08).
- **Bảng đi kèm:** `content/lookups/<tên>.yaml` khai loại và cột khoá, không có dữ liệu và không có dòng nào trong PostgreSQL cho tới khi được nạp. Loại và cột khoá của chúng cố định. Ba bảng: `may_quan_trong` (`domain`, khoá `may`), `tai_khoan_quan_tri` (`text`, `tai_khoan`), `dia_chi_mien` (`ip`, `dia_chi`).
- **Nạp:** một giao dịch: tăng `config_versions('lookups')` (khoá dòng, xếp hàng các lệnh) → kiểm loại, cột khoá, trần 50 bảng → cùng băm với bản mới nhất chưa bị từ chối thì không đổi gì → thêm dòng bản mới ở `loading` → xoá dòng đã bị thay hay bị từ chối quá một giờ, trừ bản đang chạy. `jobs` đưa nó lên `ready` (mục 3.10.3).
- **Quyền:** chỉ tài khoản quản trị (`siemctl`) ghi nội dung; `siem_app`, `siem_api` chỉ `SELECT`, và `siem_app` được gọi `siem.lookup_ready` (mục 3.10.3). Mỗi lần nạp một dòng kiểm toán `lookup.load` kèm số bản, số dòng, cột và băm (T-13).
- **Lệnh:** `siemctl lookup list|show <tên>`, `lookup load <tên> <tệp>|- [-kind ...] [-allow-empty] [-wait 30s]`. Lệnh ghi bản ở trạng thái chờ rồi đợi `jobs` cho nó chạy; hết `-wait` thì nói bản đã cất mà chưa chạy, và `-wait 0` không đợi. Bảng mới phải nói `-kind`, nên gõ sai tên bảng không lặng lẽ tạo bảng khác. Tệp không có dòng nào cần `-allow-empty`. `siemctl.sh` đưa tệp của máy chủ vào container qua stdin.

#### 3.10.2 Khớp bằng Go

- **IP:** một không gian 128 bit (IPv4 là `::ffff:a.b.c.d/(96+n)`), dải hẹp nhất thắng; địa chỉ thiếu (`""`, `::`) không tra. Hai dải CIDR hoặc rời nhau hoặc lồng nhau, nên lúc dựng, cả bảng được trải thành nhiều nhất 2n+1 đoạn rời nhau, mỗi đoạn mang dòng của dải hẹp nhất; tra là tìm nhị phân trên điểm đầu đoạn.
- **Khoá chữ:** các dòng đã xếp theo khoá nên tìm nhị phân thẳng trên thân bản, không dựng `map`.
- **Đo ngày 30/12/2026** (i7-12700H, một triệu địa chỉ IPv4, một cột giá trị): bảng giữ 67 MB, một lần tra 389 ns, không cấp bộ nhớ. Kế hoạch ước cây tiền tố 91 MB, 50 ns: cách này gọn hơn và chậm hơn. 0,4 µs là dưới 1% thời gian `matcher` khớp một sự kiện với 1.000 luật (mục 2), nên không tối ưu thêm; nếu cần thì thêm chỉ mục 16 bit đầu của IPv4.

#### 3.10.3 Trong ClickHouse (ticket 31)

```sql
-- ClickHouse (0010). Một dòng là một dòng của một bản; dictionary là tên dictionary đọc nó.
CREATE TABLE siem.lookup_rows (dictionary LowCardinality(String), key String, vals Array(String))
ENGINE = ReplicatedMergeTree(...) ORDER BY (dictionary, key);   -- vals: mọi ô, kể cả ô khoá

-- PostgreSQL (00052)
ALTER TABLE siem.lookup_versions ADD superseded_at timestamptz;  -- lúc bản mới hơn thay nó
CREATE FUNCTION siem.lookup_ready(name, version) RETURNS boolean SECURITY DEFINER;
```

**Tên dictionary** là `lk_<bảng>_v<bản>_<12 ký tự hex đầu của sha256>`, **một dictionary cho mỗi bản** (G3B-7). Băm có mặt vì sau khi khôi phục PostgreSQL từ bản lưu, cùng một số bản có thể mang nội dung khác; tên chỉ có số bản thì dictionary cũ còn trong ClickHouse sẽ trả dữ liệu cũ mà không ai biết. Khoá chính là `_key` (tên cột bảng không bắt đầu bằng `_`); mỗi cột của bảng là một thuộc tính chữ. Bảng IP là `IP_TRIE`, còn lại `COMPLEX_KEY_HASHED`, `LIFETIME(0)`. Bản không có dòng nào thì không có dictionary, câu dịch ra hằng `''`.

**Phát hành một bản:**

1. `siemctl lookup load` ghi bản ở `loading` và đánh bản `loading` trước đó của bảng này là `rejected` (mỗi bảng nhiều nhất một bản chờ); bản đang chạy **không đổi**. Nó chờ tới 30 giây cho bản lên `ready` rồi mới in kết quả, và nói rõ khi chưa.
2. Việc `lookup-publish` của `jobs` (quyền chạy có hạn, 5 giây một lượt) lấy bản `loading` mới nhất của từng bảng, ghi dòng vào `lookup_rows` (mỗi khối một token khử trùng, nên chạy lại không nhân đôi), `DROP DICTIONARY IF EXISTS` rồi `CREATE DICTIONARY`, `dictGet` một lần và so `element_count` với số dòng.
3. Khớp thì gọi `siem.lookup_ready`: bản lên `ready`, `lookups.version` trỏ vào nó, bản cũ mang `superseded_at`, và `config_versions('lookups')` tăng. Hàm chỉ cho đi **tới** một bản đang `loading`, nên tài khoản `siem_app` không tự ghi được nội dung nào và không quay được về bản cũ (T-13).
4. `matcher`, `jobs`, `api` thấy bản mới qua phiên bản cấu hình; câu SQL ghi thẳng tên dictionary của bản đó.
5. Hỏng ở bước 2 (ClickHouse chết, đếm lệch) thì bản ở `loading`, bản cũ dùng tiếp, việc `lookup-publish` báo lỗi và thử lại.

**Đối chiếu mỗi lượt:** bản đang chạy mà thiếu dictionary, hay dictionary ở trạng thái `FAILED` (nâng cấp, khôi phục, ClickHouse mất dữ liệu), được tạo lại. Dictionary `lk_` không còn bản nào cần nó bị xoá: bản cần là bản `loading`, bản đang chạy, và bản bị thay chưa quá một giờ (câu đang chạy không hỏng giữa chừng; dò lùi sẽ thêm điều kiện của nó vào đây).

**Xoá dòng của bản đã bỏ** ([ADR-0054](../adr/0054-jobs-xoa-dong-bang-tra-da-bo.md)): cũng trong lượt đó, sau khi xoá dictionary, `jobs` xoá mọi dòng của những tên không còn bản nào cần. Ba chỗ giữ an toàn:

- Danh sách tên còn dòng được đọc **trước** tập bản cần giữ. Dòng của một bản chỉ được ghi sau khi bản đã nằm trong PostgreSQL, nên tên có dòng ở câu trước mà vắng ở tập đọc sau thì đã bỏ thật. Đảo thứ tự thì một bản do lượt khác ghi giữa hai câu bị xoá (`TestLookup_PublishRace_INV06`).
- Đọc PostgreSQL hỏng thì không xoá gì; tên mà dictionary xoá không được thì dòng của nó cũng ở lại.
- Câu xoá là `ALTER TABLE ... DELETE ... SETTINGS mutations_sync = 1`, không phải `DELETE FROM`. Đo ngày 30/12/2026 trên 26.8.62.8, hai triệu dòng, xoá một nửa: `DELETE FROM` mất 0,1 giây và đĩa giữ nguyên 47 MB (chỉ đánh dấu dòng), `ALTER` mất 0,45 giây và còn 24 MB.

**Token khử trùng của khối ghi là ngẫu nhiên.** Trước ADR-0054 nó tính từ tên bản và vị trí khối. Đo cùng ngày: ClickHouse giữ token đã thấy (`replicated_deduplication_window_seconds` là 3600) và xoá dòng **không** xoá token, nên bản đã xoá dòng rồi ghi lại bằng token cũ bị bỏ lặng lẽ (câu `INSERT` vẫn trả 200, bảng không thêm dòng nào). Việc chạy lại một lần ghi dở giờ hỏi khoá đầu của từng khối và chỉ ghi khối còn thiếu (`TestLookups_CopyRows_INV06`). Cái mất: hai `jobs` cùng ghi một bản thì có thể thừa dòng trùng khoá; dictionary giữ một dòng cho mỗi khoá.

Liệt kê tên còn dòng là `SELECT DISTINCT dictionary` mỗi 5 giây: 10 triệu dòng mất 7 ms. Mutation hỏng (đĩa đầy, phần hỏng) thì mỗi lượt xếp thêm một mutation và báo lỗi; ClickHouse chặn ở 1.000 mutation chưa xong, và đường ghi sự kiện không bị ảnh hưởng vì đây là bảng khác.

**Quyền chạy `siemctl migrate up`** xoá mọi dictionary `lk_`: mật khẩu nguồn nằm trong DDL, đổi mật khẩu mà giữ dictionary cũ thì lần nạp sau khi ClickHouse khởi động lại sẽ hỏng (đã thử: `SYSTEM RELOAD` báo 516 nhưng giữ dữ liệu cũ; sau `DETACH`/`ATTACH` thì câu tra lỗi). `jobs` tạo lại trong vài giây; trong lúc đó câu tìm tính bằng Go.

**Tài khoản** ([ADR-0052](../adr/0052-hai-tai-khoan-clickhouse-cho-bang-tra.md)): `siem_lookup_source` (`HOST LOCAL`, chỉ `SELECT ON siem.lookup_rows`), `siem_lookup_writer` cho `jobs`; `siem_reader`, `siem_search` thêm `dictGet ON siem.*`. `jobs` cần cả mật khẩu của tài khoản nguồn để viết DDL; lỗi của ClickHouse không mang thông điệp máy chủ (T-17) nên mật khẩu không ra log. `siem_lookup_writer` thêm `ALTER DELETE ON siem.lookup_rows` và không xoá được bảng nào khác (ADR-0054, migration 0011, `TestLookupWriter_DeletesOnlyLookupRows`).

**Dịch câu.** Câu danh sách và phép gom đều đẩy `lookup`, và `where` đứng sau nó, xuống kho:

| Thứ trong câu | SQL | Đúng hẳn như Go khi |
|---|---|---|
| Khoá IP từ `src_endpoint.ip`, `dst_endpoint.ip` | `if(cột != toIPv6('::'), dictGetOrDefault(d, c, tuple(cột), ''), '')` | luôn |
| Khoá tên miền từ một cột chữ | bỏ một dấu chấm cuối (`substring` theo byte) rồi `lower` | luôn (`lower` của ClickHouse chỉ gập A–Z) |
| Khoá băm, chữ từ một cột chữ | `lower(cột)` | luôn |
| Khoá chữ từ cột của một `lookup` trước | như trên, trên biểu thức của cột đó | luôn |
| `xau.c=*`, `=`, `!=`, `in` với hằng chữ, `CONTAINS`, `STARTSWITH`, `ENDSWITH` | trên biểu thức tra | luôn |
| Khoá từ trường `unmapped`, cột `eval` hay `rex`; bảng IP tra cột chữ; bảng chữ tra địa chỉ; `<`, `>`, hằng số, ký tự đại diện, biểu thức chính quy trên cột tra | không đẩy | Go tính |

- **Câu danh sách:** điều kiện chỉ **thu hẹp** phần đọc; Go vẫn chạy mọi lệnh. Chỉ lấy `lookup` và `where` đứng trước lệnh đầu tiên phụ thuộc thứ tự hay đổi giá trị (`sort`, `head`, `tail`, `dedup`, `bin`).
- **Phép gom:** kho chỉ trả số khi trước `stats` chỉ có `lookup`, `where`, `table`, `fields`, `rename`, `bin` (sau `bin` chỉ còn `bin`, `table`, `fields`, `rename`) và mọi `where` đúng hẳn. Điều kiện tra nằm ở **tầng ngoài**, sau khi mỗi sự kiện còn một dòng, đúng thứ tự của Go.
- **Nhóm theo cột tra:** kho xếp chữ theo byte còn Go xếp số trước theo giá trị, nên khi số nhóm vượt trần thì trả lại cho Go; `top`, `rare` không cắt trong SQL mà để Go chọn; đường của `timechart`, `chart` theo cột tra, và `sum`, `avg`, `min`, `max`, `values`, phân vị trên cột tra là của Go.
- **Kho chưa có dictionary** (mã 36 `Dictionary ... not found`): câu đó tính bằng Go. Đường Go luôn đúng, chỉ có trần một triệu dòng đọc.

**Cái mất đã biết:** ở câu danh sách, điều kiện tra trong SQL lọc **trước** khi bỏ bản trùng. Sự kiện được gửi lại đúng lúc nâng parser mà bản mới không khớp còn bản cũ khớp thì danh sách hiện bản cũ. Đây cũng là cách mọi điều kiện lọc thường đang chạy. Phép gom bằng Go không thu hẹp theo bảng tra, để nó và phép gom ở kho (tra sau khi bỏ trùng) ra cùng số; cái mất: gom bằng Go sau `lookup` vẫn đọc tối đa một triệu dòng khớp bộ lọc đứng trước `lookup`.

**Đã loại:** đẩy theo dòng cả `where` của câu danh sách sau khi bỏ trùng trong SQL (phải nhớ mọi `event_id`, hết bộ nhớ); `jobs` được `GRANT UPDATE` thẳng lên hai bảng (đổi được bản đang chạy về bản cũ); tên cột `version` thay tên dictionary trong `lookup_rows` (không tách được hai nội dung cùng số bản).

#### 3.10.4 Lệnh `lookup`, `inputlookup` và đường bảng tới nơi dùng (ticket 30)

**Cú pháp** (ADR-0033 đã kê hai lệnh cho 3B):

- `| lookup <bảng> <trường> as <tên>`: lệnh trên từng dòng. `<trường>` là trường hay cột còn thấy được, trừ `time`. `<tên>` là chữ thường, không dấu chấm, không trùng từ khoá, tên trường, đầu của tên trường (`user`, `src_endpoint`, `unmapped`) hay cột đang có. Nhiều nhất 4 lệnh `lookup` một câu.
- Cột thêm vào là `<tên>.<cột>`, kể cả cột khoá (bảng IP cho biết dải nào khớp). Lệnh sau gọi tên chúng như mọi cột. Câu không cắt bảng bằng `table`, `fields` giữ hay `stats` thì **mọi** cột của bảng tra được in.
- `| inputlookup <bảng>` chỉ đứng đầu câu: mỗi dòng của bảng là một dòng, tên cột dùng thẳng (`| inputlookup dia_chi_mien | where dia_chi="10.0.0.0/8"`). Không có `earliest=`, `latest=`, `timechart`; không dùng trong luật; không lọc theo nguồn vì bảng không thuộc nguồn nào.

**Biên dịch rồi mới gắn.** `query.Compile` không cần biết bảng: nó chỉ kiểm dạng tên bảng, và ghi lại những cột câu gọi tên. Trước khi chạy, `Plan.Bind(tables)` trả một bản sao đã gắn: bảng không có, hay cột câu gọi không có trong bản đang chạy, là lỗi; cột để in được thêm vào; số bản được ghi. `Run`, `Matches` và `MatchRow` trên một câu chưa gắn không khớp gì và báo lỗi (hàm không trả lỗi thì dòng không khớp). Tách hai bước vì `Compile` chạy ở nhiều nơi không có PostgreSQL (`rule validate`, trang web), và một câu đã biên dịch được gắn lại vào bản mới mà không biên dịch lại.

**Nghĩa** (ticket 31 phải giữ đúng như vậy, INV-08):

- Giá trị được chuẩn hoá theo loại bảng như mục 3.10.2. Cột nhiều giá trị (mảng trong `unmapped`) lấy phần tử **đầu tiên khớp**, như phép so của câu là "một phần tử bất kỳ".
- Không khớp, hay ô rỗng, là **thiếu trường**: `xau.nguon=""` đúng, `xau.nguon=*` sai.
- Phép gom sau `lookup` chạy ở ClickHouse khi dịch đúng hẳn được (mục 3.10.3); không thì đếm bằng Go, trần một triệu dòng đọc.

**Nơi dùng và bản đến tay chúng:**

| Nơi | Lấy bảng thế nào | Gắn không được thì |
|---|---|---|
| `matcher` | bản chụp `lookups` (mọi bảng, lưu đĩa như bản chụp luật, ADR-0023). Chờ có cả hai bản chụp mới đọc Kafka | luật đó không được khớp, một dòng log; `jobs` báo sự cố |
| `jobs` | chỉ đọc tên cột để kiểm: bộ đọc luật gắn thử luật tức thời | luật thành "hỏng" như luật không biên dịch được: `query-error`, sự cố trễ. Gắn được trở lại thì quãng hỏng thành khoảng hở `rule_broken` và lỗi được xoá (mục 3.8) |
| `api` (câu tìm, thử luật) | đọc khi cần, giữ theo (bảng, số bản) trong bộ nhớ | câu tìm lỗi, nêu bảng và cột |
| `siemctl query` | đi qua `api` | như trên |
| Luật theo lịch | không dùng được: chúng chỉ nhận bộ lọc, `where`, `stats` (mục 3.2) | từ chối lúc nạp |
| Ô dashboard | chưa dùng được (TD-95) | từ chối, câu nói rõ |
| Mẫu `tests` của luật | chạy trên bảng viết ở khoá `test_tables` của tệp (ADR-0060, [LLD 11c](11c-tep-luat-va-git.md) mục 3.7) | thiếu bảng, hay CSV sai: lỗi ở dòng của tệp |

- Bản chụp `lookups` mang thân nén của từng bảng cùng loại, số bản và băm; phiên bản cấu hình là `config_versions('lookups')`. Bảng đi kèm chưa nạp nằm trong đó ở bản 0, không dòng nào. Lần đọc trọn chỉ tải thân của bản chưa có. Trần cỡ của `snapshot`: số bảng (50).
- `matcher` dựng tập luật mới khi đổi luật **hoặc** đổi số bản của một bảng, ở ranh giới lô, nên một lô khớp bằng đúng một bản.
- Lần khởi động đầu sau khi nâng cấp chưa có tệp bản chụp `lookups` trên đĩa: nếu PostgreSQL đang chết thì `matcher` chờ, không commit, nên không mất sự kiện.

**Số bản đã dùng:**

- Kết quả câu tìm có `lookups: [{table, version}]`; trang web và `siemctl query` in ra.
- Tín hiệu: `siem.alert.v1.Signal` thêm trường `lookups` (số mới, F-08); sự kiện phát hiện ghi `unmapped.lookups = "ip_xau@8"`.

**Quyền.** Câu tìm và lần thử luật có `lookup` hay `inputlookup` cần thêm `rules.read`. Ai gắn được một giá trị tự đặt bằng `eval` rồi tra thì đọc được cả bảng, kể cả bảng địa chỉ được miễn (biết nó là biết cách né luật). `viewer` không có `rules.read`, nên **viewer không dùng được hai lệnh**; luật dùng bảng tra không đổi gì với họ (T-82). Quyền xét cả lúc đặt câu lẫn lúc chạy.

**Đã loại:** `query` import `lookup` (đảo chiều phụ thuộc, và `query` phải thuần); `Compile` nhận bảng (mọi nơi biên dịch phải có PostgreSQL, và đổi bảng là biên dịch lại cả bộ luật); một quyền mới riêng cho bảng tra (thêm một dòng ma trận quyền mà chưa ai cần cấp riêng); ghi giá trị tra được vào sự kiện lúc nhận (ADR-0032 chọn tra lúc khớp).

### 3.11 Danh sách tải (ticket 32)

Danh sách khai sẵn, tắt sẵn; bật thì hiện điều khoản và ghi công. Mục 3.11.1 và 3.11.2 đã có mã; mục 3.11.2 theo [ADR-0056](../adr/0056-danh-sach-tai-jobs-ghi-bang-qua-ham-hep.md) (chấp nhận 30/12/2026).

#### 3.11.1 Tải và kiểm một tệp (`lookup.Feed.Fetch`)

- **Khai:** `content/feeds/<tên>.yaml`: `name`, `title`, `author`, `license` (của tệp khai, không phải của dữ liệu), `table` (bảng đích), `url`, `format`, `every`, `terms_url`, `terms` (tóm tắt bằng lời của mình), `attribution`. Người dùng không khai được URL. Bản này có `spamhaus_drop` và `spamhaus_dropv6`, cùng `format: spamhaus-jsonl`, `table: ip_xau`, `every: 24h` (trang của Spamhaus xin không tải quá một lần mỗi ngày).
- **Đường đi:** chỉ `https`, qua `platform/egress` với một `Client` riêng, `Allow` rỗng, hạn 60 giây: danh sách `egress.allow` là của webhook do người vận hành khai, không được mở đường cho địa chỉ tải. Tự theo nhiều nhất 3 chuyển hướng, mỗi bước vẫn qua `egress` và vẫn `https` (T-37). Thân tối đa 100 MB sau giải nén. Chỉ nhận 200. Câu lỗi không mang URL, vì khoá của nguồn sau này nằm trong đường dẫn.
- **`spamhaus-jsonl`:** mỗi dòng một đối tượng JSON; dòng dải mang `cidr`; dòng cuối `type: metadata` mang `records`, `timestamp`, `copyright`. Thiếu dòng cuối, hay số dải khác `records`, là tệp bị đứt giữa đường.
- **Kiểm (T-36), hỏng một chỗ là bỏ cả tệp:** không dải nào; quá một triệu dải; dải IPv4 rộng hơn `/8`, IPv6 rộng hơn `/24`; dải chạm mạng riêng, loopback, link-local, CGNAT, multicast hay dành riêng; số dải dưới một nửa bản được nhận gần nhất. Dải dành cho tài liệu (`203.0.113.0/24`…) không bị từ chối: chúng không trỏ tới máy nào.
- **`/24` cho IPv6:** bản trước của mục này ghi `/32`. Tệp DROP IPv6 thật ngày 30/12/2026 có 19 dải `/29` trong 91, nên `/32` làm danh sách đó không bao giờ được nhận.
- **Lý do từ chối** là một mã cố định (`fetch`, `too-large`, `bad-line`, `truncated`, `empty`, `too-many-rows`, `range-too-wide`, `internal-range`, `shrunk`), để việc nền, sự cố và trang web nói cùng một thứ.

#### 3.11.2 Phát hành, bật và cảnh báo (ADR-0056)

**Dữ liệu** (migration `00055`): `siem.feed_tables` (bảng nào nhận danh sách tải, chỉ migration ghi), `siem.feeds` (mỗi danh sách từng được bật: bật hay tắt, ai nhận điều khoản nào, khoá niêm, bản được nhận gần nhất, lỗi), hàm `siem.lookup_load_feed` (`SECURITY DEFINER`, chỉ nhận bảng trong `feed_tables` với đúng cột khoá; ghi một bản `loading`, trả NULL khi nội dung y bản mới nhất chưa bị loại). `siem_app` chỉ ghi cột bản tải và lỗi, `siem_api` chỉ ghi cột bật, điều khoản, khoá và không đọc lại được khoá.

**Việc `feed-download` ở `jobs`** (`lookup.Downloader.Step`), nhịp một phút, mỗi lượt:

1. Với mỗi danh sách đang bật đã tới hạn (chưa hỏi lần nào, hay quá `every`; lần trước không nhận được thì sau một giờ): mở khoá nếu cần, `Fetch`, rồi ghi bản được nhận hay lý do bị từ chối, trong giao dịch của quyền chạy. Một lần tải bị cắt vì tắt tiến trình không được tính là hỏng.
2. Với mỗi bảng đích: ghép bản được nhận của mọi danh sách đang bật. Khoá trùng gộp `nguon`; `ngay_them` chép từ bản bảng mới nhất chưa bị loại (đang chạy hay còn chờ) khi khoá đã có, không thì ngày hôm nay (UTC). Ghi bằng `siem.lookup_load_feed`; từ đó đi đúng đường `lookup-publish` của mọi bảng (INV-08).
3. Ba lúc **không đụng bảng**: chưa ai bật danh sách nào; có danh sách bật mà chưa bản nào được nhận (ghép rỗng sẽ đè dữ liệu đang có); mọi danh sách đã tắt mà bảng không do danh sách làm ra.

**Tắt** một danh sách: lượt sau ghép lại không có nó; tắt hết thì bảng còn 0 dòng. Bật lại thì `ngay_them` tính lại từ hôm đó.

**Báo động** (sự cố không gấp, luật vẫn chạy trên bản đã nhận): tệp bị từ chối vì nội dung thì `feed-rejected:<tên>` ngay; không tải được ba lần liền thì `feed-failed:<tên>`; hết khi nhận được bản mới.

**Bật:** trang "Danh sách tải" (`GET /feeds` đòi `rules.read`; bật, tắt, đặt khoá đòi `rules.publish`) hay `siemctl feed list|enable|disable|key`. Bật bắt nói đã đọc điều khoản (`accept`, `-accept-terms`), ghi băm của điều khoản đã hiện, và mặc định chuyển luật đang `record` mà đọc bảng đó sang `alert` trong cùng giao dịch (luật do Git quản thì giữ nguyên, lệnh nói tên). Mỗi việc một dòng kiểm toán `feed.enable`, `feed.disable`, `feed.key`; mỗi luật đổi chế độ một dòng `rule.mode`. `siemctl lookup load` từ chối bảng của danh sách tải.

**Cảnh báo chép dòng đã khớp**, chỉ với bảng của danh sách tải: `matcher` chạy lại các lệnh `lookup` của luật khi đã có tín hiệu (`query.Plan.Hits`) và ghi `Signal.feed_hits` (bảng, khoá đã khớp, các nguồn, ngày thêm); `jobs` kiểm lại dạng của từng ô rồi ghi `unmapped.feed_hits` vào sự kiện phát hiện. Đổi danh sách sau đó không đổi sự kiện đã ghi. Dải lồng nhau: phép tra lấy dải hẹp nhất, nên `nguon` chỉ kể các danh sách có đúng dải đó. Luật **theo lịch** không chép (TD-100); trang cảnh báo chưa hiện các dòng này, phải mở sự kiện (TD-101).

**Luật đi kèm** `ket-noi-ip-xau` (`realtime`, chế độ thử). Mẫu và bảng của nó nằm ngay trong tệp luật (`tests`, `test_tables`; ADR-0060), nên đi qua đúng hai phép kiểm F-21 như mọi luật đi kèm.

**Sức khoẻ:** `detect.ReadHealth` ghi cho mỗi luật đang bật (`record`, `alert`) tên các bảng nó đọc mà bản đang chạy 0 dòng, kể cả bảng chưa nạp; trang sức khoẻ ghi "chưa có dữ liệu: bảng … chưa có dòng nào" và đếm số luật như vậy. Áp cho mọi bảng, kể cả bảng miễn trừ để trống: người đọc quyết. Không vào JSON của REST (thêm trường là đổi hợp đồng API).

**Đã loại:** một danh sách mang nhiều URL (phép "mất quá nửa" trên tổng bỏ lọt một tệp rỗng); người dùng tự khai URL (chưa ai cần; nạp CSV bằng cron vẫn được); sửa bảng đang có thay vì ghép lại từ đầu (tắt một danh sách phải nhớ dải nào của ai).

## 4. Gói và chiều phụ thuộc

| Gói | Thêm gì | Được import |
|---|---|---|
| `match` (mới) | `EventRow`, tập luật, ngắt riêng, trần, vòng đọc | `query`, `ids`, `contract` (hằng của topic `alert`), `platform`, `gen`. **Không** `ingest`, `storage`, `detect` |
| `detect` | bản chụp luật, xử lý `alert`, việc `matcher-check` | như cũ |
| `alert` | cộng dồn số sự kiện | như cũ |
| `lookup` (mới, ticket 29) | đọc CSV, chuẩn hoá khoá, một bản, tra, `Store` PostgreSQL, máy trạng thái phát hành (`Publisher`) qua interface `Warehouse`; tải, ghép và trạng thái của danh sách tải (ticket 32) qua interface `Doer` | `platform`. Không gói nội bộ nào khác; nơi dùng bảng import nó |
| `storage` | bảng `lookup_rows`, tạo và xoá dictionary, dịch `lookup` và `where` thành SQL | như cũ; **không** import `lookup` |
| `app` | target `matcher`, bộ đọc `alert` trong `jobs`, đổi luật của bảng thành luật của `match`, nối `lookup.Warehouse` vào `storage`, việc `lookup-publish`, `feed-download`, trang danh sách tải | mọi gói |

`match` nhận phép giải bản ghi từ `app` (dùng `sink/row.Decode`) thay vì import `sink`, vì `sink` kéo theo `storage`.

## 5. Danh tính và đe doạ

`source_id` của tín hiệu lấy từ sự kiện, do cửa nhận đặt theo danh tính kết nối (INV-03). Topic `alert` cùng biên tin cậy với `events.norm`: ai ghi được Kafka thì đã bơm được sự kiện giả.

| Mã | Đe doạ | Biện pháp | Còn lại |
|---|---|---|---|
| T-16 | Luật hỏng làm dừng luật khác | Mục 3.6; `event-sink` là nhóm đọc khác | Lỗi giết cả tiến trình (tràn stack, OOM) thì `matcher` khởi động lại và đọc lại lô |
| T-75 | Người gửi log chế sự kiện làm một luật panic hay chậm để **tắt chính luật đó** | Chỉ tắt luật đó; sự cố gấp, khoảng hở, thử lại | Kẻ đó làm mù được một luật ít nhất 5 phút; sự kiện vẫn vào kho và thử lại được trên dữ liệu cũ |
| T-76 | Dội thực thể để chạm trần tín hiệu rồi mới tấn công | Trần theo phút, khoảng hở có số đã bỏ, sự cố gấp "không phủ hết", cảnh báo mang dấu đếm thiếu (mục 3.7) | Tín hiệu vượt trần không thành cảnh báo. Giờ sự kiện do log khai, nên kẻ dội chỉ nới được quãng đánh dấu (đánh dấu thừa), không thu hẹp được |
| T-77 | Bản ghi giả hay của bản cài khác trong `alert` | Kiểm mã bản cài, luật và phiên bản, phép kiểm sự kiện; `signal_id` tự tính | Như `events.norm`: biên là Kafka |
| T-78 | `matcher` chết hết, luật tức thời im mà không ai biết | Sự cố `matcher-stuck` | Nhóm chưa từng commit thì chưa canh |
| T-79 | Đọc đĩa ClickHouse lấy mật khẩu trong DDL của dictionary (ticket 31) | Tài khoản `HOST LOCAL` chỉ đọc `lookup_rows` | Người đọc được đĩa đã đọc được cả bảng. `jobs` giữ cả mật khẩu này |
| T-82 | Đọc nội dung bảng tra bằng câu tìm để tìm đường né luật | Hai lệnh đòi `rules.read`, xét lúc đặt và lúc chạy, lần từ chối vào kiểm toán (mục 3.10.4) | `analyst` đọc được mọi bảng, như mọi luật |

## 6. Trần

| Trần | Giá trị | Chạm thì sao |
|---|---|---|
| Luật tức thời đang bật | 2.000 (tổng 4.000) | Từ chối bật thêm |
| CPU một luật | 3 giây mỗi phút log | Ngắt, khoảng hở, sự cố |
| Tín hiệu một luật | 1.000, sau đó chỉ thực thể mới, tới 2.000, mỗi phút mỗi bản | Khoảng hở kèm số bỏ |
| Lô đọc | 500 bản ghi | Lô sau |
| Bộ đếm trần giữ | 8 phút log gần nhất mỗi luật | Phút cũ nhất bị quên |
| Bản ghi `alert` | 1 MiB (Kafka) | Không xảy ra: sự kiện đã chặn 900 KB |
| Một bản bảng tra (INV-10) | 1.000.000 dòng, 64 MB chưa nén, 20 cột, ô 1 KB | Từ chối nạp; bản cũ dùng tiếp |
| Số bảng tra (INV-10) | 50, kể cả bảng đi kèm | Không tạo thêm được; bảng đã có vẫn nạp được |
| Lệnh `lookup` một câu (INV-10) | 4 | Từ chối câu |
| Cột của một câu sau khi gắn bảng (INV-10) | 192 cột ngoài trường sự kiện | Cột bảng không còn chỗ thì không in, câu nhắc |

## 7. Hỏng thì sao

| Hỏng | Hệ quả |
|---|---|
| PostgreSQL chết | `matcher` khớp tiếp bằng bản chụp (kể cả sau khi khởi động lại); tín hiệu chờ ở `alert`; `jobs` không commit, thử lại |
| Kafka chết | `matcher` và `jobs` không commit; đọc lại khi sống |
| Hàng đợi `events.norm` đầy 90% | `jobs` dừng ghi tín hiệu, không commit `alert` |
| `matcher` chết giữa lô | Lô được đọc lại, cùng `signal_id` |
| `jobs` chết giữa ghi tín hiệu và commit | Một tín hiệu, một cảnh báo (INV-05) |
| `matcher` chậm hay chết hết | Cảnh báo trễ; `matcher-stuck`; `event-sink` không ảnh hưởng |
| Kafka xoá phần chưa đọc | Khoảng hở `events_lost` hay `alert_lost` (mục 3.9) |
| Bản chụp luật bị từ chối | Giữ bản cũ, báo động (ADR-0023) |
| Tệp bảng tra hỏng, trùng khoá, quá trần, hay rỗng mà không nói `-allow-empty` | Không gì đổi; lệnh nêu số dòng trong tệp |
| Lệnh nạp chết giữa giao dịch | Không gì đổi (một giao dịch) |
| ClickHouse chết, hay không nạp được dictionary, lúc phát hành một bản | Bản ở `loading`, bản cũ dùng tiếp ở mọi nơi; `lookup-publish` báo lỗi và thử lại mỗi nhịp |
| `jobs` chết giữa tạo dictionary và `lookup_ready` | Lượt sau ghi lại (khối trùng bị bỏ), tạo lại dictionary, rồi cho bản lên `ready` |
| Dictionary của bản đang chạy bị mất (khôi phục, `migrate up`) | Câu tìm tính bằng Go; `lookup-publish` tạo lại trong vài giây |
| `jobs` không chạy | Bản nạp ở `loading`; `siemctl lookup load` và `lookup list` nói rõ bản đang chờ |
| Bảng nạp lại mất cột mà một luật tức thời đang dùng | `matcher` bỏ riêng luật đó; `jobs` báo sự cố sau 6 phút; nạp lại đủ cột thì luật chạy, quãng hỏng thành khoảng hở |
| Bảng mất cột giữa lúc đặt câu tìm và lúc chạy | Câu `failed`, nêu bảng và cột |

## 8. Đo và log

`matcher`: `siem_match_events_total`, `siem_match_skipped_total`, `siem_match_signals_total{rule}`, `siem_match_dropped_total{rule}`, `siem_match_disabled{rule}`, `siem_match_rules`, `siem_match_batch_seconds`, `siem_record_panics_total{stage="match"}`, lag của group `matcher`. `jobs`: `siem_alert_records_total{kind,result}`, lag của group `alerts`, và các số `siem_detect_*` sẵn có theo luật. Log chỉ mã luật, phiên bản, lý do, giờ, offset; không giá trị thực thể, không nội dung sự kiện.

## 9. Chuyển đổi

- Migration PostgreSQL: cột `realtime`, loại `rules` trong `config_versions` và trigger, cột `rule_gaps.dropped`. Không sửa dữ liệu cũ.
- Topic `alert` đã được khai từ giai đoạn 1 (`kafkax.Topics`), không thêm gì ở lab hay bộ cài.
- ADR-0055 (migration `00054`): `rule_gaps.event_from`, `event_to` (rỗng được), `alerts.count_incomplete` (mặc định `false`, `siem_app` được sửa). Khoảng hở và cảnh báo cũ không được đánh dấu lại.
- Quay lui về bản cũ: luật `realtime` bị bản cũ coi là hỏng ("not supported yet") và hiện ở trang sức khoẻ; không mất dữ liệu.

## 10. Test

| Mã | Bài |
|---|---|
| INV-02 | `TestMatch_NotDurable_INV02`: ghi `alert` hỏng thì không commit |
| 3.10 | `TestFind_IP`, `TestFind_Text`, `TestFind_AgainstBruteForce` (dải lồng nhau ngẫu nhiên so với thử mọi dải), `TestReadCSV_Rejects`, `TestReadCSV_Limits_INV10`, `TestWriteCSV_ReadsBack`, `TestDecode`, `FuzzReadCSV`, `BenchmarkFind_IP`; `TestStore_Publish`, `TestStore_Ceiling_INV10`, `TestStore_ServiceRolesReadOnly_T13`; `TestSiemctl_EveryMutationAudited` |
| INV-05 | `TestMatch_KillBeforeCommit_INV05`; `TestAlerts_KilledBeforeCommit_INV05` và `TestRealtime_DiesAfterSignals_INV05` (`jobs` chết giữa ghi tín hiệu và commit: một cảnh báo); `TestRealtime_ReplayCountsOnce_INV05`, `TestRealtime_TwoInstances_INV05` |
| T-77 | `TestAlerts_BadRecords`: bản ghi lạ, hỏng, của bản cài khác |
| INV-08 | `TestLookup_ThreePlaces_INV08` (bốn loại khoá, giá trị dễ lệch: `matcher`, Go và ClickHouse cùng tập, cùng giá trị tra được); `TestMatch_SameAsStore_INV08` (kho thật và `matcher` cùng tập); test đủ trường của `EventRow`; `TestMatcher_LookupRule_INV08` (bảng nạp lại lúc đang chạy) |
| 3.10.3 | `TestLookup_PublishFails_INV06` (kho chết, mật khẩu nguồn sai: bản cũ dùng tiếp, lỗi không mang mật khẩu, chạy lại không nhân đôi dòng), `TestLookup_PublishReconciles`, `TestLookup_SwapDuringQuery` (đổi bảng giữa câu đang chạy, giữ bản cũ một giờ, sau đó tính bằng Go), `TestLookup_OneMillion` (một triệu địa chỉ, câu SQL dưới 8 KiB; đo 30/12/2026: đưa xuống kho mất 11 giây khi chạy với `-race`) |
| 3.10.4 | `TestRun_Lookup`, `TestRun_InputLookup`, `TestCompile_LookupErrors`, `TestPlan_Bind`, `TestPlan_Unbound`, `TestMatchRow_Lookup`, `FuzzBindRun_Lookup`; `TestStore_Current`; `TestBindRules`, `TestLookupUses`, `TestTableName_MatchesLookup`; `TestRuleFile_Lookup`, `TestBacktest_Lookup`; `TestRuleCheck_LookupTable_INV06`, `TestHealth_ForRealtime`; `TestSearch_Lookup_T82`; cả đường trên bản cài thật: `TestE2E_Lookup` |
| INV-10 | `TestMatch_FlushLimit_INV10`, `TestBreaker_SignalCap_INV10`, `TestRealtime_Truncated_INV10`; dấu đếm thiếu: `TestBreaker_TruncatedEventRange_INV10`, `TestDecodeHealth_EventRange_INV10`, `TestAlert_MarkIncompleteReach_INV10`, `TestAlert_MarkIncomplete`, `TestAlert_MarkFromGaps_INV10`, `TestRealtime_CountIncomplete_INV10`, `TestRealtime_CountIncompleteRace_INV10`, `TestMergeTruncated`, `TestAlerts_CountIncomplete_INV10`, `TestWeb_AlertPageCountIncomplete_INV10`, `TestCompose_CountIncomplete_INV10`; trần số luật: `TestRules_RealtimeLimit_INV10`, `TestPlanSync_RealtimeLimit_INV10` |
| T-16 | `TestMatch_PanicRule_T16`, `TestMatch_SlowRule_T16` (đồng hồ giả), `TestBreaker_*`, `TestRealtime_Report_T16`: luật khác vẫn khớp. Giá trị panic không vào log: `TestBreaker_PanicLogHasNoValue_T17`. "`event-sink` không chậm" **chưa đo**: nó là nhóm đọc và đường ghi riêng, nhưng vẫn chung CPU với `matcher` (và chung tiến trình ở `-target=all`) |
| NFR-04 | `TestE2E_RealtimeAlert_NFR04`: 100 dòng khớp, ít nhất 99 cảnh báo ở `GET /v1/alerts` trong 30 giây (đo 30/12/2026: 100/100, trung vị 0,5 giây, chậm nhất 2,6 giây, một máy, gần như không tải) |
| INV-06, 3.8, 3.9 | `TestConsumer_TakeLost_DeletedBeforeRead_INV06`, `TestMatch_LostEvents_INV06`, `TestAlerts_Lost_INV06`, `TestRealtime_Lost_INV06` (xoá phần đầu topic rồi đọc: có khoảng hở); `TestMatcherCheck_INV06`, `TestRuleCheck_Realtime_INV06` |

## 11. Phương án đã loại

- **Matcher ghi PostgreSQL thẳng** (bỏ `alert`): trái ADR-0022; PostgreSQL chậm làm chậm khớp.
- **Chỉ gửi thực thể trong `Signal`:** ngoại lệ đọc được mọi trường của sự kiện, nên `jobs` cần cả sự kiện.
- **Đếm lại trong kho cho cảnh báo gộp:** `jobs` đọc `alert` nhanh hơn `event-sink` ghi, nên đếm thiếu.
- **Ngân sách CPU theo đồng hồ treo tường:** ngắt nhầm luật lành khi đọc bù.
- **Ngắt theo một lần đo:** một lần GC 50 ms nhân 64 đã quá ngân sách.
- **Một `recover` cho cả lô:** một luật panic làm mất kết quả của mọi luật trên sự kiện đó, và không biết luật nào để ngắt.
- **Đọc trạng thái luật hỏng từ đĩa để giữ qua khởi động lại:** thêm trạng thái bền cho một tiến trình không cần nó; khởi động lại thử lại một lần là đủ.
- **Bảng ở PostgreSQL ghi vị trí đã đọc** (để phát hiện mất): metadata của commit Kafka làm được mà không thêm bảng.
- **Gửi bảng tra kèm trong từng câu SQL**, **lọc bằng Go sau:** như G3B-7.

## 12. Còn mở và chờ ddevtk

ddevtk chốt ngày 30/12/2026:

1. **Hai tài khoản ClickHouse cho bảng tra** (mục 3.10.3): [ADR-0052](../adr/0052-hai-tai-khoan-clickhouse-cho-bang-tra.md) đã chấp nhận.
2. **Khoá loại `text` không phân biệt hoa thường** (mục 3.10.1).
3. **Cảnh báo bị cắt** (ADR-0022) sẽ được làm trước khi bật luật tức thời trên bản cài hằng ngày (TD-91). Đã làm theo [ADR-0055](../adr/0055-canh-bao-mang-dau-dem-thieu.md) (mục 3.7).

Cách hiểu đã chọn, đổi được mà không đổi hợp đồng: ngân sách CPU tính theo phút của log (mục 3.6); `window` của luật tức thời mặc định 5 phút; trần tín hiệu tính trên mỗi bản `matcher`.

ddevtk chấp nhận thêm ngày 30/12/2026: [ADR-0054](../adr/0054-jobs-xoa-dong-bang-tra-da-bo.md) (mục 3.10.3, đã có mã) và [ADR-0056](../adr/0056-danh-sach-tai-jobs-ghi-bang-qua-ham-hep.md) (mục 3.11.2).

Còn mở: phát hiện "mất phần chưa đọc" khi offset đã bị xoá (TD-85); CPU đo bằng thời gian treo tường của mẫu (TD-86); số tín hiệu đã bỏ (`rule_gaps.dropped`) chưa hiện ở API và trang web (thêm trường là đổi hợp đồng API, cần ADR); đổi một luật từ theo lịch sang tức thời không ghi khoảng hở cho quãng từ lần chạy cuối tới lúc `matcher` nạp bản mới (dưới một chu kỳ cộng vài giây).
