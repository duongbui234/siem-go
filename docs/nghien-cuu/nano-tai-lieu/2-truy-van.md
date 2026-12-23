# Ghi chú 2: ngôn ngữ truy vấn nPL, trường OCSF, làm giàu

Nguồn: tài liệu công khai nano.rs/docs trong `pages/`. Trang của lệnh `x` là `search-commands__x.md` (`resolve_identity` là `__resolve-identity`), nên bảng lệnh không ghi lại. "Suy luận", "Đề xuất", cột mức và mục 5 là của người ghi.

**Phải biết trước khi đọc.** Bộ trang về nPL và làm giàu mô tả đường **ClickHouse + Vector**, OCSF **1.9**. Từ v2.6 nano có bộ máy mới `nano/spool`, OCSF **1.10.0**, và tài liệu nói nPL giữ nguyên trên đó (`getting-started__spool-and-etch.md`). Chỗ đã biết là khác được ghi ở mục 4.

## 1. Bảng tính năng

### 1.1 Cú pháp bộ lọc (`syntax`, `where`, `search`, `retro`)

Dạng chung: `<bộ lọc> | <lệnh> | <lệnh>`. Có **hai văn phạm**: "cú pháp tìm" (bộ lọc đầu và `| search`) và "cú pháp biểu thức" (`where`, `eval`, điều kiện trong `sequence`, `funnel`).

| Thứ | Cú pháp tìm | `where` / `eval` |
|---|---|---|
| Ưu tiên (chặt trước) | `NOT` > `OR` > `AND`; `a b OR c` = `a AND (b OR c)` | `NOT` > `AND` > `OR`, như SQL |
| `AND` ngầm (dấu cách) | Có | Không |
| Từ trần | Tìm toàn văn trên `message` + `raw_data`; nhiều từ đều phải có; `"cụm từ"` khớp liền nhau; `*từ*` là chuỗi con | Từ trần bên phải `=`/`!=` là **giá trị chữ**, không phải trường |
| `=`, `!=` với chữ | Không phân biệt hoa thường | Như bên trái |
| `*` (chuỗi bất kỳ), `?` (một ký tự) | Là ký tự đại diện, **kể cả trong ngoặc kép** | Là ký tự thường; dùng `LIKE`, `STARTSWITH`… |
| Có / không có trường | `f=*` (có và không rỗng), `f!=*` | `f="*"`, `isnull()`, `isnotnull()` |
| CIDR | `ip=10.0.0.0/8`, `!=`, `IN CIDR("…","…")`, `NOT IN CIDR` | Chỉ `IN CIDR(...)`, `cidr_match()`; `ip=10.0.0.0/8` là so chữ. Giá trị không phải IP không bao giờ khớp |
| Regex | `f=/re/`, `f =~ "re"`, `!~`: không neo, không phân biệt hoa thường, cú pháp RE2 | Như bên trái. Nhưng các **hàm** `match`, `regex_extract`… và lệnh `rex` **có** phân biệt; thêm `(?i)` |
| Danh sách, toán tử chữ | `IN (a, b)`; `LIKE` (`%`, `_`), `CONTAINS`, `STARTSWITH`, `ENDSWITH`; mỗi cái có `NOT` | Như bên trái, không phân biệt hoa thường |
| So thứ tự | `> < >= <=` cho số và thời gian | Như bên trái; vế phải có thể là biểu thức |
| Hàm | Ở vế trái (`len(x) < 3`); 14 hàm boolean đứng một mình: `isnull isnotnull like match cidr_match is_private_ip is_public_ip has in isnum isint isstr isbool searchmatch` | Mọi hàm vô hướng |
| Truy vấn con | `f IN [search … \| return f]` | Như bên trái |

- **Chuỗi:** trong ngoặc kép, `\` không bao giờ thoát dấu `"` đóng, để đường dẫn Windows kết bằng `\` viết được; muốn có `"` thì bọc bằng `'…'`. Giá trị không ngoặc nhận chữ, số, `_ - . * ? / : @ \ +`.
- **Thời gian:** ô chọn giờ, hoặc `earliest=-24h latest=now` trong câu; đơn vị `s m h d w M y` (`M` là tháng). Không có neo kiểu `@d`, không có `BETWEEN`. Múi giờ của ô `span=1d`: không nói.
- **`ioc=<giá trị>`** (một điều kiện, không phải lệnh) đoán kiểu rồi tự `OR` các trường: IP → `src/dst_endpoint.ip`; tên miền → `http_request.url.hostname`, `url.hostname`, `query.hostname`, `dst_endpoint.hostname`; URL → `http_request.url.url_string`, `url.url_string`; mã băm → `file`, `process.file`, `actor.process.file` (`.hashes.value`); email → `email.from/to`, `user.name/uid`, `actor.user.name/uid`; CVE → `vulnerabilities.cve.uid`. Dạng danh sách: `ioc in [a, b]`, `ioc in lookup("bảng"[, "cột"])`, `ioc in [inputlookup bảng]`, `ioc in threatfox("…")` (cả `misp otx feodo abuse`). Suy luận: IP trong câu trả lời DNS (`answers.rdata`) và `device.ip` không nằm trong danh sách này.
- **Bắt đầu bằng lệnh:** `| stats …` nghĩa là `* | stats …`; tám lệnh `stats chart timechart streamstats eventstats top rare inputlookup` bỏ được cả dấu `|`. Tìm đúng chữ đó: đặt trong ngoặc.
- **Chú thích:** `//` và `/* */`; `#` là lỗi cú pháp. Tên lệnh, từ khoá, tên hàm không phân biệt hoa thường.
- **Nguồn khác:** `dataset=spans|metrics|signals|risk` ở đầu câu hoặc đầu truy vấn con; `signals` cần thêm quyền `detections:view` và luật không đọc được nó.
- **Trường:** tên không thuộc OCSF thì báo lỗi; trường của nguồn không có chỗ trong OCSF viết `unmapped.<khoá>`; trường hợp lệ mà chưa có dữ liệu thì rỗng, không lỗi. Bằng trên trường danh sách là "một phần tử khớp".

### 1.2 Mọi lệnh

Mức cho SIEM một người dùng: **A** cần ngay, **B** nên có, **C** hiếm dùng. Cột ADR: "có" là đã nằm trong khoảng 16 lệnh của ADR-0017 (tên lấy từ báo cáo 22/12 mục 4.2, vì ADR không ghi tên). Bản mở/trả phí: trang lệnh chỉ nói cho `ai` (cần Self-run; bản mở trả `SKIPPED`); với `risk`, phần luật rủi ro và giảm điểm theo thời gian cần Self-run (`settings__risk-scoring.md`). Các lệnh khác không nói.

**Lọc và chọn dòng**

| Lệnh | Việc, tham số (mặc định) | Ngữ nghĩa khó | Mức, lý do | ADR |
|---|---|---|---|---|
| `where` | Lọc bằng biểu thức | `f!="x"` **bỏ** dòng thiếu `f`, còn `NOT f="x"` **giữ**. So hai trường bằng `=` không được, phải qua `eval` | **A** ngưỡng của mọi luật | có |
| `search` | Lọc giữa đường ống bằng cú pháp tìm | Ưu tiên `OR` trước `AND`, ngược với `where`. Sau `stats` lọc trên cột của `stats` | **C** ở siem-go `where` đã dùng chung cú pháp | |
| `regex` | `f="re"`, `f!="re"`; trường mặc định `message` | Bằng `where f=~`. `!=` bỏ dòng thiếu `f` | **C** trùng `=~` | |
| `dedup` (`uniq`) | Danh sách trường làm khoá | Giữ sự kiện **cũ nhất** mỗi khoá; trùng thời gian thì không xác định. Khoá rỗng là một nhóm. Kết quả vẫn mới trước. `dedup 3`, `keepfirst`, `keeplast`, `sortby` được nhận rồi **bỏ qua** | **A** | có |
| `head` | `[N]` (10) | Sự kiện thô: N **mới nhất**; sau `sort`/`stats`: N đầu | **A** | có |
| `tail` | `[N]` (10) | Sự kiện thô: cũng là N **mới nhất** nhưng xếp cũ trước; muốn cũ nhất thì `sort time \| head`. Sau `stats`: N nhóm nhỏ nhất | **B** rẻ | |
| `sample` | `[N]` (1000) | Ngẫu nhiên trên cả khoảng, mỗi lần khác, không thứ tự | **C** | |

**Gộp**

| Lệnh | Việc, tham số (mặc định) | Ngữ nghĩa khó | Mức, lý do | ADR |
|---|---|---|---|---|
| `stats` | `agg [as tên], … [by f, …]` | Không `by` thì một dòng. `by` thiếu là một nhóm riêng (null); `by` trường danh sách tách thành từng phần tử. Xếp theo **phép gộp đầu giảm dần**, rồi `by`. Mất mọi cột khác. Không `as` thì cột mang tên hàm; hai cột trùng tên là lỗi | **A** | có |
| `chart` | `agg over f by g` | Bằng `stats by f, g` (dạng dài); `over` chỉ nói cho hình vẽ biết trục | **B** cho dashboard | |
| `timechart` | `span` (1h; `s m h d`), `by` một trường, `limit` (mọi chuỗi), `useother` (true), `cont` (false) | Ô neo theo đồng hồ, cột `time_bucket`. Có `by` thì mỗi giá trị thành một cột. Ô rỗng vắng mặt nếu không `cont=true`. `limit` xếp hạng theo phép gộp đầu trên cả khoảng | **A** hình chính của dashboard | có |
| `top` / `rare` | `[N]` (10) một trường, `by`, `showcount`, `showperc` | Chỉ trường đầu được dùng. `percent` tính trên mọi sự kiện, hai số lẻ. Thiếu cũng là một giá trị. Có `by` thì N áp cho **toàn bộ** cặp, không phải mỗi nhóm | **A** | có |
| `eventstats` | `agg by …` | Giữ mọi dòng, gắn thêm giá trị của nhóm | **B** so một sự kiện với nhóm của nó | có |
| `streamstats` | `current` (true), `window` (mọi dòng trước), `agg by …` | Xét cũ trước. `current=false last(f)` là giá trị của sự kiện liền trước (null ở dòng đầu nhóm). Phải viết `current` rồi `window` rồi phép gộp | **B** đổi IP, khoảng cách giữa hai lần | có |
| `bin` (`bucket`) | `[f] span=`, `bins=N` (chỉ thời gian), `hop=`, `sliding`, `as` | Không ghi trường: thêm `time_bucket`, giữ `time`. Ghi `time`: **đè** `time`. Số: cạnh dưới. `hop`: một sự kiện ra nhiều dòng, thêm `time_bucket_end`, **mất** `time` | **A** đếm theo cửa sổ rồi lọc ngưỡng | **thiếu** |
| `anomaly` | `field=f`, `agg(f) by g`, hoặc `f`; `threshold` (3); `method` `zscore`/`mad` | Dạng `field=` chỉ trả dòng lạ; dạng gộp trả **mọi** nhóm kèm điểm. MAD nhân 1,4826. n giá trị thì z lớn nhất khoảng √(n−1) | **C** `eventstats` + `avg`, `stdev` làm được | |

**Nắn cột**

| Lệnh | Việc, tham số (mặc định) | Ngữ nghĩa khó | Mức, lý do | ADR |
|---|---|---|---|---|
| `eval` | `a=…, b=…` | Tính trái sang phải, đè trường trùng tên. `+` chỉ cho số; nối chữ bằng `.` hoặc `concat`. So sánh trả 1/0. `.` ưu tiên trên cả `* /` | **A** | có |
| `table` | Chọn và xếp cột, `f as b`, `*`, `src_endpoint.*` | `as` **thay** tên cũ. Trường hợp lệ mà rỗng ra cột rỗng, trường lạ bị từ chối | **A** | có |
| `fields` | `f, …` giữ; `- f, …` bỏ | Không cố định thứ tự cột | **A** sự kiện OCSF rất rộng; rẻ | **thiếu** |
| `rename` | `f as g` | Trường cũ **vẫn còn**; trùng tên thì đè | **B** cần cho khoá của `join` | |
| `rex` (`extract`) | `field` (`message`), mẫu có nhóm đặt tên; `mode=sed "s/a/b/g"` | Phân biệt hoa thường; chỉ lần khớp đầu (`max_match` bị bỏ qua); không khớp thì rỗng; `sed` sửa tại chỗ | **A** moi trường từ log chưa có parser | có |
| `spath` | `input` (`unmapped`), `path`, `output` (`spath_result`) | Không `path` thì không làm gì; chỉ số mảng là lỗi | **C** nếu viết thẳng được `unmapped.a.b` | |
| `fillnull` | `value` (chữ `NULL`), danh sách trường | Cột thành **chuỗi**; không ghi trường thì không làm gì | **C** `eval` + `coalesce` | |
| `mvexpand` | Trường danh sách, `limit` (100.000) | Mỗi phần tử một dòng; danh sách rỗng thì **mất** dòng | **B** khi đã có trường danh sách (mã băm, trả lời DNS) | |
| `sort` | `[N] [+\|-]f` hoặc `f asc\|desc`, `limit` | Mặc định tăng dần; dấu thắng hậu tố; không `sort` thì mới trước. Chỗ của giá trị rỗng: không nói | **A** | có |
| `reverse` | Lật thứ tự | `* \| reverse \| head 20` là 20 dòng cũ nhất | **C** | |

**Tương quan**

| Lệnh | Việc, tham số (mặc định) | Ngữ nghĩa khó | Mức, lý do | ADR |
|---|---|---|---|---|
| `join` | `type` (`inner`; `left`, `outer`), khoá, `max` (1), `maxout` (10.000, trần 100.000), `overwrite` (true), `[truy vấn con]` | Tên khoá hai bên phải giống nhau. Con dùng khoảng thời gian của câu ngoài, `earliest` bên trong bị từ chối. Quá `maxout` thì **bỏ dòng** trước khi ghép | **B** `IN [ ]` thay được một phần | |
| `append` | `maxout` như trên | Hai bên phải cùng dạng (cùng thô hoặc cùng gộp) | **C** | |
| `transaction` | Khoá, `startswith`, `endswith`, `maxspan`, `maxevents` | Không có mốc đầu/cuối thì cắt theo ô đồng hồ. Phiên quá dài hoặc quá đông bị **bỏ cả phiên**, không cắt. Khoá rỗng bị loại. Ra `duration`, `eventcount` | **C** `sequence` và `stats` gần đủ | |
| `sequence` | `by f maxspan= fields(…) [đk1] [đk2]…`, đúng thứ tự đó | Một dòng mỗi thực thể đi hết các bước: `stepN_time`, `stepN_event_id`, `sequence_count`. Thứ tự theo mili giây. Khoảng nhìn lùi của luật phải ≥ `maxspan` | **B** luật "sai nhiều lần rồi đúng" | có |
| `funnel` | `by f window=` (1h) các bước | Mỗi bước một dòng: bao nhiêu thực thể tới, bao nhiêu dừng. Không đặt được lên dashboard | **C** `sequence` đủ | |
| `lateral` | `seed` (auto), `entity`, `maxhops` (4; 1–10), `methods` (`auth,network,process`) | Lần theo đăng nhập, bảy cổng (22 135 139 445 3389 5985 5986) và công cụ chạy từ xa. Gộp cạnh cùng phút | **C** cần nhiều máy mới có nghĩa | |
| `tree` | `process`, `web`, hoặc `parent= child= label=`, `root=` | Dựng từ tối đa 10.000 sự kiện, quá thì nói rõ là cây thiếu. Cha không có trong kết quả thì nút thành gốc | **B** khi có Sysmon/auditd; nên là hình trên web | |
| `return` | `[N]` (**1**) trường | Trong `IN [ ]`: lấy tới 10.000 giá trị khác nhau, bỏ qua N. Không sắp xếp | **B** đi cùng `IN [ ]` | |
| `format` | `maxresults` | Chỉ để câu chuyển từ SIEM khác không lỗi | **C** bỏ | |

**Làm giàu và điều tra**

| Lệnh | Việc, tham số (mặc định) | Ngữ nghĩa khó | Mức, lý do | ADR |
|---|---|---|---|---|
| `lookup` | `bảng cột AS trường OUTPUT\|OUTPUTNEW c AS d CASE_INSENSITIVE` | **Phân biệt hoa thường** theo mặc định, ngược với phần còn lại. `OUTPUT` đè, `OUTPUTNEW` chỉ điền ô trống. Bảng không có thì lỗi kèm danh sách bảng | **A** danh sách miễn trừ, máy quan trọng, IP xấu | có |
| `inputlookup` | Đọc cả bảng thành dòng; hoặc `url=` (`format` json, `timeout` 30 s, `max_rows` 10.000, `cache_ttl` 300 s) | Chế độ URL chặn địa chỉ nội bộ, tải lỗi thì câu lỗi | **B** dạng bảng; **bỏ** dạng URL (mở đường gọi ra ngoài) | |
| `prevalence` | Lọc (`hash_prevalence < 5`, `domain_first_seen > now() - 24h`), làm giàu (`enrich=true`), hoặc theo tên trường; `window` (30d; 24h, 7d) | Đếm **máy** đã thấy mã băm, tên miền, IP công cộng. Ra `host_count is_rare first_seen last_seen prevalence_score` | **B** phần "lần đầu thấy" rất đáng; phần "hiếm" thì mục 5 | |
| `resolve_identity` | `field` (`src_endpoint.ip`), `max_age` (24h) | Điền tên máy, người dùng vào ô **trống** theo quan sát gần thời điểm sự kiện, không đè | **C** cần log DHCP và đăng nhập; mạng nhỏ dùng bảng tra | |
| `risk` | `score` (số hoặc biểu thức, kẹp 0–100), `entity`, `factor` (`risk_assigned`), `weight` 0–1 | Nhiều lần `risk` thì **cộng dồn**, kẹp 100. Trong tìm kiếm chỉ gắn cột; điểm chỉ ghi khi luật chạy ở chế độ cảnh báo | **C** siem-go để sau 1.0 | |
| `retro` | `ioc… \| retro [by asset\|user]` | Phải đứng cuối; quét hết thời hạn lưu, tới 365 ngày, bỏ qua ô chọn giờ | **B** lấy điều kiện `ioc`; dò lùi đã có ở ADR-0032 | |
| `ai` | `prompt`, `max_rows` (100, trần 500) | Hạn 90 s, mỗi người một lượt, bốn lượt mỗi máy tìm kiếm; dòng luôn trả về, nhãn `SKIPPED`/`ERROR` | **C** phụ thuộc AI | |
| `asset` | `field` (tự đoán; `host ip user mac`) | Mở trang hồ sơ: định danh, dòng thời gian, thẻ tóm tắt | **B** làm **trang** "một máy / một người", không cần lệnh | |
| `baseline` | `host= user= ip=`, `window` (7d; 1–90), `dims` | "Có gì mới so với trước khoảng đang xem". Mỗi dòng kèm độ phủ: `sufficient` (≥ 3 ngày và ≥ 50 sự kiện), `thin`, `no_history` (không gọi gì là mới), `unknown`. Khoảng xem kẹp 7 ngày | **B** sau `asset`; phần độ phủ rất đáng học | |
| `cloud` | `by` (service), `account`, `principal`, `show_mfa` | Tóm tắt lớp 6003, phải đứng cuối | **C** chưa có log đám mây thì vô dụng | |

**Quan sát ứng dụng:** `services`, `service <tên>`, `trace <id>`, `metric <tên>` chỉ mở trang OpenTelemetry, đứng cuối, bỏ qua bộ lọc trước nó. Tất cả **C**: ADR-0020 đã loại. `output <tên>` là tàn dư, không làm gì.

Tổng: 49 lệnh có trang (báo cáo cũ đếm 48 trong mã). A 14, B 15, C 20.

### 1.3 Bước nano và phần sau nó

`lookup prevalence inputlookup resolve_identity ai lateral` không dịch sang SQL mà chạy trong tiến trình nano. Câu bị cắt ở bước đầu tiên thuộc nhóm này: phần trước chạy ở ClickHouse, phần sau chạy bằng **bộ tính thứ hai** của nano, thiếu 22 hàm và ngoài chính các bước nano chỉ biết 18 lệnh: `where head tail sort table stats dedup rename fields top rare fillnull eval timechart rex risk reverse tree`. Lệnh khác đứng sau thì cả câu lỗi. Các bước này cũng bị cấm trong truy vấn con. Đây là hạn chế được nhắc nhiều nhất, và là cái bẫy hai bộ tính mà INV-08 của siem-go tránh (suy luận).

### 1.4 Mọi hàm (`functions`, `stats`, `eval`)

**Hàm gộp (25):** `count` (`count(f)` đếm dòng có `f`) · `dc`/`distinct_count` (chính xác) · `estdc` (ước lượng) · `sum avg min max` · `range` · `stdev var` (cả quần thể) · `median mode` · `p95 p99 perc95` · `percentile(f, N)` · `values(f)` (khác nhau, bỏ rỗng) · `list(f)` (mọi giá trị theo thứ tự; hai hàm này nối bằng dấu phẩy, tối đa 100 phần tử, **cắt không báo**) · `first last` (theo thời gian sự kiện) · `earliest latest` (nhỏ nhất/lớn nhất của chính trường đó) · `rate` (bộ đếm) · `histogram_quantile` · `sparkline`. Có điều kiện: `count(eval(đk))`, `sum(a + b)`.

**Hàm vô hướng (132, chưa kể tên phụ).** Dấu `°` là không chạy được sau bước nano.

| Nhóm | Hàm |
|---|---|
| Chuỗi | `lower upper len substr(s, bắt đầu từ 0[, dài]) replace trim ltrim rtrim reverse split concat` |
| Mã hoá, băm | `base64_encode base64_decode hex_encode hex_decode url_encode url_decode md5 sha1 sha256` |
| IP | `cidr_match(ip, dải…) is_private_ip is_public_ip is_loopback ip_version` (0 nếu không phải IP) `ipv4_to_int int_to_ipv4` |
| URL, tên miền | `extract_domain extract_tld extract_path extract_protocol extract_query_string extract_root_domain° extract_subdomain° domain_depth` |
| Săn tìm | `defang refang entropy` (Shannon) `levenshtein levenshtein_normalized ngram_distance° trigram_distance° ngram_search°` |
| Thời gian | `now today yesterday strftime epoch from_epoch date_diff age date_trunc date_part year month day hour minute second dayofweek dayofyear week quarter earliest latest`, `start_of_` + `hour day week month quarter year`, `date_add° date_sub° relative_time° time_bucket° timezone° to_timestamp° to_date° isocalendar° make_timestamp° make_date° make_time°` |
| Đổi kiểu | `tonumber toint tolong tostring exact typeof°` |
| Điều kiện, rỗng | `if case coalesce nullif isnull isnotnull in not null true false` |
| Thử kiểu | `isnum° isint° isstr° isbool° searchmatch°` (chạy một biểu thức tìm trong `eval`) |
| Toán | `abs ceil floor round sqrt pow log log10 min max` |
| Mẫu | `like` (không phân biệt hoa thường) `match regex_extract extract regex_replace regex_replace_all` (phân biệt) |
| Danh sách | `mvcount array_length mvindex` (từ 0) `mvfind` (từ **1**, 0 là không thấy) `mvjoin array_join array_contains`/`has` `mvdedup mvsort mvappend mvzip mvrange`; `mvfilter` luôn bị từ chối |

Hàm lạ là lỗi, có nêu tên. **Đề xuất** bộ đầu cho siem-go: gộp `count dc sum avg min max values first last p95` và `count(eval(…))`; vô hướng `if case coalesce lower len substr replace split round concat cidr_match is_private_ip match regex_extract regex_replace entropy base64_decode strftime hour dayofweek date_diff tonumber extract_root_domain`.

### 1.5 OCSF (`concepts__ocsf-schema.md`, `reference__ocsf-fields.md`, `reference__supported-sources.md`)

- 64 parser phát ra 35 lớp. Số parser phát ra mỗi lớp (tự đếm từ bảng nguồn): 0 → 33; 3002 → 29; 4001 → 27; 4002 → 23; 2004 → 21; 6003 → 20; 4003 → 14; 1007 → 13; 3007 → 12; 1001, 3006 → 11; 201002 → 8; 201001 → 6; 4009 → 5; 1005, 4004, 6002, 201004 → 4; còn lại 1–3 (1002 1006 1008 1009 1012 3003 3004 4005–4008 4014 5001 5003 5020 6006 201003). Đề xuất thứ tự: 0, 3002, 4001, 4002, 1007, 4003, 1001, 3006/3007, 6003, 2004.
- **Cùng một thứ nằm ở trường khác nhau theo lớp:** người đăng nhập là `user.*`, người thực hiện là `actor.user.*`; ở 1007 tiến trình mới là `process.*` và cha là `actor.process.*`, ở lớp khác tiến trình gây ra là `actor.process.*`; máy là `device.hostname` (điểm cuối) hoặc `src/dst_endpoint.hostname` (mạng); URL là `http_request.url.*` (4002) hoặc `url.*`. `ioc=` che được một phần việc này.
- Người gửi đặt được `metadata.log_source` qua trường HEC, header `X-Source-Type`, hoặc theo token (siem-go chỉ theo token). `raw_data` nguyên văn **không che**. Trong `unmapped`, khoá giống bí mật (`password secret authorization token`) bị che; khoá thành chữ thường nối `_`; đổi kiểu giữa chừng thì vào `unmapped.nano_coerced`.
- nano tự ghi hai nguồn tìm được như log: `findings` (2004), `audit` (6003).
- Bảng kho sắp theo lớp rồi nguồn; chỉ mục bỏ qua cho nguồn, lớp, hai IP, hai trường người dùng, `device.hostname`, mã băm.
- **Không gian tên** (`reference__namespaces.md`): `default` hoặc `aws|gcp|azure|onprem:<hậu tố>`, đặt ở **nguồn log**, để hai mạng cùng dùng `10.0.1.5` không bị gộp thành một máy. Không ghi lên sự kiện.

### 1.6 Làm giàu: nằm ở đâu, tính lúc nào (`enrichments*`, `user-guide__prevalence.md`)

| Loại | Trường trên sự kiện | Tính lúc nào | Bản |
|---|---|---|---|
| Vị trí, nhà mạng (IPinfo Lite) | `src/dst_endpoint.location.country` (ISO hai chữ), `.location.continent`, `.autonomous_system.number`, `.name`. Không có thành phố | **Lúc ghi**, một lần, tra từ điển trong RAM; chỉ IP công cộng; chỉ khi parser để trống | Mở |
| IOC của nền tảng (ThreatFox, danh sách cổng ra Tor) | `enrichments.ioc_src_ip_threat_type`, `ioc_dest_ip_…`, `ioc_domain_…`, `ioc_hash_…`: một chữ, ví dụ `botnet_cc`, `tor_exit`; không khớp thì rỗng | **Lúc ghi**. Tên miền xét `url.hostname`, `http_request.url.hostname`, `query.hostname`, lấy cái đầu. Băm chỉ SHA-256; URL, MD5, SHA-1 không xét | Mở |
| Danh sách IOC tự nhập | **Không ghi lên sự kiện** | Lúc tìm (`ioc`) và luật dò lùi | Self-run |
| Nhãn tự viết (TypeScript trong WASM) | `enrichments.custom_src_ip_tags`, `custom_dest_ip_tags` | Lúc ghi, theo IP; danh sách tải theo lịch (6 giờ) | Self-run |
| Prevalence | `prevalence_file_hash`, `prevalence_process_hash`, `prevalence_dest_domain`, `prevalence_dest_ip`: **số máy** đã thấy. 1 = mới, 9999 = phổ biến, 65535 = không có thứ để tính | Lúc ghi (lúc đó hiếm không) **và** lúc tìm bằng lệnh (giờ hiếm không) | Mở |
| Tài sản (chủ máy, mức quan trọng) | Không có | Lúc tìm, `lookup` vào bảng tự nhập | Không nói |
| IP → máy, người dùng | ClickHouse: không. Spool từ 2.6.1: gắn lúc nhận, có chặn nhầm vì NAT | Lúc tìm bằng `resolve_identity` | Không nói |
| Do người gửi hoặc parser tự khai | Danh sách `enrichments[]` (`name value type provider short_desc data`) | Trước khi ghi; trùng tên thì **thắng** kết quả của nano | Mở |

**Cách giao danh sách:** một gói `.nanfeed` có chữ ký, khoá kiểm nằm sẵn trong bản phát hành; kiểm chữ ký **trước** khi tải, rồi băm, độ dài, số thứ tự (từ chối bản cũ hơn). Nạp xong cả gói mới có hiệu lực.

**Lệnh `@`** trong ô trò chuyện (`reference__notebook-commands.md`): 14 lệnh kiểu `@search`, `@note` để mở trang hoặc ghi sổ điều tra. Không cần cho siem-go.

## 2. Con số và giới hạn (thêm từ `settings__search.md`, `user-guide__prevalence.md`)

| Thứ | Giá trị |
|---|---|
| Lệnh mỗi câu; độ sâu lồng; số vế một chuỗi `AND`/`OR`; độ dài câu | 25; 50; 1.024; 1 MiB |
| `IN [ ]` | 10.000 giá trị khác nhau |
| `join`, `append`; `mvexpand` | 10.000 dòng, trần 100.000; 100.000 dòng, chỉnh 1.000–10.000.000 |
| `values()`, `list()` | 100 phần tử, chỉnh 100–1.000.000 |
| Nhóm khi gộp sau bước nano | 1.000.000, quá thì **bỏ nhóm thừa** |
| `timechart` | Quá 1.440 ô thì tự nới `span` và nói ra; khuyên 100–500 ô |
| `lateral` | 10.000 sự kiện mỗi chặng, 30.000 cạnh |
| Tìm đồng thời | 30 toàn hệ, 10 mỗi người, hàng đợi 100, chờ 300 s; mỗi lần bấm tìm tốn nhiều câu |
| Thời gian; RAM một câu | Luật 30 s, 5 GB; tương tác 300 s, 20 GB; nền 3.600 s, 50 GB. Ô chỉnh có trên màn hình nhưng **không có tác dụng** |
| Danh sách IOC tự nhập | 50 danh sách; 50.000 mỗi danh sách; 250.000 tổng; CIDR tối đa 256 địa chỉ; tệp 8 MiB; mặc định điểm 75 |
| Gói danh sách nền tảng | Hỏi mỗi giờ (tối thiểu 300 s); quá 7 ngày là "cũ" vẫn dùng; quá hạn cứng thì ngừng gắn |
| RAM ClickHouse khi bật danh sách | Từ **6 GB**; 2–4 GB không nạp được từ điển IP |
| Ngưỡng hiếm | 3 máy |

## 3. Khi hỏng, hạn chế tự nhận, lỗi đã sửa đáng học

**Hỏng thì sao**

- Từ điển không nạp được: log vẫn vào, chỉ thiếu vị trí, sức khoẻ báo. Danh sách tải lỗi: bản tốt cuối cùng vẫn gắn.
- `resolve_identity` không giải được gì: trả dòng nguyên kèm cảnh báo; bước giải bị lỗi: cả câu lỗi.
- Bộ soi chi phí xét `dedup`, `transaction` (thiếu `maxspan` và `maxevents`), `eventstats`, `streamstats` không giới hạn; mặc định chỉ cảnh báo. Từ 2.0.33 còn chặn theo số sự kiện ước lượng, có nói cần thu hẹp tới đâu.

**Lỗi âm thầm còn trong ngôn ngữ, siem-go nên biến thành lỗi biên dịch**

- `earliest=-7d@d`: `@d` thành từ khoá tìm kiếm, mất gần hết sự kiện mà không báo. `time BETWEEN 1 AND 2` thành bốn từ khoá.
- Tham số nhận rồi bỏ qua: `dedup keeplast=`, `rex max_match=`, `anomaly span=`, `sequence maxgap=`, `tree depth=`, `asset max_age=`, `prevalence threshold=`. Giá trị `by` lạ của `retro`, `cloud` rơi về mặc định.
- `date_diff(a, b)` là a − b, còn `date_diff(đơn vị, a, b)` là b − a. `tonumber`, `toint` sai thì ra 0, `tolong` ra null. `mvindex` từ 0, `mvfind` từ 1.

**Đã sửa (ghi chú phát hành), mỗi dòng nên thành một ca test của siem-go**

| Bản | Lỗi |
|---|---|
| 2.0.13 | `isnull()` không coi chuỗi rỗng là thiếu |
| 2.0.18 | `table time` làm mất cột vì trả về dưới tên nội bộ |
| 2.0.19 | `dc()` đếm giá trị rỗng, thừa 1 |
| 2.0.20 | `where` trên trường danh sách sau `table` không ra dòng nào; tên trường cũ không khớp gì mà không báo (nay gợi ý tên đúng, từ chối lưu luật) |
| 2.0.26 | Chuỗi UTF-8 hỏng từ `base64_decode`, `substr` làm đổ cả câu |
| 2.0.32 | Các bước giữa trong `IN [ ]` bị **bỏ qua im lặng**; giờ chạy thật hoặc báo lỗi |
| 2.0.33 | Mọi tên miền đều "hiếm", vì chỉ đếm máy proxy là một máy; tên miền chưa có trong nền không còn tự động là hiếm |
| 2.0.34 | `sort \| head`, `dedup`, `tail`, `join`, `eventstats` không áp trên cả khoảng thời gian |
| 2.0.36 | `where unmapped.x > 5` lỗi; `join` trên `unmapped` so theo chữ: `5` khớp `"5"`, không khớp `"5.0"`. Khoá phẳng `a.b` đụng khoá lồng `a:{b}`: đổi thành `a~1b` |
| 2.7.0 | Giá trị boolean, mảng trong `unmapped` không khớp dạng chữ; bấm-để-lọc hỏng khi giá trị có `"` hoặc `\` |

## 4. Mâu thuẫn

**Tài liệu khác báo cáo 22/12 (đọc mã ở `02edf52`)**

- Báo cáo: `OR` gắn chặt hơn `AND`. Tài liệu: chỉ ở bộ lọc đầu và `| search`; `where`, `eval` theo SQL. ADR-0017 cho cả hai dùng một quy tắc là **lựa chọn riêng**, không phải giống nano.
- Báo cáo: thiếu bằng rỗng, không có NULL ba giá trị. Tài liệu: `where f!="x"` và `regex f!=` bỏ dòng thiếu, còn `NOT f="x"` giữ. LLD 01 của siem-go cho `!=` là `NOT (=)` nên **giữ** dòng thiếu: khác nano. Bộ lọc đầu với `f!=x` khi thiếu `f`: tài liệu không nói.
- Báo cáo: mọi phép so chữ, kể cả regex, không phân biệt hoa thường. Tài liệu: hàm regex, `rex`, khoá `lookup` có phân biệt. `stats by` gộp `Root` với `root` không: không nói.
- Báo cáo: OCSF 1.10.0, spool là hướng chính. Trang nPL, OCSF, làm giàu: OCSF 1.9, ClickHouse + Vector. `concepts__nano-spool.md` khớp báo cáo.

**Tài liệu tự mâu thuẫn**

- `IN [ ]`: bốn trang nói chỉ được tìm + `return`; ghi chú 2.0.32 nói chạy được `stats where eval sort head dedup fields table rename`.
- `file.hashes.sha256`: trang lược đồ nói không khớp gì; trang UDM và làm giàu nói là cột dẫn xuất và dùng trong ví dụ.
- Prevalence lúc ghi: trang lệnh nói nằm trong danh sách `enrichments[]`; trang trường nói là bốn cột `prevalence_*`; trang kiến trúc lại nói nano không thêm trường cấp cao nào. Hiếm là "bằng hoặc dưới" ngưỡng ở trang lệnh, "dưới" ở trang hướng dẫn.
- Prevalence đếm 3 loại (trang lệnh) hay 8 (2.6.1, spool; thêm cả tên tiến trình và cặp cha → con).
- Thứ tự của `stats`: theo phép gộp đầu (trang `stats`) hay theo `count` nếu có (trang `sort`, `head`).
- `dedup`: trang tổng quan nói giữ dòng "đầu", trang lệnh nói cũ nhất; bảng tóm tắt vẫn quảng cáo `keepfirst`/`keeplast`.
- `regex` nói chạy được sau bước nano, danh sách 18 lệnh lại không có nó. `extract_root_domain`, `extract_subdomain` bị ghi là không chạy sau bước nano, 2.6.8 nói đã có trên spool.
- `tonumber` sai ra 0 (trang hàm) hay rỗng (2.0.26). `where` "so được hai trường" (trang tổng quan), nhưng `=` coi vế phải là chữ (trang `streamstats`). Trần của `join`: 2.6.1 nói đã bỏ trên spool.

## 5. Đối chiếu ADR-0017 và đề xuất cho siem-go

**Lệnh.** 16 mục của siem-go (bộ lọc đầu + 15 lệnh) phủ 15/49 lệnh; thiếu 34:

| Mức | Thiếu | Đề xuất |
|---|---|---|
| A (2) | `bin`, `fields` | Thêm vào nhóm 12 lệnh của ticket 3A.4. |
| B (12) | `tail`, `chart`, `rename`, `mvexpand`, `join`, `return`, `tree`, `inputlookup`, `prevalence`, `retro`, `asset`, `baseline` | `tail`, `rename`, `chart` rẻ, làm cùng 3A hoặc 3B. `join`, `return` + `IN [ ]`, `mvexpand` ở giai đoạn 6. `tree`, `asset`, `baseline` làm thành trang, không phải lệnh |
| C (20) | Các lệnh mức C ở 1.2 | Không làm ở 1.0; gõ vào thì lỗi nên chỉ cách viết thay, ví dụ `regex` → `where f =~` |

**Chỗ thiếu lớn hơn số lệnh.** ADR-0017 và LLD 01 chưa nói tới các thứ dưới đây:

1. **Toán tử lọc:** ký tự đại diện, `f=*`, `IN (…)`, CIDR, `=~`, `CONTAINS`/`STARTSWITH`/`ENDSWITH`, từ khoá toàn văn. LLD 01 mới có sáu phép so sánh. Tất cả là mức A.
2. **Hàm gộp ngoài `count()`** và **danh sách hàm của `eval`**: là hợp đồng, phải liệt kê ra.
3. **Trường ngoài danh mục.** "Tên lạ là lỗi biên dịch" cần kèm lối `unmapped.<khoá>`, nếu không thì trường chưa ánh xạ không tìm được.
4. **Trường danh sách:** quy tắc cho `=`, `!=`, `stats by`, và sau `table` (nano hỏng đúng chỗ này).
5. **Tên 16 lệnh** không nằm trong ADR, chỉ có ở báo cáo. LLD 01 bắt viết `count()`, ADR-0031 lại viết `count`; nano nhận cả hai, nên theo.

**Nên lấy**

- Giữ một văn phạm cho mọi nơi (ADR-0017). Ai quen SQL viết `where a OR b AND c` sẽ hiểu sai; nên cảnh báo khi trộn `AND` viết rõ với `OR` mà không có ngoặc.
- `!=` với trường thiếu: siem-go giữ dòng, nano bỏ. Cách của siem-go nhất quán hơn; cần có `f=*` để lọc.
- Ngoặc kép: LLD 01 cho `*` trong ngoặc là chữ thường; nano thì vẫn là đại diện. Ví dụ của nano dùng nhiều kiểu `cmd="*-enc*"`, nên siem-go gặp `*` trong ngoặc thì nhắc.
- `stats` xếp nhóm lớn lên đầu; LLD 01 xếp theo cột `by`, kém tiện hơn.
- Điều kiện `ioc=` rẻ (chỉ là phép `OR` sinh sẵn) mà trả lời ngay "địa chỉ này từng ở đâu". Nên thêm `answers.rdata`.
- `baseline`: luôn trả lời kèm "đủ lịch sử hay chưa", kể cả khi không có gì mới.
- Báo rõ khi kết quả bị cắt: `tree`, `timechart` làm đúng; `values()` cắt im lặng.
- GeoIP ghi lúc chuẩn hoá, IP xấu tra lúc khớp (ADR-0032): khớp với cách nano xử lý danh sách **tự nhập**. Cái mất: không có sẵn trường để lọc như `…ioc_dest_ip_threat_type=*`, mỗi dashboard phải gọi `lookup`.
- Trường do nguồn khai thắng giá trị làm giàu: chỉ nên theo với vị trí. Với IOC và prevalence thì không, vì người gửi log có thể tự khai "không xấu". (Suy luận.)
- Prevalence: mạng dưới ba máy thì `host_count` luôn dưới ngưỡng 3, **mọi thứ đều hiếm**. Nên làm `first_seen` theo (loại, giá trị), không đếm máy. (Suy luận.)

**Không đáng làm trên một máy cho một người:** các lệnh mức C, `inputlookup url=`, nhãn tự viết bằng TypeScript/WASM, `dataset=spans|metrics`, tên trường UDM cũ.

## 6. Đã đọc

- **Đọc đủ:** 54 tệp `search-commands*`, 5 tệp `reference__*`, 8 tệp `enrichments*`, `concepts__ocsf-schema.md`; báo cáo 22/12; ADR-0017.
- **Đọc thêm, đủ:** `settings__search.md`, `user-guide__prevalence.md`.
- **Chỉ lướt:** `releases__v2-*.md` (lọc theo từ khoá, có thể sót lỗi), `concepts__nano-spool.md`, `getting-started__spool-and-etch.md`, `settings__risk-scoring.md`; của siem-go: LLD 01 mục 8, ADR-0020, 0031, 0032, `docs/plan.md`.
- Chưa chạy nano, chưa thử câu nào.
