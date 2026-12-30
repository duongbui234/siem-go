# LLD 11b. Bộ đọc MMDB và trang dashboard (đợt A)

**Trạng thái:** Đang viết theo từng khối, theo uỷ quyền ngày 27/12/2026. Mục 1 (bộ đọc MMDB, ticket 14), mục 2 (trang dashboard, ticket 21), mục 3 (trang web và hình SVG, ticket 22) và mục 4 (bốn trang đi kèm, ticket 23) đủ tiêu chí.

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md), đợt A, mục 3B.3 và 3B.8. **Spec:** [.scratch/giai-doan-3b/spec.md](../../.scratch/giai-doan-3b/spec.md).

Đây là phần thứ hai của [LLD 11](11-noi-dung-va-cai-dat.md), tách ra tệp riêng vì không chạm phần parser.

## Tiêu chí đủ thiết kế (mục 1)

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` (mục 1.1)
- [x] 2. Phương án đã loại (mục 1.8)
- [x] 3. Hợp đồng đã chạy thử: định dạng tệp là của đặc tả, đã đọc thử bằng tệp DB-IP thật (mục 1.3)
- [x] 4. Trình tự có nhánh lỗi (mục 1.4)
- [x] 5. Danh tính lấy từ đâu: không có. Bộ đọc nhận byte và địa chỉ, không biết nguồn hay người
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 1.5)
- [x] 7. Metric và log: không thêm; gói không ghi log
- [x] 8. Kế hoạch test (mục 1.6)
- [x] 9. Chuyển đổi từ mã hiện có: gói mới, không đổi gì
- [x] 10. Việc còn mở không chặn mã (mục 1.9)

## 1. Bộ đọc MMDB (ticket 14)

### 1.1 Phạm vi

**Mục tiêu:** `internal/enrich/mmdb` đọc tệp MMDB bản 24, 28 và 32 bit, tra một địa chỉ và lấy vài trường của bản ghi, mà một tệp hỏng hay cố ý xoắn không làm panic, treo hay ngốn RAM (T-09). Đây là phần dưới của INV-15: tệp hỏng thì mở lỗi, người gọi giữ tệp cũ.

**Không làm ở đây:** ghi trường vào sự kiện (ticket 15), tải và thay tệp khi đang chạy (ticket 16). Không kiểm cả tệp (mọi nút, mọi bản ghi) lúc mở.

### 1.2 Giao diện

```go
r, err := mmdb.Open("dbip-city-lite-2026-12.mmdb") // đọc cả tệp vào RAM, tối đa 512 MiB
r.Metadata()                                        // loại, ip_version, record_size, node_count, ngày dựng
rec, found, err := r.Lookup(netip.MustParseAddr("8.8.8.8"))
country, ok, err := rec.String("country", "iso_code") // đi tới đúng một giá trị, không giải mã phần còn lại
lat, ok, err := rec.Float("location", "latitude")
asn, ok, err := rec.Uint("autonomous_system_number")
all, err := rec.Decode()                              // cả bản ghi: map[string]any, []any, …
rec.Offset()                                          // vị trí bản ghi, dùng làm khoá bộ nhớ đệm (ticket 15)
```

`Reader` bất biến sau khi mở, nhiều goroutine dùng chung; đổi tệp là đổi cả con trỏ `*Reader` (ticket 16). Mọi chuỗi và byte trả ra đều được **chép**, để một chuỗi nằm trong sự kiện không giữ cả 120 MB của tệp cũ sau khi đổi.

### 1.3 Tệp, đã đọc thử

```text
[ cây tìm: node_count nút, mỗi nút hai bản ghi record_size bit ]
[ 16 byte 0 ]
[ phần dữ liệu ]
[ "\xab\xcd\xefMaxMind.com" ][ metadata: một map ]     ← dấu cuối cùng trong 128 KiB cuối
```

Đọc DB-IP Lite tháng 12/2026 ngày 30/12/2026: thành phố 125.263.009 byte, 14.026.094 nút, 28 bit; nhà mạng 9.732.632 byte, 1.174.225 nút, 24 bit. Cả hai `ip_version` 6, địa chỉ IPv4 nằm ở `::/96`.

### 1.4 Tra một địa chỉ

```text
Lookup(::ffff:8.8.8.8)
  Unmap                  → 8.8.8.8 (địa chỉ IPv4 viết dạng IPv6 tra như IPv4)
  nút bắt đầu            → ipv4Start: đi sẵn 96 lần bản ghi trái từ gốc lúc mở
  32 bit, mỗi bit một nút: bit 0 lấy bản ghi trái, bit 1 lấy bản ghi phải
    giá trị < node_count  → nút kế
    giá trị = node_count  → không có trong cơ sở dữ liệu
    giá trị > node_count  → vị trí dữ liệu = giá trị − node_count − 16
```

| Nhánh | Kết quả |
|---|---|
| Địa chỉ không hợp lệ (`netip.Addr{}`) | Lỗi |
| IPv6 thật trong tệp `ip_version` 4 | Không tìm thấy, không lỗi |
| Hết bit mà vẫn ở một nút | `ErrCorrupt` |
| Vị trí dữ liệu ngoài phần dữ liệu, kể cả 15 giá trị ngay sau `node_count` | `ErrCorrupt` |
| Khoá không có, hay đường đi qua thứ không phải map | `ok=false`, không lỗi |
| Giá trị cuối sai kiểu với hàm gọi | Lỗi |
| Chuỗi không phải UTF-8 | Lỗi: protobuf từ chối chuỗi như vậy, nên chặn ở đây |

Mở tệp kiểm: có dấu metadata; metadata giải mã được, không lặp khoá; `binary_format_major_version` là 2; `record_size` là 24, 28 hay 32; `ip_version` là 4 hay 6; cây cộng 16 byte nằm trước dấu metadata; 16 byte đó toàn 0. Metadata nằm cuối, nên **tệp bị cắt ở bất kỳ đâu đều mở lỗi**: đó là thứ ticket 16 dựa vào.

### 1.5 Trần

Đặc tả MMDB nhắc con trỏ lồng nhau có thể nở rất to, nên mỗi lần gọi (mở tệp, `Decode`, hay một lần lấy trường, gồm cả đường đi tới nó) có chung một bộ trần:

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Cỡ tệp | 512 MiB | `Open` lỗi, không đọc |
| Metadata | 128 KiB (dấu phải nằm trong đoạn này) | Lỗi mở |
| Độ sâu (map, mảng, con trỏ lồng nhau) | 512 | `ErrCorrupt` |
| Số giá trị giải mã hay nhảy qua | 65.536 | `ErrCorrupt` |
| Tổng số chỗ cấp trước cho mọi map và mảng | 65.536 | `ErrCorrupt` |
| Byte chữ và byte thô được chép | 2 MiB | `ErrCorrupt` |
| Con trỏ trỏ tới con trỏ | Không cho | `ErrCorrupt` |

Số giá trị và byte chép là số đặc tả gợi ý; bản ghi lớn nhất của DB-IP City chỉ vài trăm giá trị. Số phần tử khai trong map và mảng được kiểm với số byte còn lại, rồi trừ khỏi ngân sách chỗ cấp trước, **trước** khi cấp bộ nhớ. Phép kiểm đầu không đủ: giá trị chỉ bị trừ khi đọc tới, còn bộ nhớ cấp ngay theo lời khai. Đo ngày 30/12/2026 khi chưa có ngân sách: 400 map lồng nhau, mỗi map khai 60.000 phần tử, tệp 122 KB làm cấp 2.002 MiB. Độ sâu kiểm ở map và mảng là đủ, vì không được trỏ tới con trỏ nên mọi đường đệ quy đều đi qua chúng.

### 1.6 Test

| Kiểm | Tên |
|---|---|
| 30 địa chỉ, cả ba cỡ bản ghi, IPv4 và IPv6, so với kết quả do một bộ đọc khác ghi sẵn | `TestMMDB_Known` |
| Đọc hai bản ghi của một nút ở cả ba cỡ, gồm nửa byte giữa của bản 28 bit | `TestRecord_Layouts` |
| Con trỏ lồng nhau, vòng, con trỏ tới con trỏ, độ sâu đúng biên 512 | `TestMMDB_PointerDepth` |
| Trần số giá trị và byte, ở đúng biên | `TestMMDB_Limits` |
| Lời khai số phần tử lớn không kéo theo cấp phát lớn | `TestMMDB_DeclaredSizes`, `TestMMDB_Preallocation_T09` |
| Toàn bộ tệp hỏng của MaxMind: mỗi tệp đúng kết quả mong đợi | `TestMMDB_BadData` |
| Tệp cố ý nở to của MaxMind: dừng ở trần | `TestMMDB_Hostile` |
| Cắt tệp ở mọi vị trí: mở lỗi | `TestMMDB_Truncated` |
| Nhiều goroutine dùng chung | `TestReader_Concurrent` (`-race`) |
| Tệp bất kỳ không panic, không lặp vô hạn | `FuzzMMDB_T09` |

Tệp thử trong `testdata/maxmind/` lấy từ [MaxMind-DB](https://github.com/maxmind/MaxMind-DB) (Apache-2.0 hay MIT), kèm cả hai tệp giấy phép và ghi nguồn ở `testdata/maxmind/README.md`.

### 1.7 Đã đối chiếu

Ngày 30/12/2026, trên máy của ddevtk (i7-12700H, máy đang có việc khác):

- **Đối chiếu với một bộ đọc độc lập** (`maxminddb` 3.3.0 của Python, chỉ chạy ở máy này, không nằm trong repo): 200.000 địa chỉ IPv4 và IPv6 sinh ngẫu nhiên trên mỗi tệp DB-IP Lite tháng 12/2026. Nhà mạng tìm thấy 77.365, thành phố 186.150; không địa chỉ nào lệch.
- `BenchmarkLookup` (tra rồi lấy nước, tên thành phố, vĩ độ, kinh độ): 740 tới 810 ns trên tệp thành phố thật, 1,4 µs trên tệp thử của MaxMind; 224 B và 12 lần cấp phát. `Lookup` một mình không cấp phát.
- `FuzzMMDB_T09` chạy 120 giây rồi 90 giây, khoảng 8 triệu đầu vào, không lỗi.
- Cố ý làm hỏng mã ở 13 chỗ: 12 chỗ làm bài đỏ. Chỗ còn lại là phép kiểm độ sâu trong `follow`, hoá ra thừa nên đã bỏ.

### 1.8 Phương án đã loại

- **Thư viện có sẵn** (`oschwald/maxminddb-golang`): chín chắn hơn, nhưng ADR-0032 đã chốt tự viết. Không đọc mã của nó.
- **`mmap`:** tiết kiệm RAM giữa các tiến trình, nhưng tệp bị cắt khi đang đọc thì tiến trình nhận SIGBUS và chết. Cái mất: khoảng 130 MB mỗi `normalizer`, gấp đôi trong vài giây lúc đổi tệp.
- **Giải mã cả bản ghi mỗi lần tra:** đơn giản hơn, nhưng bản ghi thành phố của DB-IP mang tên quốc gia bằng mười ngôn ngữ, chỉ cần một.

### 1.9 Việc còn mở

- Số đo trên `Process` và bộ nhớ đệm theo `Offset` (phép thử 7) thuộc ticket 15.
- Kiểm "số dải giảm quá nửa" dùng `Metadata().NodeCount`, thuộc ticket 16.

## 2. Trang dashboard là tệp YAML (ticket 21)

### 2.0 Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` (mục 2.1)
- [x] 2. Phương án đã loại (mục 2.11)
- [x] 3. Hợp đồng đã chạy thử: ô đọc kho qua đúng đường của ô tìm kiếm (`query.Run`, tài khoản `siem_search`), đã chạy trên ClickHouse 26.8 từ giai đoạn 3A; tệp trang đọc bằng thư viện YAML đang dùng cho parser
- [x] 4. Trình tự có nhánh lỗi (mục 2.5)
- [x] 5. Danh tính lấy từ đâu: phiên đăng nhập hay khoá API của người xem; T-70 mới đã vào mô hình đe doạ (mục 2.6)
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 2.8)
- [x] 7. Metric và log (mục 2.9)
- [x] 8. Kế hoạch test (mục 2.10)
- [x] 9. Chuyển đổi từ mã hiện có (mục 2.12)
- [x] 10. Việc còn mở không chặn mã (mục 2.13)

### 2.1 Phạm vi

**Mục tiêu:** `internal/dashboard` đọc tệp trang, chạy mỗi ô như một câu tìm thường, dùng chung kết quả cho những người có cùng quyền, và trả kết quả qua REST. Giữ: quyền theo người **xem** (NFR-12, ca nano 16), trần của câu tìm (T-08), đường ghi không bị dashboard chiếm chỗ (NFR-17), mọi lượt xem có dòng kiểm toán (ADR-0020, T-07).

**Không làm ở đây:** vẽ hình và trang web (ticket 22), bốn trang có sẵn (ticket 23), trang người dùng tự tạo và bảng `dashboards` (ticket 58, 59), lưới ATT&CK (ticket 46), bảng gom sẵn (G3B-12: chỉ khi một trang quá 5 giây).

### 2.2 Tệp trang

Mỗi trang một tệp `content/dashboards/<id>.yaml`, nhúng vào binary (ADR-0032):

```yaml
id: dang-nhap                      # [a-z0-9-], trùng tên tệp
name: Đăng nhập
refresh: 60s                       # tuỳ chọn; bỏ trống là không tự làm mới; tối thiểu 60s
vars:
  - {name: may, label: máy, field: device.hostname}
panels:
  - title: Hỏng theo quốc gia
    viz: bar                       # number | line | bar | table | map
    query: class_uid=3002 status_id=2 device.hostname=$may | stats count() by src_endpoint.location.country
    size: {w: 6, h: 3}             # lưới 12 cột
```

Ví dụ trong kế hoạch (mục 3B.8) dùng `dst_endpoint.hostname` và `src_endpoint.location.country`; hai trường đó chưa có trong ngôn ngữ truy vấn. Máy ghi log hôm nay là `device.hostname`; cột quốc gia đến cùng ticket 15, nên chưa tệp nào dùng được nó.

`label` để trang viết "mọi máy" khi biến trống; bỏ thì dùng `name`. `viz: attack` thêm ở ticket 46 (LLD 13 mục 3.6): ô không có `query` hay `of`, web vẽ lưới độ phủ. Đọc chặt: khoá lạ, alias YAML, hai tài liệu trong một tệp, hay một câu không biên dịch được đều làm **tiến trình `api` không khởi động**, vì trang đi cùng binary nên lỗi của nó là lỗi của bản phát hành.

### 2.3 Biến: hằng đã phân tích, không nối chuỗi

`query.CompileWith(src, vars)` là `Compile` cộng thêm `$tên` ở vế phải của `=`. Ô tìm kiếm, luật và `siemctl` vẫn gọi `Compile`, nên với họ `$` vẫn là lỗi cú pháp: **cú pháp truy vấn của người dùng không đổi** (ADR-0033); `$tên` chỉ là phần của tệp trang (ADR-0032).

```text
câu trong tệp:  class_uid=3002 user.name=$ai | stats count()
vars = {ai: "a OR 1=1"}
  bộ tách từ   → class_uid = 3002 · user.name = $ai · | …        câu được tách TRƯỚC khi có giá trị
  bộ phân tích → $ai thành một hằng chuỗi "a OR 1=1"            không bao giờ được đọc lại như câu
  cây          → AND(class_uid=3002, user.name="a OR 1=1")
vars = {ai: ""}
  cây          → class_uid=3002                                 điều kiện bỏ hẳn: "mọi người"
```

Luật đặt `$`, kiểm trên cây sau khi phân tích: chỉ được làm **một toán hạng AND của bộ lọc sự kiện** (trước dấu `|` đầu tiên, hay `where` gộp được vào đó), và chỉ với `=`. Ở dưới `OR` hay `NOT` thì "bỏ điều kiện" đổi nghĩa câu, nên tệp bị từ chối. Mọi `$` trong câu phải được dùng đúng một chỗ như vậy; `$` ở chỗ khác là lỗi biên dịch, không bị hiểu thành chữ tìm.

Giá trị từ người xem: UTF-8, không ký tự điều khiển, tối đa 1 KiB, và phải là một hằng hợp lệ của trường mà biến khai (ví dụ biến địa chỉ IP nhận `abc` thì 400). Một dải `10.0.0.0/8` cho trường IP nghĩa là dải, đúng như ô tìm kiếm.

### 2.4 Một đường đọc

Ô tìm kiếm và ô dashboard đọc kho qua **cùng một kiểu**, `search.Reader`:

```text
search.Reader{Store, Limits}
  Read(ctx, người, plan, khoảng)
    → người có events.search?         không: lỗi access-lost
    → scopeOf(người)                  tập nguồn; nguồn audit chỉ khi có audit.read
    → query.Run(…, tập nguồn, Limits.Query), kho bận thì gửi lại, hạn Limits.Timeout
```

`search.Service` (ô tìm kiếm) và `dashboard` cùng đi qua nó, nên quyền, trần và cờ "chưa đủ" không thể lệch nhau. Khác duy nhất: ô tìm kiếm xếp hàng và cất kết quả trong PostgreSQL, ô dashboard giữ kết quả trong RAM của `api`.

### 2.5 Một lượt xem trang

```text
GET /v1/dashboards/dang-nhap?earliest=-24h&var.may=web1
 1. quyền events.search; trang có thật (404); biến và thời gian hợp lệ (400)
 2. ghi kiểm toán dashboard.view: trang, khoảng, biến, câu của từng ô       không ghi được → 503, không trả số
 3. mỗi ô: khoá = (câu dạng chuẩn, earliest, latest, múi giờ, dấu quyền)
      có kết quả mới hơn 30 s           → trả luôn
      có người đang tính đúng khoá này  → chờ chung kênh done của họ        ← gộp yêu cầu trùng
      chưa có ai                        → tính trong goroutine riêng
 4. chờ mọi ô, tối đa 10 s cho cả trang
      xong trong hạn   → done, hay failed kèm mã lỗi
      chưa xong        → có số cũ: stale kèm giờ của số đó; chưa có: pending
```

Việc tính **không** dùng context của yêu cầu: người xem đóng tab thì câu vẫn chạy tiếp và lượt sau dùng được. Nó chạy dưới context của dịch vụ, có hạn 60 s cả lúc chờ làn, và hạn `Limits.Timeout` cho câu. `Close` huỷ và chờ hết, **trước** khi đóng kho.

| Nhánh | Ô hiện |
|---|---|
| Câu chạm trần dòng, bộ nhớ, nhóm, ô thời gian | `failed` kèm mã; không kèm số cũ, vì số cũ tính trên dữ liệu ít hơn, dễ đọc nhầm là "vẫn thế" |
| Kho chết, quá giờ, hàng chờ đầy | Có số cũ: `stale` kèm giờ và mã lỗi; chưa có: `failed` |
| Một ô hỏng | Riêng ô đó; các ô khác vẫn có số |
| Lỗi lặp lại trong 30 s | Trả lại lỗi đã nhớ, không gửi kho thêm |
| PostgreSQL chết | 503: không kiểm toán được thì không đọc, giống câu tìm |

**Làn nền:** mỗi tiến trình `api` chạy cùng lúc nhiều nhất `Limits.Running − 1` câu của dashboard (một máy: 1, cụm: 3). Tài khoản `siem_search` cho 4 câu cùng lúc ở kiểu một máy: 2 của ô tìm kiếm, 1 của dashboard, còn 1 cho trang xem sự kiện.

### 2.6 Quyền, kiểm toán, đe doạ

- Kết quả được cất theo **dấu quyền** `query.Sources.Key()`, dựng từ đúng tập nguồn mà kho nhận. Hai người cùng dấu thì cùng kết quả; người bị thu quyền có dấu khác ngay ở yêu cầu kế.
- Kiểm toán ghi **mỗi lượt xem trả số**, kể cả lượt tự làm mới (`auto: true`), kèm câu của từng ô: đó là "ghi cả câu tìm kiếm" của ADR-0020, và nó nói được ai đã xem gì lúc nào. Cái mất: một màn hình treo trang tự làm mới 60 giây tạo 1.440 dòng mỗi ngày.
- **T-70:** đọc sự kiện ngoài quyền, hay làm cạn kho, qua trang dashboard: kết quả dùng chung bị trả cho người khác quyền; giá trị biến đổi nghĩa câu; nhiều giá trị biến khác nhau làm phình bộ nhớ đệm và hàng chờ.

### 2.7 REST

```text
GET /v1/dashboards          → {"dashboards":[{"id","name","vars":[…],"panels":3}]}
GET /v1/dashboards/{id}     tham số: earliest (-24h), latest (now), var.<tên>
  → {"id","name","earliest","latest","refresh_seconds",
     "vars":[{"name","label","field","value"}],
     "panels":[{"title","viz","size":{"w","h"},"query","state":"done|stale|pending|failed",
                "columns":[…],"rows":[[…]],"at","from","to","partial":[…],"error":{"code","detail"}}]}
```

Cả hai cần `events.search`. Tham số lạ hay lặp là 400. Hợp đồng theo luật của REST (LLD 08): thêm trường được, đổi hay bỏ thì sang `/v2`.

### 2.8 Trần

| Trần | Giá trị | Chạm thì |
|---|---|---|
| Tệp trang | 64 KiB | Không khởi động |
| Ô, biến một trang | 20, 10 | Không khởi động |
| Tự làm mới | từ 60 s | Không khởi động |
| Câu một ô | 8 KiB, 25 lệnh (trần của `query`) | Không khởi động |
| Giá trị biến | 1 KiB | 400 |
| Dòng giữ cho một ô | 1.000 | Cắt, cờ `stored-rows` |
| Một trang chờ số | 10 s | `stale` hay `pending` |
| Một lần tính, cả chờ làn | 60 s | `failed`, mã `limit-time` |
| Lần tính đang chờ và đang chạy, một tiến trình | 100 | Ô mới nhận `busy`, không tạo goroutine |
| Kết quả được cất | 256 mục, 32 MiB | Bỏ mục cũ nhất |
| Số cũ được giữ | 1 giờ | Bỏ |
| Kết quả còn mới | 30 s | Tính lại; ngắn hơn nhịp làm mới nhỏ nhất, để lượt làm mới luôn có số mới |

### 2.9 Metric, log

`siem_dashboard_panel_runs_total{result}` (done, failed), `siem_dashboard_panel_seconds`, `siem_dashboard_cache_total{how}` (hit, join, miss), `siem_dashboard_cache_bytes`. Lỗi nội bộ (không phải trần hay kho chết) ghi ERROR kèm mã trang và số thứ tự ô; **không** ghi câu, biến hay kết quả.

### 2.10 Test

| Kiểm | Tên |
|---|---|
| `a OR 1=1`, `"`, `\`, `\|`, ngoặc, `*`, xuống dòng: cây vẫn đúng một phép `=` với đúng chuỗi đó, in ra rồi đọc lại được | `TestDashboard_VarIsLiteral`, `FuzzCompileWith_T70` |
| `$` dưới OR, NOT, sau stats, với phép khác, trong câu gọi bằng `Compile` | `TestCompileWith` |
| Admin và người bị giới hạn nguồn nhận số khác nhau; người không có `audit.read` không đếm nguồn `audit`; không dùng chung kết quả | `TestDashboard_ViewerRights` |
| Hai người cùng mở: kho chỉ chạy một câu cho mỗi ô | `TestDashboard_Coalesce` (`synctest`) |
| Một ô lỗi; kho chậm hiện số cũ kèm giờ; kho chết; quá hàng chờ; `Close` giữa chừng | `TestDashboard_PanelErrors`, `TestDashboard_Stale`, `TestDashboard_Close` |
| Tệp trang sai từng kiểu | `TestLoad` |
| Kiểm toán hỏng thì không chạy câu nào | `TestDashboard_AuditFirst` |
| Đường mới bị từ chối khi thiếu quyền | `TestRoutes_EveryRouteDenied` |

### 2.11 Phương án đã loại

- **Mỗi ô tạo một câu tìm trong `search.Service`:** có sẵn kiểm toán và cất kết quả, nhưng một trang 20 ô vượt trần 10 câu chờ của một người, mỗi lượt làm mới thêm 20 dòng vào `searches`, và kết quả là của riêng từng người nên không dùng chung được.
- **Thay `$tên` bằng chuỗi đã thoát ngoặc trong chữ của câu:** ít mã hơn, nhưng là nối chuỗi: một lỗi trong hàm thoát là chèn được điều kiện (ADR-0032 cấm).
- **`singleflight` của `golang.org/x/sync`:** kế hoạch chọn tự viết để học; map kênh chờ chỉ vài chục dòng và cần thêm bộ nhớ kết quả mà thư viện đó không có.
- **Cất theo khoảng giờ làm tròn thay vì theo `-24h`:** thêm một phép làm tròn mà không tăng độ tươi.
- **Kiểm toán một lần mỗi phiên hay mỗi giờ:** ít dòng hơn, nhưng mất câu trả lời "ai còn đang xem lúc 3 giờ sáng".
- **Tính trong context của yêu cầu:** một người đóng tab làm hỏng kết quả mọi người đang chờ chung.

### 2.12 Chuyển đổi

Thêm mới. `search.Service` đổi phần chạy câu sang `search.Reader`, hành vi giữ nguyên (bài test của `search` giữ). Không migration.

### 2.13 Việc còn mở, không chặn mã

**Số đo G3B-12 (30/12/2026)**, `make bench-dashboard`: trang tám ô (bốn ô số, một đường theo giờ, một cột, hai bảng top 10), khoảng 24 giờ, dữ liệu sinh theo bốn dạng log của `loggen`, làn 1 như kiểu một máy, ba lượt mở lạnh.

| Sự kiện trong 24 giờ | Mở lạnh | Mở lại trong 30 giây | Ô chậm nhất |
|---|---|---|---|
| 1 triệu (khoảng 12 mỗi giây) | 1,0 tới 1,5 giây | dưới 1 mili giây | 0,17 giây |
| 10 triệu (khoảng 116 mỗi giây) | 5 tới 12 giây | dưới 1 mili giây | 4,0 giây (đếm người dùng khác nhau) |

Đọc số này với ba điều: máy đo (20 nhân) lúc đó chạy cả việc khác, tải trung bình 20 tới 70, nên số ở 10 triệu dao động gấp đôi và phải đo lại lúc máy rảnh; trần tài khoản tìm là của lab, rộng hơn kiểu một máy; lượng lớn hơn 10 triệu chưa đo. Ngưỡng của G3B-12 là 5 giây: ở cỡ 10 triệu sự kiện mỗi ngày trang này có thể đã quá, tức điều kiện làm bảng gom có thể đã đạt. Đó là việc riêng, ddevtk quyết sau khi đo lại.

Còn lại:

- Nhiều bản `api` thì mỗi bản cất riêng, nên kho chạy tối đa một câu mỗi ô **mỗi bản**. Dùng chung giữa các bản là việc của lúc đo thấy cần.
- Đổi vai trò của người đang xem có hiệu lực ngay (dấu quyền đổi); xoá nguồn thì kết quả cũ sống tối đa 30 s.

## 3. Trang web và hình SVG (ticket 22)

### 3.0 Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx` và `NFR-xx` (mục 3.1)
- [x] 2. Phương án đã loại (mục 3.9)
- [x] 3. Hợp đồng đã chạy thử: hình và trang đi qua `html/template` và CSP đang chạy của web; đường biên là tệp Natural Earth v5.1.2 đã đổi và đọc lại (mục 3.6)
- [x] 4. Trình tự có nhánh lỗi (mục 3.3)
- [x] 5. Danh tính lấy từ đâu: cookie phiên, đúng như mọi trang; lượt tự làm mới không tính là người đang dùng (mục 3.3)
- [x] 6. Mọi trần có số và hành vi khi chạm (mục 3.7)
- [x] 7. Metric và log: không có metric mới; lượt xem đã đếm ở mục 2.9
- [x] 8. Kế hoạch test (mục 3.8)
- [x] 9. Chuyển đổi từ mã hiện có (mục 3.10)
- [x] 10. Việc còn mở không chặn mã (mục 3.11)

### 3.1 Phạm vi

**Mục tiêu:** trang danh sách và trang của một dashboard; năm kiểu vẽ (`number`, `line`, `bar`, `table`, `map`) dựng ở máy chủ, đọc được khi tắt JavaScript; bấm vào một nhóm mở ô tìm kiếm với đúng câu đã lọc. Giữ T-04 (chữ trong log chỉ ra trang qua `html/template`), CSP không `unsafe`, ADR-0019.

**Không làm ở đây:** các trang có sẵn (ticket 23), lưới ATT&CK (ticket 46), trang người dùng tự tạo (ticket 58, 59), phóng to, kéo thả hay chọn khoảng bằng chuột.

### 3.2 Ai vẽ

`internal/web` vẽ: nó nhận bảng của mỗi ô (`api.DashboardResult`), tính toạ độ bằng Go, và một mẫu `html/template` viết các thẻ SVG (ô `table` là bảng HTML thường). `dashboard` không sinh HTML: muốn đưa một chuỗi SVG sang web thì phải ép sang `template.HTML`, thứ `golangci-lint` cấm, và chữ trong log sẽ tự thoát bằng tay ở hai nơi. `web` vẫn không import `dashboard`; kiểu đi qua bí danh trong `api` (kien-truc 3.3 không đổi).

### 3.3 Đường và trình tự

```text
GET /dashboards              events.search   danh sách trang
GET /dashboards/{id}         events.search   trang: form khoảng giờ và biến, rồi các ô
GET /dashboards/{id}/panels  events.search   riêng phần các ô, cho lượt tự làm mới (Passive)
```

1. Đọc tham số bằng cùng hàm với REST (`earliest`, `latest`, `var.<tên>`); lạ hay lặp thì 400.
2. `View` kiểm toán rồi trả số (mục 2.5). `/panels` đặt `Auto`, nên dòng kiểm toán ghi `auto: true`, và nó không kéo dài phiên.
3. Lỗi: không có trang 404; tham số sai 400 kèm câu nói sai gì; không ghi được kiểm toán 503; lỗi của một ô nằm trong ô đó.
4. JavaScript (`app.js`) hỏi lại `/panels` sau `refresh` của trang, hay sau 5 giây khi còn ô đang tính; không còn gì để chờ thì thôi. Khoảng chờ đi trong `data-next` của phần vừa nhận. Tab bị che thì không hỏi; "Bảng số" đang mở vẫn mở sau khi thay. Không có JavaScript thì tải lại trang.

### 3.4 Năm kiểu vẽ

| `viz` | Bảng cần có | Vẽ |
|---|---|---|
| `number` | đúng một dòng | Ô đầu tiên, chữ lớn, hình rộng cố định. Trống thì **"chưa đo"**, không phải 0 |
| `number` có `of: <cột>` | một dòng, cột đầu là phần, cột `of` là tổng | `12,5%` kèm `5 / 40`. Tổng bằng 0 hay trống thì "chưa đo" |
| `line` | cột `time` rồi 1 tới 8 cột số | Mỗi cột một đường 2px; ô trống là chỗ đứt, không vẽ xuống 0. Chấm kèm `<title>` hiện khi rê chuột; điểm đơn độc thì luôn hiện. Chú giải khi từ hai đường. Kèm "Bảng số" mở được |
| `bar` | cột nhãn rồi cột số | Cột ngang, gốc vuông đầu tròn, theo thứ tự của câu, 20 dòng đầu; số đứng cạnh cột; số dòng còn lại ghi bên dưới |
| `table` | bất kỳ | Bảng HTML, 50 dòng đầu. Cột `percent` của `top`, `rare` bị bỏ: bảng không mang tổng, mà tỉ lệ nào cũng phải kèm cỡ mẫu |
| `map` | cột mã nước ISO 3166 hai chữ rồi cột số | Bản đồ tô 4 bậc của một màu theo thang log, có thang màu ghi 1 tới số lớn nhất; nước không có trên bản đồ và nhóm không rõ nước ghi bên dưới. Kèm "Bảng số" |

Bảng không hợp kiểu vẽ (thiếu cột, ô không phải số) thì ô đó nói vậy, không đoán. Ô `bar`, `table`, `line` không có gì để vẽ ghi "Không có sự kiện nào khớp trong khoảng này."; ô `map` ghi thêm rằng nước đến từ tệp GeoIP và địa chỉ nội bộ không có nước. `timechart … by` không khớp gì chỉ trả cột `time`, và đó là "không có gì", không phải câu sai.

**Màu.** Tám màu phân loại cố định, gán theo tên đường đã xếp, nên hai đường đổi hạng giữa hai lượt không đổi màu cho nhau; cột "khác" của `timechart` màu xám. Dãy màu, và thang một màu của bản đồ, đã qua bộ kiểm độ tách cho người mù màu ở cả nền sáng lẫn tối. Chữ luôn mang màu chữ của trang. Vì vài màu tương phản thấp trên nền sáng, hình đường và bản đồ luôn có chú giải bằng chữ và bảng số.

**Cỡ.** Một cột lưới là 85 đơn vị `viewBox`, xấp xỉ bề rộng thật trên trang 70rem, nên chữ trong mọi ô hiện gần cùng cỡ. Màn hình dưới 40rem: hình `bar`, `line` giữ ít nhất bốn phần năm cỡ vẽ và cuộn ngang trong khung của nó.

`of` là khoá mới của tệp trang: chỉ đi với `viz: number`, và lúc nạp trang câu được chạy trên kho rỗng để chắc cột đó có. Đây là cách duy nhất dashboard biết một số là tỉ lệ: nó không đoán từ tên cột hay từ phép chia trong `eval`. Một cột tỉ lệ người viết tự tính trong bảng thì người viết tự để cỡ mẫu cạnh nó.

### 3.5 Bấm vào một nhóm

`query.Drill(plan, cột, giá trị, từ, tới)` dựng cây (bộ lọc của ô, thêm `cột = giá trị`, hai mốc đúng khoảng đã đếm), in ra rồi biên dịch lại và đòi đúng điều kiện đó; giá trị do người gửi log đặt không đổi được nghĩa câu. Liên kết là `/search?q=…`: ô tìm kiếm mở với câu điền sẵn, người xem bấm "Tìm", và câu chạy theo quyền của chính họ.

Chỉ có liên kết khi câu ra đúng sự kiện của nhóm: `stats ... by`, `top` hay `rare`, không có lệnh nào trước đó, sau đó chỉ `sort`, `head`, `tail`, `where`, `table`, `fields`, `dedup`, và giá trị khác rỗng. Ở `bar` và `map`, câu còn phải gom theo đúng một trường và con số là phép đếm sự kiện thường (`count()`), để số trên hình khớp số sự kiện mở ra. Giá trị trông như số ở trường chữ được so theo số (`007` khớp `7`), nên câu mở ra có thể nhiều hơn nhóm.

### 3.6 Đường biên

`internal/web/world110.txt`, sinh bằng `go run internal/web/genworld.go <geojson>` từ `ne_110m_admin_0_countries.geojson` của Natural Earth v5.1.2 (phạm vi công cộng). Mỗi dòng: mã ISO, tên tiếng Việt, đường vẽ theo phép chiếu phẳng kinh vĩ độ, làm tròn 0,1 độ, bỏ Nam Cực. Tỉ lệ 1:110 triệu không có nước rất nhỏ (Singapore, Hồng Kông): số của chúng hiện ở danh sách dưới bản đồ, không mất.

### 3.7 Trần

| Thứ | Trần | Khi chạm |
|---|---|---|
| Đường trong một ô `line` | 8 | Ô nói câu có quá nhiều đường và bảo thêm `limit` (`limit=7` cho 7 đường và "khác") |
| Ô thời gian có chấm rê được | 100 | Chỉ còn đường và những điểm đơn độc |
| Cột của `bar` | 20 | Ghi số dòng còn lại |
| Dòng của `table` | 50 | Ghi số dòng còn lại |
| Dòng của "Bảng số" kèm `line`, `map` | 200 (`line` giữ ô mới nhất) | Ghi số dòng còn lại |
| Nhãn cột trong hình | theo chỗ trống, nhiều nhất 33 chữ | Cắt bằng "…", đủ chữ ở `<title>` |

Một bảng quá 1.000 dòng đã bị cắt ở `dashboard` (mục 2.8). Với `timechart`, từ ticket này giữ 1.000 ô **mới nhất**: cắt đuôi là mất đúng phần gần hiện tại.

### 3.8 Kế hoạch test

| Test | Giữ điều gì |
|---|---|
| `TestSVG_Escape_T04` | Tên máy `<script>` ra chữ ở nhãn, `<title>`, ô bảng, ô nhập; liên kết được mã hoá URL; ký tự đảo chiều hiện thành mã |
| `TestPanel_SampleSize` | Tỉ lệ kèm `phần / tổng`; tổng 0 và ô trống ghi "chưa đo" |
| `TestDashboard_FiveViz` | Một trang thử đủ năm kiểu vẽ, chạy qua `dashboard` thật |
| `TestDrawPanel_Empty` | Ô không có gì để vẽ nói vì sao |
| `TestDrawPanel_Geometry`, `TestDrawPanel_Problems`, `TestDrawPanel_DrillOnlyCounts`, `TestDrawLine_Colors`, `TestNiceCeil`, `TestWorld` | Toạ độ, chỗ đứt, câu báo khi bảng không vẽ được, màu theo tên, tệp đường biên |
| `TestDrill`, `FuzzDrill_T70` | Câu khi bấm ra đúng một điều kiện thêm, với mọi giá trị; không viết được thì không có liên kết |
| `TestWeb_CSPOnEveryRoute_T04` | Ba đường mới qua cùng phép kiểm CSP, không `style=` hay `<script>` viết trong trang |

### 3.9 Phương án đã loại

- **Thư viện vẽ bằng JavaScript.** Cần script lớn từ ngoài hay nhúng, trang trắng khi tắt script, và giá trị từ log đi vào DOM qua mã không kiểm được bằng `html/template`.
- **`<img>` trỏ tới một đường trả tệp SVG.** Mỗi ô thêm một yêu cầu và một lần kiểm toán, liên kết trong hình không bấm được.
- **Ảnh PNG.** Mất `<title>`, liên kết và chế độ tối.

### 3.10 Chuyển đổi

Thêm trang, không đổi trang cũ; `app.js` nhận thêm khoảng chờ do trang khai, trang cảnh báo vẫn 15 giây như cũ.

### 3.11 Việc còn mở

- Chưa thử trên điện thoại thật và trình đọc màn hình; mới chụp bằng Chrome không giao diện ở bề rộng 1280 và 500, sáng và tối.
- Trên màn hẹp, hình đường cuộn ngang và mở ra ở đầu cũ nhất: muốn thấy phần mới nhất phải cuộn.
- Trang tự làm mới không giữ phiên sống: màn hình treo sẽ về trang đăng nhập khi phiên hết hạn, như trang cảnh báo.
- Ô `map` chờ trường quốc gia của ticket 15.

## 4. Bốn trang đi kèm (ticket 23)

### 4.0 Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu (mục 4.1)
- [x] 2. Phương án đã loại (mục 4.5)
- [x] 3. Hợp đồng đã chạy thử: mọi câu chạy trên ClickHouse với dữ liệu `loggen` (mục 4.4)
- [x] 4. Trình tự có nhánh lỗi: như mục 2.5
- [x] 5. Danh tính lấy từ đâu: như mục 2.6
- [x] 6. Mọi trần có số: như mục 2.8; câu xếp hạng tự cắt bằng `head`
- [x] 7. Metric và log: không thêm
- [x] 8. Kế hoạch test (mục 4.4)
- [x] 9. Chuyển đổi: chỉ thêm tệp và hai khoá tuỳ chọn của tệp trang
- [x] 10. Việc còn mở không chặn mã (mục 4.6)

### 4.1 Phạm vi

**Mục tiêu:** cài xong mở web là có bốn trang trả lời câu hỏi đầu ca trực (ADR-0032). **Không làm ở đây:** trang mạng và Windows (ticket 46), trang tự tạo (ticket 58, 59).

### 4.2 Bốn trang

| `id` | Trả lời | Biến |
|---|---|---|
| `tong-quan` | Có log không, từ nguồn nào, loại gì, địa chỉ nào ồn nhất, từ nước nào | không |
| `dang-nhap` | Bị thử ở đâu, tài khoản nào, ai đã vào được | `may`, `ai` |
| `may-chu-web` | Lượng yêu cầu, tỉ lệ 5xx và 401/403, ai gọi nhiều, đường dẫn nào trả 404 | `may` |
| `nguon-log` | Nguồn nào gửi bao nhiêu, parser nào đọc, dòng nào đọc không được | không |

Cả bốn tự làm mới 60 giây. Tệp trang thêm hai khoá tuỳ chọn `author`, `license`; trang trong `content/` buộc phải có `license` (F-22, [LLD 11c mục 3.4](11c-tep-luat-va-git.md)).

### 4.3 Câu của một ô đi kèm

- Câu gom mà số nhóm không có trần (địa chỉ, tài khoản) kết thúc bằng `sort -count | head N`. Không có `head` thì bảng quá 1.000 dòng và trang ghi "chưa đủ" mãi (mục 2.8).
- Câu gom theo một trường có thể trống lọc `trường=*` trước, để nhóm trống không chiếm hàng đầu.
- Tỉ lệ viết bằng `of`, không chia trong `eval`.

### 4.4 Test

`TestBuiltinDashboards` (integration): sinh 23 giờ nhiễu nền của bốn nguồn `loggen` cộng ba đợt mỗi kịch bản, cho qua parser đi kèm, nạp vào ClickHouse bằng đúng `row.Decode` của `event-sink`, rồi mở bốn trang qua `dashboard.Service` và `search.Reader`. Đòi mỗi ô `done`, không cờ, và **có số** (ô số khác 0, ô đường có ít nhất một điểm khác 0, ô khác có dòng), trừ các ô nêu tên kèm lý do trong `mayBeEmpty`: ba bản đồ, vì bài không nạp tệp GeoIP. Ô `map` còn phải đọc trường GeoIP để trang ghi công DB-IP.

Trong bài, mỗi loại log là một nguồn với parser hợp nó: Sysmon và sự kiện `Security` của `loggen` là XML nên đi qua `windows`, dòng `sudo` của kịch bản đi qua `linux-auth`; tường lửa (CEF) đi qua `syslog5424` vì chưa parser đi kèm nào đọc CEF.

### 4.5 Phương án đã loại

- **Chạy bài trên kho giả trong RAM.** Nhanh hơn, nhưng không chạy câu SQL mà kho dịch ra, là chỗ một câu hợp lệ có thể vẫn hỏng.
- **Chỉ đòi ô không lỗi.** Một câu gõ sai giá trị, hay một parser đổi tên trường, vẫn "xong" với số 0.
- **Một trang cho mỗi nguồn log.** Người mới cài không biết mở trang nào trước.

### 4.6 Việc còn mở

- Nguồn im lặng hẳn không hiện ở `nguon-log` (câu tìm chỉ thấy sự kiện đã tới); trang Sức khoẻ giữ việc đó.
- Người cài khai một nguồn chung cho nhiều dạng log thì các trang web và đăng nhập không thấy gì: mỗi nguồn chỉ có một parser.
