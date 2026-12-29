# LLD 11d. GeoIP vào sự kiện và thay tệp khi đang chạy (ticket 15, 16)

**Trạng thái:** đủ tiêu chí, làm theo uỷ quyền ngày 27/12/2026 (LLD do Claude viết).

**Thuộc giai đoạn:** [giai đoạn 3B](../ke-hoach/giai-doan-3b.md), đợt A, mục 3B.3, câu G3B-6. **Nền:** bộ đọc MMDB ở [LLD 11b](11b-mmdb-va-dashboard.md) mục 1. **ADR:** [0032](../adr/0032-cai-xong-la-dung-duoc.md), [0036](../adr/0036-hop-dong-khop-va-canh-bao.md) mục 4.

## Tiêu chí đủ thiết kế

- [x] 1. Mục tiêu, không phải mục tiêu, `INV-xx`, `NFR-xx` (mục 1)
- [x] 2. Phương án đã loại (mục 9)
- [x] 3. Hợp đồng đã chạy thử: đọc hai tệp DB-IP Lite tháng 12/2026 bằng bộ đọc của ticket 14, và hỏi đầu `HEAD` hai địa chỉ tải (mục 2)
- [x] 4. Trình tự có nhánh lỗi (mục 4, 6)
- [x] 5. Danh tính lấy từ đâu: không có. Vị trí suy từ địa chỉ IP trong sự kiện, chỉ `normalizer` ghi (mục 3.3)
- [x] 6. Trần có số và hành vi khi chạm (mục 7)
- [x] 7. Metric và log (mục 8)
- [x] 8. Kế hoạch test (mục 10)
- [x] 9. Chuyển đổi từ mã hiện có (mục 11)
- [x] 10. Việc còn mở, không chặn mã (mục 12)

## 1. Phạm vi

**Mục tiêu:**

- `normalizer` tra `src_endpoint.ip` và `dst_endpoint.ip`, ghi nước, thành phố, toạ độ, số hiệu và tên nhà mạng vào sự kiện (ticket 15).
- Tệp được thay khi đang chạy, tải mỗi tháng (tắt được), hỏng thì giữ tệp cũ và báo (ticket 16).
- INV-15: tệp thiếu, hỏng hay tải lỗi thì log vẫn vào kho, chỉ thiếu vị trí.

**Không làm:**

- Ghi lại vị trí cho sự kiện đã vào kho (TD-81).
- Vị trí cho tín hiệu (Detection Finding) do `jobs` dựng, và cho bản sao kiểm toán (TD-81).
- Ghép IP xấu lúc chuẩn hoá: đó là việc của bảng tra (ADR-0032).

## 2. Hợp đồng đã chạy thử (30/12/2026)

```text
dbip-city-lite-2026-12.mmdb  DBIP-City-Lite                       14.026.094 nút, 28 bit, dựng 2026-12-01 02:42 UTC
dbip-asn-lite-2026-12.mmdb   DBIP-ASN-Lite (compat=GeoLite2-ASN)   1.174.225 nút, 24 bit, dựng 2026-12-01 02:43 UTC

8.8.8.8      city.names.en=Mountain View  country.iso_code=US  location.latitude=37.422  .longitude=-122.085
             autonomous_system_number=15169  autonomous_system_organization=Google LLC
10.0.0.1, 100.64.0.1, 203.0.113.7, 0.0.0.0: không có bản ghi

https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz  → 200, 59.488.534 byte, không chuyển hướng
https://download.db-ip.com/free/dbip-asn-lite-2027-01.mmdb.gz   → 404 (tháng chưa phát hành)
```

## 3. Hợp đồng

### 3.1 Cột của `siem.events` (migration 0009, chỉ thêm)

```sql
src_city String LowCardinality, src_asn UInt32, src_as_org LowCardinality(String),
src_lat Nullable(Float32), src_lon Nullable(Float32),          -- thiếu là NULL; 0,0 là một điểm có thật
dst_country, dst_city, dst_asn, dst_as_org, dst_lat, dst_lon,  -- như trên
geo_version LowCardinality(String)                             -- "dbip-2026-12"
```

`src_country` đã có từ trước. `geo_version` chỉ khác rỗng khi có ít nhất một trường lấy từ GeoIP; thành phố và nhà mạng cùng bản thì ghi một lần, khác bản (một tệp cập nhật hỏng) thì ghi cả hai, `dbip-2026-12,dbip-2026-11`.

`Columns` của protobuf thêm số 20 tới 31. Chừa 13 tới 19 vì có người đang thêm trường HTTP vào cùng message.

### 3.2 OCSF

```json
"src_endpoint": {"ip":"8.8.8.8",
  "location": {"city":"Mountain View","country":"US","lat":37.422,"long":-122.085},
  "autonomous_system": {"number":15169,"name":"Google LLC"}}
```

### 3.3 Ai được ghi

Chỉ `normalizer`. Bảng trường đích của parser (`decl/targets.go`) không có `location` hay `autonomous_system`, và hàm làm giàu xoá hai trường đó trước khi ghi, nên một dòng log không tự khai được mình ở đâu (T-19).

`columns()` trước đây không điền `dst_ip`, `dst_port` dù parser ghi được `dst_endpoint.ip`. Sửa luôn: không sửa thì IP đích không có cột để tra và để tìm.

### 3.4 Trường của câu tìm

Thêm `src_endpoint.location.country`, `.city`, `src_endpoint.autonomous_system.number`, `.name`, và bốn trường `dst_` tương ứng. `number` bằng 0 nghĩa là không có. Toạ độ không thành trường tìm (ngôn ngữ chỉ có số nguyên); trang sự kiện hiện nó ở mục "Khác", cùng `geo_version`.

Cột mặc định của câu danh sách **không đổi**. Muốn thấy trong bảng thì gọi tên: `... | table src_endpoint.location.country, src_endpoint.autonomous_system.number`.

### 3.5 Cấu hình

```yaml
enrich:
  geoip:
    download: false   # tải mỗi tháng; `siemctl install` ghi true và nói rõ
    url: https://download.db-ip.com/free
    city_file: ""     # tệp của bạn (MaxMind); trống là <state_dir>/geoip/dbip-city-lite.mmdb
    asn_file: ""      # như trên, dbip-asn-lite.mmdb
```

Đã khai `city_file` thì siem-go **không bao giờ** tải đè lên tệp đó. `url` phải là `https`, không mang người dùng, tham số hay `#`; câu lỗi không lặp lại địa chỉ.

`siemctl install -no-geoip-download` và `deploy/single/setup.sh --no-geoip-download` ghi `download: false`. Cờ chỉ có tác dụng lúc `siem.yaml` được sinh; gõ ở lần sau thì được báo là không đổi gì. `single-check.sh` và `single-daily-check.sh` dùng cờ này.

Mặc định trong mã là tắt, và bộ cài bật: chạy thử, lab và CI không tự gọi ra Internet, còn bản cài thật thì tải mỗi tháng và được nói rõ lúc cài (G3B-6). Cái mất: bản cài đã có từ trước không tự tải cho tới khi thêm `download: true`; trang sức khoẻ báo thiếu tệp và chỉ cách.

### 3.6 Ghi công nguồn dữ liệu

DB-IP Lite theo CC BY 4.0: trang hiện vị trí hay nhà mạng phải có liên kết tới db-ip.com. Ba trang hiện một đoạn chú thích chung:

| Trang | Khi nào hiện |
|---|---|
| Sự kiện | `geo_version` khác rỗng |
| Kết quả câu tìm | Câu đọc một trường ở mục 3.4 (`Plan.ReadsGeo`): điều kiện, lệnh, khoá gom, phép đếm hay cột in ra |
| Dashboard | Kế hoạch của một ô, sau khi thế biến, đọc một trường đó |

Chú thích nói cả hai điều: số là ước lượng từ tệp GeoIP, và nguồn mặc định là DB-IP. Người trỏ cấu hình vào tệp MaxMind của mình vẫn thấy câu này.

## 4. Lúc chuẩn hoá

```text
build(envelope, event của parser)
  cột = columns(event)                      → src_ip, dst_ip dạng 16 byte
  locate(event, cột):
    xoá location, autonomous_system của hai đầu
    với mỗi đầu có IP:
      enrich.Public(ip)?                    nội bộ, loopback, link-local, CGNAT, 0/8, 240/4 → không tra
      snapshot := con trỏ hiện hành          → nil: bỏ qua
      thành phố: cây → vị trí bản ghi → nhớ đệm theo vị trí → (trượt) giải mã nước, thành phố, toạ độ
      nhà mạng:  cây → vị trí bản ghi → nhớ đệm → (trượt) giải mã số hiệu, tên
      có gì thì ghi vào cột và OCSF, ghi geo_version
  marshal(event)
```

| Nhánh lỗi | Kết quả |
|---|---|
| Không cấu hình, hay không có tệp | Trường trống, sự kiện đi tiếp (INV-15) |
| Bản ghi hỏng giữa tệp (`ErrCorrupt` lúc tra) | Trường trống, đếm `siem_geoip_lookup_errors_total` |
| Nước không phải hai chữ A–Z, `ZZ`; toạ độ không hữu hạn hay ngoài khoảng; số hiệu quá 32 bit | Bỏ trường đó |
| Tên thành phố, tên nhà mạng dài hơn 256 byte | Cắt ở ranh giới ký tự |
| Chuỗi không phải UTF-8 | Bộ đọc MMDB coi là tệp hỏng: lần tra đó để trống loại đó và được đếm, sự kiện vẫn đi tiếp |

**Nhớ đệm.** Đo ngày 30/12/2026, trước khi viết mã: `Process` một dòng sshd khoảng 12 µs, còn tra và giải mã bốn trường trên tệp thành phố thật khoảng 800 ns, tức quá 5% khi có hai IP. Vì vậy mỗi bản chụp giữ một bộ nhớ đệm không khoá, 8.192 ô mỗi tệp, khoá là vị trí bản ghi (ticket 14, `Record.Offset`). Ô trùng thì bản mới đè bản cũ. Đổi tệp thì bản chụp mới có bộ đệm mới, nên không bao giờ trả giá trị của tệp cũ.

**Đo sau khi viết** (`BenchmarkProcess_GeoIP` với tệp DB-IP thật, i7-12700H, một lõi, máy đang tải nặng nên chạy xen kẽ 25 lượt và so trung vị): một địa chỉ công khai thêm khoảng 1 µs vào `Process` khoảng 10 µs, tức **8 tới 12%, trên mốc 5%** của ticket dù đã có bộ nhớ đệm. Tra hai tệp chỉ khoảng 0,3 µs (`BenchmarkLookup`, không cấp phát); khoảng 0,65 µs còn lại là ghi thêm `location` và `autonomous_system` vào `ocsf_json`, là chính dữ liệu ticket yêu cầu nên không cắt được. Trúng và trượt bộ nhớ đệm chênh nhau dưới mức nhiễu của phép đo này. Dòng không có địa chỉ công khai gần như không tốn thêm gì.

## 5. Gói và chiều phụ thuộc

| Gói | Làm gì | Gọi mạng |
|---|---|---|
| `enrich` | Mở hai tệp, thay khi đổi, tra một địa chỉ | Không |
| `geoupdate` (mới) | Tải tệp DB-IP, kiểm, đặt vào chỗ | Có, qua `platform/egress` |
| `normalize` | Gọi `enrich` qua interface `GeoIP` | Không |
| `monitor` | Bảng `siem.geoip_status` và việc `geoip`; nhận kiểu `GeoIPFile` của riêng nó, không import `enrich` | Không |
| `app` | Nối: nạp tệp, vòng theo dõi, vòng tải, vòng ghi tình trạng | |

Luật 6 của [kiến trúc](../kien-truc.md) mục 3.3 (`enrich` không gọi mạng, việc tải đi qua bộ chặn địa chỉ nội bộ) được giữ: phần tải là gói riêng. Khác một điểm so với câu "việc tải tệp nằm ở `lookup` và `jobs`": vòng tải GeoIP chạy trong tiến trình `normalizer`, không trong `jobs`. Lý do: tệp nằm trên đĩa của máy chạy `normalizer`, còn việc nền của `jobs` chỉ chạy ở một máy giữ quyền, nên ở bản ba máy hai máy còn lại không bao giờ có tệp. Kiểu một máy (`-target=all`) thì như nhau.

## 6. Thay tệp và tải tệp (ticket 16)

### 6.1 Thay tệp đang chạy

```text
mỗi 30 giây, với từng tệp:
  stat
    không còn tệp          → giữ bản trong RAM, vấn đề "missing"; tệp quay lại thì đọc lại
    stat lỗi khác           → giữ bản trong RAM, vấn đề "broken"
    y như lần trước         → không đọc gì (kể cả tệp đang hỏng: không đọc lại 120 MB mỗi 30 giây)
    đã đổi (inode, cỡ, giờ) → mmdb.Open
                               lỗi, hay sai loại (không phải City/Country, ASN/ISP) → giữ cũ, "broken"
                               số nút < một nửa bản đang dùng                       → giữ cũ, "shrunk"
                               được → bản chụp mới, đổi con trỏ atomic
```

Người tra lấy con trỏ một lần cho mỗi địa chỉ, nên không khoá, không chờ. Bản chụp cũ được bộ gom rác dọn khi không còn ai cầm. Lần nạp đầu không có bản cũ nên không có phép so số nút.

Dấu của tệp lấy **trước** khi đọc: tệp đổi trong lúc đọc thì lượt sau thấy khác và đọc lại.

### 6.2 Tải mỗi tháng

```text
mỗi 6 giờ (và ngay lúc khởi động), với từng tệp mà siem-go quản:
  tệp đang có = tệp trên đĩa đọc được và đúng loại; .edition không tính khi tệp không đọc được,
                nên tệp bị cắt cụt được tải lại ngay. Metadata được nhớ theo dấu của tệp, không đọc lại 120 MB
  tháng đang có = tệp <tên>.edition, không có thì tháng dựng trong metadata
  đã là tháng này → thôi, không gọi mạng
  GET <url>/dbip-{city,asn}-lite-YYYY-MM.mmdb.gz
      404, đang có tệp   → chưa phát hành, lượt sau
      404, chưa có tệp   → thử tháng trước
      3xx, mã khác, mạng → lỗi
  dọn tệp tạm cũ hơn 1 giờ của lần tải bị giết giữa chừng
  thân → giải nén dần → tệp tạm cùng thư mục
      quá 512 MiB (nén hay giải nén) → lỗi
      gzip cụt, sai CRC               → lỗi
  kiểm tệp tạm: mmdb.Open, đúng loại, số nút ≥ một nửa tệp đang có
  đạt → chmod 0644, fsync, đổi tên, fsync thư mục, ghi .edition
  lỗi → xoá tệp tạm, tệp cũ nguyên
lỗi thì lượt sau cách 5 phút, rồi 10, 20, … tới 24 giờ
```

Qua `egress`: không theo chuyển hướng, không proxy, chặn địa chỉ nội bộ ngay lúc nối, trừ `egress.allow` (T-37). Chỉ tải cả tệp, không địa chỉ nào trong log rời máy. Lời gọi mang `User-Agent: siem-go`, không số phiên bản, và `Accept-Encoding: identity` để Go không tự giải nén.

`siemctl content update geoip [-force]` làm đúng một lượt đó, kể cả khi `download: false` (người gõ lệnh là người quyết). Xong thì `normalizer` thấy tệp đổi trong 30 giây. Lệnh chỉ ghi tệp trong `state_dir`, không nối PostgreSQL, nên **không có dòng kiểm toán** (cùng loại với `token block`): ai ghi được thư mục đó thì thay tệp được mà không cần lệnh này. Dấu vết là log `geoip database loaded` của `normalizer` và cột `geo_version` của sự kiện.

### 6.3 Tình trạng và báo động

`normalizer` ghi mỗi phút một dòng mỗi tệp vào `siem.geoip_status` (migration 00048; `siem_app`: đường dẫn, vấn đề, từ lúc nào, giờ dựng của bản đang dùng), theo khuôn của `siem.cert_status`. Việc nền `geoip` của `jobs` (mỗi phút) đọc các dòng còn mới (10 phút), cùng dòng mới nhất của loại không còn ai ghi để sự cố không tự đóng khi `normalizer` chết (INV-06), xoá dòng quá một ngày, rồi mở sự cố. Trang sức khoẻ hiện chúng:

| Khoá | Khi nào | Mức |
|---|---|---|
| `geoip-broken:<city\|asn>` | Tệp trên đĩa hỏng, sai loại hay teo quá nửa | gấp (đỏ) |
| `geoip-missing:<city\|asn>` | Không có tệp quá 10 phút (đủ cho lần tải đầu) | nhẹ |
| `geoip-old:<city\|asn>` | Tệp đang dùng dựng quá 60 ngày | nhẹ |

Tải lỗi không mở sự cố riêng: bản đang dùng vẫn tốt, và quá 60 ngày thì `geoip-old` kêu.

## 7. Trần

| Trần | Giá trị | Chạm thì sao |
|---|---|---|
| Tệp GeoIP, nén và giải nén | 512 MiB | Từ chối, giữ tệp cũ |
| Thời gian một lần tải | 10 phút | Huỷ, thử lại theo lịch lùi |
| Nhớ đệm mỗi tệp | 8.192 ô | Ô trùng bị đè |
| Tên thành phố, nhà mạng | 256 byte | Cắt |
| RAM | khoảng 130 MB mỗi `normalizer` với DB-IP; gấp đôi vài giây lúc đổi tệp, thêm một bản tạm lúc kiểm tệp vừa tải | Bộ gom rác dọn theo `GOMEMLIMIT` |

## 8. Metric và log

- `siem_geoip_build_timestamp_seconds{db}`: giờ dựng của tệp đang dùng, 0 khi không có.
- `siem_geoip_reload_failures_total{db}`, `siem_geoip_lookup_errors_total{db}`.
- `siem_geoip_downloads_total{db,result}`, `result` thuộc `updated`, `failed`, `not_published`.
- Log: tệp nạp lỗi, tải lỗi, tải được. Chỉ đường dẫn, tên tệp, lỗi. Không bao giờ địa chỉ trong sự kiện.

## 9. Phương án đã loại

- **`mmap`**: tệp bị cắt khi đang đọc thì SIGBUS, không `recover` được (kế hoạch 3B).
- **`fsnotify`**: thêm phụ thuộc, không báo đáng tin qua volume của Docker và ổ mạng. `stat` 30 giây một lần gần như miễn phí.
- **Tải trong `jobs`**: xem mục 5.
- **Làm giàu lúc tìm** (`dictGet` ở ClickHouse): tra theo dữ liệu hôm nay cho sự kiện hôm qua, trái ADR-0036 mục 4.
- **Nhớ đệm theo địa chỉ IP**: phải có trần và cách đuổi, và vẫn trượt với IP mới. Theo vị trí bản ghi thì hàng triệu IP cùng một thành phố dùng chung một ô.
- **Trả thêm toạ độ dạng số thực trong câu tìm**: phải thêm kiểu số thực cho ngôn ngữ (đổi cú pháp, cần ADR).

## 10. Kế hoạch test

| Test | Chứng minh |
|---|---|
| `TestEnrich_Known` | Địa chỉ trong tệp thử của MaxMind ra đúng nước, thành phố, toạ độ, ASN |
| `TestEnrich_PrivateSkipped` | Nội bộ, loopback, link-local, CGNAT: trống, kể cả khi tệp có bản ghi |
| `TestEnrich_Sanitize_T73` | Nước lạ, toạ độ `NaN`, chuỗi dài bị bỏ hay cắt; chuỗi không phải UTF-8 không vào được sự kiện |
| `TestEnrich_TruncatedFile_INV15` (gói `normalize`) | Cắt tệp ở 20 vị trí: tiến trình đang chạy giữ bản cũ, tiến trình mới vẫn ra sự kiện |
| `TestEnrich_SwapUnderLoad_INV15` | Đổi tệp 200 lần, xen tệp hỏng, khi 8 goroutine tra, với `-race` |
| `TestEnrich_Shrunk_INV15`, `TestShrunk` | Tệp số nút giảm quá nửa, sai loại, rác bị từ chối, đếm một lần |
| `TestEnrich_FileAppearsAndGoes_INV15`, `TestEnrich_Watch`, `TestEnrich_NoFiles` | Tệp xuất hiện, biến mất, quay lại; nhịp 30 giây trên giờ giả |
| `TestEnrich_Load_INV15`, `TestEnrich_WrongType_INV15` | Tệp thiếu, rác, đổi chỗ, trường sai kiểu: log vẫn vào, lỗi được ghi hay đếm |
| `TestProcess_GeoIP`, `TestProcess_LocationOnlyFromGeoIP_T19` | `Process` ghi cột và OCSF; log không tự khai được vị trí |
| `TestPlan_ReadsGeo`, `TestWeb_GeoCredit_*` | Trang hiện dữ liệu GeoIP thì ghi công DB-IP, trang khác thì không |
| `TestGeoUpdate_*`, `TestWait` | Tải, 404, lùi một tháng, chuyển hướng, quá trần, gzip cụt, sai CRC, teo, lịch lùi, tắt giữa lúc tải |
| `TestGeoUpdate_InternalAddress_T37`, `TestContentUpdate_InternalAddress_T37` | Địa chỉ nội bộ không nhận kết nối nào, chuyển hướng không được theo |
| `TestGeoIPDownload`, `TestInstall_GeoIPDownload`, `single-config-check.sh` | Mặc định tắt, bộ cài bật và nói ra, cờ tắt được |
| `TestGeoIPJob_INV06`, kịch bản diễn tập `tep-geoip` | Ba khoá mở và đóng; tin đi thật qua kênh giả |
| Integration | Cột mới ghi và đọc được, `NULL` khi thiếu; hai đường đánh giá câu tìm khớp |
| Benchmark | `Process` không và có GeoIP thật |

## 11. Chuyển đổi

- `migrate up` **trước** khi chạy `event-sink` mới, như migration 0007: thiếu cột thì INSERT bị từ chối. Migration PostgreSQL 00048 cũng vậy: thiếu bảng thì `normalizer` chỉ ghi cảnh báo, còn việc `geoip` hỏng.
- Bản cài đã có giữ nguyên `siem.yaml`, nên không tự tải (mục 3.5).
- Bản `event-sink` cũ ghi vào bảng mới được: cột mới lấy mặc định. Bản lưu Parquet xuất `SELECT *`, tệp cũ thiếu cột thì nạp lại lấy mặc định.
- Sự kiện cũ: `dst_ip` rỗng và không có vị trí; không ghi lại.

## 12. Việc còn mở, không chặn mã

- DB-IP không phát hành chữ ký cho tệp tải trực tiếp: toàn vẹn chỉ dựa vào TLS (TD-80). Họ có đăng MD5 và SHA1 của tệp `.mmdb` trên trang web tải, nhưng không đối chiếu: phải bóc HTML, và cùng một bên phát hành.
- Đổi sang bộ dữ liệu nhỏ hơn hẳn trên **cùng đường dẫn** phải khởi động lại `normalizer`, vì phép so số nút chặn.
- Tệp trên đĩa hỏng rồi tiến trình khởi động lại thì không còn bản cũ nào: vị trí trống tới khi sửa (TD-82).
- `siemctl rule test` chạy mẫu không có GeoIP, nên luật lọc theo nước chưa thử được bằng dòng log mẫu.
