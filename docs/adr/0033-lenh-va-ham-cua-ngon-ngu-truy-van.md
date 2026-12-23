# ADR-0033. Danh sách phép so, lệnh và hàm của ngôn ngữ truy vấn ở 1.0

- **Trạng thái:** Đề xuất. Suy ra từ yêu cầu của ddevtk ngày 23/12/2026; văn bản chờ duyệt
- **Ngày:** 23/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung cho ADR-0017; các quy tắc ngữ nghĩa ở đó giữ nguyên

**Người viết chọn, cần xem:** 25 lệnh thay vì khoảng 16 như ADR-0017 ghi; 24 lệnh của nano không làm; `*` trong ngoặc kép là chữ thường, khác nano.

## Bối cảnh và vấn đề

ADR-0017 chốt **cách hiểu** một câu truy vấn nhưng chỉ nói "khoảng 16 lệnh", không ghi tên. Đọc hết tài liệu nano ([ghi chú](../nghien-cuu/nano-tai-lieu/2-truy-van.md)) cho thấy lỗ lớn hơn số lệnh: chưa có ký tự đại diện, dải IP, regex, tìm toàn văn, và chưa có danh sách hàm. Người dùng viết luật bằng những thứ này, nên chúng là hợp đồng: đổi sau là làm hỏng luật của họ.

## Yếu tố quyết định

- INV-08: thêm lệnh nào cũng phải chạy đúng như nhau ở Go và ở ClickHouse, nên mỗi lệnh có giá.
- INV-10: lệnh nào cũng có trần, và chạm trần thì báo.
- Người quen nano, Splunk đọc được ngay.
- Câu sai phải báo lỗi, không được chạy ra kết quả khác ý.

## Phương án đã cân nhắc

1. Khoảng 25 lệnh hay dùng, chia theo giai đoạn; lệnh khác báo lỗi kèm cách viết thay.
2. Đủ 49 lệnh như nano.
3. Giữ 16 lệnh.

## Quyết định

Chọn **phương án 1**.

### Phép so trong bộ lọc và `where`

| Viết | Nghĩa | Từ giai đoạn |
|---|---|---|
| `=` `!=` `<` `<=` `>` `>=` | Như ADR-0017. `!=` là phủ định của `=`, nên dòng thiếu trường vẫn khớp `!=` | 1 |
| `f=*`, `f!=*` | Có giá trị, không có giá trị | 3 |
| `f=web*`, `f=srv-?` | Ký tự đại diện, chỉ khi **không** nằm trong ngoặc kép | 3 |
| `f IN (a, b, c)` | Bằng một trong các giá trị | 3 |
| `ip=10.0.0.0/8` | Trường kiểu IP nằm trong dải | 3 |
| `f =~ "mẫu"`, `f !~ "mẫu"` | RE2, không neo, không phân biệt hoa thường ASCII | 3 |
| `CONTAINS`, `STARTSWITH`, `ENDSWITH` | So một phần chữ | 3 |
| `failed password` | Từ đứng một mình: tìm trong log gốc, mọi từ đều phải có | 3 |
| `ioc=45.9.1.2` | Tìm giá trị này ở mọi trường cùng loại: IP nguồn, IP đích, câu trả lời DNS, băm tệp, tên miền | 3 |
| `earliest=-24h latest=now` | Khoảng thời gian, chỉ ở đầu câu; đơn vị lạ là lỗi. Trong luật thì cấm, vì cửa sổ do luật khai | 3 |
| `f IN [ … \| return f ]` | Truy vấn con | 6 |

Trường ngoài danh mục OCSF là lỗi kèm gợi ý. Trường riêng của hãng viết `unmapped.<khoá>`.

**Trường danh sách** (ví dụ các IP trong câu trả lời DNS): `=` đúng khi **một** phần tử khớp; `!=` đúng khi **không** phần tử nào khớp; `stats by` tính sự kiện vào từng phần tử.

### Lệnh

| Giai đoạn | Lệnh | Số |
|---|---|---|
| 1 | `stats`, `where` | 2 |
| 3A | `eval`, `table`, `fields`, `rename`, `sort`, `head`, `tail`, `dedup`, `top`, `rare`, `bin`, `timechart`, `chart`, `rex` | 14 |
| 3B | `lookup`, `inputlookup` | 2 |
| 6 | `eventstats`, `streamstats`, `sequence`, `join`, `mvexpand`, `return`, `risk` | 7 |

- `stats` xếp theo phép gộp đầu tiên, lớn trước, rồi theo các cột `by`. LLD 01 xếp theo cột `by`; đổi vì người trực luôn muốn thấy nhóm lớn nhất.
- `sort`, `head`, `dedup`, `join` áp trên **toàn bộ** khoảng thời gian, không áp trên từng phần đã quét.
- Tham số lạ, lệnh lạ là lỗi biên dịch. Lệnh có trong nano hoặc Splunk mà siem-go không có thì lỗi chỉ cách viết thay, ví dụ `regex` → `where f =~ "…"`.
- Bốn thứ nano làm thành lệnh thì siem-go làm thành **trang web**: hồ sơ một máy, một người, một IP; cây tiến trình; "có gì mới so với trước".

### Hàm

- **Gộp:** `count()`, `count(f)`, `count(eval(điều kiện))`, `dc`, `sum`, `avg`, `min`, `max`, `first`, `last`, `values`, `p50`, `p95`, `p99`. Viết `count` không ngoặc cũng được. `dc` và phân vị tính **đúng**, không ước lượng, để Go và ClickHouse ra cùng số.
- **Điều kiện, kiểu:** `if`, `case`, `coalesce`, `isnull`, `tonumber`, `tostring`.
- **Chữ:** `lower`, `upper`, `len`, `substr`, `replace`, `split`, `concat`, `trim`, `match`, `regex_extract`, `regex_replace`.
- **Bảo mật:** `cidr_match`, `is_private_ip`, `entropy`, `base64_decode`, `url_decode`, `root_domain`.
- **Thời gian, số:** `now`, `strftime`, `hour`, `weekday`, `date_diff`, `round`, `floor`, `abs`.
- `date_diff(đơn_vị, từ, đến)` chỉ có một thứ tự tham số. Chỉ số mảng luôn đếm từ 0. Đổi số không được thì ra rỗng, không ra 0.

### Trần

Giữ các trần của LLD 01; nâng số lệnh mỗi câu lên 25. `values` tối đa 100 phần tử, `join` 10.000 dòng bên phải. Chạm trần thì kết quả mang cờ "chưa đủ" hiện trên màn hình; trong luật thì lần chạy ghi là một phần (ADR-0034).

### Hệ quả

- Tốt: hợp đồng viết ra trước, luật viết ở giai đoạn 3 không phải sửa ở giai đoạn 6.
- Tốt: đủ để viết lại phần lớn luật SigmaHQ, vốn dùng nhiều `contains`, `startswith`, `endswith`.
- Xấu: 25 lệnh nhân hai đường tính là nhiều ca so sánh. Lệnh nào chưa dịch xuống ClickHouse được thì tính ở Go, chậm hơn và chạm trần sớm hơn.
- Xấu: `cmd="*-enc*"` của nano phải viết `cmd CONTAINS "-enc"`. Gặp `*` trong ngoặc kép thì giao diện nhắc.
- **Cái mất so với nano:** không có `transaction`, `lateral` (lần theo di chuyển ngang), `append`, `funnel`, `anomaly`, `resolve_identity`, `cloud`, `ai`, `sample`, `spath` và 14 lệnh hiếm khác.

### Xác nhận

- `_INV08`: mỗi lệnh, mỗi phép so, mỗi hàm có ca so hai đường tính, dữ liệu ngẫu nhiên có trường thiếu, mảng, boolean, khoá chứa dấu chấm.
- Test: danh sách lệnh và hàm trong tài liệu khớp với danh sách trong mã.
- Fuzz bộ phân tích câu; mỗi trần một ca.

## Ưu nhược của từng phương án

### 25 lệnh

- Ưu: phủ việc hằng ngày; mỗi lệnh có thời gian để làm đúng.
- Nhược: người quen nano gặp lệnh thiếu.

### 49 lệnh

- Ưu: chép câu từ nano sang chạy được phần lớn.
- Nhược: 20 lệnh hiếm dùng; bốn lệnh chỉ mở trang theo dõi ứng dụng, thứ siem-go không có.

### 16 lệnh

- Ưu: ít việc nhất.
- Nhược: thiếu `bin`, `fields`, `rename`, `join`; dashboard và luật ngưỡng viết rất khó.
