# Bài 18. Thêm phép so vào ngôn ngữ: RE2, netip và type switch không ai canh

> **Đã đổi ở ticket 22:** các phép so của bài này nay được đẩy xuống ClickHouse (trừ `unmapped.*` và mẫu có `\B`). Câu danh sách vẫn ghi `đường tính: go`, vì kho chỉ lọc hộ còn Go xét lại ([bài 22](22-dich-cay-sang-sql.md)).

## 1. Ticket này làm gì

Câu tìm giờ nói được những thứ người trực hay cần: `web*`, `IN (…)`, dải `10.0.0.0/8`, `=~` / `!~`, `CONTAINS`, `STARTSWITH`, `ENDSWITH`, `f=*`, `ioc=`, từ đứng một mình trong log gốc, `unmapped.<khoá>`, và `earliest=-1h` ngay trong câu ([LLD 08](../../thiet-ke/08-tim-kiem.md) mục 3.5). Mã mới: `internal/query/{compare,bound,unmapped}.go`.

Chạy thật ngày 28/12/2026 trên 900.010 sự kiện "line N" của một database thử tay:

```console
$ siemctl query 'earliest=-30d "line 12345"'
time                      event_id  source_id  class_uid  user.name  src_endpoint.ip  raw_data
2026-12-27T22:33:09.592Z  3030…     db-01      0          u5                          line 12345
đường tính: go

$ siemctl query 'earliest=-30d user.name IN (u1, u2) raw_data=~"^LINE \d+1$" | stats count() by user.name'
user.name  count
u1         89999
đường tính: go

$ siemctl query 'earliest=-30d user.name="ro*"'
time  event_id  source_id  class_uid  user.name  src_endpoint.ip  raw_data
nhắc: "*" inside quotes matches a literal asterisk; write it without quotes to use it as a wildcard
đường tính: go

$ siemctl query 'earliest=-3y *'
siemctl: at byte 9: unknown time unit (use s, m, h, d or w)
  earliest=-3y *
           ^
```

`đường tính: go` là điều cần để ý: các phép so mới chưa đẩy xuống ClickHouse (ticket 22), nên Go đọc và lọc từng dòng.

## 2. Đi theo một đầu vào

```text
earliest=-1h Failed src_endpoint.ip!=10.0.0.0/8 unmapped.tags=web*
```

**Lexer** cắt thành mẩu. `?` và `+` giờ đứng được trong chữ trần (đại diện, múi giờ `+07:00`):

```text
earliest  =  -1h  Failed  src_endpoint.ip  !=  10.0.0.0/8  unmapped.tags  =  web*  EOF
```

**Parser** (`parse.go`):

```go
p.bounds(plan)                 // "earliest" rồi "=": Earliest = {Text: "-1h", Ago: 1h}
p.andExpr()
  p.term()  // "Failed": chữ sau là chữ thường, không phải phép so
    p.searchText()             // &Text{Phrase: "Failed", folded: "failed"}
  p.term()  // "src_endpoint.ip": chữ sau là "!="
    p.compare()                // có "/" trên trường IP → cidr()
                               // &Not{&CIDR{src_endpoint.ip, 10.0.0.0/8}}
  p.term()  // "unmapped.tags": chữ sau là "="
    p.compare()
      p.visibleField()         // tên mở đầu "unmapped." → cấp Field 64; plan.Extra = ["unmapped.tags"]
      wildcard()               // có "*" → &Like{64, "web*", re: \Aweb(?s:.*)\z}
// Cây: And{Text, Not{CIDR}, Like}
```

**Run** (`run.go`) hỏi kho những cột nào:

```go
fieldsOf(p, listFields) // Text → raw_data; CIDR → src_ip; Field 64 → unmapped_json
```

Từ [ticket 19](19-bang-ham.md), `fieldsOf` nhận cả `Plan` vì còn phải hỏi những cột mà `eval` và `where` đọc.

Bộ dịch sang SQL (`storage/filter.go`) không biết `*Text`, `*CIDR`, `*Like`, nên `WHERE` chỉ còn khoảng thời gian và nguồn. Kho đưa **mọi** dòng trong giờ đó, và Go lọc lại. Một dòng đi qua:

```go
// raw = "Failed password for root", src = "45.9.1.2", unmapped = {"tags":["db","web-01"]}
row.extra = unmappedValues(row.Values[FieldUnmapped], plan.Extra) // [["db", "web-01"]]
match(filter, &row)
  // *Text:  rawLower() = "failed password for root"; containsWord(…, "failed")
  //         khớp ở 0; trước là đầu dòng, sau là ' ' → đúng
  // *Not:   CIDR: 45.9.1.2 không thuộc 10.0.0.0/8 → sai → Not → đúng
  // *Like:  anyValue thử "db" (sai) rồi "web-01" (đúng) → đúng
```

Đổi một chút để thấy các quy tắc:

```text
src trống                      → CIDR sai → "!=" đúng: thiếu trường vẫn khớp phủ định
unmapped.tags!=web*            → "không phần tử nào khớp web*" → sai, vì có web-01
raw = "FailedLogin"            → "failed" không phải nguyên từ → sai
```

## 3. Khái niệm Go mới, so với TypeScript/NestJS

**`regexp` là RE2.** `RegExp` của JavaScript lùi khi khớp hỏng, nên một mẫu như `(a+)+$` trên chuỗi vài chục ký tự chạy hàng phút (ReDoS). RE2 không lùi: thời gian tuyến tính theo độ dài chuỗi nhân cỡ chương trình. Đổi lại không có backreference hay lookahead. Tuyến tính vẫn chưa đủ: `(abcdefghij){300}` thành chương trình hàng nghìn lệnh, nên `newRegex` ước lượng cỡ **trước khi** biên dịch và từ chối quá 2.000.

**`regexp/syntax`** cho cây của mẫu trước khi thành chương trình. siem-go sửa cây đó để gập đúng A–Z (`foldASCII`) thay vì dùng cờ `(?i)`: `(?i)` gập cả Unicode (`Đ` thành `đ`), còn `lower()` của ClickHouse thì không, nên hai đường tính sẽ ra hai kết quả.

**`netip.Addr`, `netip.Prefix`** là kiểu giá trị: so bằng `==` được, không cấp phát khi phân tích. `Prefix.Contains` trả sai khi khác họ địa chỉ. Bẫy: `::ffff:10.0.0.0/104` là IPv4 bọc trong IPv6, phải gỡ thành `10.0.0.0/8`, không thì nó không chứa địa chỉ IPv4 nào. Trong Node bạn sẽ cần một thư viện như `ipaddr.js`.

**Type switch không được kiểm đủ nhánh.** Trong TS, union phân biệt cộng `never` làm trình biên dịch báo nhánh thiếu. Go thì không: thêm loại nút mà quên `case` trong `match` là câu trả `false`, quên trong `fieldsOf` là kho không đọc cột và Go lọc trên giá trị rỗng, tức **trả thiếu mà không có lỗi**. Linter `exhaustive` chỉ kiểm switch trên enum (`SubstrOp`), không kiểm type switch. Vì vậy có `TestRun_FieldsOfNewComparisons` và ca thật trên ClickHouse (`TestScan_NewComparisons_INV08`).

Ngược lại, chỗ quên mà **an toàn** là bộ dịch SQL: nút lạ rơi xuống `return "", false`, nghĩa là "không đẩy được gì". Chậm, không sai.

**Tính một lần lúc biên dịch.** `*In` dựng sẵn hai tập (số và chữ), `*Like`/`*Regex` giữ `*regexp.Regexp`, `*Substr` giữ chữ đã hạ. Phép so chạy trên tới một triệu dòng, nên việc gì không phụ thuộc dòng thì không được làm trong vòng đó. `*regexp.Regexp` dùng chung giữa goroutine được.

## 4. Vì sao không làm cách khác

- **Thêm `Op` mới vào `Compare`** thay vì nút mới: bộ dịch SQL ghép `c.Op.String()` cho số, nên một `Op` lạ lọt vào câu SQL. Nút mới thì mặc định không được đẩy.
- **`IN` thành chuỗi `OR`**: 300 giá trị chạm trần 256 nút, và mỗi dòng phải thử tuần tự.
- **Đẩy xuống ClickHouse ngay**: phép nào đẩy cũng phải có ca so hai đường xanh trên dữ liệu có byte hỏng, chữ có dấu, trường thiếu (ticket 22). Đẩy trước khi có ca đó là đánh cược với INV-08.
- **Giữ khoá `unmapped` trong nút** thay vì cấp số `Field`: `eval`, `rex`, `stats by` (ticket 19–21) đều phải biết thêm một cách gọi trường.
- **Tự viết bộ khớp đại diện**: cách lùi đơn giản mất thời gian bình phương trên chuỗi do kẻ tấn công gửi. Đổi mẫu thành RE2 thì tuyến tính.
- **Từ tìm khớp chuỗi con**: `fail` khớp `failed`, nhưng chỉ mục chữ của ClickHouse chỉ tìm nguyên từ. Muốn chuỗi con thì viết `raw_data CONTAINS fail`.

## 5. Thử phá

Mỗi dòng đã làm thật rồi khôi phục:

| Sửa | Test đỏ |
|---|---|
| Bỏ nhánh `!=` riêng cho danh sách trong `match` | `TestCompare_Semantics_INV08` (`unmapped.tags!=db`), `TestRun_Stats_ADR0024` |
| `foldClass` không bỏ chữ thường khỏi lớp phủ định | `TestCompare_Semantics_INV08` (`[^A]` trên `aA`) |
| `containsWord` chỉ kiểm ranh giới bên phải | `TestCompare_Semantics_INV08` (`ng` trong `đặng`) |
| Byte ngoài ASCII thành byte tách từ | `TestCompare_Semantics_INV08` (`ng` trong `đặng`) |
| `fieldsOf` quên `raw_data` cho `*Text` | `TestRun_FieldsOfNewComparisons/root` |
| Bỏ chặn `earliest` trong luật | `TestRuleFile_BadValue` (hai ca) |
| Bỏ chặn trường động trong `translator.compare` | `TestCondition_INV08` |
| Không gỡ IPv4 bọc IPv6 ở dải | `TestCompile_Comparisons/dải_IPv4_bọc_IPv6_được_gỡ` |
| Bỏ trần cỡ chương trình regex | `TestCompile_ComparisonErrors/regex_quá_lớn` |

## 6. Tự kiểm

1. `error in module` là câu gì? Còn `error in (a, b)`?
2. Vì sao `user.name!~"adm"` đúng khi sự kiện không có `user.name`?
3. Câu có `earliest=-15m`, yêu cầu gửi `earliest=-24h`. Câu chạy trên khoảng nào?
4. Vì sao `ioc=45.9.1.2` không tìm trong log gốc?
5. Luật dùng `raw_data CONTAINS "x"` làm `TooOld` đếm thế nào, và vì sao?

<details><summary>Đáp án</summary>

1. `error in module` là ba từ tìm trong log gốc: `in` chỉ là phép so khi theo sau là `(` hay chữ đứng trước là tên trường. `error in (a, b)` là phép `IN` trên trường `error`, mà không có trường đó, nên lỗi "unknown field".
2. `!~` là `Not{Regex}`, và `Regex` sai khi thiếu trường (kể cả mẫu khớp chuỗi rỗng).
3. 15 phút gần đây: mốc trong câu đè lên mốc của yêu cầu, tính từ cùng một "now".
4. Vì IP đã được chuẩn hoá vào `src_endpoint.ip`, `dst_endpoint.ip`; muốn tìm chữ trong log gốc thì viết `"45.9.1.2"`.
5. Đếm rộng hơn: `CONTAINS` chưa đẩy được, nên mọi sự kiện cũ nhận muộn đều tính, có thể báo khoảng hở giả (TD-49). Cảnh báo không sai, vì cửa sổ luôn được tính bằng cả câu.

</details>
