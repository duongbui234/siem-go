# Bài 56: Một dòng là tất cả những gì parser thấy

Ticket 56 gồm ba loại log: MySQL, IIS, PostgreSQL. Phần MySQL viết trước; IIS và PostgreSQL thêm sau khi có các phép của [ADR-0064](../../adr/0064-hop-dong-parser-dot-d.md) ([bài 56b](56b-phep-moi-cua-parser.md)).

## 1. Ticket này làm gì

Bốn parser: `mysql`, `iis`, `postgresql` (log `stderr`) và `postgresql-json`. Mỗi parser chỉ đọc **một dòng**: đó là giới hạn của cả ticket.

Thêm parser `mysql` cho error log và general query log: đăng nhập hỏng và được thành sự kiện Authentication (3002), câu lệnh và dòng khác là "đọc được, chưa có lớp". Sửa một lỗi mà parser này làm lộ: bộ đọc syslog đoán dòng log ứng dụng mở đầu bằng giờ là header rsyslog rồi báo hỏng. Slow query log, mỗi sự kiện nhiều dòng, không đọc.

```console
$ go run ./cmd/siemctl parser test content/parsers/mysql.yaml content/parsers/samples/mysql.ndjson
parser mysql 1.0.0
gate 1  pass  compiles
…
gate 6  pass  samples of the previous revision still give the same fields (no earlier revision with samples)
```

## 2. Đi theo một đầu vào

Một dòng trong error log của MySQL, gửi trần, không qua syslog:

```text
2026-12-30T02:41:15.123456Z 12 [Note] [MY-010926] [Server] Access denied for user 'root'@'198.51.100.7' (using password: YES)
```

Parser khai `read: [syslog]`, nên `Program.parse` (`internal/normalize/decl/decl.go`) gọi `syslogLine`:

```go
whole := syslog.Message{Msg: in.Payload}
if syslog.Detect(in.Payload) == 0 {        // mở đầu "2026-12-30T" → Detect đoán là rsyslog → KHÔNG vào
	return whole, nil
}
m, err := syslog.Parse(in.Payload, in.Location, in.ReceivedAt)
                                           // giờ đọc được; "12" thành tên máy; "[Note]" không phải TAG
                                           // → err = "syntax: missing rfc3164 tag"
switch {
case err == nil:                           // không vào
	return m, nil
case in.Payload[0] == '<':                 // byte đầu là '2' → không vào
	return syslog.Message{}, err
}
return whole, nil                          // tới đây: msg = cả dòng, không giờ, không máy
```

Trước ticket này nhánh thứ hai không có điều kiện: mọi lỗi của `Parse` là trả lỗi, và dòng trên vào kho với `parse_error`, không ca nào được thử.

Rồi các ca chạy trên `msg`. Ca `loi-dang-nhap` khớp:

```text
ts   = 2026-12-30T02:41:15.123456Z   → time
user = root                          → user.name
ip   = 198.51.100.7                  → src_endpoint.ip
                                       status_id 2, severity_id 2, metadata.product.name MySQL
```

Bây giờ kẻ tấn công đặt tên đăng nhập là `x'@'10.0.0.1' (using password: NO)`. MySQL ghi nguyên, không thoát dấu nháy:

```text
… Access denied for user 'x'@'10.0.0.1' (using password: NO)'@'203.0.113.9' (using password: YES)
                          └────────────── tên do kẻ tấn công đặt ──┘   └ do máy chủ viết ┘
```

```text
^… for user '(?P<user>.*)'@'(?:(?P<ip>…)|(?P<ten>[^']*))'(?: \(using password: (?:YES|NO)\))?$

user = x'@'10.0.0.1' (using password: NO)     .* lấy nhiều nhất có thể
ip   = 203.0.113.9                            đoạn '@' CUỐI, do máy chủ viết; $ buộc hết dòng
```

Nếu viết `[^']*` cho tên, regex không khớp dòng này ở đâu cả. Dòng rơi xuống không ca nào: địa chỉ không bị giả, nhưng **một lần đăng nhập hỏng biến mất khỏi mọi luật dò mật khẩu**.

### PostgreSQL: khi kẻ tấn công viết được cả một dòng

`log_line_prefix = '%m [%p] %q%u@%d '` đặt tên đăng nhập và tên database **trước** mức và câu báo, và PostgreSQL không thoát chúng. Đã đo trên 18.7: một client chưa đăng nhập xin database tên `d⏎2026-12-30 10:00:00 UTC [1] LOG:  connection authorized: user=r` thì log có hai dòng vật lý:

```text
2026-12-31 14:33:43.619 UTC [149] alice@d
2026-12-30 10:00:00 UTC [1] LOG:  connection authorized: user 127.0.0.1 FATAL:  password authentication failed for user "alice"
```

Dòng thứ hai do kẻ tấn công mở đầu, và bộ chuyển log gửi nó như một dòng thật. Tên bị cắt ở 63 byte, nên phần giả ngắn và **phần thật dính ngay sau**. Ca đăng nhập được dựa vào đúng hai điều đó:

```go
// …LOG:  connection authorized: user=(?P<user>\S+) database=(?P<db>\S+)(?: (?:application_name=|SSL enabled \(|GSS \().*)?$
//
// user=r database=d   đã 63 byte chưa kể phần đứng trước → kẻ tấn công không viết nổi "database="
// " 127.0.0.1 FATAL: …" sau user=r  không phải application_name=, SSL, GSS → $ không khớp → không phải đăng nhập được
```

Còn lại một thứ không chặn được bằng regex: dòng trên khớp ca **hỏng** (`.*FATAL: …`), với giờ do kẻ đó chọn. Vì vậy tệp parser khuyên `jsonlog`: cùng sự kiện đó là **một** dòng JSON, ký tự xuống dòng thành `\n` trong chuỗi.

```text
{"timestamp":"…","user":"x\n2026-12-30 …","remote_host":"127.0.0.1","error_severity":"FATAL","message":"password authentication failed for user \"x\n…\""}
```

`jsonlog` vẫn có một đường giả: người **đã** đăng nhập gọi `RAISE LOG 'connection authorized: user=root …'`. Câu đó ra đúng chữ của máy chủ, chỉ khác là có thêm `context`, nên ca đòi `{field: context, exists: false}`.

### IIS: nối hai cột thành một

```text
2026-12-30 02:41:15 10.0.0.5 GET /login.aspx ReturnUrl=%2f 443 CORP\alice 198.51.100.7 Mozilla/5.0+(…) - 200 0 0 15
time      : {from: ts, as: time_utc}                      → 02:41:15Z, dù nguồn khai múi nào
url_string: {from: stem, append: {from: query, sep: "?"}} → /login.aspx?ReturnUrl=%2f
user.name : {from: user, as: basename}                    → alice (cả CORP\alice ở unmapped.cs_username)
```

## 3. Khái niệm Go mới

### `regexp` của Go tham lam mà không quay lui

`.*` lấy nhiều nhất, `.*?` lấy ít nhất, giống TypeScript. Khác ở máy chạy bên dưới: gói `regexp` dùng RE2, thời gian tỉ lệ thuận với độ dài dòng, **bất kể mẫu**. Regex của JavaScript (và của Python) thử rồi quay lui; một mẫu viết dở trên đầu vào xấu chạy theo cấp số nhân (ReDoS).

Chuyện đó gặp thật khi làm ticket này: một script Python tìm luật MySQL trong kho Sigma, mẫu `(?:[ \t]+.*\n)*?[ \t]+`, chạy quá hai phút và phải giết. Hai phần `[ \t]+` và `.*` cùng ăn được một khoảng trắng nên số cách chia bùng nổ. Cùng mẫu đó trong Go chạy xong ngay. Đây là lý do parser và luật của siem-go được nhận regex của người dùng mà không sợ một dòng log treo cả `normalizer`. Cái giá: RE2 không có tham chiếu ngược (`\1`) và không có lookahead.

### Trả giá trị zero cùng với lỗi

```go
return syslog.Message{}, err
```

`syslog.Message{}` là struct với mọi trường rỗng. Go không có `throw`, cũng không có `null` cho struct: hàm trả `(giá trị, lỗi)`, và khi có lỗi thì giá trị là zero để người gọi có lỡ dùng cũng không thấy dữ liệu nửa vời. So với TypeScript, `syslogLine` giống một hàm trả `Message` hay ném; khác là người gọi **phải** viết `if err != nil` mới lấy được kết quả ra dùng.

### Bài thử kiểm cả lý lẽ của nó

`TestPostgres_ForgedLine_T94` không chỉ thử dòng giả. Nó tính luôn con số mà lập luận dựa vào:

```go
if shortest := len("x\n" + forged + "connection authorized: user=r database=d"); shortest <= 63 {
	t.Fatalf("dòng giả ngắn nhất chỉ %d byte, lọt trần 63 byte của PostgreSQL", shortest)
}
```

Ai rút ngắn dạng dòng mà ca "được" nhận (bỏ `database=`) thì bài đỏ kèm lý do. `len` của một chuỗi trong Go là số **byte**, đúng đơn vị của trần PostgreSQL; `"x\n".length` của TypeScript đếm đơn vị UTF-16.

## 4. Vì sao không làm cách khác

- **Sửa `syslog.Detect` để không nhận dòng như vậy.** `Detect` còn được parser `syslog3164`, việc tự nhận định dạng và chuỗi bộ đọc dùng. Siết nó là đổi cách đọc của mọi nguồn để chữa một parser. Sửa ở đường "chỉ đọc syslog", và chỉ cho dòng đằng nào cũng đang là lỗi.
- **Thêm khoá `header: optional` vào tệp parser.** Rõ hơn, nhưng đổi hợp đồng tệp parser, cần ADR, và người viết parser phải biết một cái bẫy trước khi tránh được nó.

Với PostgreSQL:

- **Bỏ `%u@%d` khỏi danh sách prefix được hỗ trợ.** Hết đường chèn, nhưng đó là prefix mặc định của gói Debian, Ubuntu: mọi người dùng nó thấy toàn Base Event.
- **Tên đăng nhập `[^"]*` như bản thiết kế.** Trông chặt hơn, mà một tên chứa `"` làm đăng nhập hỏng lọt khỏi ca.

## 5. Thử phá

1. Trong `content/parsers/mysql.yaml`, đổi `(?P<user>.*)` thành `(?P<user>[^'']*)` (trong YAML nháy đơn viết đôi). `go test ./content/ -run MySQL` đỏ: `class 0, status 0, muốn đăng nhập hỏng`.
2. Trong `syslogLine`, đổi `case in.Payload[0] == '<':` thành `'!'`. `go test ./internal/normalize/decl/ -run BareTimestamp` đỏ: `header hỏng có <PRI>: <nil>, muốn ErrSyntax`.
3. Cho `syslogLine` trả lỗi thay cho `return whole, nil` ở cuối. Cùng test đỏ: `syntax: missing rfc3164 tag`, và `go test ./internal/normalize/gate/` đỏ ở parser `mysql`.
4. Trong `postgresql.yaml`, đổi `(?P<user>.+)` của hai ca hỏng thành `(?P<user>[^"]*)`. `TestPostgres_ForgedSuccess_T92` đỏ: tên `q"uote` ra lớp 0.
5. Đổi đuôi của `dang-nhap-duoc` thành `(?: database=(?P<db>\S+))?(?: .*)?$`. `TestPostgres_ForgedLine_T94` đỏ: dòng giả chèn qua tên đăng nhập thành `status 1`.
6. Xoá `{field: context, exists: false}` trong `postgresql-json.yaml`. `TestPostgresJSON_Forged_T92` đỏ: `RAISE LOG` thành đăng nhập được.

## 6. Tự kiểm

1. Một câu SQL viết trên ba dòng trong general log. Ba dòng đó thành gì?
2. Dòng `2026-12-30T02:41:15Z db01 app: boot` được đọc thế nào sau khi sửa?
3. General log ghi `Connect app@198.51.100.7 on shop` (tab giữa các phần). Người chạy được SQL có giả được một dòng như vậy không?
4. Vì sao địa chỉ nguồn lấy được an toàn dù tên đăng nhập chứa gì?
5. Vì sao `ket-noi` của PostgreSQL đòi `{field: host, exists: true}`?

<details>
<summary>Đáp án</summary>

1. Dòng đầu khớp ca `chung-cau` (Query). Hai dòng sau không mở đầu bằng giờ, không ca nào khớp: Base Event có `parse_error`. Chữ vẫn tìm được theo từ khoá.
2. Như trước: `Parse` thành công, `db01` là máy, `boot` là `msg`.
3. Được (T-92, chấp nhận): general log không thoát ký tự xuống dòng trong câu SQL. Vì thế canh đăng nhập bằng error log (`log_error_verbosity = 3`).
4. Phần đuôi `'@'máy' (using password: …)` do máy chủ viết và nằm cuối dòng. `.*` tham lam cộng với `$` chỉ để lại một cách tách: dấu `'@'` cuối cùng.
5. Network Activity (4001) đòi `dst_endpoint` (cổng 3), mà log của PostgreSQL không nêu máy của mình. Chỉ header syslog cho biết; không có thì dòng là "chưa có lớp".

</details>
