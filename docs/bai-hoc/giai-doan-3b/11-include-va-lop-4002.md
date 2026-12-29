# Bài 11: `include`, lớp HTTP 4002, và chữ do kẻ tấn công đặt

## 1. Ticket này làm gì

Thêm ba parser đi kèm: `linux-auth` (cả `auth.log` của một máy Linux: SSH và sudo), `nginx` và `apache`. Một dòng access log nay thành sự kiện HTTP (lớp 4002) tìm được theo mã trả lời và đường dẫn; một lệnh chạy bằng sudo thành sự kiện tiến trình (lớp 1007).

```bash
siemctl source create web-01 -parser nginx
# gửi access log của nginx, rồi:
siemctl query 'http_response.code>=500 | stats count by src_endpoint.ip'
go test -race ./internal/normalize/decl/ ./internal/normalize/gate/
```

## 2. Đi theo một đầu vào

Một dòng access log gửi trần, không header syslog:

```text
45.9.1.2 - - [30/Dec/2026:10:00:00 +0700] "GET /admin?x=1 HTTP/1.1" 404 153 "-" "curl/8.0"
```

[`Program.parse`](../../../internal/normalize/decl/decl.go) chạy với [nginx.yaml](../../../content/parsers/nginx.yaml):

```text
syslog.Detect(dòng) == 0         → không có header: msg = cả dòng, host rỗng, giờ rỗng
ca truy-cap, matches(msg)        → regex khớp, chép nhóm ra ô:
                                   ip=45.9.1.2  user=""  t=30/Dec/2026:10:00:00 +0700
                                   method=GET  url=/admin?x=1  ver=1.1  code=404  bytes=153  ua=curl/8.0
  byMethod                       → httpMethods["GET"] = 3 → type_uid 400203
  set severity_id                → const 1
  set time, as: time             → RFC 3339 hỏng → thử accessLogTime → 03:00:00 UTC
  set src_endpoint.ip, as: ip    → 45.9.1.2
  set user.name                  → ô rỗng, không keep_empty → bỏ
  set http_response.code, as int → 404 (16 bit; 70000 thì cả dòng thành Base Event)
  set dst_endpoint.hostname      → host rỗng → bỏ
ca yeu-cau-hong                  → không thử nữa: ca đầu khớp thì dừng
```

Sau parser, [`columns`](../../../internal/normalize/normalize.go) chép `/admin?x=1` vào cột `http_url` và 404 vào `http_status`. Thiếu bước này sự kiện vẫn đúng mà câu `http_response.code=404` không bao giờ ra gì.

Còn `include`. `linux-auth.yaml` mở đầu `cases` bằng `- include: sshd`. Lúc biên dịch, [`compiler.include`](../../../internal/normalize/decl/compile.go) đọc `sshd.yaml` từ gói `content`, biên dịch các ca của nó **vào cùng một `compiler`** (cùng bảng ô, cùng trần regex) rồi nối vào đúng chỗ. Lúc chạy không còn dấu vết nào của `include`: chỉ là một danh sách ca dài hơn.

## 3. Khái niệm Go mới

### Con trỏ trong struct để trường "không có"

```go
type Event struct {
	// …
	HTTPRequest  *HTTPRequest  `json:"http_request,omitempty"`
	HTTPResponse *HTTPResponse `json:"http_response,omitempty"`
}
```

`omitempty` không bỏ được một struct lồng bằng giá trị: struct rỗng vẫn ghi ra `{}`. Con trỏ `nil` thì bị bỏ. Vì vậy sự kiện đăng nhập không mang `"http_request":{}`, và golden của `sshd` không đổi một byte khi thêm lớp mới. Trong TypeScript, `httpRequest?: HttpRequest` cho cùng kết quả mà không phải nghĩ; Go bắt bạn chọn, và đổi lại phải kiểm `nil` trước khi đọc:

```go
if ev.HTTPRequest != nil && ev.HTTPRequest.URL != nil {
	c.HttpUrl = validUTF8(ev.HTTPRequest.URL.URLString)
}
```

Hàm `httpRequest(ev)` trong `targets.go` tạo đối tượng ở lần ghi đầu, để mỗi bước `set` không phải tự lo.

### Đệ quy có chốt

`include` gọi lại `cases`, mà `cases` có thể gặp `include`. Chốt một tầng là một cờ:

```go
c.including = true
defer func() { c.including = false }()
list, err := c.cases(root, top["cases"])
```

`defer` trả cờ về kể cả khi `cases` lỗi giữa chừng. Một tầng là đủ để không bao giờ có vòng `a → b → a`; cách thường gặp là giữ một tập "đang đọc", nhưng tập đó chỉ cần khi cho phép nhiều tầng.

### RE2 không nhìn lui, và chỗ nào regex an toàn trước kẻ tấn công

`regexp` của Go là RE2: không có `(?!…)`, không backreference, đổi lại thời gian khớp tuyến tính. Muốn nói "dòng này mơ hồ" thì không viết được "không chứa hai lần `USER=`"; phải viết điều ngược lại thành một ca đứng **trước**:

```yaml
- name: sudo-mo-ho
  when: {field: msg, regex: '… PWD=.* ; USER=.* ; USER=.*)$'}
```

Thứ tự ca chính là phép phủ định.

## 4. Vì sao không làm cách khác

**Chỉ cấm dấu `;` trong `PWD`** (`PWD=(?P<pwd>[^;]*)`) trông đủ để chặn giả mạo. Bản đầu viết thế, và test đỏ ngay: thư mục tên `x ; USER=nobody ; COMMAND=/bin/true` làm chính dấu `;` của nó bị đọc thành dấu ngăn, nên sự kiện ghi "eve chạy `/bin/true` dưới quyền nobody" trong khi thật là `/bin/bash` dưới quyền root. Khi một dòng có thể tách hai cách thì không regex nào chọn đúng được: phải nói là không biết.

**Để tên đăng nhập là `\S+`.** Gọn, và đúng với mọi người dùng bình thường. Nhưng ai cũng gõ được `ssh 'a b'@máy`, dòng đó không khớp ca nào, thành Base Event, và luật dò mật khẩu không đếm nó. Một parser bảo mật phải đọc được cả đầu vào mà người tử tế không bao giờ gửi.

**Ghi phương thức, user agent thành cột mới của kho.** Chưa làm: đổi lược đồ cần ADR, và chưa luật nào cần (TD-78).

## 5. Thử phá

1. Trong `nginx.yaml`, đổi `(?P<user>.+?)` thành `(?P<user>\S+)`. `TestProgram_AccessLog` đỏ ở tên `"a b"`.
2. Trong `linux-auth.yaml`, xoá hai ca `sudo-mo-ho`. `TestProgram_SudoSpoof_T80` đỏ, và cổng 3 cũng đỏ vì mẫu mơ hồ bị đọc thành lệnh thường.
3. Trong ca `hong-ten-co-dau-cach` của `sshd.yaml`, thêm `|publickey` vào `(?P<cach>…)` và `(?:: .*)?` trước `$`. `TestSshd_SpacedUser_T67` đỏ: địa chỉ giả trong ID chứng chỉ được đọc làm địa chỉ nguồn.

## 6. Tự kiểm

1. Vì sao `include` phải mang theo cả `mask` của parser được lấy?
2. Sự kiện có `http_response.code` là 70000 sẽ ra sao, và vì sao không để nguyên số đó?
3. Dòng `sudo` mơ hồ không có `unmapped.sudo_run_as`. Luật "lệnh chứa `/etc/shadow`" còn thấy nó không?

<details>
<summary>Đáp án</summary>

1. Ca được lấy đọc dòng đã che. Lấy ca mà bỏ `mask` thì bí mật mà parser gốc che sẽ vào kho.
2. Cả dòng thành Base Event. Cột `http_status` là 16 bit; để số đó đi tiếp thì `event-sink` từ chối cả bản ghi.
3. Còn: `process.cmd_line` giữ cả đoạn từ `PWD=` trở đi, nên phép so một phần chữ vẫn khớp. Phép so bằng thì không.

</details>
