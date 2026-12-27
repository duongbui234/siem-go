# Bài 19. Gói `flag`, mã thoát, và in chữ của người lạ ra terminal

## 1. Ticket này làm gì

Người trực hỏi kho được bằng một lệnh. Từ giai đoạn 3A lệnh gọi REST bằng khoá API thay vì nói thẳng với kho ([bài 3A-14](../giai-doan-3a/14-may-trang-thai-bang-kieu.md)); phần `flag`, mã thoát và thoát ký tự của bài này không đổi. Chạy thử trên lab, sau khi `loggen` gửi một đợt dò mật khẩu:

```console
$ export SIEM_API_KEY=sgk_…      # siemctl apikey create … -perm events.search
$ bin/siemctl query -from -15m 'class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip'
src_endpoint.ip	lan
42.112.160.30	38
đường tính: clickhouse

$ bin/siemctl query -from -15m 'clss_uid=1'
siemctl: at byte 0: unknown field "clss_uid" (did you mean class_uid?)
  clss_uid=1
  ^
$ echo $?
2
```

Bảng ra stdout; `đường tính` và cờ `chưa đủ` ra stderr, nên `siemctl query … | cut -f1` chỉ nhận dữ liệu.

## 2. Đi theo một đầu vào

Lệnh, gõ lúc 10:00:00:

```text
siemctl query -from -15m 'user.name=root'
```

`parseQueryCommand` (trong `query.go`):

```go
flags.Parse(args)                  // -from = "-15m" (cờ chuỗi ăn luôn đối số sau, dù nó bắt đầu bằng -)
flags.NArg() > 1 && …              // NArg = 1 → không vào
flags.NArg() != 1                  // không vào
*from == ""                        // không vào
cmd.span.From, err = parseTime("-15m", now)
//   bắt đầu bằng "-" → ParseDuration = -15m → now.Add(d) = 09:45:00
cmd.span.To = now                  // -to trống
query.Compile("user.name=root")    // được; câu sai thì dừng ở đây, chưa cần khoá hay mạng
vars["SIEM_API_KEY"]               // khoá chỉ đọc từ môi trường: đối số của lệnh hiện trong ps
```

Mọi thứ trên xong trước khi mở kết nối. Rồi `runQuery` đặt câu qua REST, hỏi lại tới khi xong, lấy trang đầu, và `printTable` in.

Giả sử một kẻ tấn công đặt tên đăng nhập là chuỗi này (bài test làm vậy):

```go
evil := "a\x1b[2J\x07b\rc\u009bd\xffe\tf\ng\\x1b\u202eĐặng"
//        ESC[2J = xoá màn hình      \r = về đầu dòng     U+009B = ESC[ một byte
//        \xff = byte hỏng    \t \n = thêm cột, thêm dòng   \\x1b = bốn ký tự thường   U+202E = đảo chiều chữ
```

`cell` làm hai bước:

```go
strings.ReplaceAll(s, `\`, `\\`)   // chỉ bốn ký tự thường \x1b thành \\x1b
visible(…)                          // rồi đổi mọi thứ không in được
```

`visible` đi từng rune:

```go
r, n := utf8.DecodeRuneInString(s[i:])
case r == utf8.RuneError && n == 1:   // byte 0xff → `\xff`
case unicode.IsPrint(r):              // a, b, Đ, ặ → giữ nguyên
default:
	quoted := strconv.QuoteRune(r)    // ESC → '\x1b', U+009B → '\u009b', U+202E → '\u202e'
	b.WriteString(quoted[1:len(quoted)-1])
```

Ô in ra:

```text
a\x1b[2J\ab\rc\u009bd\xffe\tf\ng\\x1b\u202eĐặng
```

Một dòng, một ô. Byte ESC thật hiện là `\x1b`, còn bốn ký tự người ta gõ hiện là `\\x1b`, nên không lẫn.

**Câu sai.** `user.name="đặng" clss_uid=1`: `Compile` báo `Pos = 20`, tính bằng **byte**. `đ` chiếm 2 byte, `ặ` chiếm 3, nên đặt dấu `^` ở cột 20 là lệch ba ô. `pointAt` đếm ký tự của phần đứng trước:

```go
column := utf8.RuneCountInString(visible(src[:pos]))   // 17
```

**Đường lỗi.** Kho đứt giữa lúc `api` đang đọc 200.000 dòng (`storage.Events.Scan`):

```go
for rows.Next() { … }            // trả false sớm, KHÔNG báo gì
rows.Err()                       // lỗi nằm ở đây
                                 // → yield(Row{}, err) → Run trả Table{} → câu tìm "failed" → lệnh không in gì, thoát 1
```

## 3. Khái niệm Go mới

### Gói `flag`

Không có lệnh con sẵn như `commander` hay `yargs`; mỗi lệnh con tự tạo một `FlagSet`:

```go
flags := flag.NewFlagSet("siemctl query", flag.ContinueOnError)
flags.SetOutput(io.Discard)
from := flags.String("from", "", "…")   // trả *string, có giá trị sau Parse
```

`ContinueOnError` để `Parse` trả lỗi thay vì tự `os.Exit`: hàm thư viện không được giết tiến trình, và test gọi `siemctl.Run` thẳng được.

**Bẫy:** `flag` **dừng ở đối số đầu tiên không phải cờ**. Trong `query '*' -to -1m` thì `-to` không được đọc mà thành đối số thứ hai. Lệnh kiểm riêng ca đó để nói `flags go before the query`, thay vì lẳng lặng bỏ qua `-to` và hỏi sai khoảng.

### Mã thoát đi theo kiểu lỗi

```go
type UsageError struct{ Err error }     // dùng sai → 2
// mọi lỗi khác → 1
errors.As(err, &u)
```

`os.Exit` chỉ gọi ở `main`, vì nó bỏ qua mọi `defer`.

### Byte, rune, và "in được"

Chuỗi Go là dãy byte, không nhất thiết là UTF-8. `utf8.DecodeRuneInString` trả `(utf8.RuneError, 1)` cho byte hỏng; ký tự U+FFFD thật thì trả `(utf8.RuneError, 3)`. Chỉ nhìn `r` là gộp hai thứ đó làm một. JavaScript không gặp chuyện này vì chuỗi của nó là UTF-16: byte hỏng đã bị thay mất từ lúc đọc.

`unicode.IsPrint` đúng với chữ, số, dấu, ký hiệu và dấu cách thường. Mọi thứ khác sai: ký tự điều khiển, ký tự định dạng như U+202E (đảo chiều), khoảng trắng lạ.

### Lỗi nằm sâu trong chuỗi bọc

Bài test kho đứt giữa chừng tìm ra một lỗi thật. Đứt giữa một khối kết quả, driver báo:

```text
*fmt.wrapError:    read data: failed to decode block …
*proto.BlockError: clickhouse [Decode]: event_id read full: read: unexpected EOF
…
*errors.errorString: unexpected EOF
```

`chquery` thấy `BlockError` thì xếp là lỗi lập trình (`Bug`), tức tiến trình gọi nó sẽ dừng. `errors.Is(err, io.ErrUnexpectedEOF)` nhìn xuyên cả chuỗi, nên chỉ cần hỏi câu đó **trước** khi hỏi kiểu `BlockError`.

## 4. Vì sao không làm cách khác

**Xoá ký tự điều khiển.** Người trực mất dấu vết: chính việc tên đăng nhập chứa ESC là thứ đáng xem.

**`strconv.Quote` cả ô.** Thêm ngoặc kép quanh mọi ô và thoát cả `"`, làm dòng log khó đọc.

**Đặt trần nhóm là 100 để khỏi cắt lúc in.** `stats count by user.name | where count=1` khi đó chỉ xét 100 nhóm lớn nhất, và trả rỗng dù có hàng trăm tên chỉ thử một lần.

**Căn cột bằng `text/tabwriter`** như `source list`. Một giá trị dài kéo lệch cả bảng, và đầu ra không còn tách được bằng `cut`.

## 5. Thử phá

Ba thay đổi dưới đã làm thử.

1. Trong `printTable`, ghi `v` thay cho `cell(v)`. `TestSiemctlQuery_ControlChars_T42` đỏ: `stdout còn ký tự U+001B` (và ba ký tự điều khiển khác), và `\n` trong tên đăng nhập tạo dòng giả.
2. Trong `Events.Scan`, bỏ việc kiểm `rows.Err()`. `TestScan_CutMidStream_Nano12_INV06` đỏ với `[[0]], <nil>`: kho đứt giữa chừng mà câu trả `count 0`, đúng kiểu sai nguy hiểm nhất.
3. Trong `clientError`, tắt nhánh `brokenStream`. Cùng bài đó đỏ: `nhóm bug, muốn tạm thời`.

## 6. Tự kiểm

1. Vì sao dấu `\` phải được đổi **trước** khi gọi `visible`, không phải sau?
2. `siemctl query -from 15m '*'` làm gì, và vì sao?
3. `rows.Next()` trả `false` nghĩa là gì?
4. Vì sao `-to` đứng sau câu là lỗi, thay vì được bỏ qua?

<details><summary>Đáp án</summary>

1. Đổi sau thì dấu `\` do chính `visible` viết ra cũng bị nhân đôi: ESC thành `\\x1b`, giống hệt bốn ký tự người ta gõ.
2. Thoát 2 với `invalid -from`. Mốc tương đối phải âm; `15m` là tương lai, gần như chắc chắn là quên dấu trừ, mà im lặng thì ra bảng rỗng.
3. Chỉ là "không còn dòng": hết thật, hoặc hỏng giữa chừng. Phải hỏi `rows.Err()` để phân biệt.
4. Bỏ qua thì câu chạy trên khoảng khác với khoảng người ta tưởng, và kết quả trông vẫn hợp lý.

</details>
