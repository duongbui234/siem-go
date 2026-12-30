# Bài 10: che trước khi đọc

## 1. Ticket này làm gì

Một dòng log có `password=abc123` mà vào kho nguyên văn thì ai tìm cũng thấy (T-39). `normalizer` giờ thay giá trị đó bằng `***` **trước** khi parser đọc dòng. Che bật sẵn cho mọi nguồn, tắt được từng nguồn. Đây là phần đầu của ticket 10; phần "bỏ dòng và lấy mẫu" ở mục 7.

```sh
go test -run 'MaskSecrets|AllSurfaces' ./internal/normalize/    # ok
siemctl source list                                             # cột MASK: on
```

## 2. Đi theo một đầu vào

Nguồn `web01`, công tắc mặc định, gửi:

```text
app: login user=an password=kho-BAU-42 url=postgres://an:s3cret@db/x
```

Trong `Normalizer.process` (`internal/normalize/normalize.go`):

```go
src, known, err := n.sources.Lookup(ctx, env.GetSourceId()) // known = true, src.NoMask = false
// …
hidden := !src.NoMask && maskRecord(&env)                   // !false && … → maskRecord chạy; hidden = true
```

`maskRecord` gọi `maskSecrets` trên dòng. Hàm này đi từng byte và chỉ dừng lại ở bốn loại byte (`internal/normalize/secrets.go`):

```go
switch line[i] {
case '=':                      // i=15 "user=", i=27 "password=", i=42 "url="
	add(afterSeparator(line, i))
case ':':                      // i=3 "app:"; i=51 là "://" nên đi nhánh userInfo
	if i+2 < len(line) && line[i+1] == '/' && line[i+2] == '/' {
		add(userInfo(line, i+3))
		continue
	}
	add(afterSeparator(line, i))
case '-':                      // không có "--" trong dòng này
	add(afterFlag(line, i))
case 'b', 'B':                 // "db" có chữ b, nhưng sau nó không phải "bearer "
	add(afterBearer(line, i))
}
```

`afterSeparator` đọc ngược từ dấu phân cách để lấy tên khoá rồi hỏi `secretKey`:

```text
i=3   khoá "app"       secretKey = false → thôi
i=15  khoá "user"      secretKey = false → thôi
i=27  khoá "password"  secretKey = true  → giá trị từ 28 tới dấu cách → đoạn cần che
i=42  khoá "url"       secretKey = false → thôi
```

`userInfo` ở `://` thấy `an:s3cret@db` và trả đoạn `s3cret`. Dấu `:` sau `an` (i=56) đứng trước chỗ kết thúc của đoạn đó nên vòng lặp bỏ qua nó. Hết vòng lặp có hai đoạn, ghép ra dòng mới:

```text
app: login user=an password=*** url=postgres://an:***@db/x
```

Từ đây trở đi không ai thấy bản gốc: parser đọc `env.GetPayload()` đã che, `build` ghi `raw_data` từ cùng `env`, và `ocsf.Siem.Masked = true`. `event_id` không đổi vì `ingest` đã tính nó trên dòng gốc trước khi ghi Kafka.

Nếu `web01` tắt che thì `!src.NoMask` là `false`, `&&` dừng ở đó, `maskRecord` **không chạy**, và sự kiện mang nguyên dòng.

## 3. Khái niệm Go mới

### Sửa slice mà không sửa của người khác

`maskSecrets` hứa không đụng vào `line`. Không có gì để che thì nó trả **chính** `line` (không cấp phát); có thì tạo slice mới rồi `append` từng khúc:

```go
out := make([]byte, 0, len(line))
last := 0
for _, e := range edits {
	out = append(append(out, line[last:e.from]...), e.with...)
	last = e.to
}
```

`append(out, chuỗi...)` chép cả chuỗi vào `[]byte` mà không phải đổi kiểu. Ở TypeScript, chuỗi bất biến nên câu hỏi "hàm này có sửa đầu vào không" không tồn tại; ở Go, `[]byte` là một cửa sổ vào bộ nhớ dùng chung (bài 16 giai đoạn 0), nên phải hứa và phải thử. `FuzzMaskSecrets_T39` so `line` với bản sao của nó sau mỗi lần gọi.

### Đo cấp phát bằng test

```go
if n := testing.AllocsPerRun(100, func() { maskSecrets(line) }); n != 0 {
```

Gần như mọi dòng log không có bí mật, nên đường đó không được tốn gì. Benchmark cũng in được số này, nhưng benchmark không làm CI đỏ. `AllocsPerRun` thì có.

Đó là lý do `var edits []edit` chỉ là khai báo: slice `nil` chưa cấp phát gì cho tới lần `append` đầu.

### Thời gian bình phương trong một vòng lặp trông như tuyến tính

Vòng ngoài đi một lượt, nhưng mỗi lần gặp `=` lại quét tới hết giá trị. Dòng `password=password=password=…` dài 256 KiB có gần 30.000 dấu `=`, mỗi "giá trị" kéo tới cuối dòng: đo được khoảng 30 giây. Sửa bằng một biến:

```go
if i < done { // byte này nằm trong đoạn đã quyết che
	continue
}
```

Người gửi log chọn nội dung dòng, nên hàm đọc byte của người lạ phải được thử bằng dòng dựng để hại, không chỉ dòng thật (`TestMaskSecrets_Linear_T09`).

### Zero value chọn hướng an toàn

`Source.NoMask`, không phải `Source.Mask`. Bản chụp nguồn cũ nằm trên đĩa không có trường này; đọc lên nó là `false`, nghĩa là **che**. Đặt ngược lại thì nâng cấp xong, PostgreSQL chết, `normalizer` khởi động bằng bản chụp cũ và lặng lẽ không che gì (bài 3A-03).

Ở REST thì cần ba trạng thái (không gửi, `true`, `false`) nên thân yêu cầu dùng `*bool`: không gửi `mask_secrets` là che.

## 4. Vì sao không làm cách khác

**Một danh sách regex.** Ngắn hơn hẳn. Nhưng `(?i)` chạy trên mọi dòng đắt hơn cả parser, và những ca không được che (`PWD=/root` của sudo, `passwd:` là tên chương trình, `pam_unix(password:auth)`) cần nhìn lại phía trước, thứ RE2 của Go không có.

**Che sau parser, ở từng trường.** Parser đọc được bản gốc, nhưng rồi phải che `raw_data`, `unmapped` và mọi cột. Thêm một trường mới mà quên là lộ, không test nào tự biết.

**Che ở `ingest`, trước Kafka.** Kafka sẽ sạch. Cái mất: che nhầm thì không còn bản gốc để chạy lại.

## 5. Thử phá

Đã thử cả ba ngày 30/12/2026; mỗi cái làm test đỏ:

1. Xoá `if i < done { continue }`. `TestMaskSecrets_Linear_T09` đỏ sau khoảng 45 giây: dòng `password=` mất khoảng 30 giây.
2. Đổi `spaced := colon || (…)` thành `spaced := true`. `user= password= ip=10.0.0.1` bị che thành `user= password= ***`, ca "giá trị rỗng trước khoá khác" đỏ.
3. Đổi `strings.HasSuffix` trong `secretKey` thành `strings.Contains`. `"max_tokens": 100` bị che, ca "số đếm token" đỏ.

## 6. Tự kiểm

1. Vì sao che trên `env` chứ không trên `ev` mà parser trả về?
2. Nguồn chưa khai báo thì có che không, vì sao?
3. Dòng `Failed password for root from 45.9.1.2` có chữ `password`. Sao không bị che?
4. Gửi lại đúng một dòng sau khi bật che, `event_id` có đổi không?

<details>
<summary>Đáp án</summary>

1. `raw_data` lấy từ `env`, và Base Event, nguồn lạ, sự kiện quá cỡ không đi qua parser nào. Che `env` là một chỗ cho mọi đường.
2. Có. `Lookup` trả `Source` zero, `NoMask = false`.
3. Không có `=`, `:` hay `--` đứng sau khoá, nên không nhánh nào hỏi tới nó.
4. Không. `event_id` tính ở `ingest` trên dòng gốc.

</details>

## 7. Bỏ dòng và lấy mẫu

Hai bước này làm mất log có chủ ý (LLD 11 mục 3.7). Một parser có ca:

```yaml
  - name: noisy
    when: {field: msg, prefix: "noisy"}
    class: 3002
    activity: 1
    sample: {one_in: 4}
    set: {user.name: {const: an}}
```

Đi theo dòng `noisy x` của nguồn `web01`:

```go
Sample: binary.BigEndian.Uint32(env.GetEventId()), // 4 byte đầu của event_id, ví dụ 0x30303030
// … trong decl.Program.parse
if c.drop { return ocsf.Event{}, parsers.ErrDropped }        // ca này không drop
if c.oneIn > 0 && in.Sample%c.oneIn != 0 {                   // 0x30303030 % 4 == 0 → không vào
	return ocsf.Event{}, parsers.ErrSampled
}
```

Số chia hết nên dòng được giữ và ra sự kiện như thường. Nếu không chia hết thì `Normalizer` trả `Result{Skipped: SkipSampled, Source: "web01"}`: không có gì để ghi, nhưng offset vẫn được commit, không thì lô bị đọc lại mãi.

**Lỗi canh gác làm kết quả.** `ErrDropped` là `error` mà không phải hỏng. Go không có kiểu hợp như `Event | Dropped` của TypeScript, nên "không có kết quả, và vì sao" hay đi đường `error`, người gọi phân biệt bằng `errors.Is` (bài 0-19). Cái giá: người gọi mới quên nhánh này thì biến dòng bỏ thành Base Event.

**Vì sao không dùng số ngẫu nhiên.** Đọc lại một lô sau khi sập sẽ giữ tập dòng khác: cùng một dòng lúc có lúc không, và kho có thể nhận thêm dòng mà lần trước đã bỏ.

**Nhúng kiểu để thêm việc.** `countedNormalizer` (`internal/app/sourcestats.go`) nhúng `*normalize.Service`, nên mọi phương thức của nó dùng được, rồi viết đè `Run` và `Close` để thêm vòng ghi số đếm. Gần với `extends` của TypeScript, nhưng không có đa hình: bên trong `Service`, lời gọi `s.Run` vẫn là `Run` cũ.

**Thử phá:** đổi điều kiện đếm để cộng `skipped` ngay trong vòng lặp bản ghi (trước `produce`), rồi nghĩ: Kafka chết giữa chừng thì số sai thế nào?

## 8. Che theo parser

Che mật khẩu ở mục 2 là danh sách cố định. Người viết parser biết thêm chuyện riêng của log mình, ví dụ số thẻ:

```yaml
mask: ['card=(\d+)']
```

`pay card=4111111111111111` → `pay card=***`, rồi các ca mới được thử.

**Kiểu cài thêm interface.** `Normalizer` chỉ biết `parsers.Parser`. Nó hỏi thêm lúc chạy:

```go
if m, ok := p.(parsers.Masker); ok { // *decl.Program có Mask; parser syslog viết bằng Go thì không
```

Ở TypeScript bạn kiểm bằng `'mask' in p`; Go kiểm theo tập phương thức, và có kiểu. Bẫy: bọc `p` trong một struct nhúng interface `parsers.Parser` thì `Mask` **mất**, vì chỉ phương thức của interface được nhúng mới đi theo. Test của ticket này vấp đúng chỗ đó, nên `renamed` nhúng `*decl.Program`.

**Trần che cả phần còn lại.** `FindAllSubmatchIndex(line, 65)` trả nhiều nhất 65 chỗ. Tới chỗ thứ 65 thì không đoán nữa mà che hết: khi một trần liên quan tới bí mật, chạm trần phải ngả về phía an toàn.

## 9. Che trong XML mà không làm hỏng phần còn lại (TD-100)

Dòng XML của Windows viết dấu nháy theo nhiều cách: `&quot;`, `&#34;`, `&#x22;`. Bản đầu của bước che giải năm thực thể có tên, che, rồi **mã hoá lại cả đoạn**. Nó không biết `&#34;`, nên chữ `&` đầu tiên bị mã hoá thành `&amp;` và kho giữ nguyên chữ `&#34;` thay cho dấu nháy. Tệ hơn: trong `--password &#x22;s3cret&#x22;` giá trị mở đầu bằng `&`, một dấu phân cách, nên bước che thấy giá trị rỗng và **mật khẩu vào kho nguyên vẹn**.

```sh
go test -run 'TD100|WindowsXML' ./internal/normalize/
```

### Đi theo một đoạn chữ

[`maskText`](../../../internal/normalize/secrets.go) nhận đoạn chữ giữa hai thẻ:

```go
// text = `&#34;tool&#34; password=x`                                    (25 byte)
plain, at := decodeXML(text) // plain = `"tool" password=x`              (17 byte)
                             // at    = [0 5 6 7 8 9 14 15 … 23 24 25]   at[i]: byte i của plain bắt đầu ở đâu trong text
edits := findSecrets(plain)  // [{from:16 to:17 with:***}]               vị trí tính trên plain
edits[0] = edit{at[16], at[17], "***"} // {24, 25, ***}                  đổi sang vị trí trên text
return splice(text, edits)   // `&#34;tool&#34; password=***`            chỉ byte 24 đổi
```

Ý chính: **đọc trên bản đã giải, viết trên byte gốc**. Bảng `at` là cầu nối giữa hai hệ toạ độ. Cả hai tham chiếu `&#34;` không nằm trong đoạn nào của `edits`, nên được chép nguyên.

`at` dài hơn `plain` một phần tử: `at[len(plain)] = len(text)`, để một chỗ che ăn tới cuối đoạn vẫn đổi được `to`. Mép của một chỗ che luôn nằm ở byte ASCII hay ở cuối, nên không bao giờ rơi vào giữa một tham chiếu.

### Khái niệm Go mới: `utf8.AppendRune`

```go
plain = utf8.AppendRune(plain, code) // code = 0x111 → thêm 2 byte: "đ"
for len(at) < len(plain) {           // cả hai byte cùng trỏ về chỗ tham chiếu bắt đầu
	at = append(at, i)
}
```

Một `rune` là mã ký tự (`int32`), còn `[]byte` giữ UTF-8, nên một ký tự dài 1 tới 4 byte. `AppendRune` mã hoá và nối thêm; mã không phải ký tự thật (surrogate `0xD800`, quá `0x10FFFF`) thành `U+FFFD`. JavaScript dùng UTF-16 nên `"đ".length` là 1, còn `len("đ")` trong Go là 2.

`decodeXML` không dùng `strings.NewReplacer` như bản cũ: `Replacer` trả chuỗi mới mà không nói byte nào đến từ đâu.

### Hai bộ giải phải đọc giống nhau

Kho lưu chữ mà `encoding/xml` giải; bước che tìm bí mật trên chữ mà `decodeXML` giải. Chỗ hai bên lệch nhau là chỗ bí mật lọt. `FuzzDecodeXML_TD100` cho hai bên đọc cùng một đoạn ngẫu nhiên rồi so. Đây là **differential fuzzing**: không cần biết đáp án đúng, chỉ cần một bản đối chiếu.

Vì vậy `xmlReference` không đặt trần độ dài cho chuỗi số: `&#00000000000000000034;` là dấu nháy hợp lệ, trần 16 byte thì người gửi thêm vài số 0 là qua được bước che.

### Vì sao không làm cách khác

**Thêm `&#…;` vào bản giải cũ rồi vẫn mã hoá lại.** Sửa được dấu nháy, nhưng việc mã hoá vẫn không đảo được việc giải: `&#34;` ra `&quot;`, `"` viết thẳng ra `&quot;`, `&nbsp;` ra `&amp;nbsp;`. `raw_data` phải là dòng đã nhận (ADR-0040), chỉ khác ở chỗ bí mật.

**Giải bằng `encoding/xml` cả dòng rồi dựng lại XML.** Mất toàn bộ cách viết gốc, và một dòng XML hỏng thì không che được gì.

### Thử phá

Đã thử cả hai ngày 30/12/2026:

1. Trong `maskText`, trả `xmlEncoder.Replace(string(splice(plain, edits)))` thay cho `splice(text, …)`. Tám ca của `TestMaskXML_KeepsReferences_TD100` đỏ.
2. Trong `xmlReference`, đổi `i < len(b)` thành `i < min(len(b), 16)`. Ca "số 0 đứng đầu dài tuỳ ý" và "mã quá lớn" đỏ.

Một phép thử **không** đỏ, và cho biết một điều: bản đầu đổi mã cấm (`&#0;`) thành `U+FFFD`; bỏ nhánh đó đi mọi test vẫn xanh, vì không mã cấm nào là dấu phân cách. Nhánh đó là mã chết nên đã xoá.

### Tự kiểm

1. Vì sao `at` cần cho mọi byte của một ký tự nhiều byte, không chỉ byte đầu?
2. `password=abc&#38;def` bị che thành gì, vì sao?

<details>
<summary>Đáp án</summary>

1. Vì `edits` đánh chỉ số theo byte của `plain`. Thiếu một phần tử cho mỗi byte thì `at[e.from]` trỏ lệch ngay sau ký tự đó.
2. `password=***&#38;def`: giải ra `abc&def`, mà `&` kết thúc một giá trị (để `?password=abc&x=1` trong URL giữ được `x=1`). Che theo mẫu, không phải che hết.

</details>
