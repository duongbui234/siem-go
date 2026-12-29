# Bài 10: che trước khi đọc

## 1. Ticket này làm gì

Một dòng log có `password=abc123` mà vào kho nguyên văn thì ai tìm cũng thấy (T-39). `normalizer` giờ thay giá trị đó bằng `***` **trước** khi parser đọc dòng. Che bật sẵn cho mọi nguồn, tắt được từng nguồn. Đây là phần đầu của ticket 10; bỏ dòng, tách mảng và lấy mẫu là phần sau.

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
