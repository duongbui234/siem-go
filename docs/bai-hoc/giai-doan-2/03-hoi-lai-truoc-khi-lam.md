# Bài 03. Hỏi lại trước khi làm

## 1. Ticket này làm gì

Người vận hành xem và đổi được số ngày giữ log. Kéo dài thì ghi luôn. Rút ngắn thì log mới biến mất sớm hơn, nên phải gõ lại con số.

```text
$ siemctl retention show
LỚP   KHAI      LOG MỚI NHẤT GIỮ   TTL CỦA BẢNG
0     90 ngày   chưa có log        có

$ siemctl retention set 0 30
Rút lớp 0 từ 90 xuống 30 ngày. Chỉ áp cho log nhận từ bây giờ; log cũ giữ hạn cũ.
Gõ lại số ngày để xác nhận: 3
siemctl: answer "3" is not 30: not confirmed, nothing was changed
```

Cột "khai" đọc từ PostgreSQL. Hai cột sau đọc từ ClickHouse: chúng lệch cột khai thì log đang bị giữ sai hạn.

## 2. Đi theo một đầu vào

Bạn gõ `siemctl retention set 0 30`, bảng đang ghi 90, rồi gõ `30` và Enter.

```go
in := siemctl.OpenStdin(os.Stdin) // {Reader: os.Stdin, Terminal: true}
```

```go
cmd, err := parseRetentionSet(args[1:]) // ["0" "30"] → {class: 0, days: 30, confirm: nil}
```

```go
declared, err := store.Retention(ctx) // map[0:90]
old := declared[c.class]              // 90
switch {
case old == c.days:                   // 90 == 30 → không
case old == 0:                        // không: lớp 0 đã khai
case old < c.days:                    // 90 < 30 → không
default:                              // vào nhánh này: đang rút ngắn
	if err := c.confirmed(ctx, in, errOut); err != nil {
```

```go
if c.confirm != nil {      // nil, không gõ cờ → đi tiếp
if !in.Terminal {          // true, có người ngồi gõ → đi tiếp
answer, err := in.line(ctx) // "30\n" → "30"
if answer != strconv.Itoa(c.days) { // "30" == "30" → không vào, đã xác nhận
```

```go
store.SetRetention(ctx, 0, 90, 30)                              // siemctl gọi nó trong audited(…)
// BEGIN
//   UPDATE config_versions SET version = version + 1            phiên bản 0 → 1
//   UPDATE storage_classes SET retention_days = 30
//     WHERE class = 0 AND retention_days = 90                   1 dòng
//   INSERT INTO audit_log … "retention.set" {"from":90,"to":30} (từ ticket 3A-02)
// COMMIT
```

`normalizer` đang chạy hỏi số phiên bản mỗi 5 giây, thấy 1 khác 0 nên đọc lại bảng. Trong bài thử, log thứ nhất sau khi đổi 2,07 giây đã mang hạn 30 ngày. Log cũ không đổi, vì hạn được ghi vào từng dòng lúc chuẩn hoá, và lệnh này không hề nối tới ClickHouse.

## 3. Khái niệm Go mới

**Nhận `io.Reader` thay vì gọi `os.Stdin`.** `io.Reader` là interface một method:

```go
type Reader interface{ Read(p []byte) (n int, err error) }
```

`os.Stdin` thoả nó, `strings.NewReader("3\n")` cũng thoả. Nên bài thử "gõ sai số" chỉ là đưa vào một chuỗi. Ở NestJS bạn sẽ tiêm một service giả; ở đây không cần khai gì, có đúng method là đủ.

Nhưng chuỗi thì không phải terminal, nên cần thêm một mẩu tin nữa, và nó đi cùng:

```go
type Stdin struct {
	Reader   io.Reader
	Terminal bool
}
```

Giá trị zero `Stdin{}` nghĩa là "không có ai ngồi gõ". Đó là câu trả lời an toàn: quên điền thì lệnh từ chối, không phải lệnh làm luôn.

**Nhận ra terminal.** Trên Linux mọi thứ là tệp, và tệp có loại. Terminal là "thiết bị ký tự":

```go
info.Mode()&os.ModeCharDevice != 0 // true với terminal; false với tệp và với ống `echo 30 |`
```

`&` là phép AND từng bit: `Mode()` là một số, mỗi bit một tính chất. Bẫy: `/dev/null` cũng là thiết bị ký tự. Ở đây vô hại vì đọc nó ra `io.EOF` ngay, tức chưa xác nhận.

**Đọc trên goroutine riêng để Ctrl-C còn tác dụng.** `Read` của terminal chặn tới khi có người gõ Enter và không nhận `ctx`. `main` lại đã giành phím Ctrl-C bằng `signal.NotifyContext`: phím đó giờ chỉ huỷ `ctx`, không giết tiến trình nữa. Đọc thẳng thì bấm Ctrl-C không thấy gì xảy ra.

```go
done := make(chan answer, 1)
go func() {
	text, err := bufio.NewReader(/* … */).ReadString('\n')
	// …
	done <- answer{strings.TrimSpace(text), err}
}()
select {
case <-ctx.Done():
	return "", ctx.Err()
case a := <-done:
	return a.text, a.err
}
```

Nhánh `ctx.Done()` bỏ lại một goroutine đang kẹt trong `Read`. Trong một tiến trình chạy lâu đó là rò rỉ. Ở đây lệnh thoát ngay sau, nên chấp nhận được. Kênh có sức chứa 1 để goroutine ấy, nếu lỡ đọc xong, gửi được rồi thoát mà không cần ai nhận.

## 4. Vì sao không làm cách khác

- **Hỏi "Bạn chắc chứ? (y/n)".** Người ta gõ `y` theo thói quen. Gõ lại `30` bắt phải đọc con số; gõ nhầm 3 thay cho 30 thì bị chặn ở đây.
- **Cho `echo 30 | siemctl …` chạy.** Nhìn thì tiện, nhưng ống dẫn không chứng minh là có ai đọc câu cảnh báo. Script phải viết rõ `-confirm 30`, và người duyệt script nhìn thấy nó.
- **`UPDATE … WHERE class = 0`, bỏ `AND retention_days = 90`.** Bạn đọc câu "từ 90 xuống 30" rồi đi pha cà phê. Trong lúc đó người khác đổi thành 365. Bạn quay lại gõ 30: thứ bạn xác nhận không còn là thứ sắp xảy ra. So với số cũ thì lệnh trả `ErrRetentionChanged` và không ghi.
- **Bắt chờ bảng từ chối số ngày dưới 7.** Bảng có `CHECK` thật, và nó vẫn là chốt chặn cuối. Nhưng nó chỉ nói sau khi bạn đã gõ lại con số, nên `CheckRetention` nói trước.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| `if !in.Terminal` thành `if false` trong `confirmed` | Ca "không terminal" đỏ: `hạn = 30, phiên bản = 1; muốn 90 và 0`. Ống dẫn đã rút hạn giữ log |
| `line` đọc thẳng, không goroutine | `TestStdin_CtrlCWhileWaiting` đứng tới hết hạn của lượt test |
| `s.write` thành `s.transact` trong `SetRetention` | Hạn đổi trong bảng nhưng phiên bản đứng yên: `sau 10.15s normalizer vẫn dùng hạn cũ` |

## 6. Tự kiểm

1. `siemctl retention set 0 30 </dev/null` làm gì?
   <details><summary>Đáp</summary>In câu hỏi (vì /dev/null là thiết bị ký tự), đọc ra <code>EOF</code>, báo chưa xác nhận, mã thoát 1. Không đổi gì.</details>
2. Vì sao `-confirm 90` với `set 0 30` bị từ chối trước khi nối PostgreSQL?
   <details><summary>Đáp</summary>Hai con số người gõ không khớp nhau thì không cần biết bảng đang ghi gì cũng thấy có một số sai.</details>
3. Rút xuống 30 ngày xong, đĩa có bớt đầy ngay không?
   <details><summary>Đáp</summary>Không. Log cũ mang hạn 90 ngày trong chính dòng của nó. Đĩa chỉ bớt khi các log nhận từ hôm nay hết hạn, tức sau khoảng 30 ngày.</details>
4. `Stdin{}` mà gọi `line` thì sao, và vì sao không xảy ra?
   <details><summary>Đáp</summary><code>Reader</code> là nil nên sập. <code>confirmed</code> kiểm <code>Terminal</code> trước, mà giá trị zero của nó là <code>false</code>.</details>
