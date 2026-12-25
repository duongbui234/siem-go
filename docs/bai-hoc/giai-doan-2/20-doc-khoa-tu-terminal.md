# Bài 20. Đọc khoá từ terminal

## 1. Ticket này làm gì

Có một tờ giấy đủ để dựng lại bản cài khi cả máy đã mất, và một lệnh chứng minh tờ giấy đó đúng. Khoá trên tờ giấy là thứ duy nhất mở được bản lưu; chép sai một chữ thì mọi bản sao lưu là rác, và không gì khác báo ra điều đó.

```text
$ siemctl backup kit check
Gõ từ phiếu, đừng chép từ máy này. Chữ gõ không hiện ra.
3  khoá tải về, mã:
…
Phiếu đúng: đã giải mã được tệp sự kiện mới nhất và đọc được bản sao lưu PostgreSQL. Lần kiểm kế: trong 90 ngày.
```

## 2. Đi theo một đầu vào

Đầu vào: bạn gõ đúng ba khoá đầu, và gõ nhầm khoá thứ năm. `checkKit` hỏi từng câu:

```go
answer, err := in.Secret(ctx) // terminal tắt hiện chữ, đọc một dòng, bật lại → "khoa-ma-hoa-go-nham"
if answer == "" { … }         // không vào
*q.into = answer              // typed.CipherPass, kiểu logging.Secret
```

`CheckKit` chỉ dùng những gì vừa gõ:

```go
key, err := archive.ParseIdentity(typed.Identity.Reveal()) // đúng dạng AGE-SECRET-KEY-… → đi tiếp
f, ok, err := archive.Latest(lctx, store, time.Now())      // khoá tải về đúng → tệp mới nhất
err := archive.Open(ctx, store, f, key, io.Discard)        // giải mã tới byte cuối, hai băm khớp → nil
backups, err := box.Backups(ctx)                           // pgBackRest đọc danh sách bằng khoá vừa gõ
```

AES-256-CBC không tự biết khoá sai. Nó giải ra byte ngẫu nhiên, rồi pgBackRest than rằng tệp sai dạng và chép luôn đống byte đó vào câu lỗi:

```text
[FormatError] unable to load info file …: key/value found outside of section at line 1: l��ִ�…
```

```go
repo, ok := errors.AsType[*RepoError](err) // Kind = "FormatError"
case ok && repo.Undecryptable():           // vào nhánh này
	return &KitError{Item: 5, Err: errors.New("bản sao lưu PostgreSQL không giải mã được bằng khoá này")}
```

Người đọc thấy "mục 5 của phiếu không dùng được", không thấy khoá đã gõ, và không thấy byte rác.

## 3. Khái niệm Go mới

**Terminal có trạng thái.** "Hiện chữ khi gõ" (echo) là một bit trong cấu hình của terminal, nằm ở kernel, không thuộc chương trình nào. `term.ReadPassword` tắt bit đó, đọc một dòng, bật lại. Chương trình thoát mà quên bật thì shell của bạn không hiện chữ nữa, và phải gõ mò `stty echo`.

Đó đúng là điều xảy ra khi Ctrl-C giữa lúc gõ. `main` bắt tín hiệu bằng `NotifyContext`, nên `ctx` huỷ, hàm về, tiến trình thoát, còn `ReadPassword` vẫn kẹt trong `Read` ở goroutine khác và chưa kịp bật lại. `readSecret` tự lo:

```go
before, err := term.GetState(fd)    // chụp trước khi đụng vào
go func() { text, err := term.ReadPassword(fd); done <- … }()
select {
case <-ctx.Done():
	return "", errors.Join(ctx.Err(), term.Restore(fd, before)) // trả lại như cũ rồi mới đi
case a := <-done:
```

**Thử được với terminal thật mà không cần người.** Linux có terminal giả: mở `/dev/ptmx` được phía bàn phím, và `/dev/pts/N` là phía chương trình. `TestSecret_NoEcho_T11` gõ vào một đầu, đọc bit echo ở đầu kia. Test nào dùng `Read` không có hạn như vậy thì phải để nó trên goroutine riêng: bản đầu của bài này treo.

**`logging.Secret` là một kiểu, không phải một quy ước.** Nó che mình ở `String`, `GoString`, `MarshalJSON` và `LogValue`, nên `%v`, `%+v` hay `slog` đều in `[redacted]`. Muốn giá trị thật phải gọi `Reveal()`, và tìm chữ đó trong mã là ra mọi chỗ khoá đi qua. Cả kho mã chỉ có một chỗ in khoá ra màn hình: `Kit.Print`.

**Lỗi nói được "chỗ nào" thì phải là một kiểu.** `KitError{Item: 4}` cho mã gọi biết mục mấy, và câu chữ thì gọn. So chuỗi trong câu lỗi của chương trình khác là cách cuối cùng; ở đây `RepoError.Kind` làm việc đó một lần, ở một chỗ.

## 4. Vì sao không làm cách khác

- **So khoá vừa gõ với khoá trên máy.** Nhanh và sai: khoá trên máy cũng có thể là khoá cũ. Chỉ giải mã thật mới chứng minh được.
- **Nhận khoá bằng cờ dòng lệnh.** `ps` và lịch sử shell giữ nó lại.
- **Cho ghi phiếu ra tệp.** Tệp đó nằm trên đúng cái máy mà phiếu phải sống lâu hơn. Lệnh từ chối khi đầu ra không phải terminal; ai chắc chắn thì gõ `-force`.
- **Dùng khoá của `jobs` trên phiếu.** Khoá đó ghi được. Phiếu mang một khoá chỉ đọc: ai nhặt được thì đọc được mọi thứ, nhưng không phá được gì.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| Ctrl-C mà không trả terminal về như cũ | `TestSecret_NoEcho_T11`: "chữ không hiện lại" |
| Đọc bằng `bufio` thay `term.ReadPassword` | Cùng bài: "terminal vẫn hiện chữ sau hai giây" |
| Bỏ phép kiểm "đầu ra là terminal" | `TestKit_NeverLogged_T11`: cả tờ phiếu chạy vào ống dẫn |
| Câu lỗi chép lại khoá không đọc được | `TestKit_WrongKeyFails`: "câu lỗi chép lại khoá đã gõ". Chép thiếu một chữ thì phần còn lại vẫn gần như là khoá |

## 6. Tự kiểm

1. Vì sao `kit check` không đọc `recovery.env`, dù nó có sẵn cả ba khoá?
   <details><summary>Đáp</summary>Vì thứ cần chứng minh là tờ giấy. Tệp trên máy đúng không nói gì về chữ đã chép ra giấy.</details>
2. Khoá đọc sự kiện của một bản cài khác có đúng dạng. Bước nào phát hiện?
   <details><summary>Đáp</summary><code>age.Decrypt</code>: không khoá phiên nào trong tệp mở được bằng nó, ra <code>ErrWrongKey</code>, mục 4.</details>
3. Chưa có bản sao lưu nào mà chạy <code>kit check</code>. Vì sao không coi là đạt?
   <details><summary>Đáp</summary>Chưa thử được khoá thứ năm. "Chưa kiểm được" và "đúng" phải là hai câu khác nhau.</details>
4. <code>fmt.Sprintf("%s", secret)</code> ra gì? Còn <code>string(secret)</code>?
   <details><summary>Đáp</summary>Câu đầu ra <code>[redacted]</code>. Câu sau ra giá trị thật: chuyển kiểu không gọi phương thức nào. Dùng <code>Reveal()</code> để người đọc thấy là cố ý.</details>
