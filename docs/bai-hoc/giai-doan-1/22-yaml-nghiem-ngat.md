# Bài 22. Giải mã YAML nghiêm ngặt, và gom lỗi nhiều chỗ

## 1. Ticket này làm gì

Một luật là một tệp YAML. Gói `detect` đọc nó, `siemctl rule validate` kiểm nó mà không cần kho nào đang chạy, và repo đi kèm luật `content/rules/do-mat-khau.yaml`. Chưa có gì **chạy** luật: đó là ticket 23 và 24.

```sh
make build && bin/siemctl rule validate content/rules
```

```text
do-mat-khau	v1	alert
valid rules: 1
```

Kiểm nhanh:

```sh
go test -race ./internal/detect/... && make build && bin/siemctl rule validate content/rules
```

## 2. Đi theo một đầu vào

Đầu vào: bản sao của `do-mat-khau.yaml` sửa sai ba chỗ.

```yaml
severity: urgent          # dòng 7: mức không có
…
wait: 2h                  # dòng 17: quá 1 giờ
dataset: auth             # dòng 18: khoá chưa chạy
```

`detect.LoadDir` gọi `Load(os.DirFS(dir))`, rồi mỗi tệp `*.yaml` qua `Parse` (`internal/detect/rule.go`):

```go
root, err := document(data)        // một tài liệu, là mapping: root.Content = [khoá, giá trị, khoá, giá trị, …]

for i := 0; i+1 < len(root.Content); i += 2 {
    k, v := root.Content[i], root.Content[i+1]   // k.Line là số dòng trong tệp
    switch {
    case laterKeys[key]:           // "dataset": fail(18, "dataset", "not supported yet")
    case !slices.Contains(ruleKeys, key):        // khoá lạ: không chạy với tệp này
    case key == "entity":          // ["src_endpoint.ip"]
    default:
        if err := r.set(key, v); err != nil {    // "severity": fail(7, …)
            fail(k.Line, key, err)               // "wait": fail(17, …)
        }
    }
}
```

`fail` chỉ **ghi thêm** vào `errs` rồi vòng lặp đi tiếp. Cuối hàm, khoá nào chưa thấy thì thêm `missing`, so `entity` với `by` (bỏ qua vì `r.Plan` còn `nil`), rồi:

```go
if len(errs) > 0 {
    return Rule{}, errors.Join(errs...)   // một lỗi, in ra ba dòng
}
```

Kết quả thật:

```text
siemctl: rules in …/badrules:
do-mat-khau.yaml:7: severity: must be info, low, medium, high or critical
do-mat-khau.yaml:17: wait: must be 0 or a duration in whole seconds up to 1h, such as "5m"
do-mat-khau.yaml:18: dataset: not supported yet
```

`runRule` (`internal/siemctl/rule.go`) bọc nó trong `*UsageError`, nên mã thoát là 2.

Ở giai đoạn 1, `where lan < 10` cũng bị từ chối ngay tại đây, vì cửa sổ đang mở lúc nào cũng "ít". Giai đoạn 3 cho phép nó bằng cách chờ cửa sổ đóng: [bài 35](../giai-doan-3a/35-don-dieu.md).

## 3. Khái niệm Go mới

### `yaml.Node` thay vì giải mã thẳng vào struct

```go
var doc yaml.Node
dec.Decode(&doc)        // cây: Kind, Tag, Value, Line, Content
```

Cách thường là `yaml.Unmarshal` vào struct có thẻ `yaml:"severity"`, thêm `dec.KnownFields(true)` để từ chối khoá lạ. Đọc ra `Node` thì được ba thứ struct không cho: số dòng của từng khoá, câu lỗi riêng cho "chưa hỗ trợ", và kiểu chặt.

Kiểu chặt nghĩa là `ShortTag()` phải đúng: `version: "1"` là `!!str` nên bị từ chối. Với TypeScript, gần giống `zod` kiểm `z.number()` mà không `coerce`. NestJS mặc định `ValidationPipe` cho qua trường lạ trừ khi bật `forbidNonWhitelisted`; ở đây luôn bật.

**Bẫy:** giải mã vào `Node` **không** phát hiện khoá lặp. YAML cho viết `mode: alert` rồi `mode: paused`, nên `Parse` tự giữ `seen`.

### `errors.Join`

```go
var errs []error
errs = append(errs, fmt.Errorf("%s:%d: %s: %w", file, line, key, err))
…
return errors.Join(errs...)    // Error() nối bằng xuống dòng
```

`errors.Join` trả `nil` khi không có lỗi nào, và `errors.Is` vẫn nhìn được từng lỗi bên trong. Gần với `AggregateError` của JavaScript, nhưng là một `error` bình thường nên không cần người gọi biết tới.

### `fs.FS`

`Load` nhận `fs.FS`, không nhận đường dẫn. Mã thật đưa `os.DirFS(dir)`; test đưa `fstest.MapFS`, một hệ tệp trong bộ nhớ, nên ca "201 tệp" không ghi gì xuống đĩa. **Bẫy:** đường dẫn trong `fs.FS` là tương đối, nên lỗi của nó chỉ nói `open .`; `LoadDir` hỏi `os.Stat` trước để báo đúng thư mục gõ sai.

## 4. Vì sao không làm cách khác

- **Bỏ qua khoá lạ** như đa số bộ đọc cấu hình. Gõ `Mode: paused` thì luật vẫn kêu; chép luật có `cooldown: 1h` thì người viết tưởng đã bớt ồn. Cả hai đều chỉ lộ ra lúc trực đêm.
- **Bỏ qua tệp hỏng, chạy phần còn lại.** Một điểm mù mà người viết tưởng đang được canh. Đổi lại, một tệp sai làm `jobs` không khởi động: `rule validate` trong CI là thứ chặn nó trước.
- **Dừng ở lỗi đầu.** Sửa một lỗi, chạy lại, gặp lỗi kế. Gom lại tốn thêm vài dòng và đỡ được mỗi lượt đó.

## 5. Thử phá

Đều đã thử, rồi trả mã về (`go test ./internal/detect/`):

1. Trong `document`, đổi `!errors.Is(err, io.EOF)` thành `err != nil && !errors.Is(err, io.EOF)`: tài liệu thứ hai lọt qua. `TestRuleFile_Shape/hai_tài_liệu` đỏ.
2. Trong `Parse`, trả `errs[0]` thay vì `errors.Join(errs...)`. `TestRuleFile_AllProblems` và `TestRuleFile_UnknownKey` đỏ.
3. Trong `Load`, bỏ nhánh `.yml`. `TestLoad_Rejects/đuôi_yml` đỏ: luật `b.yml` biến mất trong im lặng.

## 6. Tự kiểm

1. Vì sao thư mục không có luật nào là lỗi, không phải "không có việc để làm"?

<details><summary>Đáp án</summary>

Sai đường dẫn hay quên gắn thư mục đều cho ra thư mục rỗng. `jobs` chạy yên với không luật nào thì nhìn từ ngoài giống hệt một mạng không bị tấn công.
</details>

2. `name: 123` và `name: "123"` khác nhau thế nào với `Parse`?

<details><summary>Đáp án</summary>

Cái đầu có tag `!!int` nên bị từ chối "must be a string"; cái sau là chuỗi và được nhận.
</details>

3. Vì sao tên tệp mở đầu bằng `.` lại được bỏ qua trong khi `.yml` là lỗi?

<details><summary>Đáp án</summary>

Tệp ẩn do công cụ sinh ra (tệp tạm của trình soạn thảo, `..data` của ConfigMap), không ai viết luật vào đó. `.yml` là thứ người ta viết luật vào rồi tưởng nó đang chạy.
</details>

4. `FuzzParse` kiểm điều gì ngoài "không panic"?

<details><summary>Đáp án</summary>

Tệp nào được nhận thì phải thoả những điều bộ chạy luật dựa vào: có `stats` với một hay hai trường `by`, `every` và `window` trong khoảng, cửa sổ số giây chẵn.
</details>
