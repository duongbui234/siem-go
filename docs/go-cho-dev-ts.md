# Go cho người viết TypeScript/NestJS

Tài liệu tra cứu, đọc kèm code. Không cần đọc hết một lần: gặp khái niệm nào trong code thì tra mục đó.

Tài liệu ngoài nên mở sẵn:
- [A Tour of Go](https://go.dev/tour/): bài tập tương tác, làm phần nào gặp trong code thì làm phần đó.
- [Go by Example](https://gobyexample.com/): mỗi khái niệm một ví dụ ngắn.
- [Effective Go](https://go.dev/doc/effective_go): cách viết Go "đúng chất".
- Tài liệu thư viện chuẩn: `go doc fmt.Sprintf` ngay trong terminal, hoặc https://pkg.go.dev.

---

## 1. Bảng đối chiếu nhanh

| TypeScript / Node | Go | Ghi chú |
|---|---|---|
| `npm init`, `package.json` | `go mod init`, `go.mod` | `go.sum` ≈ `package-lock.json` |
| `npm install x` | `go get x` | thư viện lưu ở `~/go/pkg/mod`, không có `node_modules` |
| `npm run build` | `go build ./...` | ra MỘT file nhị phân chạy được, không cần cài runtime |
| `ts-node main.ts` | `go run ./cmd/loggen` | |
| Jest | `go test ./...` | có sẵn, không cần thư viện |
| ESLint / Prettier | `go vet` / `gofmt` | gofmt không có tuỳ chọn: mọi người cùng một style |
| `export` | Chữ cái đầu **viết HOA** | `Record` là public, `record` là private trong package |
| `interface X { ... }` + `implements` | `type X interface { ... }`, **không** có implements | thoả mãn ngầm |
| `class` | `struct` + method | không có kế thừa; dùng nhúng (embedding) và interface |
| `constructor` | hàm `NewXxx(...)` theo quy ước | |
| `throw` / `try-catch` | trả về `error`, kiểm tra `if err != nil` | `panic` chỉ cho lỗi lập trình |
| `finally` | `defer` | |
| `null` / `undefined` | `nil` (chỉ cho con trỏ, slice, map, chan, func, interface) | string, int không bao giờ nil |
| `T[]` | `[]T` (slice) | |
| `Record<K, V>` / `Map` | `map[K]V` | |
| `Promise` / `async-await` | goroutine + channel | không có async/await |
| `Promise.all` | `sync.WaitGroup` / `errgroup` | |
| `Promise.race` | `select` | |
| `AbortController` | `context.Context` | |
| `setInterval` | `time.NewTicker` | |
| `JSON.stringify` / `parse` | `json.Marshal` / `json.Unmarshal` | dùng struct tag `json:"ten"` |
| decorator `@Expose()` | struct tag `` `json:"x"` `` | |
| `enum` | `const` + `iota` | |
| generics `<T>` | `[T any]` | |
| template string `` `${a}` `` | `fmt.Sprintf("%s", a)` | backtick trong Go là chuỗi thô, không nội suy |

## 2. Biến và kiểu

```go
var a int            // khai báo, nhận zero value: 0
var b = "xin chào"   // suy ra kiểu string
c := 3.14            // khai báo ngắn, CHỈ dùng trong hàm; hay dùng nhất
x, y := 1, 2         // gán nhiều biến
const max = 255      // hằng số
```

**Zero value:** mọi biến đều có giá trị mặc định, không có "chưa khởi tạo":
`0`, `""`, `false`, `nil`, struct thì mọi field đều zero. Vì vậy Go không có lỗi kiểu `undefined is not a function`. Bù lại, bạn phải phân biệt "chưa có" với "bằng 0": dùng con trỏ hoặc cặp `(giá trị, ok)`.

**Kiểu mới dựa trên kiểu cũ:** `type Kind string`. Kind và string là hai kiểu KHÁC nhau, muốn chuyển phải ép rõ: `Kind("sshd")`, `string(k)`.

## 3. Hàm, nhiều giá trị trả về, lỗi

```go
func chia(a, b int) (int, error) {
    if b == 0 {
        return 0, errors.New("chia cho 0")
    }
    return a / b, nil
}

kq, err := chia(6, 3)
if err != nil {
    return fmt.Errorf("tính toán: %w", err) // %w bọc lỗi, giữ chuỗi nguyên nhân
}
```

- Không có exception. Lỗi là **giá trị**, đi theo đường return. Sẽ thấy `if err != nil` khắp nơi: đó là chủ ý, mọi chỗ có thể lỗi đều hiện rõ trong code.
- `errors.Is(err, target)` ≈ so sánh loại lỗi; `errors.As(err, &x)` ≈ `err instanceof X`.
- `_` bỏ qua giá trị không dùng: `_, err := f()`. Biến khai báo mà không dùng là **lỗi biên dịch**.

## 4. Struct, method, con trỏ

```go
type Record struct {
    Host string
    PID  int
}

func (r Record) Priority() int { ... }   // receiver giá trị: nhận BẢN SAO
func (g *Generator) Run(...)  { ... }    // receiver con trỏ: sửa được, không sao chép

r := Record{Host: "web-01"}  // PID = 0
p := &r                      // p là *Record, trỏ tới r
p.Host = "web-02"            // Go tự hiểu là (*p).Host, không cần ->
```

**Truyền giá trị và truyền con trỏ** là khác biệt lớn nhất với JS. Trong JS object luôn được truyền tham chiếu. Trong Go **mọi thứ được sao chép** khi gán hoặc truyền vào hàm, kể cả struct. Muốn dùng chung thì truyền con trỏ `*T`.

Quy tắc chọn receiver:
- Method cần sửa struct, hoặc struct lớn, hoặc chứa thứ không được sao chép (mutex) → `*T`.
- Struct nhỏ, bất biến (như `Record`, `time.Time`) → `T`.
- Trong một kiểu, giữ nhất quán: nếu một method dùng `*T` thì thường cho tất cả dùng `*T`.

## 5. Interface

```go
type Encoder interface {
    Encode(dst []byte, r Record) []byte
}

type Raw struct{}
func (Raw) Encode(dst []byte, r Record) []byte { ... }  // Raw tự động là Encoder

var e Encoder = Raw{}
```

- Thoả mãn **ngầm**: không cần khai báo `implements`. Bên DÙNG khai interface nhỏ (1–3 method) cho đúng nhu cầu của mình. Câu tục ngữ của Go: *"accept interfaces, return structs"*.
- Interface hay gặp nhất: `io.Reader` (có `Read`), `io.Writer` (có `Write`), `error` (có `Error() string`). File, kết nối mạng, buffer, gzip... đều là `io.Writer`, nên một hàm nhận `io.Writer` ghi được vào tất cả.
- **Bẫy interface nil:** một interface chứa con trỏ nil KHÔNG bằng nil. Tránh trả `var p *MyErr = nil; return p` cho kiểu `error`: hãy trả thẳng `nil`.

## 6. Slice và map

```go
s := []int{1, 2, 3}
s = append(s, 4)          // append có thể cấp phát mảng mới ⇒ LUÔN gán lại
t := s[1:3]               // [2 3]: KHÔNG sao chép, t và s dùng chung mảng bên dưới
t[0] = 99                 // s giờ là [1 99 3 4]!
u := make([]int, 0, 100)  // độ dài 0, sức chứa 100: append 100 lần không cấp phát lại
len(s), cap(s)

m := map[string]int{"a": 1}
m["b"] = 2
v, ok := m["c"]           // v = 0, ok = false: "comma ok"
delete(m, "a")
var m2 map[string]int     // map nil: ĐỌC được, GHI thì panic. Phải make() trước
```

Slice là bộ ba (con trỏ tới mảng, độ dài, sức chứa). Hiểu điều này để không bị bất ngờ khi hai slice "vô tình" sửa nhau. Thứ tự duyệt map **bị xáo trộn có chủ ý**; cần thứ tự thì tự sắp khoá.

## 7. Goroutine, channel, select, context

```go
go lamViec()                  // chạy song song, không chờ

ch := make(chan int, 10)      // channel có bộ đệm 10
ch <- 1                       // gửi: chặn nếu đầy
v := <-ch                     // nhận: chặn nếu rỗng
v, ok := <-ch                 // ok = false khi channel đã đóng và cạn
close(ch)                     // CHỈ bên gửi đóng
for v := range ch { ... }     // lặp tới khi channel đóng

select {                      // chờ nhiều thứ cùng lúc
case v := <-ch:
case <-ctx.Done():            // bị huỷ
    return ctx.Err()
case <-time.After(time.Second): // hết giờ
}
```

So với Node:
- Node: một luồng JS, đồng thời nhờ event loop, code bất đồng bộ phải `await`.
- Go: code viết **tuần tự, đồng bộ** (đọc từ socket là chặn), nhưng chạy hàng nghìn goroutine **song song thật** trên mọi nhân CPU. Runtime tự đổi goroutine khi một cái đang chờ I/O.

Hệ quả: Go có **data race** thật (hai goroutine cùng ghi một biến), điều mà JS không có. Luôn chạy test với `-race`. Bảo vệ dữ liệu chung bằng channel (truyền quyền sở hữu) hoặc `sync.Mutex`.

Bốn quy tắc an toàn:
1. Mọi goroutine phải có cách **dừng** (thường qua `ctx.Done()`), nếu không sẽ rò rỉ.
2. Mọi thao tác có thể chặn mãi (gửi/nhận channel) nên `select` cùng `ctx.Done()`.
3. Bên gửi đóng channel, và chỉ đóng khi chắc chắn không còn ai gửi.
4. `context.Context` là tham số **đầu tiên**, tên `ctx`, không lưu vào struct.

## 8. defer, panic

```go
f, err := os.Open(path)
if err != nil { return err }
defer f.Close()   // chạy khi hàm return, kể cả return vì lỗi
```

- Nhiều `defer` chạy ngược thứ tự khai báo (LIFO).
- `panic` ≈ `throw` cho lỗi KHÔNG lường trước (bug). Không dùng cho lỗi nghiệp vụ. `recover` bắt panic, chỉ dùng ở ranh giới (ví dụ middleware HTTP để một request lỗi không làm sập cả server).

## 9. Package và module

- **Module** = một repo, khai báo trong `go.mod` (`module github.com/duongbui234/mini-siem`).
- **Package** = một thư mục. Import theo đường dẫn: `github.com/duongbui234/mini-siem/internal/loggen`.
- Thư mục tên `internal/` chỉ import được từ bên trong module cha: tạo ranh giới "không cho người ngoài dùng".
- Không có import vòng: A import B thì B không được import A. Điều này ép bạn thiết kế lớp rõ ràng.

## 10. Test

```go
func TestXxx(t *testing.T) {
    got := f(1)
    if got != 2 {
        t.Errorf("f(1) = %d, muốn 2", got)
    }
}
```

| Lệnh | Việc |
|---|---|
| `go test ./...` | chạy mọi test |
| `go test -run TestGenerator ./internal/loggen` | lọc theo tên (regex) |
| `go test -v` | in chi tiết từng test |
| `go test -race` | bật bộ dò data race |
| `go test -count=1` | không dùng kết quả cache |
| `go test -cover` | đo độ phủ |
| `go test -bench . -benchmem` | chạy benchmark |
| `go test -fuzz FuzzXxx` | fuzz test (ngày 5) |

## 11. Các lỗi người mới hay gặp

1. Quên gán lại sau `append`: `append(s, x)` không sửa `s` tại chỗ.
2. Ghi vào map nil → panic. Dùng `m := map[K]V{}` hoặc `make(map[K]V)`.
3. Goroutine rò rỉ do gửi vào channel không ai đọc.
4. Hai goroutine cùng ghi một map → `fatal error: concurrent map writes`.
5. Bỏ qua `err` (`x, _ := f()`) rồi dùng `x` rỗng.
6. Sao chép struct chứa `sync.Mutex` (go vet sẽ cảnh báo).
7. Nghĩ `for i, v := range s` cho `v` là tham chiếu: `v` là BẢN SAO, sửa `v` không sửa `s[i]`.
8. Định dạng thời gian bằng `YYYY-MM-DD`: Go dùng ngày mẫu `2006-01-02 15:04:05`.
