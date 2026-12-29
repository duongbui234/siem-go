# Bài 18: Giữ luật trong Git, và tệp nằm trong binary

## 1. Ticket này làm gì

Thư mục luật trong kho Git giờ là thứ đưa được vào siem-go: `siemctl rule diff` nói sẽ đổi gì, `siemctl rule sync` ghi trong một giao dịch, mỗi luật đổi một dòng kiểm toán. Luật do Git quản thì web và REST chỉ cho xem. Ba luật đi kèm được nhúng vào binary để siem-go biết luật nào không được sửa tại chỗ.

```bash
go run ./cmd/siemctl rule diff content/rules
# ~ do-mat-khau	manage	v2 -> v2 alert
# …
```

Lệnh này cần `SIEM_POSTGRES_ADMIN_DSN` như mọi lệnh quản trị, và không ghi gì.

## 2. Đi theo một đầu vào

Bản cài mới: `migrate up` đã gieo `do-mat-khau` bản 2, chế độ `alert`. Người dùng chép tệp đó vào kho của mình, hạ ngưỡng `lan >= 10` xuống `lan >= 5`, giữ nguyên `id`, rồi chạy `rule diff`.

`syncInput` (`internal/siemctl/rulesync.go`):

```go
rules, err := checkedRules(args[0])                            // tệp đúng mọi phép kiểm của "rule validate" → 1 Rule
opts.Shipped, err = detect.Shipped(shipped.Rules, "rules")     // map mã → nguyên văn của mọi luật đi kèm, đọc từ binary
```

`Shipped` (`internal/detect/shipped.go`):

```go
sub, err := fs.Sub(fsys, dir)   // fsys có "rules/do-mat-khau.yaml"; sub có "do-mat-khau.yaml"
rules, err := Load(sub)         // cùng hàm đọc mà "migrate up" dùng trên thư mục đĩa
```

`DiffSync` đọc bảng rồi giao cho hàm thuần `planSync` (`internal/detect/sync.go`):

```go
row, exists := byID[r.ID]                                  // exists=true, row: v2 alert, managed=false
shipped, isShipped := opts.Shipped[r.ID]                   // isShipped=true
asStored := exists && sameContent(r.Source, row.Source)    // 5 khác 10 → false
if isShipped && !asStored && !sameContent(r.Source, shipped) { // cả ba đúng → vào nhánh từ chối
	problems = append(problems, r.fieldError(r.File, "id", …))
	continue                                               // planRule không được gọi cho tệp này
}
```

Đầu ra, mã thoát 1:

```text
sync would refuse:
do-mat-khau.yaml:4: id: "do-mat-khau" ships with siem-go, so only its mode can be changed here: to change what it detects, copy it to a file with another id
```

Cùng tệp nhưng đổi `id` thành `cua-toi` thì `isShipped=false`, `exists=false`. `planRule` từ chối tiếp vì luật mới không được kêu ngay:

```text
sync would refuse:
cua-toi.yaml:10: mode: a new rule starts as draft or record: sync it, look at what it records, then change the mode
```

Đổi `mode: alert` thành `mode: record` nữa thì kế hoạch có đúng một việc:

```text
+ cua-toi	add	v2 record
```

`do-mat-khau` không còn tệp trong thư mục cũng không hiện ra: nó chưa do Git quản, nên `-prune` không đụng tới.

`rule sync` chạy lại đúng `planSync` đó, khác ở chỗ khoá hàng trước khi đọc rồi mới ghi. Vì một hàm làm cả hai, thứ `diff` in ra đúng là thứ `sync` làm, miễn là không ai đổi bảng ở giữa.

## 3. Khái niệm Go mới

### `//go:embed`: tệp thành một phần của binary

```go
//go:embed rules/*.yaml
var Rules embed.FS          // content/rules.go
```

Trình biên dịch đọc các tệp khớp mẫu lúc build và nhét vào binary. Lúc chạy không còn đọc đĩa, và không ai sửa được nội dung. Ở NestJS, gần nhất là khai `assets` trong `nest-cli.json` để chép tệp sang `dist/`, nhưng đó vẫn là tệp rời trên đĩa, thiếu là hỏng lúc chạy.

Bẫy:

- Mẫu tính từ thư mục của **tệp Go** đang khai, và không đi ra ngoài được (`../` bị cấm). Vì vậy `content/rules.go` nằm ở `content/` chứ không nằm trong `internal/detect`.
- Mẫu không khớp tệp nào là lỗi **biên dịch**, không phải thư mục rỗng lúc chạy.
- Dòng `//go:embed` không có dấu cách sau `//`; có dấu cách thì nó thành chú thích thường và biến rỗng.

### `io/fs.FS`: "thứ mở được tệp theo tên"

```go
type FS interface {
	Open(name string) (File, error)
}
```

`embed.FS`, `os.DirFS("content/rules")` và `fstest.MapFS` đều thoả nó. `Load` viết một lần và không biết tệp đến từ đâu:

```go
detect.Load(os.DirFS(dir))              // tệp của người vận hành
detect.Shipped(content.Rules, "rules")  // tệp trong binary
```

So với TypeScript: như tiêm một `FileSystem` interface qua constructor, nhưng interface đã có sẵn trong thư viện chuẩn và không kiểu nào phải khai `implements`.

`fs.Sub(fsys, "rules")` trả một `FS` nhìn từ thư mục con, như `cd`. Đường dẫn trong `fs.FS` luôn dùng `/`, không bắt đầu bằng `/` và không có `..`.

### `fstest.MapFS`: hệ tệp giả là một map

```go
fsys := fstest.MapFS{
	"rules/dung.yaml":  {Data: []byte("id: a\nlicense: MIT\n")},
	"rules/thieu.yaml": {Data: []byte("id: a\n")},
}
```

`TestCheckLicense` (`content/license_test.go`) thử từng lý do làm bài kiểm giấy phép đỏ mà không tạo tệp nào. Còn `TestContent_License_F22` chạy cùng hàm `checkLicense` trên `os.DirFS(".")`, tức tệp thật.

## 4. Vì sao không làm cách khác

- **Đọc thư mục `content/rules` trên đĩa để biết luật nào đi kèm.** Người sửa tệp trên đĩa là đổi luôn định nghĩa "đi kèm", và bản cài chỉ có binary thì không còn gì để so. Tệp nhúng đi cùng phiên bản của binary.
- **`diff` và `sync` mỗi lệnh một phép so riêng.** Hai phép so sẽ lệch nhau dần, và `diff` nói "không đổi" trong khi `sync` ghi một phiên bản là đúng loại lỗi làm người ta hết tin `diff`.
- **Ghi từng luật một giao dịch.** Lệnh chết giữa chừng để lại bảng nửa cũ nửa mới, không khớp commit nào trong Git.

## 5. Thử phá

Đã chạy cả ba, rồi trả mã về như cũ.

1. `content/rules.go`: đổi mẫu thành `rules/*.yml`. Không build được: `pattern rules/*.yml: no matching files found`.
2. `shipped.go`: bỏ `fs.Sub`, gọi thẳng `Load(fsys)`. Đỏ: `TestShipped`, `rules: subdirectories are not read, move its rules up`.
3. `sync.go`, `normalized`: bỏ lời gọi `rewrite`. `version` và `mode` khác nhau bị coi là đổi nội dung. Đỏ: `TestPlanSync_Source` và bảy trường hợp của `TestPlanSync`, trong đó có `tệp_ghi_số_cũ` và `chỉ_đổi_chế_độ`.

## 6. Tự kiểm

1. Người dùng thêm một tệp YAML vào `content/rules/` rồi **không** build lại. Luật đó có "đi kèm" không?
2. `planSync` so nội dung sau khi đặt `version` và `mode` về cùng một giá trị. Nếu người viết chỉ tăng `version` thì sao?
3. Vì sao `rule sync` cần cả `pg_advisory_xact_lock` lẫn `SELECT … FOR UPDATE`?

<details>
<summary>Đáp án</summary>

1. Không. "Đi kèm" là thứ nằm trong binary đang chạy, không phải thứ trên đĩa.
2. `changed` là false nhưng `bumped` là true, nên vẫn là `update` và thêm một phiên bản. Đó là cách bật lại một luật bị bộ chạy ngắt.
3. `FOR UPDATE` chỉ khoá được hàng đã có. Hai lần `sync` cùng chèn vào bảng rỗng không có hàng nào để khoá, nên khoá advisory xếp chúng thành hàng.

</details>
