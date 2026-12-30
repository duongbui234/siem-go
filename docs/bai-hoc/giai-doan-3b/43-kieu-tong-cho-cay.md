# Bài 43: Interface đóng và `switch` theo kiểu

## Ticket này làm gì

SigmaHQ có hàng nghìn luật phát hiện viết bằng YAML. Gói mới `internal/sigma` đọc **một** luật và trả về một luật tức thời của siem-go: câu truy vấn cùng tệp luật ở chế độ `draft`, hoặc lý do không dịch được (`*sigma.Skip`, một mã trong danh sách đóng). Gói không đọc tệp và không gọi mạng; chưa nơi nào gọi nó, kho luật đi kèm là việc của ticket 44.

Loại log nào dịch được và trường của Sigma nằm ở đâu là dữ liệu, ở [`logsources.yaml`](../../../internal/sigma/logsources.yaml). Đọc tệp đó trước, rồi đọc mã theo thứ tự `sigma.go` → `condition.go` → `detection.go` → `expr.go`.

```bash
go test ./internal/sigma/
```

## Đi theo một đầu vào

```yaml
logsource: {product: windows, category: process_creation}
detection:
  tool:   {Image|endswith: '\certutil.exe'}
  filter: {ParentImage|endswith: '\ccmexec.exe'}
  condition: tool and not filter
```

**Bước 1: bảng nguồn log.** `sourceOf` tìm mục có đúng `product`, `category`, `service` này:

```text
filter   class_uid=1007 , unmapped.EventID IN (1, 4688)    ← đứng đầu câu
Image    → unmapped.Image , unmapped.NewProcessName        ← Sysmon và Security 4688 gọi khác nhau
```

**Bước 2: đọc `condition`** (`parseCondition`). Chữ thành cây, `not` buộc chặt nhất, rồi `and`, rồi `or`:

```go
condAnd{ condRef("tool"), condNot{ condRef("filter") } }
```

**Bước 3: dịch theo cây** (`t.condition`). Tham số `neg` đi theo xuống và lật mỗi lần qua một `condNot`:

```go
case condNot:
	x, err := t.condition(n.x, !neg)   // vào "filter": neg = true
	return notExpr{x}, err
case condRef:
	return t.selection(t.selections[string(n)], neg)   // "tool": neg=false; "filter": neg=true
```

`neg` tồn tại vì một chỗ bộ dịch khớp **rộng hơn** bản gốc là chấp nhận được, nhưng dưới `not` thì rộng hơn thành **bỏ sót**: luật kêu ít đi mà không ai biết. Ví dụ `|cased` (phân biệt hoa thường, điều ngôn ngữ truy vấn không làm được): ở `tool` thì dịch và ghi chú, ở `filter` thì không dịch cả luật.

**Bước 4: một dòng `Image|endswith: '\certutil.exe'`.** `item` tách tên và modifier, `match` tách giá trị thành mẩu:

```text
name "Image", op = opEnds
targets   [unmapped.Image, unmapped.NewProcessName]
splitWildcards(`\certutil.exe`)  →  [chữ `\certutil.exe`]       ← "\c" không phải ký tự thoát, giữ nguyên
wrap(..., opEnds)                →  [*, chữ]                    ← endswith là "có gì đó ở trước"
over(targets)                    →  orExpr{ leaf(Image ENDSWITH), leaf(NewProcessName ENDSWITH) }
```

Đến đây cây còn lồng nhiều tầng thừa: mỗi bước (danh sách giá trị, danh sách biến thể, danh sách chỗ tìm) tự bọc một `orExpr` dù chỉ có một phần tử. Đó là cố ý: mỗi hàm dựng đúng hình dạng của mình, không hàm nào phải đoán hàm trên nó cần gì.

**Bước 5: `simplify`** dọn cây một lần ở cuối:

```go
andExpr{
	orExpr{leaf{unmapped.Image …}, leaf{unmapped.NewProcessName …}},
	notExpr{orExpr{leaf{unmapped.ParentImage …}, leaf{unmapped.ParentProcessName …}}},
}
```

**Bước 6: `buildQuery`** đặt bộ lọc của bảng lên đầu, `render` viết chữ, rồi **đòi `query.Compile` nhận câu**:

```text
class_uid=1007 AND unmapped.EventID IN (1, 4688)
AND (unmapped.Image ENDSWITH "\\certutil.exe" OR unmapped.NewProcessName ENDSWITH "\\certutil.exe")
AND NOT (unmapped.ParentImage ENDSWITH "\\ccmexec.exe" OR unmapped.ParentProcessName ENDSWITH "\\ccmexec.exe")
```

(Câu thật là một dòng.) `unmapped.EventID IN (…)` là một `snippet`: chữ lấy nguyên từ bảng, không phải điều kiện bộ dịch dựng.

## Khái niệm Go mới

### Interface đóng

Một cây điều kiện gồm vài loại nút. TypeScript viết bằng union có nhãn:

```ts
type Expr =
  | { kind: "and"; args: Expr[] }
  | { kind: "or"; args: Expr[] }
  | { kind: "not"; x: Expr }
  | { kind: "leaf"; field: string; op: Op; values: string[] };
```

Go không có union. Cách thay là một interface có **method không xuất khẩu**, không làm gì:

```go
type expr interface{ isExpr() }

type andExpr []expr          // kiểu đặt tên trên một slice: vẫn len, range, append được
type notExpr struct{ x expr }

func (andExpr) isExpr() {}
func (notExpr) isExpr() {}
```

Gói khác không viết được method `isExpr` (chữ thường), nên không thêm được loại nút mới: danh sách kiểu **đóng** trong gói này. Đó là điều kiện để `switch` dưới đây còn đọc được hết. (Một gói ngoài vẫn có thể nhúng interface này vào struct của họ để "mượn" method; không ai làm thế tình cờ.)

### `switch` theo kiểu

```go
switch n := e.(type) {
case andExpr:      // trong nhánh này n có kiểu andExpr
	join(n, " AND ")
case orExpr:       // ở đây n là orExpr
	join(n, " OR ")
case notExpr:      // n là notExpr, đọc được n.x
	…
case leaf, constant, snippet:   // nhiều kiểu một nhánh: n giữ kiểu interface expr
}
```

`e.(type)` chỉ dùng được trong `switch`. Điểm khác quan trọng với TypeScript: **trình biên dịch không kiểm đủ nhánh**. Thiếu `case` thì nhánh đó không chạy gì, không báo gì (linter `exhaustive` của repo chỉ canh `switch` trên hằng, không canh `switch` theo kiểu). Vì vậy bộ dịch không tin cây của chính nó: câu nào sinh ra cũng phải qua `query.Compile`, và hỏng thì thành `query_rejected` chứ không thành một luật sai. Mục "Thử phá" cho thấy đúng chuyện đó.

`internal/query/canmatch.go` là ví dụ thứ hai, trên cây `query.Expr` của gói `query`. Nó trả lời "có sự kiện nào của nhóm này khớp được không" bằng ba giá trị xếp theo thứ tự:

```go
const (
	never  truth = iota // 0
	maybe               // 1
	always              // 2
)
// AND = min(các vế), OR = max(các vế), NOT x = always - x
```

Nhờ thứ tự đó, `min` và `max` (có sẵn từ Go 1.21) và một phép trừ là đủ, không cần bảng chân trị.

### `iota`: thứ tự của hằng mang nghĩa

Ticket này còn cho câu truy vấn gọi tên được tên miền DNS (`query.hostname`, ADR-0057). Cột đã có và parser Sysmon đã ghi nó; thay đổi ở `query/field.go` chỉ là **dời một hằng lên trên** và đặt tên mới cho nó:

```go
FieldHTTPStatus
FieldDNSQuery   // trước đứng sau FieldCount
FieldCount      // mốc: Fields() đi từ FieldClassUID tới ngay trước nó
FieldUnmapped
```

`Field` là một số, đánh tự động theo thứ tự khai. `Fields()`, `fieldByName` và nhiều mảng dài `NumFields` đều dựa vào số đó, nên đứng trước hay sau `FieldCount` quyết định câu có gọi tên được trường hay không. Dời hằng được vì không nơi nào lưu con số này xuống đĩa; câu đã lưu là chữ.

## Vì sao không làm cách khác

- **Nối chuỗi thẳng khi đi cây, không dựng `expr`.** Ngắn hơn, nhưng không bỏ được toán hạng hằng ("cổng = chữ" luôn sai), không gộp được 300 giá trị thành một `IN` (mỗi giá trị một nút thì chạm trần 256 nút), và không biết chỗ nào cần ngoặc.
- **Dựng thẳng `query.Expr`.** Phải thêm vào `query` một hàm viết cây ra chữ và giữ nó khớp với bộ đọc. Luật lưu và hiện cho người là chữ, nên chữ đi qua `query.Compile` là phép kiểm đúng đường người dùng đi.
- **Method `render`, `simplify` trên từng kiểu** (kiểu hướng đối tượng quen ở NestJS). Trình biên dịch khi đó bắt được kiểu thiếu method. Đổi lại, một phép biến đổi nằm rải ở sáu chỗ; `simplify` cần nhìn hai tầng cây cùng lúc (OR trong OR, NOT trong NOT) nên đọc ở một chỗ dễ hơn.
- **Khớp đúng hoa thường bằng cách thêm phép vào ngôn ngữ truy vấn.** Đổi cú pháp và đường đẩy xuống ClickHouse vì một số ít luật (LLD 13 mục 10).

## Thử phá

Các phép này đã chạy thật trên mã của ticket, rồi khôi phục.

1. Xoá nhánh `case snippet:` trong `render` (`expr.go`). `go vet` **im**. `go test ./internal/sigma/` đỏ hàng loạt: `sigma: query_rejected: at byte 1: expected a condition before AND` (bộ lọc đầu câu biến mất, còn lại chữ `AND` đứng trơ).
2. Cho `quoteRegex` thoát `\` như chuỗi thường. Câu vẫn biên dịch được, nhưng mẫu sai nghĩa: các ca `re` và `*` ở giữa của `TestSigma_Modifiers` đỏ, `FuzzSigmaQuote` đỏ ngay ở hạt giống.
3. Xoá dòng `TargetUserName` trong `moved` của kênh Security. Luật vẫn dịch được mà không bao giờ kêu cho tạo tài khoản và đăng nhập: `TestLogsources_ParsersKeepFields` đỏ ở ca `tao-tai-khoan`, `dang-nhap`, `dang-nhap-hong`.
4. Xoá dòng `ThreatName` và `ProcessName` của `windefend`. `TestSigma_DefenderFieldNames` đỏ ba chỗ, trong đó ca `not filter` **khớp** thứ đáng lẽ bị loại: đọc sai tên trường thì điều kiện phủ định đúng với mọi sự kiện.

Phép 3 và 4 là loại lỗi nguy nhất của một bộ dịch: mọi thứ xanh, câu hợp lệ, luật im lặng.

## Tự kiểm

1. Vì sao `isExpr` viết chữ thường? Đổi thành `IsExpr` thì mất gì?
2. Trong `case leaf, constant, snippet:`, biến `n` có kiểu gì? Vì sao không đọc được `n.field`?
3. `not (A or B)` với A dùng `|cased`: bộ dịch làm gì, và vì sao `neg` phải đi theo xuống tận A chứ không chỉ kiểm ở nút `not`?
4. Một trường có hai chỗ tìm, luật viết `Image: null`. Vì sao câu phải là `NOT (a=* OR b=*)` chứ không phải `NOT a=* OR NOT b=*`?
