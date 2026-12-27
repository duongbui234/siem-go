# Bài 15. Lexer, parser đệ quy, interface đóng và type switch

**Cập nhật 28/12/2026:** giai đoạn 3A (ticket 18) thêm tám loại nút và nhiều phép so; `unary` nay đi qua `term` để chọn giữa phép so và từ tìm. Phần đệ quy xuống dưới đây vẫn đúng; phép so mới ở [bài 18](../giai-doan-3a/18-re2-va-netip.md).

## 1. Ticket này làm gì

Gói mới `internal/query` nhận một câu như `class_uid=3002 status_id=2 | stats count() as n by user.name` và trả **cây câu đã kiểm**. Câu sai, hay câu dễ bị hiểu nhầm, bị từ chối ngay ở đây, kèm vị trí byte và cách viết đúng. Chưa có gì chạy câu đó: bộ tính là ticket 16, kho là ticket 17, lệnh `siemctl query` là ticket 19. Nên cách thử hôm nay là test:

```console
$ go test -race ./internal/query/...
ok  	github.com/duongbui234/siem-go/internal/query	1.026s
```

## 2. Đi theo một đầu vào

```text
class_uid=3002 src_endpoint.ip!=::ffff:10.0.0.1 status_id=2 OR status_id=1 | stats count() as n by user.name | where n>=10
```

`Compile` trong `query.go` làm ba việc theo thứ tự:

```go
if len(src) > maxLength { … }   // 118 byte ≤ 8192 → không vào
toks, err := lex(src)           // 28 mẩu, mẩu cuối là tokEOF
p := &parser{toks: toks}
plan, err := p.query()          // cây câu
// … rồi đếm nút và độ sâu của cây
```

**Lexer** (`lex.go`) cắt chuỗi thành mẩu, mỗi mẩu nhớ vị trí byte của nó:

```text
{tokWord "class_uid" 0} {tokOp "=" 9} {tokWord "3002" 10}
{tokWord "src_endpoint.ip" 15} {tokOp "!=" 30} {tokWord "::ffff:10.0.0.1" 32}
{tokWord "status_id" 48} {tokOp "=" 57} {tokWord "2" 58}
{tokWord "OR" 60} {tokWord "status_id" 63} {tokOp "=" 72} {tokWord "1" 73}
{tokPipe "|" 75} …
```

Lexer không biết gì về nghĩa: `OR`, tên trường và giá trị đều là `tokWord`. Ai là từ khoá do **vị trí trong câu** quyết định, nên `user.name=or` vẫn viết được.

**Parser** (`parse.go`) là các phương thức gọi nhau theo đúng văn phạm: `query` → `andExpr` → `unary` → `compare`. `unary` đọc `(` thì gọi lại `andExpr`: đó là chữ "đệ quy".

`andExpr` không ghép ngay. Nó gom mọi toán hạng cùng một mức ngoặc, kèm cách nối giữa chúng:

```go
first, err := p.unary()       // class_uid=3002
operands := []Expr{first}
var conns []connector
for {
	t := p.peek()             // xem mẩu kế, chưa đọc
	switch {
	case isWord(t, "and"):    // không lần nào
		// …
	case isWord(t, "or"):     // lượt 3: t = "OR"
		p.next()
		conns = append(conns, connector{orWord, t.pos})
	case t.kind == tokWord || t.kind == tokString || t.kind == tokLParen:
		conns = append(conns, connector{implicitAnd, t.pos}) // lượt 1, 2: chỉ có dấu cách
	default:                  // lượt 4: t = "|" → hết mức này
		// kiểm ADR-0039, rồi combine
	}
	x, err := p.unary()       // src_endpoint.ip!=…, status_id=2, status_id=1
	operands = append(operands, x)
}
// operands: 4 phép so;  conns: [implicitAnd, implicitAnd, orWord]
```

Không có chữ `AND` nào nên `checkPrecedence` cho qua. `combine` ghép theo độ ưu tiên "OR buộc chặt hơn dấu cách":

```go
group := appendOr(nil, operands[0])                  // [class_uid=3002]
for i, c := range conns {
	if c.kind != orWord {                            // i=0, 1: đúng; i=2 (OR): sai
		all = appendAnd(all, join(group, newOr))     // chốt nhóm trước vào And
		group = nil
	}
	group = appendOr(group, operands[i+1])
}
all = appendAnd(all, join(group, newOr))             // nhóm cuối có 2 phần tử → thành Or
return join(all, newAnd)
```

`compare` đưa giá trị về dạng chuẩn theo kiểu của trường. `::ffff:10.0.0.1` là địa chỉ IPv4 bọc trong IPv6; `addr.Unmap()` gỡ vỏ, nên cây giữ `10.0.0.1`. Cây bộ lọc:

```text
And
  class_uid = {Text:3002 Number:3002 IsNumber:true}
  src_endpoint.ip != {Text:10.0.0.1 IsNumber:false}
  Or
    status_id = {Text:2 Number:2 IsNumber:true}
    status_id = {Text:1 Number:1 IsNumber:true}
```

Sau dấu `|`, `statsCommand` đọc `count() as n by user.name` thành `{As:"n" By:[user.name]}` và parser nhớ rằng từ đây đã qua `stats`. Vì vậy `where n>=10` được phân giải bằng `visibleField`: `n` là cột đếm (`FieldCount`); viết `raw_data=1` ở đó thì lỗi "không còn sau stats".

In cây ra lại bằng `Plan.String()`:

```text
class_uid=3002 src_endpoint.ip!=10.0.0.1 (status_id=2 OR status_id=1) | stats count() as n by user.name | where n>=10
```

So với câu gõ vào: địa chỉ đã gọn lại, và ngoặc quanh `OR` hiện ra. Người đọc thấy ngay câu được hiểu thế nào.

**Đường lỗi.** Thêm chữ `AND` cạnh `OR` thì không đoán:

```text
severity_id=1 AND status_id=2 OR class_uid=3
at byte 30: AND and OR mixed at the same level: add parentheses (write (severity_id=1 AND status_id=2) OR class_uid=3   or   severity_id=1 AND (status_id=2 OR class_uid=3))
```

Hai cách viết gợi ý là hai nghĩa khác nhau: kiểu SQL, rồi kiểu ô tìm log.

## 3. Khái niệm Go mới

### Interface đóng thay cho union

TypeScript viết một cây như vầy:

```ts
type Expr =
  | { kind: "and"; args: Expr[] }
  | { kind: "or"; args: Expr[] }
  | { kind: "not"; x: Expr }
  | { kind: "compare"; field: Field; op: Op; value: Value };
```

Go không có kiểu union. Cách làm thường gặp là một interface có phương thức **không xuất** (chữ thường):

```go
type Expr interface{ expr() }

func (*And) expr()     {}
func (*Or) expr()      {}
```

`expr()` không làm gì. Nó chỉ để đánh dấu: gói khác không thể khai một phương thức tên `expr` của gói `query`, nên không ai ngoài gói tạo được loại nút thứ năm. Kho ở ticket 17 chỉ việc lo đúng bốn loại.

Muốn biết một `Expr` là loại nào thì dùng **type switch**:

```go
switch n := e.(type) {
case *And:
	args = n.Args      // ở nhánh này n có kiểu *And
case *Or:
	args = n.Args      // ở nhánh này n có kiểu *Or
case *Not:
	args = []Expr{n.X}
case *Compare:
}
```

Giống `switch (e.kind)` với TypeScript thu hẹp kiểu. **Khác ở chỗ quan trọng:** TypeScript (với `never`) báo lỗi biên dịch khi quên một nhánh; Go thì không. Thêm loại nút mới mà quên một `case` là nút đó bị lặng lẽ coi như lá. Vì vậy các bài kiểm của ticket 16 và 18 sinh cây ngẫu nhiên đủ mọi loại nút.

### `iota` và mảng làm bảng

```go
type Field uint8
const (
	FieldClassUID Field = iota + 1   // 1
	FieldCategoryUID                 // 2, tự tăng
	// …
)
var fields = [...]fieldInfo{
	FieldClassUID: {"class_uid", KindNumber, false},   // chỉ số viết rõ, không phụ thuộc thứ tự dòng
}
```

Gần với `enum` cộng `Record<Field, FieldInfo>`. Bẫy: `Record` bắt khai đủ khoá, mảng Go thì không. Dòng thiếu là zero value (tên rỗng, kiểu 0) và chương trình vẫn biên dịch. `TestFields_EveryFieldUsable` là thứ bắt nó.

Bắt đầu từ `iota + 1` để số 0 không phải trường nào: một `Compare` quên gán trường sẽ lộ ra, không âm thầm thành `class_uid`.

### Chuỗi Go là byte, không phải ký tự

Chuỗi JavaScript là dãy đơn vị UTF-16; chuỗi Go là dãy **byte**, thường là UTF-8.

- `src[i]` và `len(src)` tính theo byte.
- `for _, r := range src` và `utf8.DecodeRuneInString` mới đi theo **rune** (một mã Unicode).
- `for i := range len(src)` đi theo byte.

Vị trí lỗi là byte. Với `user.name=đặng class_uid=x`, lỗi báo `at byte 28`: `đ` chiếm 2 byte, `ặ` chiếm 3. `indexOf("x")` trong JavaScript sẽ ra 25. Ai vẽ dấu `^` dưới chỗ sai (ticket 19) phải đổi byte sang số ký tự trước.

`lexString` nối byte bằng `strings.Builder`, giống gom mảng rồi `join`, nên byte không phải UTF-8 trong ngoặc kép cũng đi qua nguyên vẹn: log thật có những byte như vậy.

## 4. Vì sao không làm cách khác

**Dùng bộ sinh parser (ANTLR, goyacc, participle).** Văn phạm ở đây chỉ vài dòng, còn giá trị của gói nằm ở câu lỗi: `use = to compare`, `did you mean src_endpoint.port?`, hai cách viết có ngoặc. Bộ sinh mặc định nói "unexpected token". Viết tay được vị trí và gợi ý ở đúng chỗ quyết định, và không thêm phụ thuộc nào.

**Dịch thẳng chữ thành SQL, không dựng cây.** Khi đó nghĩa của câu nằm trong SQL. Ticket 16 cần tính cùng câu đó bằng Go để lọc lại mọi dòng kho trả về (INV-08); hai bộ đọc chữ riêng sẽ sớm hiểu khác nhau. Một cây, hai người đọc.

**Ghép toán hạng từng đôi trong lúc đọc.** Mỗi lần ghép chép lại mảng đã có: câu 8 KiB có hàng nghìn toán hạng là hàng triệu lần chép cho một câu rồi cũng bị từ chối vì quá 256 nút. `combine` gom trước, dựng nút một lần.

## 5. Thử phá

Ba thay đổi dưới đã làm thử; chạy `go test ./internal/query` sau mỗi cái.

1. Trong `combine`, đổi `if c.kind != orWord` thành `if c.kind == explicitAnd` (dấu cách thành ra buộc như `OR`). Đỏ: bảy ca của `TestCompile` (trong đó có `OR buộc chặt hơn AND ngầm`), `TestSemantics_INV08`, và `FuzzRoundTrip`.
2. Trong `writeExpr`, bỏ ngoặc của AND nằm trong OR: đổi `parentOr)` ở nhánh `case *And` thành `-1)`. Đỏ: `TestCompile/ngoặc_đổi_độ_ưu_tiên` và `FuzzRoundTrip`.
3. Trong `unary`, bỏ dòng `p.depth--` sau `)`. Đỏ: `TestLimits_INV10_T08/65_nhóm_ngoặc_cạnh_nhau`. Lần thử đầu **không test nào đỏ**: bộ test chỉ có ngoặc lồng nhau, chưa có ngoặc đứng cạnh nhau. Ca này được thêm vì vậy.

## 6. Tự kiểm

1. `user.name="web*"` và `user.name=web*` khác nhau thế nào?
2. `class_uid=1 status_id=2 OR severity_id=3` ra cây gì?
3. Phương thức `expr()` không làm gì. Bỏ nó đi (interface rỗng) thì mất gì?
4. Vì sao trần độ sâu được kiểm hai chỗ: lúc đọc và trên cây đã dựng?
5. `a=1 or b=2` và `a=1 OR b=2` khác nhau không?

<details><summary>Đáp án</summary>

1. Trong ngoặc là nguyên văn, mãi mãi: chỉ khớp đúng bốn ký tự `web*`. Chữ trần có `*` là ký tự đại diện (từ ticket 18 của giai đoạn 3A; trước đó bị từ chối, để ngày có đại diện không câu cũ nào đổi nghĩa).
2. `And{class_uid=1, Or{status_id=2, severity_id=3}}`: OR buộc chặt hơn dấu cách.
3. Kiểu gì cũng thoả interface rỗng: `Expr` thành `any`, người khác truyền được một chuỗi vào làm bộ lọc, và trình biên dịch không ngăn.
4. Lúc đọc (`enter`) để chặn đệ quy trước khi nó sâu. Trên cây (`measure`) vì một mức ngoặc có thể đẻ hai mức cây (And rồi Or), và cây in ra rồi đọc lại phải qua đúng các trần đã qua.
5. Không. Từ khoá không phân biệt hoa thường; tên trường thì có (`User.Name` là trường lạ).

</details>
