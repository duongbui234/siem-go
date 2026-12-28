# Bài 39: Trang luật, và chữ người dùng đã gõ

## 1. Ticket này làm gì

Trước ticket này, sửa một luật là viết YAML rồi `curl`. Giờ làm được cả trên trình duyệt: xem luật nào đang làm gì (`/rules`), sửa tệp, thử trên log cũ, xem bảng số rồi mới bật, viết luật mới (`/new-rule`). Mọi việc là form và liên kết thường, tắt JavaScript vẫn chạy.

Hai thứ đáng học ở đây: **lưu hỏng thì không được làm mất chữ người ta đã gõ**, và **một việc có hai cửa (REST và trang) thì luật lệ của nó chỉ được viết một lần**.

```bash
go test -count=1 -run 'TestWeb_Rule|TestDiffLines' -v ./internal/web/
```

## 2. Đi theo một đầu vào

Ai đó mở `/rules/do-mat-khau` (đang ở bản 1), gõ `severity: rất nặng` rồi bấm Lưu.

### Bước 1: trình duyệt gửi, trang đọc (`internal/web/rules.go`, `ruleSave`)

```go
// r.PostForm "source" = "id: do-mat-khau\r\nversion: 2\r\n…severity: rất nặng\r\n…"
//                                    ^^^^ trình duyệt LUÔN gửi ô chữ với CRLF
id, source := r.PathValue("id"), lf(r.PostForm.Get("source")) // "\r\n" → "\n"
change, err := s.rules.Update(r.Context(), actor(w, r, who), id, []byte(source))
```

Thiếu `lf` thì tệp nằm trong kho có `\r`, và lần so phiên bản sau thấy dòng nào cũng khác.

### Bước 2: bàn làm việc chung với REST (`internal/api/ruledesk.go`, `Update`)

```go
current, _, err := d.rules.Get(ctx, id)        // current.Mode = "record"
if !CanEdit(current.Mode, by.Principal) {…}    // luật đang canh: cần rules.publish. admin → qua
if apiErr := checkSource(source); …            // ≤ 64 KiB, không NUL → qua
change, err := d.rules.Update(ctx, by, id, source)
// err = *detect.InvalidError{ FieldError{Line: 4, Key: "severity", …} }
return RuleChange{}, refused(ruleProblem(err)) // → *api.Refused: 400, kèm Fields()
```

`PUT /v1/rules/{id}` đi đúng đường này. REST ghi `Refused` thành `application/problem+json`; trang đọc `Status()`, `Fields()` rồi nói lại bằng tiếng Việt.

### Bước 3: trả lại trang (`problemsOf`, `showRule`)

```go
problemsOf(source, err)
// → [{Line: 4, Key: "severity", Message: "…", Text: "severity: rất nặng"}]
//     Text là đúng dòng 4 của chữ VỪA GỬI, không phải của bản trong kho

echo := newTyped(at.source)          // {slot: "typed-K3J9…", text: cả tệp}
data.Editor.Source = echo.slot       // mẫu chỉ thấy slot
s.render(w, r, 400, …, echo)         // lọc ký tự giấu mặt cả trang, RỒI mới thay slot bằng chữ
```

Vì sao đi vòng qua `slot`? Mọi HTML của trang đi qua bộ lọc đổi ký tự giấu mặt thành `⟨U+…⟩`. Chữ người dùng vừa gõ mà bị lọc thì `⚠️` thành `⚠⟨U+FE0F⟩`, và bấm Lưu lần nữa là ghi đúng chuỗi đó vào tệp. Ô câu tìm đã làm vậy từ trước, giờ dùng lại.

Chữ **đọc từ kho** thì vẫn lọc, kể cả trong ô sửa: một tên luật hay chú thích đảo chiều chữ không được lừa mắt người đọc. Trang nói trước điều đó (`Hidden`).

### Bước 4: hai người cùng sửa

Người A mở bản 1. Trong lúc đó B lưu bản 2. A bấm Lưu với `version: 2`:

```text
detect.Update: bản đang chạy là 2, tệp ghi version 2 → *VersionError{Current: 2} → 409
conflictNotice:  "Chưa lưu. Luật đang ở bản 2 (truc-2 lưu lúc …)… đặt version: 3."
diffLines(bản 2 trong kho, chữ của A):
    - | where lan >= 30      ← của B
    + | where lan >= 15      ← của A
ô sửa: nguyên chữ của A
```

### Bước 5: so hai bản (`diff.go`)

```text
old = [a, b, c, d]      cur = [a, x, c, d]

head = 1 (a == a; b != x dừng)       tail = 2 (d, c giống; b != x dừng)
giữa: [b] và [x]  →  bảng 2×2, không dòng chung  →  "- b", "+ x"
kết quả:   a   -b   +x   c   d
```

Phần giữa dùng "dãy con chung dài nhất": `common[i][j]` là số dòng chung nhiều nhất của `a[i:]` và `b[j:]`. Cắt đầu và cuối trước nên sửa một ngưỡng trong tệp 30 dòng chỉ cần bảng 2×2. Trần 4 triệu ô: tệp 64 KiB toàn dòng ngắn có thể tới hàng chục nghìn dòng, và 30.000 × 30.000 ô là 1,8 GB.

### Bước 6: bật cảnh báo

Nút không đổi chế độ ngay. Nó `POST /rules/do-mat-khau/test` với `then=enable`: thử **bản đang lưu** trên 7 ngày rồi chuyển tới bảng số. Nút "Bật cảnh báo" ở bảng đó chỉ hiện khi đủ cả ba:

```go
query.Has("enable") && data.Done && who.Allows(auth.RulesPublish)  // bảng ĐÃ hiện
seen == rule.Version                                                // số này là của bản đang chạy
slices.Contains(rule.Next, "alert")                                 // chế độ còn đổi được
```

Bản đầu viết `!data.Pending` thay cho `data.Done`. "Không còn đang chạy" gồm cả **hỏng, bị huỷ, hết hạn**, nên lần thử không ra số nào vẫn có nút bật. Câu có năm, sáu trạng thái thì hãy kiểm đúng trạng thái mình cần, đừng kiểm "không phải trạng thái kia".

Và form đổi chế độ mang `version=1`. Nếu B sửa luật giữa lúc A đang đọc bảng số, `detect.SetMode` thấy `expect != current` và từ chối: không ai bật nhầm một bản chưa xem.

## 3. Khái niệm Go mới

### Slice một chiều làm bảng hai chiều

```go
common := make([]uint16, (n+1)*(m+1))
at := func(i, j int) uint16 { return common[i*(m+1)+j] }
```

Trong TypeScript bạn viết `number[][]`, mỗi hàng là một mảng riêng. Go làm được `[][]uint16`, nhưng đó là `n+1` lần cấp phát và bộ nhớ nằm rải. Một slice phẳng là một lần cấp phát liền khối, và `i*(m+1)+j` là công thức tìm ô. `uint16` thay cho `int` giảm bảng xuống còn một phần tư; đủ vì độ dài dãy chung không quá `min(n, m) < 2000` khi `n×m < 4 triệu`.

### Lỗi xuất ra ngoài mà không lộ ruột

```go
type Refused struct{ problem *apiError }   // Refused: gói khác thấy; problem: không
func (r *Refused) Status() int { … }
func (r *Refused) Detail() string { … }
```

Gói `web` lấy nó ra bằng `errors.AsType[*api.Refused](err)` và chỉ hỏi được những gì có phương thức. Giống `HttpException` của NestJS với `getStatus()` và `getResponse()`, nhưng ở đây trình biên dịch chặn luôn việc thò tay vào trường bên trong.

### Ghi thẳng trường được nhúng (Go 1.27)

```go
type RuleModeChange struct {
    RuleChange                 // nhúng: có RuleID, Version, …
    Mode detect.Mode
}
return RuleModeChange{RuleID: id, Version: 3, Mode: mode}, nil
```

Trước Go 1.27 phải viết `RuleChange: RuleChange{RuleID: id, …}`. Đọc thì từ xưa đã `x.RuleID` được.

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao không |
|---|---|
| Trang tự kiểm quyền và gọi `detect` | Hai bản của cùng một luật lệ sẽ lệch nhau. `web` cũng không được import `detect` (depguard) |
| Trang gọi REST qua HTTP | Thêm một vòng mạng, một chỗ phải xác thực, và phải đọc lại JSON của chính mình |
| `/rules/new` cho trang viết luật mới | `new` là mã luật hợp lệ: ai đó đặt `id: new` là hai đường đè nhau |
| Nhớ chữ gõ dở trong phiên hay cookie | Trả ngay trong phản hồi của lần gửi hỏng là đủ, không có gì phải dọn |
| Thư viện diff | Một hàm sáu mươi dòng cho tệp nhỏ; thư viện chuẩn không có |
| Trình soạn YAML bằng JavaScript | Phải chạy được khi tắt script, và thêm một phụ thuộc lớn vào trang giữ quyền bật luật |
| Nút bật thẳng kèm hộp "bạn chắc chứ" | Người bấm chắc chắn mà vẫn không biết luật sẽ kêu bao nhiêu lần |

Đánh đổi đã nhận: tệp đang lưu có ký tự giấu mặt mà bấm Lưu trên trang thì chữ `⟨U+…⟩` được ghi thay ký tự. Muốn giữ ký tự gốc thì sửa qua API.

## 5. Thử phá

Đã chạy cả mười lăm rồi trả mã về như cũ. Lượt đầu ba phép sống sót (bỏ `lf`, bỏ phần so ở trang 409, bỏ lời báo ký tự giấu mặt), nên đã thêm bài.

| Phá | Test đỏ |
|---|---|
| lưu nguyên CRLF | `TestWeb_Rule_Save` |
| cho chữ vừa gõ đi qua bộ lọc | `TestWeb_Rule_SaveError_KeepsText` |
| không đặt chữ đã gõ vào ô | `TestWeb_Rule_SaveError_KeepsText`, `_Conflict`, `_TestEditor` |
| không lấy số dòng từ lỗi YAML | `TestWeb_Rule_SaveError_KeepsText` |
| 409 không so hai bản | `TestWeb_Rule_Conflict` |
| nút bật khi lần thử hỏng | `TestWeb_Rule_EnableFlow` |
| nút bật cho bản đã cũ | `TestWeb_Rule_EnableFlow` |
| mở được lần thử của luật khác | `TestWeb_Rule_EnableFlow` |
| đổi chế độ không kèm phiên bản | `TestWeb_Rule_Mode` |
| sửa luật đang chạy chỉ cần `rules.draft` | `TestWeb_Rule_Permissions` |
| nút đổi chế độ cho người không có quyền | `TestWeb_Rule_Permissions` |
| không báo ký tự giấu mặt | `TestWeb_Rule_HiddenInStored_T04` |
| ô sửa không tăng `version` | `TestWeb_Rule_Page` |
| bỏ trần bảng so | `TestDiffLines_Huge` |
| `SetMode` bỏ qua phiên bản đang xem | `TestRules_SetMode_Stale` (cần lab) |

## 6. Tự kiểm

1. Người phân tích (có `rules.draft`, không có `rules.publish`) mở một luật đang cảnh báo. Họ thấy gì, làm được gì?
2. Vì sao trang 409 đặt `version: 3` cho người dùng tự sửa mà không tự sửa hộ rồi lưu?
3. Gõ một dấu tab sai chỗ làm YAML hỏng. Trang lấy đâu ra số dòng?
4. Vì sao `diffLines` không cần biết gì về YAML?

<details>
<summary>Đáp án</summary>

1. Thấy tệp, sức khoẻ, các phiên bản và ô sửa chỉ có nút "Thử chữ trong ô, không lưu" (cần thêm `events.search`). Không có Lưu, không có nút đổi chế độ. Gửi thẳng form lưu thì 403 và một dòng kiểm toán.
2. Lưu hộ là ghi đè lên thay đổi của người kia mà không ai đọc. Người dùng phải nhìn phần so rồi gộp.
3. Lỗi cú pháp không gắn với khoá nào, nên `Fields()` rỗng; `yamlLine` tìm chữ `line N` trong câu lỗi của bộ đọc.
4. Nó so từng dòng chữ. Đổi thứ tự hai khoá YAML vẫn hiện là khác, đúng như người sửa đã làm với tệp.

</details>
