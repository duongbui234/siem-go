# Bài 40: Form điền sẵn từ một cảnh báo

## 1. Ticket này làm gì

Cảnh báo báo nhầm thì trước đây phải tự viết điều kiện rồi `curl`. Giờ trên trang cảnh báo có một liên kết: bấm vào là điều kiện đã điền sẵn, bảng "sẽ chặn những cảnh báo nào trong 7 ngày qua" đã tính, chỉ còn gõ lý do. `/exceptions` liệt kê các ngoại lệ, cái sắp hết hạn đứng đầu.

Thứ đáng học: **điền sẵn là một lời đề nghị máy chủ viết ra thay người dùng**. Người ta đọc lướt rồi bấm Tạo, nên nó sai rộng ra một chút là tắt luôn một phát hiện thật mà không ai hay. Vì vậy máy chủ phải tự chứng minh câu nó viết đúng nghĩa, và không tin lại thứ trình duyệt gửi về.

```bash
go test -count=1 -run 'TestWeb_Exception|TestException_|TestRowCondition' ./internal/web/ ./internal/detect/ ./internal/query/
# Cả đường thật, cần Docker và Chrome, khoảng 45 giây:
go test -count=1 -tags integration -run TestE2E_ExceptionFromAlert -v ./internal/e2e/
```

## 2. Đi theo một đầu vào

Cảnh báo của luật `do-mat-khau` có thực thể `src_endpoint.ip = 45.9.1.2`. Người trực bấm "Tạo ngoại lệ từ cảnh báo này".

### Bước 1: đọc cảnh báo trong phạm vi của người bấm (`internal/web/exceptions.go`, `exceptionNew`)

```go
// GET /new-exception?alert=9f3c…   URL chỉ mang MÃ cảnh báo, không mang điều kiện
a, ok := s.exceptionAlert(w, r, who, r.URL.Query().Get("alert"))
// → a.RuleID = "do-mat-khau", a.Entity = [{src_endpoint.ip 45.9.1.2}]
// ngoài phạm vi nguồn của who → 404, dừng ở đây
draft, err := s.exceptions.Draft(r.Context(), actor(w, r, who), a)
```

### Bước 2: dựng điều kiện, không bỏ bớt trường nào (`internal/api/exceptiondesk.go`, `Draft`)

```go
rule, err := d.rule(ctx, by, a.RuleID)   // bản luật ĐANG lưu; cũng là chỗ đòi xem mọi nguồn
kept := rule.EntityNames()               // ["src_endpoint.ip"]
for _, e := range a.Entity {             // một vòng: e = {src_endpoint.ip 45.9.1.2}
    if !slices.Contains(kept, e.Name) {  // có trong kept → không chạy
        return problem(DraftRuleChanged, e.Name)
    }
    if strings.ContainsRune(e.Value, utf8.RuneError) { … }   // không chạy
    c := query.Condition{Field: e.Name, Value: e.Value}      // {src_endpoint.ip, 45.9.1.2}
    if a.EntityTruncated && alert.MayBeCut(e.Value) { … }    // giá trị ngắn → không chạy
    conds = append(conds, c)
}
out.Condition, err = query.RowCondition(rule.Plan, conds)    // "src_endpoint.ip=45.9.1.2"
```

`return` ở nhánh đầu là chỗ quan trọng. Giả sử luật giờ chỉ gom theo địa chỉ, còn cảnh báo cũ gom theo (địa chỉ, người). Viết `continue` cho "bỏ qua trường lạ" thì điều kiện ra `src_endpoint.ip=45.9.1.2`: chặn **mọi người** từ địa chỉ đó, trong khi người bấm tưởng mình chỉ bỏ qua `bob`.

### Bước 3: viết xong thì đọc lại (`internal/query/drill.go`, `RowCondition`)

```go
s := b.String()                          // "src_endpoint.ip=45.9.1.2"
filter, err := CompileRowFilter(p, s)    // đúng bộ phân tích mà jobs dùng lúc chạy
leaves := []Expr{filter.cond}            // một lá: Compare{src_endpoint.ip, =, 45.9.1.2}
for i, leaf := range leaves {
    switch n := leaf.(type) {            // type switch: n mang đúng kiểu của nhánh khớp
    case *Compare:                       // chạy nhánh này
        field, value = n.Field, n.Value.Text
    case *Substr: …                      // chỉ khi điều kiện là STARTSWITH
    default:
        return "", errNotExact           // cây có thứ khác (OR, tìm chữ) → từ chối
    }
    got := Condition{…}                  // {src_endpoint.ip 45.9.1.2 false}
    if got != conds[i] {                 // bằng đầu vào → không chạy
        return "", errNotExact
    }
}
```

Giá trị do người gửi log đặt: tên đăng nhập `x" OR user.name=*` là hợp lệ với sshd. Thay vì tin hàm thoát ký tự, mã hỏi ngược: "đọc câu này ra, có đúng là điều kiện tôi định viết không?". `FuzzRowCondition` thử phép này với chuỗi byte bất kỳ.

### Bước 4: xem trước bằng đúng hàm chặn (`internal/detect/exception.go`, `Blocked`)

```go
alerts, err := d.alerts.ByRule(ctx, ruleID, time.Now().Add(-7*24*time.Hour), 1000)
out.Blocked, out.Unseen, err = detect.Blocked(rule, condition, alerts)
// 3 cảnh báo của luật trong 7 ngày → khớp 1 (cái của 45.9.1.2)
```

Trang nói "luật có 3 cảnh báo; điều kiện này khớp 1 cái". Sửa thành `src_endpoint.ip=0.0.0.0/0` rồi bấm "Xem sẽ chặn gì" thì thành "khớp 3 cái": nhìn là biết mình vừa tắt cả luật.

### Bước 5: tạo (`exceptionCreate`)

```go
// form gửi: alert=9f3c…, condition=src_endpoint.ip=45.9.1.2, previewed=1a2b…, reason=…, days=30, do=create
draft, err := s.exceptions.Draft(r.Context(), by, a)   // dựng lại, không tin ô ẩn
switch {
case r.PostForm.Get("do") != "create":                  // "create" → không chạy
case r.PostForm.Get("previewed") != fingerprint(form.condition):
    // băm khớp → không chạy. Sửa ô chữ rồi bấm Tạo ngay thì chạy: hiện bảng mới, chưa lưu
}
_, err = s.exceptions.Create(r.Context(), by, api.ExceptionInput{RuleID: a.RuleID, …})
http.Redirect(w, r, "/exceptions?created=1", http.StatusSeeOther)
```

`RuleID` lấy từ cảnh báo đọc ở máy chủ, không từ form. Còn `condition` thì người dùng được sửa, và kho kiểm lại nó như với REST.

**Ký tự giấu mặt.** Với tên `a‮b` (có U+202E đảo chiều chữ), đưa vào ô chữ thì người đọc không thấy, còn lọc thành `a⟨U+202E⟩b` thì bấm Tạo sẽ lưu đúng mấy chữ đó và không khớp gì. Nên form này chỉ cho đọc, mang cờ `built`, và máy chủ lấy `draft.Condition` (byte gốc) lúc nhận.

## 3. Khái niệm Go mới

**Sắp theo nhiều khoá bằng `slices.SortStableFunc` và `cmp.Compare`.** TypeScript viết `list.sort((a, b) => rank(a) - rank(b) || a.expiresAt - b.expiresAt)`. Go:

```go
slices.SortStableFunc(list, func(a, b api.ExceptionInfo) int {
    if d := cmp.Compare(rank(a), rank(b)); d != 0 || rank(a) != 0 {
        return d                                  // khác hạng, hay không phải hạng "sắp hết hạn"
    }
    return a.ExpiresAt.Compare(b.ExpiresAt)       // cùng sắp hết hạn: cái hết trước đứng trước
})
```

- Hàm so trả số âm, 0 hay dương. `cmp.Compare` làm việc đó cho số và chuỗi mà không lo tràn như phép trừ; `time.Time` có `Compare` riêng.
- **Stable**: hai phần tử "bằng nhau" (trả 0) giữ thứ tự cũ. Ở đây thứ tự cũ là "mới tạo đứng trước" do kho trả về, và ta muốn giữ nó. `slices.SortFunc` không hứa điều đó. (`Array.prototype.sort` của JavaScript thì luôn stable.)

**Hàm ẩn danh để gom các đường thoát giống nhau.** Trong `Draft` có năm chỗ trả "không dựng được", nên khai một `problem := func(p DraftProblem, field string) (ExceptionDraft, error)` ngay trong hàm. Nó thấy `a.RuleID` mà không cần truyền vào, giống arrow function đóng biến.

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao không |
|---|---|
| Trang cảnh báo gắn sẵn điều kiện vào URL (`?condition=…`) | Ai gửi một liên kết là đặt được điều kiện cho người khác bấm. URL chỉ mang mã cảnh báo. |
| Trường không viết được thì bỏ, điền phần còn lại | Phần còn lại chặn rộng hơn. Để trống và nói vì sao. |
| Xem trước bằng JavaScript, gõ tới đâu tính tới đó | Trang phải chạy khi tắt JavaScript; một nút "Xem sẽ chặn gì" đủ. |
| Xem trước trên sự kiện thô 7 ngày | Ngoại lệ chặn **lần khớp** (kết quả đã đếm), không chặn từng sự kiện; cảnh báo là thứ gần nhất, và đọc nó rẻ. Đổi lại: đợt chưa đủ ngưỡng không hiện trong bảng. |
| Ký băm `previewed` bằng khoá bí mật | Nó không canh quyền gì. Người cố ý bỏ qua bảng xem trước thì đã gọi REST được. |

## 5. Thử phá

Mỗi phép sửa đúng một chỗ, chạy lại test, rồi trả tệp về như cũ. Đã chạy thật:

| Sửa | Test đỏ |
|---|---|
| `Draft`: `return problem(DraftRuleChanged, …)` thành `continue` | `TestWeb_Exception_Errors` |
| `Draft`: bỏ `c.Prefix = true` | `TestException_PrefilledFromHostileEntity_T58` |
| `exceptionCreate`: nhánh `previewed` thành `case false:` | `TestWeb_Exception_PreviewFirst` |
| `showExceptionForm`: `Built: false` | `TestException_PrefilledFromHostileEntity_T58`, `TestWeb_EvilStrings_T04_Exceptions` |
| `RowCondition`: tắt phép so `got != conds[i]` | `TestRowCondition_Errors` |

Một phép khác **không** làm test nào đỏ: bỏ phép đếm `len(leaves) != len(conds)` trong `RowCondition`. Phép so từng lá phía sau đã bắt hết các ca thử được, nên nó chỉ là lớp chặn thứ hai (và giữ cho `conds[i]` không vượt chỉ số).

## 6. Tự kiểm

1. Vì sao `exceptionCreate` gọi lại `Draft` thay vì để trang cảnh báo gửi điều kiện trong ô ẩn?
2. Cảnh báo có `user.name = 007`. Điều kiện `user.name=007` chặn thêm gì mà người bấm có thể không ngờ?
3. Luật bị sửa `by` sau khi ngoại lệ đã tạo. Chuyện gì xảy ra?

<details>
<summary>Đáp án</summary>

1. Mọi thứ trong form đều do trình duyệt gửi, người ta sửa được. Với điều kiện chỉ đọc (`built`), người dùng tin rằng cái sẽ lưu là cái họ thấy, nên máy chủ phải tự viết lại từ cảnh báo. Với ô chữ thường thì người dùng được quyền sửa, và kho kiểm lại.
2. Giá trị trông như số nên được so theo số: `7`, `07` cũng bị chặn. Trang nói điều đó trước khi lưu.
3. Điều kiện không còn tìm được cột nên không chặn gì: hỏng theo hướng kêu. `/exceptions` ghi "không chặn gì" (`detect.Usable`), `GET /v1/exceptions` trả `stale: true`.

</details>
