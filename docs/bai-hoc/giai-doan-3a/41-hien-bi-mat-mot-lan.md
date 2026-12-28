# Bài 41: Hiện một bí mật đúng một lần

## 1. Ticket này làm gì

Trước đây thêm một máy gửi log là gõ `siemctl source add` rồi `siemctl token create` trên máy chủ. Giờ làm ở `/sources`: tạo nguồn, bấm cấp token, chép mẫu cấu hình, rồi thấy nguồn đổi sang "đang gửi". Trang cũng nói nguồn nào im, bao nhiêu sự kiện đọc không ra, và bao nhiêu lô gửi không có mã lô.

Thứ đáng học: **token là bí mật mà siem-go không giữ**. Kho chỉ có mã băm SHA-256. Vậy trang phải đưa token cho đúng một người, đúng một lần, không để nó nằm trong địa chỉ, bộ đệm, log hay dòng kiểm toán, và không để một cú F5 đẻ thêm token.

```bash
go test -count=1 -run 'TestWeb_Source|TestWeb_EvilStrings_T04_Sources|TestSources_' ./internal/web/ ./internal/api/
# Trên PostgreSQL thật của lab (cần make lab-up):
go test -count=1 -tags integration -run 'SourceAdmin|Unrevoke' ./internal/app/
```

## 2. Đi theo một đầu vào

Quản trị vừa tạo nguồn `web-1`. Trang của nó có nút "Cấp token mới" nằm trong một form:

```html
<form method="post" action="/sources/web-1/tokens">
<input type="hidden" name="have" value="0">   <!-- nguồn đang có 0 token và chứng chỉ -->
```

### Bước 1: nhận form (`internal/web/sources.go`, `sourceToken`)

```go
have, err := strconv.Atoi(r.PostForm.Get("have"))          // 0
token, short, err := s.sources.CreateToken(r.Context(), actor(w, r, who), "web-1", have)
```

### Bước 2: cấp trong một giao dịch (`internal/app/sourceadmin.go`, `CreateToken`)

```go
token := source.NewToken()            // "sgo_Qm9…", 256 bit từ crypto/rand
sum := source.Sum([]byte(token))      // chỉ cái này đi vào kho
err := a.record(ctx, by, source.ActionTokenCreate, source.ShortID(sum), func(store *source.Store, e *audit.Entry) error {
    e.Detail = source.TokenDetail(sourceID)          // {"source":"web-1"}, không có token
    if err := store.AddIdentity(ctx, source.KindToken, sum, sourceID); err != nil {
        return err                                    // không chạy
    }
    n, err := store.CountIdentities(ctx, sourceID)    // 1: đếm SAU khi thêm
    if err == nil && n != have+1 {                    // 1 == 0+1 → không chạy
        err = api.ErrSourceStale
    }
    return err                                        // nil → COMMIT cả token lẫn dòng kiểm toán
})
```

`AddIdentity` tăng `config_versions` trước, nên nó giữ khoá dòng đó tới lúc COMMIT. Hai lần gửi cùng lúc xếp hàng: lần sau chỉ đếm được khi lần trước đã xong.

### Bước 3: trả token ngay trong phản hồi

```go
data, status := tokenData{SourceID: id, Token: token, ShortID: short}, http.StatusOK
if err != nil { … }                                   // chỉ khi không biết đã ghi chưa, không chạy
s.render(w, r, status, s.pages.token, view{…})        // 200, Cache-Control: no-store
```

Không có `http.Redirect`. Muốn chuyển hướng thì token phải đi đâu đó giữa hai yêu cầu: địa chỉ (vào lịch sử trình duyệt và log của proxy), cookie, hay bộ nhớ máy chủ (mất khi yêu cầu sau rơi vào bản khác).

### Bước 4: người dùng bấm F5

Trình duyệt hỏi "gửi lại form?" rồi gửi đúng `have=0`:

```go
n, err := store.CountIdentities(ctx, sourceID)    // 2: token cũ và token vừa thêm
if err == nil && n != have+1 {                    // 2 != 1 → chạy
    err = api.ErrSourceStale                      // trả lỗi → giao dịch lui: token thứ hai biến mất
}
```

```go
case errors.Is(err, api.ErrSourceStale):          // trang web/sources.go
    s.showSource(w, r, who, id, http.StatusConflict, …)   // "form này đã gửi rồi"
```

Máy chủ không nhớ gì giữa hai lần: con số đi theo form, phép so nằm trong giao dịch.

### Trường hợp khó: không biết đã ghi chưa

PostgreSQL nhận `COMMIT` rồi đứt kết nối. Lỗi là `ErrCommitUnknown`, và `CreateToken` **vẫn trả token**:

```go
if err != nil && !errors.Is(err, source.ErrCommitUnknown) {
    return "", "", err                  // lỗi chắc chắn chưa ghi: không token
}
return token, source.ShortID(sum), err  // không rõ: cả token lẫn lỗi
```

Giấu token đi mà thật ra đã ghi thì có một token sống không ai cầm. Trang hiện nó với mã 503 và mã ngắn: thấy mã đó trong danh sách thì dùng, không thấy thì bỏ.

### Mật khẩu trong lịch sử shell

Mẫu `curl` trên trang không chèn token vào lệnh:

```bash
read -rs SIEM_TOKEN      # dán token, Enter; -s: không hiện, và chữ dán không phải một lệnh nên không vào lịch sử
curl … -H "Authorization: Bearer $SIEM_TOKEN" …    # lịch sử chỉ thấy tên biến
```

## 3. Khái niệm Go mới

**Chuỗi lỗi: `errors.Is` đi theo `Unwrap`.** Lỗi từ kho được bọc thành `*api.Refused` (mã HTTP và câu nói). Trang muốn biết *lỗi gốc* là gì:

```go
func (r *Refused) Unwrap() error { return r.problem.cause }
errors.Is(err, api.ErrSourceStale)   // so err, rồi err.Unwrap(), rồi Unwrap tiếp… tới khi nil
```

Lúc viết ticket này có lỗi thật: phản hồi 409 không gán `cause`, nên `Unwrap` trả `nil` và `errors.Is` luôn `false`. Trang hiện câu tiếng Anh chung thay vì "form này đã gửi rồi", và test bắt được. TypeScript gần nhất là `error.cause`, nhưng ở đó bạn phải tự đi vòng lặp.

**Nhúng struct (embedding).**

```go
type SourceRecord struct {
    SourceSettings            // không có tên trường: các trường của nó "nổi" lên
    CreatedAt time.Time
}
r.Parser                      // cũng là r.SourceSettings.Parser
```

Gần giống `interface SourceRecord extends SourceSettings` của TypeScript, nhưng là **chứa**, không phải kế thừa: `SourceRecord` không dùng được ở chỗ đòi `SourceSettings`, phải đưa `r.SourceSettings`.

## 4. Vì sao không làm cách khác

| Cách khác | Vì sao không |
|---|---|
| Chuyển hướng tới `/sources/web-1?token=…` | Token nằm trong lịch sử trình duyệt, log proxy và header `Referer`. |
| Giữ token trong bộ nhớ máy chủ, chuyển hướng bằng mã dùng một lần | Sau bộ cân bằng tải, yêu cầu kế rơi vào bản khác. Thêm một chỗ giữ bí mật. |
| Mã chống gửi lại (nonce) lưu trong bảng | Thêm bảng, thêm việc dọn. Số danh tính đã đủ để biết form cũ hay mới. |
| Cấp token qua REST | Kịch bản đã có `siemctl token create`; đường REST là một chỗ nữa để token rơi vào log của client. |
| Nút lưu ghi mọi trường của form | Form mở từ sáng đè thay đổi người khác làm lúc trưa. Form mang `was_*` và chỉ ghi trường khác. |
| `ingest` tự ghi số lô vào PostgreSQL | Đường nhận log sẽ phụ thuộc PostgreSQL. `ingest` chỉ đếm trong bộ nhớ, `app` ghi mỗi phút. |

## 5. Thử phá

Mỗi phép sửa đúng một chỗ, chạy lại test, rồi trả tệp về như cũ. Đã chạy thật:

| Sửa | Test đỏ |
|---|---|
| `app`: bỏ phép so `n != have+1` | `TestSourceAdmin_SameRulesAndAuditAsSiemctl` |
| `api`: xoá token cả khi không biết đã ghi chưa | `TestWeb_Source_TokenCommitUnknown` |
| `api`: phản hồi 409 không gán `cause` | `TestWeb_Source_TokenShownOnce` |
| `api`: `List` không lọc theo phạm vi nguồn | `TestSources_List`, `TestWeb_Sources_Permissions` |
| `web`: đọc `was_` như ô thường | `TestWeb_Source_Update` |
| `web`: lấy tên nguồn từ form thay vì địa chỉ | `TestWeb_Source_Update` |
| `web`: chữ gõ vào không đi qua `typed` | `TestWeb_Source_Create_Errors` |
| `web`: ai đọc được cũng thấy form | `TestWeb_Sources_Permissions` |
| `app`: thu hồi không xét token thuộc nguồn nào | `TestSourceAdmin_SameRulesAndAuditAsSiemctl` |
| `app`: ghi số lô hỏng thì không trả số lại | `TestSourceAdmin_Sources` |
| migration: trigger không bao giờ chạy | `TestRoles_UnrevokeRefused_T54` |

Phép "chữ gõ vào không đi qua `typed`" lúc đầu **sống sót**: chưa bài nào gõ một chữ mà bộ lọc sẽ đổi. Ca `⚠️ 8m` được thêm vào để bắt nó.

## 6. Tự kiểm

1. Vì sao đếm danh tính **sau** `AddIdentity` chứ không trước?
2. Hai quản trị cùng mở trang `web-1` (have=1) rồi cùng bấm cấp token. Mỗi người thấy gì?
3. Trang có `Cache-Control: no-store`. Nó **không** bảo vệ token khỏi điều gì?

<details>
<summary>Đáp án</summary>

1. Đếm trước thì hai giao dịch cùng đếm được 0, cả hai thấy hợp lệ, cả hai thêm token. `AddIdentity` giữ khoá dòng phiên bản, nên đếm sau nó là đếm khi mọi lần cấp trước đã COMMIT.
2. Người đến trước thấy token. Người sau đếm được 3 khi mong 2, giao dịch lui, trang báo 409 "vừa có người cấp token" và không token nào được cấp cho họ; bấm lại trên trang vừa tải thì được.
3. Nó chỉ bảo trình duyệt và proxy đừng giữ phản hồi. Người đứng sau lưng, ảnh chụp màn hình, tiện ích trình duyệt đọc được trang, clipboard, và một đường truyền HTTP không TLS đều còn đó. Vì vậy web chỉ mở được trên chính máy chủ cho tới khi có TLS (3A.6d).

</details>
