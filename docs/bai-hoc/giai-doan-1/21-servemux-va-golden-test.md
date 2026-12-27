# Bài 21. `http.ServeMux` có mẫu đường dẫn, và golden test

> Token tĩnh trong bài này đã bỏ ở giai đoạn 3A: chỗ nào dùng `$SIEM_API_TOKEN` thì nay dùng khoá tạo bằng `siemctl apikey create` ([bài 13 giai đoạn 3A](../giai-doan-3a/13-khoa-api.md)).

## 1. Ticket này làm gì

`api` có thêm ba đường cho một cảnh báo: xem chi tiết (kèm `rule_query` và `reason`), nhận, đóng. Đóng lại y hệt vẫn 200, nên người gọi mất phản hồi cứ thử lại; đóng khác đi là 409.

```sh
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" http://127.0.0.1:8086/v1/alerts/<alert_id>
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" -X POST http://127.0.0.1:8086/v1/alerts/<alert_id>/ack
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" -d '{"verdict":"false_positive","note":"máy quét nội bộ"}' \
  http://127.0.0.1:8086/v1/alerts/<alert_id>/close
```

Chạy trên lab với một dòng mẫu chèn tay (mã `2121…`), rồi đóng khác đi:

```text
GET  …/2121…        -> 200  "status":"new", …, "reason":"Luật \"Dò mật khẩu SSH\" (bản 1) thấy 31 sự kiện có src_endpoint.ip = 45.9.1.2, …"
POST …/2121…/ack    -> 200  "status":"acknowledged"
POST …/close        -> 200  "status":"closed","verdict":"false_positive"
POST …/close        -> 200  cùng thân, cùng closed_at
POST …/close khác   -> 409  "type":"urn:siem:problem:conflict"
DELETE …/2121…      -> 405  Allow: GET, HEAD
```

Kiểm nhanh:

```sh
go test -race -tags integration ./internal/api/... ./internal/alert/...
```

## 2. Đi theo một đầu vào

Yêu cầu: đóng cảnh báo `b2112e34…` (mã trong `testdata`), lần đầu.

```text
POST /v1/alerts/b2112e34…/close
Authorization: Bearer <token đúng>

{"verdict":"false_positive","note":"máy quét nội bộ"}
```

`Handler.ServeHTTP` trong `internal/api/api.go`:

```go
requestID := uuid.Must(uuid.NewV7()).String()       // "01a2a94a-…": server sinh, bỏ mã client gửi
res := &response{ResponseWriter: w, status: 200, route: "none"} // bọc w để nhớ mã, mẫu đường, người gọi
h.mux.ServeHTTP(res, r)                             // bảng đường chọn mẫu "POST /v1/alerts/{id}/close"
```

Mọi mẫu trong mux đều được `guard` (`internal/api/route.go`) bọc:

```go
res.route = "POST /v1/alerts/{id}/close"   // nhãn của log và số đo
who, err := gate.Identify(r)               // token đúng: who = người "token:static", err = nil
if err != nil || !who.Allows(perm) {       // có quyền alerts.triage: không vào
    …401, 403 hay 503; biết là ai mà thiếu quyền thì gate.Denied ghi kiểm toán trước
}
route.Handler(w, r, who)                   // tới closeAlert
```

Hỏi "ai" trước khi chạy thân, kể cả ở mẫu bắt mọi đường còn lại, nên người không có token nhận 401 cho mọi đường và không dò được đường nào có thật.

`closeAlert`, được gọi với `by` là người gọi kèm địa chỉ và `request_id`:

```go
id, apiErr := h.alertID(r)
    // h.checkReady()              kho đã kiểm lúc khởi động: đi tiếp
    // id = r.PathValue("id")      "b2112e34…", đúng 64 ký tự hex thường
    // r.URL.RawQuery              "": đi tiếp

body, apiErr := parseCloseBody(r.Body)
    // MaxBytesReader(…, 8 KiB)    thân 61 byte, không chạm trần
    // dec.Decode(&out)            out = {Verdict: "false_positive", Note: "máy quét nội bộ"}
    // dec.Token()                 io.EOF: không còn gì sau đối tượng
    // CheckClose(verdict, note): kết luận, cỡ ghi chú, NUL đều qua (từ ticket 3A-08, form web dùng cùng hàm)

a, apiErr := h.action(r, func(ctx context.Context) (alert.Alert, error) {
    return h.triage.CloseAlert(ctx, by, id, body.Verdict, body.Note)
    // một giao dịch: đổi cảnh báo, rồi thêm một dòng kiểm toán "alert.close" (bài 02 giai đoạn 3A)
})
```

`Store.CloseAlert` trong `internal/alert/alert.go`, chạy trong giao dịch đó:

```go
a, err = s.one(ctx, closeAlert, id, v, note, scope.All(), scope.Sources())
    // UPDATE … WHERE alert_id = $1 AND status <> 'closed' AND <được xem mọi nguồn của nó> RETURNING …
    // status đang "new": một dòng đổi và được trả về
if !errors.Is(err, pgx.ErrNoRows) {   // đúng: err = nil
    return a, true, nil               // changed = true: có dòng kiểm toán
}
```

Về tới `adapt` → `reply`: `apiErr == nil`, ghi 200 và JSON. Cuối `ServeHTTP`, một dòng log `"msg":"api request","status":200,"request_id":"01a2a94a-…","route":"POST /v1/alerts/{id}/close","actor":"token:static"`, không có giá trị thực thể nào.

**Gửi lại y hệt.** `UPDATE` không chạm dòng nào vì `status` đã là `closed`, nên `s.one` trả `pgx.ErrNoRows`:

```go
a, err = s.Get(ctx, scope, id)           // đọc dòng đang có
if a.Verdict != v || a.Note != note {    // "false_positive" và cùng note: không vào
    return Alert{}, false, ErrClosed
}
return a, false, nil                     // 200, cùng thân; changed = false nên không thêm dòng kiểm toán
```

**Gửi `verdict` khác.** Cùng đường đó nhưng điều kiện đúng, `ErrClosed` lên tới `Handler.action`, thành 409.

**Xem chi tiết** đi qua `getAlert`, rồi `Alert.Reason` (`internal/alert/reason.go`) dựng câu lúc đọc:

```go
entity[i] = e.Name + " = " + literal(e.Value)   // "src_endpoint.ip = 45.9.1.2": IP viết trần
query := …NewReplacer("\r\n", " ", "\n", " ", …) // câu luật nhiều dòng thành một dòng
return fmt.Sprintf("Luật %s (bản %d) thấy %d sự kiện có %s, …", strconv.Quote(a.RuleName), …)
```

Với tên đăng nhập `a<ESC>[2J` thì `literal` không coi là số hay IP, trả `strconv.Quote(v)`: chữ `\x1b` thay cho byte điều khiển, nên `curl … | jq -r .reason` không xoá được màn hình người trực.

## 3. Khái niệm Go mới

### Mẫu đường dẫn của `http.ServeMux`

Từ Go 1.22, mẫu gồm phương thức và đoạn thay thế:

```go
mux.Handle("GET /v1/alerts/{id}", …)   // r.PathValue("id") lấy đoạn đó
```

Gần giống `@Get(':id')` của NestJS. Khác ở mấy chỗ, đo bằng Go 1.27.5 với một chương trình nháp:

| Yêu cầu | Chỉ có `GET /v1/alerts/{id}` | Thêm mẫu `/` bắt tất cả |
|---|---|---|
| `POST /v1/alerts/abc` | 405, `Allow: GET, HEAD` | **rơi vào `/`** |
| `HEAD /v1/alerts/abc` | handler của `GET` | handler của `GET` |
| `GET /v1/alerts/` | 404 | rơi vào `/` |
| `GET /v1//alerts/abc` | 307 sang đường đã dọn | 307 sang đường đã dọn |
| `GET /v1/alerts/a%2Fb` | khớp, `PathValue` = `"a/b"` | như bên trái |

- **Bẫy:** đã có mẫu `/` thì `ServeMux` không tự trả 405 nữa. Vì vậy `Mount` (`internal/api/route.go`) đăng ký thêm cho mỗi đường một mẫu **không kèm phương thức**, trả 405 dạng `problem+json`. Mẫu cụ thể hơn thắng, nên nó không che mẫu `GET`. Từ ticket 3A-08 hai loại mẫu nằm ở hai mux riêng, vì chung một mux thì `ServeMux` không xếp được thứ tự của chúng ([bài 3A-08](../giai-doan-3a/08-post-redirect-get.md)).
- **Bẫy:** `PathValue` đã giải mã `%2F`, nên giá trị có thể chứa `/`. `alertIDRe` chặn mọi thứ không phải 64 ký tự hex trước khi hỏi kho.
- NestJS trên Express trả 404 cho phương thức sai; Go trả 405.

### Bọc `ResponseWriter` bằng cách nhúng

```go
type response struct {
    http.ResponseWriter        // nhúng: response tự có Header, Write, WriteHeader
    status int
}

func (w *response) WriteHeader(status int) {   // viết đè một phương thức
    w.status = status
    w.ResponseWriter.WriteHeader(status)
}
```

`ResponseWriter` không cho đọc lại mã đã ghi, nên phải tự nhớ. Gần với interceptor của NestJS, nhưng chỉ là một struct. **Bẫy:** nhúng một *interface* chỉ đưa ra các phương thức của interface đó. Nếu `w` gốc còn làm được việc khác (`http.Flusher`), lớp bọc giấu mất; ở đây không handler nào cần.

### Golden test

`testdata/alert.golden.json` là thân phản hồi mong muốn, viết **bằng tay**. Bài test thụt lề phản hồi thật rồi `cmp.Diff` với tệp. Đổi tên một trường JSON là đỏ ngay, vì client đang đọc tên đó.

Khác `toMatchSnapshot` của Jest: Jest tự ghi tệp từ kết quả chạy lần đầu, nên nó chỉ nói "không đổi so với lần trước", kể cả khi lần trước đã sai. Ở đây không có cờ `-update`: tệp là nguồn đúng độc lập với mã.

`go test` bỏ qua thư mục `testdata` khi dịch, và chạy test với thư mục làm việc là thư mục của gói, nên đường dẫn tương đối `testdata/…` dùng được.

### Struct nhúng trong JSON

```go
type alertDetailJSON struct {
    alertJSON                              // mọi trường của nó nằm cùng cấp trong JSON
    RuleQuery string `json:"rule_query"`
    Reason    string `json:"reason"`
}
```

Kết quả là một đối tượng phẳng, như `interface AlertDetail extends Alert` của TypeScript, không phải `{"alertJSON":{…}}`. Trong JSON bạn sẽ thấy `>=` thành `\u003e=`: `encoding/json` thoát ký tự HTML theo mặc định, và trình đọc JSON trả lại đúng `>=`.

## 4. Vì sao không làm cách khác

- **Tự cắt chuỗi đường dẫn trong một handler** (cách của ticket 20, khi chỉ có một đường). Với bốn đường thì phải tự tách mã, tự chặn `/close/thua`, tự nhớ `Allow`. Thư viện chuẩn đã làm, không cần router ngoài.
- **Đọc trạng thái trong Go rồi mới `UPDATE`.** Hai người đóng cùng lúc đều đọc thấy `new`, cả hai ghi, người sau đè người trước mà không ai biết. Đặt điều kiện `status <> 'closed'` trong chính câu `UPDATE` thì PostgreSQL bắt người sau chờ khoá dòng và xét lại.
- **Lưu `reason` thành một cột.** Sửa mẫu câu thì cảnh báo cũ giữ câu cũ, và mọi mảnh của câu đã nằm trong các cột khác.

## 5. Thử phá

Đều đã thử, rồi trả mã về:

1. Trong `Mount`, bỏ khối `fallback.Handle(path, …)` đăng ký mẫu không kèm phương thức. `TestAPI_AlertRoutes` đỏ: bốn ca muốn 405 nhận 404.
2. Trong câu `closeAlert`, bỏ `AND status <> 'closed'`. `TestAPI_CloseTwice` đỏ (lần hai đổi `closed_at`, `verdict` khác được 200) và `TestAlert_CloseConcurrent` đỏ (người thua không nhận `ErrClosed`). Cần `-tags integration`.
3. Trong `parseCloseBody`, bỏ `dec.DisallowUnknownFields()`. Ca "trường lạ" của `TestAPI_CloseBody` đỏ.
4. Trong `literal`, đổi `ip.Zone() == ""` thành `ip.IsValid()`. `TestReason_T42` đỏ ở ca IPv6 có zone: `fe80::1%<mã điều khiển>` đi ra trần.

## 6. Tự kiểm

1. Vì sao `ack` một cảnh báo đã nhận vẫn 200, còn `ack` một cảnh báo đã đóng là 409?

<details><summary>Đáp án</summary>

Điều người gọi muốn ("đã có người nhận") vẫn đúng ở ca đầu, nên thử lại là an toàn. Ở ca sau, trạng thái không lùi được: trả 200 là nói dối rằng cảnh báo đang được xử lý.
</details>

2. `dec.Decode` đã thành công, sao còn gọi `dec.Token()`?

<details><summary>Đáp án</summary>

`Decode` dừng ở cuối giá trị JSON đầu tiên. Không kiểm thì `{"verdict":"benign"}{"verdict":"true_positive"}` được nhận và nửa sau bị lờ đi.
</details>

3. Mã cảnh báo chứa `%00` thì sao?

<details><summary>Đáp án</summary>

`PathValue` giải mã thành byte NUL, `alertIDRe` không khớp, 404 và kho không bị hỏi. Nếu để tới PostgreSQL thì nó trả lỗi mã hoá, và `api` sẽ báo 500 cho một lỗi của người gọi.
</details>

4. Đóng lại y hệt trả 200. Làm sao kho biết là "y hệt" khi không lưu mã của yêu cầu?

<details><summary>Đáp án</summary>

So chính kết quả: `verdict` và `note` đang có bằng cái được gửi thì trạng thái người gọi muốn đã đạt. Hai người khác nhau đóng giống hệt nhau cũng đều nhận 200; cảnh báo không phân biệt hai người đó, còn sổ kiểm toán thì có: chỉ lần làm đổi dữ liệu mới có dòng, mang tên người làm.
</details>
