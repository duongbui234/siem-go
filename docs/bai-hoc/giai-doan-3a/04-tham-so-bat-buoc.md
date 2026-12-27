# Bài 3A-04. Quên kiểm quyền thì không biên dịch được, hoặc không khởi động được

> Token tĩnh trong bài này đã bỏ ở giai đoạn 3A: chỗ nào dùng `$SIEM_API_TOKEN` thì nay dùng khoá tạo bằng `siemctl apikey create` ([bài 13 giai đoạn 3A](../giai-doan-3a/13-khoa-api.md)).

## 1. Ticket này làm gì

Mọi đường REST giờ nằm trong một bảng ghi rõ quyền cần có, và mọi câu đọc cảnh báo đòi biết người xem được thấy nguồn nào. Đóng và nhận cảnh báo để lại một dòng kiểm toán. Chưa đăng nhập được ở đâu: người gọi duy nhất vẫn là token tĩnh.

Kiểm nhanh, với `api` đang chạy:

```sh
curl -s -H "Authorization: Bearer $SIEM_API_TOKEN" -d '{"verdict":"benign"}' \
  http://127.0.0.1:8086/v1/alerts/<alert_id>/close
siemctl audit list -last 1     # token:static  alert.close  <alert_id>  ok
```

Câu lỗi của `api` và cửa nhận từ nay bằng tiếng Anh. Client dựa vào `type`, không đổi.

## 2. Đi theo một đầu vào

Người `truc-1` chỉ được xem nguồn `bastion`, gọi `POST /v1/alerts/5ce1…/close`. Cảnh báo đó góp từ `bastion` **và** `web`.

`NewHandler` (`internal/api/api.go`) đã đưa bảng cho `Mount` lúc khởi động:

```go
{Pattern: "POST /v1/alerts/{id}/close", Perm: auth.AlertsTriage, Action: ActionAlertClose, Handler: h.adapt(h.closeAlert)},
```

Khi yêu cầu tới, `guard` (`internal/api/route.go`) chạy trước thân:

```go
who, err := gate.Identify(r)          // Actor "truc-1", Scope = OnlySources(["bastion"])
if err != nil || !who.Allows(perm) {  // có alerts.triage: không vào
	if err == nil && who.Known() {    // biết là ai mà thiếu quyền: để lại dấu kiểm toán (từ ticket 3A-06)
		gate.Denied(w, r, who, route)
	}
	gate.Refuse(w, r, who, err)
	return
}
route.Handler(w, r, who)              // → closeAlert, với by.Scope là phạm vi của truc-1
```

`closeAlert` gọi `api.Triage` (`internal/api/triage.go`), tức một giao dịch qua `audit.Do`:

```go
a, changed, err = s.CloseAlert(ctx, by.Scope, id, v, note)
//   UPDATE … WHERE alert_id = '5ce1…' AND status <> 'closed'
//     AND (false OR (source_ids <> '{}' AND source_ids <@ '{bastion}'))
//   '{bastion,web}' <@ '{bastion}' là sai → không dòng nào đổi
//   → đọc lại bằng Get, cùng điều kiện phạm vi → cũng không có → err = alert.ErrNotFound
if err == nil && !changed { /* không vào */ }
return audit.Entry{…}, err            // err khác nil → audit.Do ROLLBACK, không có dòng nào
```

Lên tới `Handler.action`, `ErrNotFound` thành **404**, không phải 403: `truc-1` không được biết là có cảnh báo đó.

Cùng yêu cầu của token tĩnh (`Scope` = mọi nguồn): tham số thứ tư là `true`, dòng đổi, `changed = true`, `audit.Do` thêm dòng `token:static alert.close 5ce1…` rồi `COMMIT` cả hai.

## 3. Khái niệm Go mới

**Tham số bắt buộc thay cho guard.** Ở NestJS bạn gắn `@UseGuards(...)` cho từng handler, và lọc theo người dùng thì viết `where` trong từng câu. Quên một chỗ là hở, mà không gì báo. Ở đây `scope` là tham số của `Store.List`, `Get`, `Acknowledge`, `CloseAlert`:

```go
func (s *Store) Get(ctx context.Context, scope contract.Scope, id string) (Alert, error)
```

Go không có tham số tuỳ chọn hay mặc định. Thêm một tham số là mọi chỗ gọi cũ **không biên dịch được**, và trình biên dịch đưa ra đúng danh sách chỗ phải quyết định: `detect` và `smoke` ghi rõ `contract.AllSources()`, handler REST đưa `by.Scope`. Gõ ẩu `contract.Scope{}` thì không thấy gì (bài 3A-03), tức là sai theo hướng thiếu chứ không lộ.

**Kiểm lúc khởi động, khi trình biên dịch không kiểm được.** Go cho viết `Route{Pattern: "GET /x"}` mà bỏ `Perm`. `Mount` từ chối bảng đó, và từ chối cả đường khác `GET` không có `Action`. Tiến trình không chạy được thì không ai mở nhầm một đường không kiểm. `errors.Join` gom mọi dòng sai vào một lỗi.

**Test đọc chính mã của mình.** Bảng chỉ có giá trị khi không ai đăng ký đường ở chỗ khác. `TestRoutes_OnlyMountTouchesMux` phân tích mã bằng `go/parser` rồi duyệt cây bằng `ast.Inspect`:

```go
f, err := parser.ParseFile(set, file, nil, 0)   // api.go → cây cú pháp
ast.Inspect(decl, func(n ast.Node) bool {       // thăm từng nút
	sel, ok := n.(*ast.SelectorExpr)            // nút dạng x.Y
	if !ok {
		return true                             // không phải: xuống tiếp
	}
	// sel.Sel.Name là "Handle" hay "HandleFunc" và không nằm trong func Mount → test đỏ, nói đúng dòng
```

Gần với một luật ESLint tự viết, nhưng là một bài test thường, không cần công cụ ngoài.

**Một bảng, ba bài test.** `Handler.Routes()` trả bản sao bảng (`slices.Clone`), nên `TestRoutes_EveryRouteDenied` và `TestAudit_EveryMutatingRoute` đi qua **từng dòng**. Đường thêm ở ticket sau tự vào hai bài đó.

## 4. Vì sao không làm cách khác

- **Middleware theo tiền tố đường** (`/v1/*` cần đăng nhập). Quyền nằm xa đường nó che, và đường mới rơi vào tiền tố nào thì hưởng quyền đó mà không ai quyết định.
- **Lọc phạm vi trong Go sau khi đọc.** Trang 50 dòng có thể còn 3 dòng, con trỏ phân trang sai, và chỗ nào quên lọc thì lộ. Điều kiện nằm trong câu SQL.
- **403 cho cảnh báo ngoài phạm vi.** Người bị giới hạn dò được mã nào là cảnh báo có thật.
- **Ghi kiểm toán sau khi trả lời.** Tiến trình chết ở giữa là có thay đổi mà không ai biết ai làm. Cùng một giao dịch thì có cả hai hoặc không có gì; `TestKill_Points_INV01/api.during-close` giết `api` đúng chỗ đó.

## 5. Thử phá

Đã tự thử ngày 28/12/2026.

| Đổi | Thấy gì |
|---|---|
| Trong `Mount`, thay `case !auth.ValidPermission(r.Perm)` bằng một điều kiện luôn sai | `TestMount_Refuses` đỏ ở "thiếu quyền" và "quyền lạ" |
| Trong `NewHandler`, thêm `mux.HandleFunc("GET /debug", …)` sau `Mount` | `TestRoutes_OnlyMountTouchesMux` đỏ: `api.go:…: HandleFunc ngoài api.Mount` |
| Trong `identify`, bỏ dòng trả `auth.Principal{}` khi Bearer sai, để rơi xuống phiên | `TestAPI_KeyHeaderNeverFallsBack` đỏ: 200 thay vì 401 |
| Trong các câu SQL của `alert.go`, đổi `source_ids <@` thành `source_ids &&` (chỉ cần giao nhau) | `TestAlerts_AllSourcesRequired_Nano16` đỏ: người chỉ có `bastion` thấy, nhận và đóng được |

## 6. Tự kiểm

1. Vì sao `Scope` là tham số của hàm kho, không phải một trường của `Store`?
2. `GET /v1/khong-co` của người chưa đăng nhập trả gì, và vì sao?
3. Đóng lại y hệt thì `audit.Do` làm gì?
4. Bearer sai mà trình duyệt đang có cookie hợp lệ thì sao?

<details>
<summary>Đáp án</summary>

1. `Store` dùng chung cho mọi người và cả `jobs`. Phạm vi là của từng yêu cầu; để thành trường thì phải tạo kho mới mỗi yêu cầu, và quên đặt là một lỗi không ai báo lúc biên dịch.
2. 401. Mẫu `/` cũng đi qua `guard` với `SignedIn`, nên người lạ nhận cùng câu trả lời cho đường có thật và đường không có.
3. `CloseAlert` trả `changed = false`, hàm trả `audit.ErrNoChange`, giao dịch bị huỷ, không có dòng thứ hai, người gọi vẫn nhận 200.
4. 401. Có header `Authorization` thì chỉ token được xét; thử tiếp cookie là biến một token hỏng thành quyền của người đang ngồi trước trình duyệt.

</details>
