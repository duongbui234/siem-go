# Bài 32: Hai khoảng thời gian có giao nhau không

## 1. Ticket này làm gì

Một đợt dò mật khẩu 20 phút từng thành bốn cảnh báo, mỗi cửa sổ 5 phút một cái. Giờ, trong 60 phút sau một cảnh báo (**thời gian nguội**), cùng luật cùng địa chỉ thì nhập vào cảnh báo đó, và số trên nó là số sự kiện thật. Chạy thử (cần lab đang bật):

```bash
go test -count=1 -run 'TestDecide|TestSpans' -v ./internal/alert/
go test -count=1 -tags integration -run TestRule_Cooldown_INV11 -v ./internal/detect/
# --- PASS: TestRule_Cooldown_INV11
```

## 2. Đi theo một đầu vào

Địa chỉ `10.0.0.9`: 2 lần hỏng lúc 09:01, 1 lần lúc 09:08, 3 lần lúc 09:16. Ngưỡng là 2, nên có hai cửa sổ khớp: `09:00–09:05` (2) và `09:15–09:20` (3). Lần lẻ lúc 09:08 không đủ ngưỡng. (Ví dụ dùng cửa sổ sát nhau cho dễ theo. Từ [bài 34](34-chia-khoang-va-buoc.md) cửa sổ mặc định gối nhau, nên mỗi đợt khớp ở hai cửa sổ và `TestRule_Cooldown_INV11` thấy `merged_windows` là 3.)

```go
res, err = s.cfg.Evaluator.Evaluate(…)   // hai lần khớp
res.Signals, err = s.emit(…)             // hai tín hiệu
res.Firings = alerting(rule, res.Firings)
alert.SortByWindow(res.Firings)          // 09:00 trước, 09:15 sau
err = s.recount(held, rule, &res)        // đếm lại TRƯỚC giao dịch
```

Trong `recount`, `alert.Spans` diễn lại việc sắp ghi mà không ghi gì:

```go
own := ids.NewAlertID(…, f.WindowStart)  // 09:00: chưa có ai → sẽ tạo A
j := Decide(f, own, all)                 // -1
all = append(all, NewCandidate(own, f))  // A: đầu 09:00, nguội tới 09:05 + 60m = 10:05

                                         // 09:15: Decide thấy A, vì 09:00 < 09:20+60m và 10:05 > 09:15
// Span{AlertID: A, From: 09:00, To: 09:20, Firings: [0, 1]}
```

`Evaluator.Recount` chạy câu của luật **bỏ ngưỡng** (`where` sau `stats`) trên `[09:00, 09:20)`: được 6 sự kiện (cả lần lẻ 09:08), gắn `Recount{A, 6}` vào cả hai lần khớp.

Rồi trong giao dịch, từng lần khớp một:

```go
f.Fresh = fresh[ids.ScheduledSignalID(…)]   // tín hiệu này vừa được ghi lần đầu?
alerts.Record(ctx, s.install, f)
// 09:00: SELECT … FOR UPDATE: không có → INSERT A, event_count = max(2, 6) = 6, quiet_until = 10:05
// 09:15: SELECT … FOR UPDATE: thấy A  → UPSERT vào A, merged_windows += 1
```

Lần chạy sau tính lại cả hai cửa sổ: cùng kết quả, tín hiệu không mới, số không đổi, nên `Unchanged`.

## 3. Khái niệm Go mới

### Khoảng nửa mở `[đầu, cuối)`

Cảnh báo chiếm `[WindowStart, QuietUntil)`, lần khớp đòi `[W.start, W.end + nguội)`. Hai khoảng nửa mở giao nhau khi và chỉ khi:

```go
c.WindowStart.Before(until) && c.QuietUntil.After(f.WindowStart)
```

`Before` và `After` đều **chặt**: hai khoảng chỉ chạm đầu nhau thì không giao. Không cần liệt kê các kiểu lồng nhau, chỉ hai phép so. So với TypeScript: `Date` so bằng `<`, `>`; `time.Time` phải dùng `Before`, `After`, `Equal` (đừng dùng `==`, vì nó so cả múi giờ).

Phải nhìn **cả hai** phía: log tới muộn mở ra một cửa sổ sớm hơn cảnh báo đã có.

### `[32]byte` là giá trị, so bằng `==`

```go
func EntityHash(entity []EntityField) [32]byte { … }
if c.Hash == [32]byte{} { … }  // dòng cũ, chưa có hash
```

Mảng trong Go là giá trị: gán là chép, so là so từng byte, dùng làm khoá map được. `[]byte` (slice) thì không so bằng `==` được.

Chỉ mục PostgreSQL đặt trên băm 32 byte chứ không trên giá trị: giá trị do người gửi log đặt, dài 32 KB thì chỉ mục B-tree từ chối (trần khoảng 2.700 byte) và cảnh báo về chính họ không ghi được.

### Ghi có điều kiện: `ON CONFLICT … DO UPDATE … WHERE`

```sql
ON CONFLICT (alert_id) DO UPDATE SET event_count = greatest(a.event_count, excluded.event_count), …
WHERE excluded.event_count > a.event_count OR … OR $18 > 0
```

Không có gì mới thì không dòng nào đổi và `updated_at` đứng yên. `greatest`, `least` và hợp của nguồn làm các cột đó **đơn điệu**: chạy lại bao nhiêu lần, theo thứ tự nào, kết quả cuối vẫn vậy. Riêng `merged_windows` là phép cộng, nên `$18` chỉ bằng 1 khi tín hiệu của cửa sổ vừa được ghi lần đầu.

## 4. Vì sao không làm cách khác

- **Cộng số của các cửa sổ.** Bỏ sót lần lẻ 09:08, và từ ticket 34 cửa sổ gối nhau thì đếm trùng.
- **Đếm lại trong giao dịch.** Giữ khoá PostgreSQL trong lúc chờ ClickHouse: kho chậm là `api` không đóng được cảnh báo.
- **Kéo dài `quiet_until` mỗi lần nhập.** Kẻ tấn công thử đều mỗi 50 phút thì không bao giờ có cảnh báo thứ hai.
- **Gộp trong câu `INSERT` bằng ràng buộc `EXCLUDE` trên khoảng.** Gọn, nhưng quy tắc đóng cảnh báo của ticket 33 không nhét vào ràng buộc được. Hàm Go thuần thì thử được bằng bảng và dùng chung với thử trên dữ liệu cũ.
- **Cửa sổ trượt thay cho nguội.** Giải quyết chuyện khác: nó ở ticket 34.

## 5. Thử phá

Đã chạy cả sáu, rồi trả mã về như cũ.

1. `cooldown.go`: `After` thành `!Before` (khoảng đóng). Đỏ: `TestDecide_Table` (đúng lúc hết nguội vẫn nhập).
2. `cooldown.go`: bỏ `c.WindowStart.Before(until)`. Đỏ: `TestDecide_Table` (cửa sổ sớm hơn cả giờ cũng nhập).
3. `cooldown.go`: thực thể rỗng cũng nguội. Đỏ: `TestCooldown_EmptyEntity` (mười máy thành một cảnh báo).
4. `alert.go`: bỏ số đếm lại. Đỏ: `TestRule_Cooldown_INV11` (kẹt ở số của một cửa sổ).
5. `cooldown.go`, `Spans`: quên cảnh báo mà chính lần chạy này sẽ tạo. Đỏ: `TestSpans`.
6. `alert.go`: tăng `merged_windows` cả khi tín hiệu cũ. Đỏ: `TestCooldown_LateEarlierWindow` (chạy lại mà vẫn đổi).

## 6. Tự kiểm

1. Cảnh báo tạo từ cửa sổ 10:00–10:05, nguội 60 phút. Cửa sổ 11:05–11:10 nhập vào hay tạo mới?
2. Sửa luật `cooldown: 0` lúc 10:30. Cảnh báo tạo lúc 10:05 còn nhận cửa sổ 10:40 không?
3. Vì sao `recount` nằm sau `alerting` chứ không trước?
4. Nâng cấp bản cài đang có cảnh báo mở: chúng có `quiet_until` không, và một đợt đang diễn ra có thành hai cảnh báo không?

<details>
<summary>Đáp án</summary>

1. Tạo mới: nguội tới 11:05, mà `[10:00, 11:05)` và `[11:05, …)` chỉ chạm đầu.
2. Còn. `quiet_until` chốt lúc tạo.
3. Chỉ lần khớp thành cảnh báo mới cần đếm: luật `record` và lần bị ngoại lệ chặn không tới bảng cảnh báo.
4. Không có. Cửa sổ đang chạy dở vẫn về đúng cảnh báo cũ nhờ mã của nó, nhưng cửa sổ kế tiếp tạo một cảnh báo mới (một lần duy nhất), và từ đó mới nguội.

</details>
