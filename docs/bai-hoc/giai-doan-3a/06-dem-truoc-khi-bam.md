# Bài 3A-06. Đếm trước khi băm, và đo cho hai nhánh bằng nhau

## 1. Ticket này làm gì

Một địa chỉ sai từ lần thứ 20 trong 10 phút thì phải chờ 1, 2, 4… tối đa 60 giây, dù mỗi lần thử một tên khác. Lần đăng nhập sai và lần thiếu quyền để lại dòng kiểm toán, có trần: mười nghìn lần sai chỉ thành vài trăm dòng. Người ngoài không phân biệt được tên lạ với tên thật, kể cả bằng đồng hồ.

Kiểm nhanh: gõ sai 5 lần rồi gõ đúng, vẫn bị từ chối; `siemctl user unlock truc-1`, gõ đúng, vào được. `siemctl audit list -last 10` thấy các dòng `denied`.

## 2. Đi theo một đầu vào

Một máy ở `203.0.113.9` thử tên `ke-la` (không có thật) với một mật khẩu bất kỳ. `Authenticator.Login` đi qua `withPassword` (`internal/auth/session.go`):

```go
giveBack, wait := a.addresses.Take(from.ClientIP) // lần đầu của địa chỉ này: wait = 0, và lần này ĐÃ được tính
if wait > 0 { /* không vào */ }
var account reserved
defer func() {                                    // chạy khi hàm thoát, đọc được err sắp trả
	if errors.Is(err, ErrDenied) {                // đúng: lần này bị từ chối
		a.denied(ctx, action, login, account.exists, from) // action = "auth.login"; exists = false → actor "unknown"
		return
	}
	giveBack()                                    // không chạy
}()
// … xin chỗ băm
account, err = a.reserve(ctx, login)              // không ai tên ke-la: exists=false, hash=""
stored := account.hash
if stored == "" { stored = a.dummy }              // vào đây: băm giả, tốn y như băm thật
ok, err := VerifyPassword(stored, password)       // ok = false
if account.hash == "" || !ok { return ErrDenied }
```

`a.denied` đưa dòng cho `audit.Folder.Denied` (`internal/audit/fold.go`):

```go
key := foldKey{action: e.Action, who: sha256.Sum256([]byte(typed)), from: AddressGroup(e.ClientIP)}
// ("auth.login", SHA-256("ke-la"), 203.0.113.9/32)
switch {
case p != nil && p.held > 0: // chưa có cặp: không vào
case f.rows >= foldRows:     // 0 < 200: không vào
case p == nil:               // vào đây: tạo cặp, written = 1, rows = 1, ghi ngay
```

Dòng ghi ra: `unknown  auth.login  unknown  denied  203.0.113.9`. Chữ `ke-la` không nằm ở đâu cả.

Sau 20 lần như thế (20 tên khác nhau cũng vậy), lần 21:

```go
now := time.Now()
s := l.state(group)                                  // bản ghi của 203.0.113.9, đưa lên đầu danh sách
s.tries = slices.DeleteFunc(s.tries, /* cũ hơn 10 phút */) // không bỏ gì: còn 20 mốc
if n := len(s.tries); n >= addressLimit {            // 20 >= 20
	delay := min(time.Second<<min(n-addressLimit, addressMaxStep), addressMaxWait) // 1s << 0 = 1s
	if wait := s.tries[n-1].Add(delay).Sub(now); wait > 0 {
		return nil, wait                             // không thêm mốc: bị chặn thì không bị phạt thêm
	}
}
```

`Login` trả `*ThrottledError`, `Site.login` (`internal/web/pages.go`) trả 429, `Retry-After: 1`, và đếm `siem_login_total{result="throttled"}`. Không băm, không chạm PostgreSQL.

## 3. Khái niệm Go mới

**Map có trần: `map` cộng `container/list`.** `Map` của JavaScript giữ thứ tự chèn nên hay được dùng làm LRU. `map` của Go thì không có thứ tự nào. `AddressLimiter` giữ thêm một danh sách liên kết đôi:

```go
byAddr map[netip.Prefix]*list.Element // tìm theo địa chỉ, O(1)
recent *list.List                     // vừa dùng ở đầu, lâu nhất ở cuối
```

Dùng thì `MoveToFront`; đầy 10.000 thì `Remove(recent.Back())` rồi `delete` khỏi map. Bẫy: giá trị trong `list.Element` là `any`, phải ép kiểu `e.Value.(*addressState)`. Không có trần thì kẻ có nhiều địa chỉ làm cạn RAM.

**Trả về một hàm để hoàn tác.** `Take` trả `giveBack`, một closure nhớ địa chỉ và mốc giờ vừa thêm. Người gọi không cần biết bên trong có gì. Kết hợp `defer` với kết quả có tên (`err error` trong chữ ký) thì quyết định "trả lại hay giữ" được đặt một chỗ, cho mọi đường thoát của hàm.

**`testing/synctest` cho lùi dần** (đã gặp ở [bài 0-24](../giai-doan-0/24-synctest.md)). `TestAddressLimiter_Backoff` chờ 1, 2, 4… 60 giây mà chạy trong vài phần nghìn giây, và so đúng từng mili giây: `time.Sleep(want - time.Millisecond)` rồi đòi còn chờ đúng `1ms`.

**Đo, đừng suy.** Muốn tên lạ và tên thật tốn thời gian như nhau, băm giả chưa đủ. `UPDATE` trúng một dòng thì `COMMIT` chờ đĩa (fsync); không trúng thì không. Thử xin mã giao dịch (`pg_current_xact_id`) tưởng là đủ, đo ra vẫn 0,3 ms so với 1 ms: PostgreSQL không chờ đĩa cho giao dịch chưa viết WAL nào. Câu đang dùng viết một bản ghi WAL rỗng (`pg_logical_emit_message`), và đo ra 1,0 so với 1,2 ms.

**Semaphore bằng kênh, có hạn chờ** đã ở [bài 1-30](../giai-doan-1/30-tran-ket-noi.md) và bài 3A-05: `select` giữa `a.slots <- struct{}{}`, `timer.C` và `ctx.Done()`.

## 4. Vì sao không làm cách khác

- **Ghi dòng kiểm toán qua hàng đợi ở goroutine riêng** để đường trả lời nhanh. `api` bị giết thì mất cả những dòng chưa kịp ghi của các yêu cầu đã trả lời. Ghi ngay trên đường trả lời thì không mất; phần lệch thời gian được giải quyết bằng cách tính cặp theo **chữ đã gõ**, nên tên nào cũng có đúng 5 dòng đầu.
- **Tính cặp theo tên được ghi.** Mọi tên lạ thành `unknown` và chung một cặp; sau 5 lần chúng thôi ghi dòng và trả lời nhanh hơn tên thật.
- **Tắt `synchronous_commit` cho câu giữ chỗ** để cả hai nhánh cùng nhanh. Cũng bằng nhau, nhưng PostgreSQL sập thì mất vài lần đếm sai. Viết thêm một bản ghi WAL giữ nguyên độ bền.
- **`golang.org/x/time/rate`.** Token bucket giới hạn tốc độ đều, không diễn được luật "20 lần trong 10 phút rồi lùi dần", và vẫn phải tự làm phần map có trần.

## 5. Thử phá

Đã tự thử ngày 28/12/2026.

| Đổi | Thấy gì |
|---|---|
| Trong `reserveAttempt`, thay `pg_logical_emit_message(…)` bằng `''` hay `pg_current_xact_id()` | `TestLogin_SameCommitCost_T50` đỏ: tên lạ khoảng 0,24 ms, tên thật 1,2 ms (cần lab). `TestLogin_SameAnswer_T50` vẫn xanh, vì 1 ms lẫn trong thời gian băm |
| Trong `Folder.Denied`, thay `[]byte(typed)` bằng `[]byte(e.Actor)` | `TestFolder_KeySeparatesAndIsNeverWritten` đỏ: 5 dòng thay vì 10 |
| Trong `Folder.Denied`, bỏ `context.WithoutCancel` | `TestFolder_CallerGone` đỏ: kẻ đóng kết nối ngay sau khi sai thì không để lại dấu |
| Trong `withPassword`, bỏ lời gọi `giveBack()` | `TestSession_Limits` đỏ: 20 lần đăng nhập **đúng** cũng làm địa chỉ phải chờ (cần lab) |
| Trong `guard`, bỏ lời gọi `gate.Denied` | `TestAudit_DeniedPermission` đỏ: người xem đòi đóng cảnh báo không để lại dấu |

## 6. Tự kiểm

1. Vì sao `Take` tính lần thử **trước** khi biết nó đúng hay sai?
2. Địa chỉ đang phải chờ gửi thêm 1.000 lần. Quãng chờ có dài thêm không?
3. 10.000 lần sai từ 10.000 địa chỉ khác nhau trong một cửa sổ thì bảng kiểm toán thêm mấy dòng, và còn biết đúng con số 10.000 không?
4. Vì sao `Folder.Run` phải bị huỷ **sau** `srv.Shutdown`?

<details>
<summary>Đáp án</summary>

1. Đếm sau thì 100 yêu cầu tới cùng lúc đều thấy "chưa sai lần nào" và đều được thử. Đúng thì `giveBack` trả lại.
2. Không. Lần bị chặn không thêm mốc giờ, và cũng không được băm hay ghi.
3. 201: 200 dòng riêng và một dòng `audit.overflow` mang `count: 9800`. Tổng vẫn là 10.000, trừ khi tiến trình bị giết trước khi cửa sổ đóng.
4. Yêu cầu đang dở còn có thể bị từ chối. Huỷ `Folder` trước thì số đếm thêm vào sau lượt ghi cuối sẽ nằm lại trong bộ nhớ rồi mất.

</details>
