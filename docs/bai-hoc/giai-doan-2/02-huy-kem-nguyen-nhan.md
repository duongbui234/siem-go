# Bài 02. Huỷ kèm nguyên nhân

## 1. Ticket này làm gì

Không đổi hành vi nào. Phần "giữ quyền chạy" của bộ chạy luật chuyển từ `detect` sang gói `internal/lease`, để đối soát, xuất bản lưu và mọi việc nền sau này dùng lại. Ba hàm: `Owner` (tên người giữ), `Backoff` (lùi bao lâu sau khi sập), `Keep` (gia hạn, và dừng việc khi mất quyền).

```sh
go test -race -run Keep -v ./internal/lease/
# --- PASS: TestKeep_Synctest (0.00s)       bảy ca, mỗi ca tới 60 giây đồng hồ giả
```

## 2. Đi theo một đầu vào

Ca "được một lần rồi kho chết": quyền được cấp lúc giây 0, lần gia hạn đầu thành công, từ lần hai kho từ chối.

```go
held, stop := lease.Keep(ctx, acquired, renew)
```

Bên trong, hai thứ cùng chạy:

```go
expiry := time.AfterFunc(validFor-time.Since(acquired), func() { cancel(ErrExpired) }) // hẹn nổ ở giây 25
```

```text
giây 10   renew → true          → expiry.Reset(25 s − 0) → hẹn dời sang giây 35
giây 20   renew → false, lỗi    → nhánh err != nil: không làm gì, hẹn vẫn là 35
giây 30   renew → false, lỗi    → như trên
giây 35   expiry nổ             → cancel(ErrExpired) → held.Done() đóng
```

Nhánh `!ok` **không** chạy lần nào: kho trả lỗi nghĩa là "không biết", khác với "bản khác đã nhận". Việc đang làm nhìn thấy `held` bị huỷ và dừng. Rồi:

```go
stop()                    // goroutine gia hạn thoát, held huỷ (đã huỷ rồi)
lease.Lost(held)          // ErrExpired
```

Ở kho, quyền sống tới giây 10 + 30 = 40. Tiến trình dừng ở giây 35. Năm giây đó là khoảng để hai bản không bao giờ cùng làm.

## 3. Khái niệm Go mới

**`context.WithCancelCause`.** Context thường chỉ nói "đã huỷ": `ctx.Err()` là `context.Canceled` dù ai huỷ, vì sao. Bản có `Cause` mang theo một lỗi:

```go
held, cancel := context.WithCancelCause(ctx)
cancel(ErrLost)
held.Err()             // context.Canceled, như cũ
context.Cause(held)    // ErrLost
```

Bốn nơi có thể huỷ `held`: mất quyền, hết hạn, `stop`, tiến trình tắt. Người gọi phải làm bốn việc khác nhau, nên cần biết là nơi nào. Lý do **đầu tiên** thắng: `cancel(nil)` trong `stop` không xoá được `ErrLost` đã ghi.

Gần nhất ở TypeScript là `AbortController.abort(reason)` và `signal.reason`. Khác một điểm: context xếp thành cây, huỷ cha thì con huỷ theo và `Cause` của con là lý do của cha.

**Goroutine có chủ, dừng đúng một lần.**

```go
return held, func() {
	stopRenew()      // báo dừng
	<-exited         // chờ thoát thật
	expiry.Stop()
	cancel(nil)
}
```

`exited` là kênh mà goroutine đóng bằng `defer close(exited)`. Đọc từ kênh đã đóng thì qua ngay, nên gọi `stop` hai lần không treo; đó là lý do dùng `close` chứ không gửi một giá trị. Nhờ vậy người gọi viết được cả `defer stop()` (đường lỗi) lẫn `stop()` ở giữa (đường thường).

**`time.AfterFunc` chạy hàm trên goroutine riêng của nó.** Nên hạn 25 giây nổ đúng lúc kể cả khi goroutine gia hạn đang kẹt trong một câu SQL không ai trả lời.

## 4. Vì sao không làm cách khác

- **Một vòng lặp vừa gia hạn vừa xem đồng hồ.** Gọn hơn một timer, nhưng vòng đó đứng chờ PostgreSQL thì không ai xem đồng hồ. Ca "kho treo" trong bài thử là để bắt đúng cách viết này.
- **`stop` trả lỗi `ErrLost`.** Người gọi bớt được một dòng, nhưng `defer stop()` khi đó lặng lẽ bỏ lỗi.
- **Để `held` sống sau `stop`.** Mã cũ làm vậy, và câu ghi cuối dùng chính nó. Giờ `held` chết cùng `stop`, câu ghi dùng `ctx` gốc: ai lỡ làm tiếp bằng `held` thì lỗi ngay, thay vì chạy mà không có ai gia hạn.

## 5. Thử phá

Đã tự thử ngày 25/12/2026.

| Đổi | Thấy gì |
|---|---|
| `validFor-time.Since(acquired)` thành `validFor` | Ca "hạn tính từ lúc xin quyền" đỏ: huỷ sau 25 giây, muốn 18. Câu xin quyền chậm 7 giây thì mình dừng muộn 7 giây, tức sau khi bản khác đã nhận |
| `cancel(ErrLost)` thành `cancel(nil)` | Đỏ ở cả `lease` lẫn `detect`: `huỷ sau 10s vì context canceled` |
| Bỏ hàm của `AfterFunc` | Bốn ca đỏ; ca "kho treo" không bao giờ dừng |

## 6. Tự kiểm

1. `renew` trả lỗi và `renew` trả `false` khác nhau thế nào?
   <details><summary>Đáp</summary>Lỗi: chưa biết, giữ hạn cũ và hỏi lại sau 10 giây. <code>false</code>: kho nói rõ quyền là của bản khác, dừng ngay.</details>
2. Vì sao `sent` lấy giờ **trước** khi gọi `renew`?
   <details><summary>Đáp</summary>Kho có thể đã gia hạn ngay khi nhận câu, còn câu trả lời về chậm. Tính từ lúc sớm nhất thì mình luôn dừng trước kho.</details>
3. Câu ghi cuối của một lần chạy nằm sau `stop()`. Nếu đúng lúc đó quyền hết hạn thì cái gì chặn hai bản cùng ghi?
   <details><summary>Đáp</summary>Số thế hệ trong <code>WHERE</code> của chính câu ghi (INV-14). Bản khác nhận quyền là tăng số đó, và câu ghi của bản cũ trúng 0 dòng.</details>
4. Tiến trình nhận SIGTERM giữa lần chạy. `lease.Lost(held)` trả gì?
   <details><summary>Đáp</summary><code>nil</code>: cha bị huỷ, không phải mất quyền. Bộ chạy luật dựa vào đó để không đếm là một lần hỏng.</details>
