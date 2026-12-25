# Bài 25. `recover` ở đúng một chỗ, lùi dần, và lỗi nào đáng thử lại

> Mã đã đổi ở [ticket 02 của giai đoạn 2](../giai-doan-2/02-huy-kem-nguyen-nhan.md): `keepLease`, `backoff`, `ErrLeaseLost`, `ErrLeaseExpired` nay là `lease.Keep`, `lease.Backoff`, `lease.ErrLost`, `lease.ErrExpired`. Cách chạy không đổi.

## 1. Ticket này làm gì

Ticket 24 cho `jobs` ra cảnh báo khi mọi thứ bình thường. Ticket này lo phần còn lại:

- Tắt lâu rồi bật lại: cảnh báo của hiện tại ra ngay, phần trễ được bù theo khúc 1 giờ.
- Chỗ không xét được (trễ quá 72 giờ, cửa sổ quá trần) thành một dòng trong `siem.rule_gaps`.
- Luật hết giờ hay hết bộ nhớ 3 lần liền bị ngắt.
- Luật làm lần chạy panic, hay làm chết tiến trình, bị chạy riêng rồi lùi dần. Luật khác vẫn chạy.

```sh
go test -race -tags integration -run 'Rule_' -v ./internal/detect/ | grep 'sau\|--- '
bin/siemctl rule status   # cột cho thấy lỗi cuối, lúc bị ngắt, và các khoảng hở mới nhất
```

`TestRule_Down80h_INV06` trên lab ngày 25/12/2026: kho trạng thái lùi mốc 80 giờ, cảnh báo của 50 giờ trước có sau khoảng 0,6 giây, mốc đuổi kịp hiện tại sau khoảng 1,9 giây, và 8 giờ đầu nằm trong một khoảng hở `catch_up_limit`.

## 2. Đi theo một đầu vào

### 2.1. Trễ 80 giờ

Đầu vào là một dòng của `TestRule_Evaluate_CatchUp_INV06`: bây giờ 12:00 ngày 25/12, mốc ở 80 giờ trước. Kho có bốn địa chỉ, mỗi địa chỉ hai lần đăng nhập hỏng, lúc 1 phút, 150 phút, 71 giờ 30 và 79 giờ trước.

`windowEvaluator.Evaluate` (`internal/detect/evaluate.go`):

```go
res := Result{CoveredUntil: clock}            // tạm: mốc mới = bây giờ
if clock.Sub(mark) > maxCatchUp {             // 80h > 72h: chạy
	skipped := clock.Add(-maxCatchUp)         // bây giờ − 72h
	res.Gaps = append(res.Gaps, Gap{..., From: mark, To: skipped}) // [−80h, −72h)
	mark = skipped                            // từ đây coi như trễ đúng 72h
}
ranges := []query.TimeRange{{From: mark.Add(-lookback), To: clock}}
if clock.Sub(mark) > catchUpSlice {           // 72h > 1h: chạy
	res.CoveredUntil, res.More = mark.Add(catchUpSlice), true // mốc mới −71h, còn nữa
	ranges = []query.TimeRange{
		{From: clock.Add(-lookback), To: clock},           // [−2 phút, 0): hiện tại
		{From: mark.Add(-lookback), To: res.CoveredUntil}, // [−72h02, −71h): khúc bù đầu
	}
}
windows, err := w.touched(ctx, r, ranges, clock.Add(-maxEventAge), &res)
// khoảng 1 → cửa sổ của địa chỉ lúc −1 phút
// khoảng 2 → cửa sổ của địa chỉ lúc −71h30
// địa chỉ lúc −150 phút: chưa tới lượt; lúc −79h: nằm trong khoảng hở
```

Vòng lập lịch thấy `More`, ghi mốc với `next_run_at = now()`, rồi làm nhịp kế **ngay** (`waiting = !f.again` trong `Run`) thay vì chờ 5 giây. 72 khúc nhờ vậy mất vài giây, không phải 6 phút.

### 2.2. Một luật panic

Đầu vào là `TestRule_CrashBackoff_Nano14_T16`: luật `a` panic bốn lần đầu rồi chạy tốt. Đường đi trong `scheduler.go`:

```go
go func() {
	f := finished{suspect: suspect}
	defer func() { done <- f }()     // đăng ký trước nên chạy SAU CÙNG
	defer func() {                   // chạy đầu tiên khi có panic
		if p := recover(); p != nil { // p = "boom"
			f.unreleased = s.panicked(ctx, l, p)
		}
	}()
	f.again, f.unreleased = s.run(ctx, rule, l, acquired) // panic ở đây: hai biến không được gán
}()
```

Lúc đồng hồ giả của bài chạy:

| Lúc | Nhận bằng câu nào | `l.Crashes` | Chuyện gì | Chạy lại sau |
|---|---|---|---|---|
| 0 | luật lành | 0 | panic → `crashes` = 1 | `backoff(1)` = 0 |
| 5 giây | luật nghi, một mình | 1 | panic → 2 | 5 phút |
| 5 phút 5 giây | luật nghi | 2 | panic → 3 | 30 phút |
| 35 phút 5 giây | luật nghi | 3 | panic → 4 | 6 giờ |
| 6 giờ 35 phút 5 giây | luật nghi | 4 | chạy tốt | `crashes` = 0, lịch thường |

Khi cả **tiến trình** chết (hết bộ nhớ, `kill -9`) thì không có gì để `recover`. Dấu vết còn lại là `started_at` và một quyền hết hạn. Lần nhận sau cộng `crashes`, và nếu `Crashed && Crashes ≥ 2` thì `acquire` trả quyền ngay **mà không chạy**: chạy trước rồi mới lùi nghĩa là mỗi lần khởi động lại, luật đó lại được giết tiến trình thêm một lần.

## 3. Khái niệm Go mới

**`panic` và `recover`.** `panic` gỡ ngăn xếp của **goroutine hiện tại**, chạy các `defer` trên đường đi. `recover` gọi trực tiếp trong một hàm đã `defer` thì dừng việc gỡ đó và trả giá trị panic. Gần với `try/catch` của TypeScript, nhưng khác ba chỗ:

- `recover` chỉ bắt được panic của **cùng goroutine**. Panic ở goroutine khác không ai bắt thì cả chương trình chết. Ở Node, một promise bị reject mà không `catch` còn có `process.on('unhandledRejection')`; Go không có lưới chung như vậy.
- `recover` gọi qua một hàm trung gian thì trả `nil`. Vì thế `recover()` nằm ngay trong hàm `defer`, còn `panicked` chỉ nhận giá trị đã bắt.
- Một số lỗi của runtime (hết bộ nhớ, deadlock toàn chương trình, ghi map đồng thời) không phải panic và không bắt được.

**Thứ tự của `defer`** là vào sau ra trước. `done <- f` đăng ký trước nên chạy sau, lúc `f.unreleased` đã có. Đảo hai dòng `defer` thì báo cáo đi trước khi `recover` kịp ghi. Bên trong `run`, `defer stop()` của goroutine gia hạn và `defer tx.Rollback` cũng chạy trong lúc gỡ ngăn xếp, nên panic không để lại goroutine hay giao dịch treo.

**Không `recover` khắp nơi.** Chỗ bắt là ranh giới giữa các việc độc lập: một luật, một bản ghi log (`safeParse` của `normalizer`), một yêu cầu HTTP. Bắt sâu hơn thì chương trình chạy tiếp trên trạng thái làm dở.

**Lỗi nào thử lại được** (`run` trong `scheduler.go`, `windows` trong `evaluate.go`):

| Lỗi | Thử lại giúp được không | Làm gì |
|---|---|---|
| Cửa sổ quá 1.000.000 dòng | Không: dữ liệu không nhỏ đi | Khoảng hở `limit`, đi tiếp |
| Hết giờ, hết bộ nhớ | Có thể: lúc máy rảnh | Giữ mốc, đếm; 3 lần liền thì ngắt |
| Kho chết, mạng đứt | Có | Giữ mốc, thử lại, không đếm |
| Lỗi lập trình | Hiếm | Giữ mốc, thử thưa, log ERROR |

Lỗi chạm trần của máy chủ **bọc** một lỗi của `chquery` vốn tự nhận là tạm thời, nên nhánh xét `*query.LimitError` phải đứng trước nhánh `errclass.Transient` trong `switch`. `errors.AsType[*query.LimitError](err)` tìm đúng kiểu đó trong chuỗi lỗi bọc nhau và trả luôn giá trị đã đúng kiểu, như `instanceof` đi xuyên qua `cause`.

## 4. Vì sao không làm cách khác

**Để panic giết tiến trình** rồi nhờ Kubernetes bật lại: đơn giản, nhưng một luật hỏng làm mọi luật khác dừng theo, trái NFR-17. Đường "tiến trình chết" vẫn phải có cho lỗi không bắt được, nên hai đường cùng dùng một số đếm `crashes`.

**Ghi giá trị panic vào log** để gỡ lỗi dễ hơn: giá trị đó có thể là một chuỗi cắt từ log của người lạ, có mật khẩu trong đó (T-17). Kiểu và stack đủ để tìm dòng mã; stack của Go in địa chỉ và độ dài, không in nội dung chuỗi.

**Ngắt luật sau lần sập thứ ba**: nguyên nhân có thể là dữ liệu sẽ trôi qua, hay một lỗi đã được bản mã mới sửa. Lùi 6 giờ thì luật tự sống lại; ngắt thì phải có người nhớ bật.

**Bù cả 72 giờ trong một lần chạy**: cảnh báo của hiện tại phải chờ hết phần cũ, giao dịch mang cả đợt, và một lần sập làm mất sạch công.

**Bỏ cả lần chạy khi quá 2.000 cảnh báo**: kẻ tấn công ngập log là tắt được luật (T-43). Giữ 2.000 nhóm đếm lớn nhất và ghi khoảng hở cho cửa sổ bị cắt.

## 5. Thử phá

Các thay đổi sau đã thử thật; mỗi cái làm đỏ đúng bài nêu:

| Đổi | Bài đỏ |
|---|---|
| `backoff(2)` trả 0 | `TestRule_CrashBackoff_Nano14_T16`, `TestRule_InnocentNotDelayed` |
| Bỏ nhánh "lùi mà không chạy" trong `acquire` | `TestRule_CrashBackoff_Nano14_T16` (bài tiến trình chết hai lần) |
| Bỏ nhánh `*query.LimitError` trong `run` | `TestRule_RepeatedFailureIsVisible_Nano9` |
| `waiting = true` thay vì `!f.again` | `TestRule_CatchUpRunsBackToBack_INV06` |
| Bỏ `recover` | cả gói test chết vì panic |
| Câu SQL ngắt ở lần thứ 4 (`timeouts >= 3`) | `TestStateStore_Failures_T16` |
| Bỏ chạy bù chia khúc | `TestRule_Evaluate_CatchUp_INV06`, `TestRule_Down80h_INV06` |
| Trần cảnh báo 2.001 | `TestRule_TooManyResults_T43` |

Lần thử đầu của dòng thứ ba cho thấy một lỗ: bài dùng `*query.LimitError` trơn, nên đặt nhánh đó **sau** nhánh tạm thời vẫn xanh. Bài giờ bọc một lỗi tạm thời bên trong, như lỗi thật.

## 6. Tự kiểm

1. Vì sao `timeouts` không về 0 khi một lần chạy hỏng vì mất mạng?
   <details><summary>Đáp</summary>Chỉ một lần chạy tốt chứng minh câu đó chạy nổi. Nếu lỗi hạ tầng xoá số đếm thì một mạng chập chờn làm một luật quá nặng không bao giờ bị ngắt.</details>
2. Hai luật đang chạy thì tiến trình bị `kill -9`. Luật vô can phải chờ bao lâu?
   <details><summary>Đáp</summary>Không phải lùi. Cả hai thành luật nghi với <code>crashes = 1</code>, được chạy ngay, lần lượt từng cái. Chỉ cái làm sập thêm lần nữa mới lên 2 và bị lùi.</details>
3. Vì sao luật bị ngắt lại là chuyện đáng log ERROR?
   <details><summary>Đáp</summary>Từ lúc đó không gì tự xảy ra với nó nữa, và một luật không chạy là một điểm mù. Metric <code>siem_detect_rule_disabled</code> là chỗ đặt báo động.</details>
4. `recover()` đặt trong `panicked` thay vì trong hàm `defer` thì sao?
   <details><summary>Đáp</summary>Nó trả <code>nil</code> vì không được hàm <code>defer</code> gọi trực tiếp, panic đi tiếp và tiến trình chết.</details>
