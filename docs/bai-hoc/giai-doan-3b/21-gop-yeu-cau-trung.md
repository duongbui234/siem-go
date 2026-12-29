# Bài 21: Gộp yêu cầu trùng

## Ticket này làm gì

Trang dashboard là một tệp YAML trong `content/dashboards/`: danh sách ô, mỗi ô một câu tìm. `GET /v1/dashboards/{id}` chạy các ô qua đúng đường đọc của ô tìm kiếm và trả số. Phần đáng học là `internal/dashboard/service.go`: năm người mở cùng một trang cùng lúc thì kho chỉ chạy mỗi câu **một lần**.

```bash
go test -race -v -run 'TestDashboard_(Coalesce|LeaverDoesNotCancel)' ./internal/dashboard/
# --- PASS: TestDashboard_Coalesce
# --- PASS: TestDashboard_LeaverDoesNotCancel
```

## Đi theo một đầu vào

Kho có 4 sự kiện của máy `web1`, người dùng `an`. Trang thử có hai ô:

```yaml
- {title: Tổng, viz: number, query: 'device.hostname=$may | stats count()'}
- {title: Theo người dùng, viz: table, query: 'device.hostname=$may | stats count() by user.name'}
```

Hai người trực A và B cùng mở trang, không chọn máy. Kho đang chậm. Đi theo `View` của A:

```go
vars, err := checkVars(page, req.Vars)          // {"may": ""}
// …
plan, err := query.CompileWith(spec.Query, vars) // biến trống: điều kiện bị bỏ,
                                                 // Query = "* | stats count() as count"
// …
s.record(ctx, by, page.ID, …)                    // một dòng kiểm toán, TRƯỚC khi đọc số
scope, zone := search.ScopeKey(by), localtime.Zone(by.TimeZone)
// scope = `all-except:"audit"` (không có audit.read), zone = UTC
key := strings.Join([]string{p.Query, earliest, latest, zone.String(), scope}, "\x00")
// "* | stats count() as count\x00-24h\x00now\x00UTC\x00all-except:\"audit\""
fresh, fl, old := s.ask(key, …)
```

Bên trong `ask`, A là người đầu tiên:

```go
s.mu.Lock()
sl := s.cache[key]                              // nil: chưa ai hỏi khoá này
switch {
case sl != nil && sl.last != nil && …:          // không: chưa có số nào
case sl != nil && sl.flight != nil:             // không: chưa ai đang tính
case s.closed || s.pending >= maxPending:       // không
}
fl = &flight{done: make(chan struct{})}         // "chuyến tính": một kênh chưa đóng
sl.flight = fl                                  // để người sau nhìn thấy
s.wg.Go(func() { s.compute(key, c, fl) })       // tính ở goroutine riêng
s.mu.Unlock()                                   // (defer) rồi A chờ <-fl.done
```

B tới ngay sau, ra **cùng khoá** vì cùng câu, cùng khoảng, cùng quyền:

```go
sl := s.cache[key]                              // mục A vừa tạo
case sl != nil && sl.flight != nil:             // đúng
	return nil, sl.flight, old                  // B nhận đúng kênh done của A, không chạy gì
```

Kho trả lời. `compute` cất kết quả rồi đánh thức cả hai:

```go
fl.res = res                                    // ghi TRƯỚC
close(fl.done)                                  // rồi đóng: A và B cùng tỉnh, cùng đọc fl.res
```

Cả hai thấy `count = 4`, và kho bị đọc đúng 2 lần (mỗi ô một lần), không phải 4. Trong 30 giây sau đó, người mở trang đi nhánh đầu của `switch` (`freshFor`) và nhận số đã cất. Người có quyền khác, ví dụ chỉ xem nguồn `a`, có `scope` là `only:"a"except:` nên khoá khác, không bao giờ nhận số của A.

## Khái niệm Go mới

### "Kiểm rồi đăng ký" trong một lần khoá

`ask` làm hai việc dưới cùng một `sync.Mutex`: xem đã có ai tính chưa, và nếu chưa thì ghi "tôi đang tính". Tách thành hai lần khoá thì hai goroutine cùng thấy "chưa ai" và cùng tính.

Ở NestJS bạn làm việc này bằng `Map<string, Promise<Result>>`:

```ts
let p = this.inFlight.get(key);
if (!p) { p = this.compute(key); this.inFlight.set(key, p); }
return p;
```

JavaScript không cần khoá vì giữa `get` và `set` không có `await`, nên không ai chen vào được. Go chạy goroutine song song thật trên nhiều nhân, nên đoạn tương đương phải nằm giữa `Lock` và `Unlock`. Cặp `flight{done, res}` đóng vai `Promise`: `<-fl.done` là `await`, `close` là `resolve`, và một `close` đánh thức mọi người chờ (xem [bài 21 giai đoạn 0](../giai-doan-0/21-dong-kenh-la-phat-tin.md)).

Bẫy: thứ tự `fl.res = res` rồi mới `close(fl.done)`. Mô hình bộ nhớ của Go chỉ hứa rằng người nhận từ kênh đóng thấy những gì được ghi **trước** lệnh `close`.

Thư viện `golang.org/x/sync/singleflight` làm đúng việc này. Ở đây tự viết vì cần thêm số cũ, hạn chờ và trần số chuyến tính, và vì đó là thứ đáng biết từ bên trong.

### Việc chạy tiếp sau khi người hỏi bỏ đi

`compute` không dùng `ctx` của yêu cầu HTTP:

```go
ctx, cancel := context.WithTimeout(s.base, computeTimeout) // s.base, không phải ctx của A
```

`context` của yêu cầu bị huỷ khi A đóng trình duyệt. Nếu lần tính bám vào nó thì B đang chờ chung sẽ nhận lỗi huỷ vì một việc A làm. `s.base` sống bằng tuổi của dịch vụ; `Close` huỷ nó rồi `s.wg.Wait()` đợi mọi lần tính thoát. Còn A thì vẫn thoát ngay, vì `View` chờ bằng `select` có `case <-ctx.Done()`.

`s.wg.Go(f)` (từ Go 1.25) là `Add(1)` cộng `go func() { defer Done(); f() }()`.

Bẫy đi kèm: goroutine tách khỏi yêu cầu thì không còn ai phía trên bắt `panic` cho nó (middleware HTTP chỉ bắt goroutine của yêu cầu). Vì vậy `run` có `recover` riêng, nếu không một lỗi trong một ô làm chết cả `api`.

## Vì sao không làm cách khác

**Cất theo trang, không theo ô và quyền.** Đơn giản hơn, nhưng hai người khác quyền sẽ nhận số của nhau. Khoá gồm dấu quyền dựng từ đúng tập nguồn mà kho nhận (`query.Sources.Key`), nên người bị thu quyền đổi khoá ngay ở yêu cầu kế.

**Tính sẵn theo lịch ở `jobs`.** Trang luôn mở nhanh, nhưng kho phải chạy mọi ô của mọi mức quyền cả khi không ai xem. Gộp theo yêu cầu chỉ tốn khi có người nhìn. Cái mất: người mở trang đầu tiên chờ lâu (số đo ở [LLD 11b](../../thiet-ke/11b-mmdb-va-dashboard.md) mục 2.13).

## Thử phá

Ba thay đổi trong `internal/dashboard/service.go`, mỗi lần một, chạy `go test -race ./internal/dashboard/` rồi trả lại.

1. Trong `ask`, đổi `case sl != nil && sl.flight != nil:` thành `case sl != nil && sl.flight != nil && false:`. `TestDashboard_Coalesce` đỏ: `sau 29 s: số 4, 4 lần đọc; muốn số đã cất`.
2. Trong `View`, đổi `scope` trong khoá thành `scope[:0]`. `TestDashboard_ViewerRights` đỏ: `chỉ nguồn a: 10 sự kiện, muốn 2`, tức một người xem thấy số của người khác.
3. Trong `compute`, đổi chỗ `fl.res = res` và `close(fl.done)`. `-race` báo `WARNING: DATA RACE`.

## Tự kiểm

1. Vì sao khoá có `-24h` và `now` như người xem viết, chứ không phải hai thời điểm tuyệt đối?
2. `scope` bỏ khỏi khoá thì mất gì, và vì sao một test chỉ có một người dùng không bắt được?
3. B chờ chung chuyến tính của A, A đóng trình duyệt. B nhận gì?
4. Vì sao `maxPending` cần có, dù đã có làn giới hạn số câu chạy cùng lúc?

<details>
<summary>Đáp án</summary>

1. Thời điểm tuyệt đối đổi mỗi mili giây nên không bao giờ trùng khoá, tức không gộp và không cất được. Mỗi lần tính tự đổi `now` thành giờ thật, và ô ghi giờ của số (`At`, `From`, `To`).
2. Hai người khác quyền dùng chung kết quả. Với một người dùng thì khoá thiếu quyền vẫn luôn đúng, nên phải có test hai người khác tập nguồn.
3. Đúng kết quả của lần tính: nó chạy trên `s.base`, không trên `ctx` của A (`TestDashboard_LeaverDoesNotCancel`).
4. Làn chỉ chặn số câu **chạy**. Mỗi giá trị biến mới là một khoá mới, một goroutine mới đứng chờ làn; không có trần thì một người đổi giá trị liên tục làm số goroutine tăng mãi.

</details>
