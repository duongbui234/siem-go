# 28. Một luật hỏng, chỉ nó dừng

## Ticket này làm gì

Mọi luật tức thời chạy chung một goroutine ([bài 26](26-vong-doc-ghi-commit.md)), nên trước ticket này một luật panic làm cả tiến trình tắt. Giờ `matcher` ngắt riêng luật panic hay tốn quá CPU, thử lại nó sau 5 phút, 30 phút, rồi mỗi 6 giờ, và áp trần số tín hiệu mỗi phút. Mỗi việc đó đều báo về `jobs` thành một khoảng hở của luật.

```bash
make lab-up
rtk proxy go test -race -count=1 -tags integration ./internal/match/ -run TestMatch_PanicRule_T16 -v
```

Bài dựng hai luật giống hệt nhau, ép luật `hong` panic, rồi gửi 20 sự kiện. Một lần chạy ngày 30/12/2026 in ra (stack đã cắt):

```text
level=ERROR msg="realtime rule panicked and is disabled" rule_id=hong version=1 retry_in=5m0s panic_type=string stack="goroutine 698 [running]:…"
--- PASS: TestMatch_PanicRule_T16 (3.59s)
```

`lanh` vẫn ra đủ 20 tín hiệu, offset được commit đủ, và chuỗi `chữ của người gửi` mà luật ném ra không có trong log.

## Đi theo một đầu vào

Hai luật `hong` và `lanh`, cùng điều kiện `user.name=root`. Sự kiện đầu tiên là một lần đăng nhập hỏng của `root`. `Set.match` gọi `breaker.match` (trong `internal/match/breaker.go`) một lần cho mỗi luật. Với `hong`:

```go
st := b.states[r.index]                 // trạng thái của "hong": còn sạch
if st.reason != "" {                    // "" nghĩa là đang chạy → không vào
    return false
}
st.evals++                              // 1
if st.evals%sampleEvery != 1 {          // 1 % 64 == 1 → KHÔNG vào: lần này đem đo CPU
    // ...
}
start := b.now()
matched, crash := b.try(r, row)         // phép khớp panic: matched = false, crash = {kind: "string", stack}
took := b.now().Sub(start)
if crash == nil && took > slowSample {  // crash != nil → không đo lại
    // ...
}
if crash != nil {
    b.trip(st, contract.ReasonMatcherPanic, crash) // reason = "matcher_panic", hẹn thử lại sau 5m, trips = 1
    return false                        // sự kiện này không ra tín hiệu của "hong"
}
```

Luật `lanh` đi cùng đường nhưng `try` trả `(true, nil)`, mất chưa tới 1 ms, nên nó được cộng `took * 64` vào CPU đã dùng của phút đó.

Sự kiện thứ hai: `hong` dừng ngay ở `st.reason != ""`, không chạy phép khớp nữa. Đó là lý do `siem_record_panics_total` chỉ bằng 1 chứ không phải 20. `lanh` lúc này có `evals = 2`, đi nhánh nhanh không đo.

Sau cả lô, `Service.handle` gọi `guard.reports()`. `beatAt` của `hong` còn zero nên "quá một phút chưa báo" đúng, và nó trả một bản tin `DISABLED` kèm `retry_at`. Bản tin đi vào topic `alert` **cùng một lần ghi** với tín hiệu của `lanh`, rồi mới commit offset. Chết giữa chừng thì lô được đọc lại, luật panic lại, bản tin được ghi lại.

Phía `jobs`, `Realtime.Report` (trong `internal/detect/report.go`) ghi một dòng `siem.rule_gaps` và đặt `rule_state.last_error = 'matcher_panic'`. Từ đó trang luật hiện khoảng hở, và việc `rule-check` gửi sự cố gấp `rule-matcher:hong`.

Năm phút sau, `reports()` thấy đã tới `retryAt`: trả bản tin `RESUMED`, đặt `reason = ""`, và luật được thử lại ở sự kiện kế. Vẫn panic thì `trip` lần hai hẹn sau 30 phút.

Trần tín hiệu là bước riêng, chạy sau khi khớp (`breaker.admit`): 1.000 tín hiệu đầu của một phút `received_at` đi hết, sau đó chỉ thực thể chưa thấy trong phút đó, tới 2.000. Phần bị bỏ được đếm và, từ ADR-0055, mang theo quãng giờ sự kiện của nó ([bài 28b](28b-danh-dau-dem-thieu.md)).

## Khái niệm Go mới

### Kết quả có tên: cách để `defer` đổi thứ hàm trả về

`panic`, `recover` và thứ tự của `defer` đã dạy ở [bài 25 của giai đoạn 1](../giai-doan-1/25-recover-va-lui-dan.md). Ở đó `recover` đứng đầu một goroutine; ở đây nó đứng quanh **một lời gọi**, nên hàm còn phải trả được một kết quả sau khi bắt:

```go
func (b *breaker) try(r *Rule, row *query.Row) (matched bool, caught *crash) {
    defer func() {
        if p := recover(); p != nil {
            caught = &crash{kind: fmt.Sprintf("%T", p), stack: debug.Stack()}
        }
    }()
    return b.eval(r, row), nil
}
```

`matched` và `caught` là **kết quả có tên**: chúng là biến của hàm, nên defer sửa được thứ hàm sắp trả. Khi `b.eval` panic, dòng `return` không bao giờ chạy xong, `matched` giữ giá trị zero (`false`), và `caught` do defer gán. Viết `func (...) (bool, *crash)` không có tên thì hàm trả `(false, nil)`: panic bị nuốt mà người gọi không biết.

So với TypeScript/NestJS, hàm này là `try { return { matched: eval() } } catch (p) { return { caught: p } }`, chỉ khác là "catch" không sửa được kết quả nếu kết quả không có tên. Trong NestJS, exception filter bắt hộ mọi thứ; Go không có lưới đó, và `recover` là ngoại lệ phải khai: đây là chỗ thứ ba, liệt kê ở `docs/quy-tac-code.md` mục 3.

`crash` giữ **kiểu** của giá trị panic (`%T`), không giữ giá trị. Một phép khớp panic với thông báo có chứa chuỗi của sự kiện sẽ đưa nội dung log vào log của siem-go (T-17).

### `hash/maphash` với hạt giống theo tiến trình

Trần tín hiệu cần nhớ "thực thể nào đã thấy trong phút này". Giữ chuỗi thì bộ nhớ phụ thuộc người gửi log (tên người dùng dài bao nhiêu cũng được); giữ băm 64 bit thì mỗi thực thể tốn một số cố định. `entitySeed = maphash.MakeSeed()` đổi theo mỗi tiến trình, nên người gửi log không tính trước được hai tên trùng băm.

## Vì sao không làm cách khác

**Một `recover` quanh cả lô.** Ngắn hơn nhiều, nhưng lúc bắt được panic thì không biết luật nào gây ra. Lô không commit, đọc lại, panic lại: mọi luật tức thời đứng ở cùng một offset cho tới khi có người sửa. Đúng T-16.

**Chạy mỗi luật trong một goroutine có hạn giờ**, như `context.WithTimeout`. Go không giết được một goroutine từ bên ngoài, và phép khớp không xem `ctx`, nên luật chậm vẫn chạy tiếp, chỉ là không ai đợi. Tạo goroutine còn đắt hơn chính phép khớp. Vì vậy ở đây chỉ **đo rồi ngắt**.

**Đo CPU của mọi lần thử.** Trên máy lab, `time.Now()` cộng `time.Since` tốn khoảng 40 ns, còn một luật đơn giản của bài benchmark khớp mất khoảng 16 ns. Đo 1 trong 64 lần làm phép đo gần như miễn phí, đổi lại con số CPU là ước lượng.

Giá thật của bộ ngắt, đo bằng `BenchmarkBreaker_Match` (1.000 luật, i7-12700H): một sự kiện mất 15–16 µs khi khớp trần, 22,7–23 µs qua bộ ngắt. Phần thêm 7–9 µs cho 1.000 luật (vài ns mỗi lần thử) được chấp nhận, chưa tối ưu.

## Thử phá

1. Trong `breaker.try`, bỏ khối `defer`. `TestBreaker_PanicBacksOff_T16` đỏ, và không phải đỏ nhẹ nhàng: cả tiến trình test tắt với `panic: chữ trong sự kiện [recovered, repanicked]`. Ở bản chạy thật, đó là `matcher` chết.
2. Trong `breaker.match`, bỏ khối đo lại (`if crash == nil && took > slowSample`). `TestBreaker_CPUBudget_T16` đỏ ở bước "một lần khựng": một lần dừng 500 ms (như một lần GC) đủ ngắt một luật nhanh.
3. Trong `breaker.admit`, đổi điều kiện thành `if m.signals < hardSignals`. `TestBreaker_SignalCap_INV10` đỏ: "cùng một thực thể: 1100 tín hiệu, muốn 1000". Một thực thể ồn lấy hết chỗ của các thực thể mới.
4. Trong `breaker.try`, đổi `"%T"` thành `"%T %v"` (thêm `p`). `TestBreaker_PanicLogHasNoValue_T17` đỏ: dòng log có `panic_type="string chữ trong sự kiện"`.

## Tự kiểm

1. `matcher` khởi động lại lúc luật `hong` đang bị ngắt. Chuyện gì xảy ra với luật và với dấu hỏng ở PostgreSQL?

<details><summary>Đáp án</summary>

Trạng thái ngắt chỉ ở bộ nhớ nên mất: luật được thử ngay, còn hỏng thì ngắt lại và hẹn 5 phút (không phải 30). Dấu `matcher_panic` ở `rule_state` được làm mới nếu luật ngắt lại; nếu không còn bản tin nào quá 5 phút thì `rule-check` xoá nó.
</details>

2. Vì sao hạn mức CPU tính theo phút của `received_at`, không theo đồng hồ treo tường?

<details><summary>Đáp án</summary>

Đọc bù sau một lần dừng, một phút thật xử lý nhiều phút log. Tính theo đồng hồ treo tường thì luật bình thường bị ngắt đúng lúc đang đuổi theo.
</details>

3. Trong 5 phút `hong` bị ngắt, sự kiện vẫn chảy qua. Sau khi bật lại, chúng có được xét bù không?

<details><summary>Đáp án</summary>

Không. Offset đã commit. Quãng đó nằm trong `siem.rule_gaps` với lý do `matcher_panic`, tính theo giờ nhận, để người vận hành biết phải tìm lại bằng tay.
</details>

4. Vì sao một phiên bản mới của luật đang bị ngắt chạy ngay, không đợi hết hạn lùi?

<details><summary>Đáp án</summary>

Sửa luật là cách chữa. `breaker.use` chỉ giữ trạng thái khi phiên bản không đổi, và báo `RESUMED` cho bản cũ để `jobs` đóng khoảng hở của nó.
</details>
