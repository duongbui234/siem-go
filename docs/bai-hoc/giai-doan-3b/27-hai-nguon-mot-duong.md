# 27. Hai nguồn tín hiệu, một đường xử lý

## Ticket này làm gì

`jobs` đọc topic `alert` mà `matcher` ghi ([bài 26](26-vong-doc-ghi-commit.md)) và đưa mỗi lần khớp đi đúng đường của luật theo lịch: ngoại lệ, tín hiệu vào kho, thời gian nguội, cảnh báo, thông báo. Từ đây một luật `kind: realtime` ra cảnh báo thật.

```bash
make lab-up
rtk proxy go test -race -count=1 -tags integration ./internal/e2e/ -run TestE2E_RealtimeAlert_NFR04 -v
```

Bài gửi 100 dòng sshd của 100 người dùng khác nhau vào bản cài một tiến trình, rồi hỏi `GET /v1/alerts`. Một lần chạy ngày 30/12/2026 in ra: `100/100 dòng ra cảnh báo trong 30s; trung vị 540ms, chậm nhất trong số đạt 2.589s`.

## Đi theo một đầu vào

Luật `hong` ở chế độ `alert`, `entity: [user.name]`, khoảng gộp mặc định 5 phút. Một lô của `jobs` có bốn lần khớp, lần thứ tư lặp lại lần thứ hai (bài `TestRealtime_ReplayCountsOnce_INV05`):

```go
hit("hong", 1, "an", "web01", at),                    // sự kiện 1
hit("hong", 2, "an", "web02", at.Add(time.Second)),   // sự kiện 2
hit("hong", 3, "binh", "web01", at.Add(2*time.Second)), // sự kiện 3
hit("hong", 2, "an", "web02", at.Add(time.Second)),   // lại sự kiện 2
```

**Phần Kafka** (`alertReader.handle` trong `internal/app/alertreader.go`): mỗi bản ghi qua `decode`, lô được đưa cho `deliver` (gọi `Apply`; từ ticket 28 gọi thêm `Lost` và `Report` cho bản tin sức khoẻ, ở đây không có), và chỉ commit khi `deliver` trả `nil`. Bản ghi hỏng thì đếm và bỏ qua; bản ghi của bản cài khác thì dừng tiến trình.

**Chia theo luật** (`byRule` trong `internal/detect/realtime.go`): lần thứ tư trùng (luật, sự kiện) nên bị bỏ. Còn một nhóm `{hong, bản 1}` có ba lần khớp.

**Xử lý một nhóm** (`Realtime.apply`):

```go
rule, removed, err := h.definition(ctx, group.rule, group.version) // câu lấy từ bản 1; chế độ lấy từ dòng hiện tại: alert
// removed=false, rule.Broken=nil: hai nhánh bỏ qua không chạy
if rule.except, err = activeFilters(ctx, h.store, &h.told, log, rule, now); err != nil { // chưa có ngoại lệ nào
	return err
}
signals := instantSignals(rule, group.matches) // ba tín hiệu: an, an, binh; cùng khoảng [at, at+5 phút)
rctx, stopRead := context.WithTimeout(ctx, storeTimeout)
defer stopRead()
pending, err := h.store.PendingSignals(rctx, nil, signals) // chưa dấu nào: còn đủ ba
if err != nil || len(pending) == 0 {
	return err
}
wctx, stopWrite := context.WithTimeout(ctx, signalTimeout)
defer stopWrite()
if err := h.signals.WriteSignals(wctx, pending); err != nil { // ba sự kiện phát hiện vào events.norm, chờ Kafka xác nhận
	return err
}
cctx, stopCommit := context.WithTimeout(ctx, commitTimeout)
defer stopCommit()
written, err := h.store.CommitMatched(cctx, rule, pending) // một giao dịch PostgreSQL
```

**Giao dịch** (`PostgresState.CommitMatched`): tạo dòng `rule_state` nếu chưa có, khoá nó, ghi dấu tín hiệu, rồi mới đếm:

```go
fresh, suppressed, err := saveSignals(ctx, tx, signals) // fresh: cả ba mã; suppressed: 0
if err != nil || len(fresh) == 0 {
	return err
}
// ...
firings := alerting(r, matchedFirings(r, signals, fresh)) // an: 2 sự kiện từ web01, web02; binh: 1 từ web01
alert.SortByWindow(firings)
return s.record(ctx, tx, firings, &w) // hai cảnh báo mới, hai tin vào hộp thư chờ
```

Từ ADR-0055, `record` còn đánh dấu "số sự kiện có thể thiếu" cho cảnh báo của luật tức thời, giữa lúc ghi và lúc đọc lại để báo tin ([bài 28b](28b-danh-dau-dem-thieu.md)). Ở ví dụ này luật chưa chạm trần nên không cảnh báo nào mang dấu.

Kết quả: cảnh báo của `an` đếm 2 sự kiện, nguồn `web01,web02`; của `binh` đếm 1; `rule_state.matches` bằng 3.

**Đưa lại đúng lô đó** (chết trước khi commit offset): `byRule` cho cùng ba lần khớp, `instantSignals` cho cùng ba tín hiệu, `PendingSignals` thấy cả ba đã có dấu và trả rỗng, `apply` về ngay ở dòng `return err` (lúc này `err` là `nil`). Không ghi Kafka, không mở giao dịch, số đếm giữ nguyên.

Hai lớp chặn đếm đôi: `PendingSignals` bỏ cái đã ghi **trước** khi ghi Kafka, còn `fresh` trong giao dịch là trọng tài khi hai bản `jobs` cùng qua được lớp đầu một lúc.

## Khái niệm Go mới

### `time.Truncate` không canh theo epoch

Luật theo lịch canh cửa sổ theo epoch Unix (bằng mili giây), nên luật tức thời phải canh y như vậy. Cách viết trông đúng là `t.Truncate(width)`, nhưng `Truncate` làm tròn theo **mốc zero của Go**, ngày 1 tháng 1 năm 1. Với `t` là 30/12/2026 10:03:20 UTC, chạy thật:

```text
width 5m: Truncate -> 10:00:00, theo epoch -> 10:00:00
width 7m: Truncate -> 09:59:00, theo epoch -> 10:00:00
```

Với 5 phút hai cách trùng nhau, nên lỗi chỉ lộ khi có người viết `window: 7m`. Vì vậy `alignDown` tự tính:

```go
ms, size := t.UnixMilli(), width.Milliseconds()
rem := ms % size
if rem < 0 { // trước 1970: % của Go mang dấu của số bị chia
	rem += size
}
return time.UnixMilli(ms - rem).UTC()
```

So với TypeScript: `%` của JavaScript cũng mang dấu số bị chia (`-7 % 5` là `-2`, Go cũng vậy), và người viết TS thường né bằng `Math.floor(ms / size) * size`. Phép chia số nguyên của Go cắt về 0 chứ không làm tròn xuống, nên mẹo đó không chép sang được.

## Vì sao không làm cách khác

**Đếm lại cả cửa sổ trong kho như luật theo lịch.** `jobs` đọc `alert` và `event-sink` ghi kho là hai đường song song. Tín hiệu có thể tới `jobs` khi sự kiện của nó chưa vào kho, và câu đếm trả 0. Luật theo lịch còn lần chạy sau để sửa số đó; luật tức thời không có lần sau. Nên cảnh báo được **cộng** số tín hiệu mới (`alert.Firing.Additive`), và cái giá là phải tự giữ "mỗi sự kiện đúng một lần".

**Để `matcher` ghi thẳng cảnh báo vào PostgreSQL**, khỏi cần topic `alert`. PostgreSQL chậm hay chết thì việc khớp đứng lại, `matcher` phải biết ngoại lệ, thời gian nguội và thông báo, và hai đường cảnh báo sẽ lệch nhau dần (ADR-0022).

## Thử phá

1. Trong `matchedFirings`, đổi `Additive: true` thành `false`. `TestRealtime_CountsAccumulate` đỏ từ bước "cùng khoảng": sự kiện thứ hai không được cộng vào cảnh báo. `TestRealtime_TwoInstances_INV05` và `TestRealtime_Exception` cũng đỏ.
2. Trong `matchedFirings`, bỏ hai dòng `if !fresh[sig.ID] { continue }`. `TestRealtime_TwoInstances_INV05` và `TestRealtime_Exception` đỏ vì đếm cả tín hiệu đã ghi. `TestRealtime_ReplayCountsOnce_INV05` vẫn xanh: đọc lại tuần tự đã bị `PendingSignals` chặn từ trước.
3. Trong `alertReader.handle`, thêm `break` ngay sau `if ctx.Err() != nil { return nil }` để lỗi của `Apply` không còn được thử lại. `TestAlerts_NotCommittedUntilApplied` đỏ: "số lần gọi Apply = 1, muốn 4".

## Tự kiểm

1. `jobs` bị giết sau khi Kafka nhận tín hiệu mà trước giao dịch PostgreSQL. Chạy lại thì có mấy dòng phát hiện trong kho và mấy cảnh báo?

<details><summary>Đáp án</summary>

Một và một. Dấu "đã ghi" nằm trong PostgreSQL nên chưa có; tín hiệu được ghi lại vào `events.norm` với đúng `signal_id` cũ (tính từ luật và sự kiện), kho giữ một dòng. Giao dịch lúc này mới chạy lần đầu.
</details>

2. Có 100 tín hiệu đang chờ trong topic thì quản trị viên đổi luật từ `alert` về `record`. Chuyện gì xảy ra?

<details><summary>Đáp án</summary>

Chế độ lấy lúc xử lý, nên cả 100 vẫn được ghi thành dòng phát hiện và đếm vào số khớp, nhưng `alerting` trả rỗng: không cảnh báo, không tin nhắn.
</details>

3. Vì sao việc dọn `rule_signals` phải xét cả `created_at`, không chỉ `window_end`?

<details><summary>Đáp án</summary>

Sự kiện của luật tức thời có thể mang giờ rất cũ (máy gửi bù log). Khoảng của nó có thể đã quá hạn giữ (32 ngày) ngay lúc ghi, nên xoá theo `window_end` là xoá dấu ở lượt dọn kế tiếp, và đọc lại lô đó sẽ cộng thêm lần nữa.
</details>
