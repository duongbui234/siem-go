# Bài 29: Hai hệ, một thứ tự ghi

## 1. Ticket này làm gì

Mỗi lần luật khớp giờ để lại một **tín hiệu**: một sự kiện `class_uid=2004`, nguồn `findings`, tìm được như mọi log, kể cả khi nó không thành cảnh báo. `jobs` ghi tín hiệu vào topic `events.norm` của Kafka **trước**, rồi mới dời mốc của luật ở PostgreSQL. Chạy thử (cần lab đang bật):

```bash
go test -count=1 -tags integration -run 'TestRule_KillBetweenSignalAndCommit_INV05|TestRule_SignalsBlocked_INV06' -v ./internal/detect/
# --- PASS: TestRule_KillBetweenSignalAndCommit_INV05
# --- PASS: TestRule_SignalsBlocked_INV06
```

## 2. Đi theo một đầu vào

Đầu vào: 12 lần đăng nhập hỏng từ `45.9.1.2` vào `bastion`, trong cửa sổ 09:00–09:05, luật `do-mat-khau` (từ 10 lần trở lên).

**Một lần chạy**, `attempt` trong `internal/detect/scheduler.go`:

```go
res, err = s.cfg.Evaluator.Evaluate(held, rule, l.Mark, now)
// res.Firings = [{45.9.1.2, EventCount 12, cửa sổ 09:00–09:05, SourceIDs [bastion]}]
if err == nil {
	res.Signals, err = s.emit(held, rule, res) // Kafka trước; hỏng thì không có Commit
}
```

`emit` làm hai việc:

```go
pending, err := s.cfg.Store.PendingSignals(rctx, firings, matches) // matches: chỉ luật khớp từng sự kiện (bài 36)
// mã = ScheduledSignalID(bản cài, luật, 45.9.1.2, 09:00); bảng rule_signals chưa có mã này
// → 1 tín hiệu, Count 12, Revision 1
err := s.cfg.Signals.WriteSignals(wctx, pending) // chờ Kafka xác nhận, hạn 20 giây
```

`Signals` ở bản thật là `findingSink` (`internal/app/findings.go`): hỏi hàng đợi `events.norm` còn dưới 90% không, dựng sự kiện bằng `normalize.BuildFinding`, rồi `ProduceSync`. Từ đó tín hiệu đi đúng đường của một log: `event-sink` ghi ClickHouse, đối soát và bản lưu thấy nó mà không cần thêm gì.

**Sau đó `Commit`** mở một giao dịch: `INSERT INTO siem.rule_signals (…, written = 12, revision = 1)`, cảnh báo, outbox, mốc mới.

**Lượt sau**, cửa sổ còn mở và số đếm đã lớn:

| Số đếm | Đã ghi | `count < 2 * written`? | Ghi gì |
|---|---|---|---|
| 20 | 12 (bản 1) | 20 < 24: có | không ghi |
| 31 | 12 (bản 1) | 31 < 24: không | bản 2, cùng mã, `time` muộn hơn 1 ms |
| 40 | 31 (bản 2) | 40 < 62: có | không ghi |

Kho giữ cả hai dòng (nó chỉ ghi thêm). Người đọc lấy mỗi `event_id` một dòng, dòng có `time` mới nhất, nên thấy 31.

**Bị giết sau khi Kafka nhận, trước `COMMIT`:** mốc chưa dời, `rule_signals` chưa có dòng nào. Lần sau tính lại đúng cửa sổ, ra đúng mã đó và `Revision 1`. Kho có hai dòng giống hệt, người đọc thấy một, cảnh báo một.

**Kafka không trả lời:** `WriteSignals` trả `*SinkError`, `attempt` trả lỗi, `Commit` không chạy. Mốc đứng yên, `rule_state.last_error = "kafka-unavailable"` (hàng đợi đầy thì `"kafka-full"`), thử lại sau tối đa 1 phút. Kafka sống lại thì chạy bù từ mốc cũ, không sót.

## 3. Khái niệm mới

### Ghi hai hệ không có giao dịch chung

Kafka và PostgreSQL không chung giao dịch, nên luôn có một khe giữa hai lần ghi. Không bịt được khe, chỉ chọn được **hỏng theo kiểu nào**:

| Thứ tự | Chết ở giữa thì | |
|---|---|---|
| PostgreSQL rồi Kafka | mốc đã dời, tín hiệu chưa ghi: **mất**, không ai biết | loại |
| Kafka rồi PostgreSQL | tín hiệu đã ghi, mốc chưa dời: **ghi lại lần nữa** | chọn |

"Ghi lại lần nữa" chỉ vô hại nhờ **khoá tất định**: mã tín hiệu là hàm băm của (bản cài, luật, thực thể, đầu cửa sổ), không phải UUID ngẫu nhiên. Hai lần ghi ra cùng một mã, người đọc gộp được.

Trong NestJS bạn thường giải chuyện này bằng transactional outbox: ghi tin vào PostgreSQL cùng giao dịch, rồi một worker đẩy sang broker. Ở đây không cần bảng outbox cho tín hiệu vì tín hiệu **tính lại được** từ log trong kho: mốc đứng yên chính là "tin chưa gửi". Email thì khác, nó đi bằng outbox thật ([bài 31 của giai đoạn 2](../giai-doan-2/31-outbox.md)).

### Chờ một lời gọi không huỷ được

`ProduceSync` nhận `ctx`, nhưng bản ghi đã gửi mà broker chưa trả lời thì producer không rút lại được. Muốn lần chạy luật không bị Kafka treo giữ quá hạn:

```go
done := make(chan error, 1)                                  // bộ đệm 1
go func() { done <- s.producer.ProduceSync(ctx, recs...) }() // chạy ở goroutine riêng
select {
case err = <-done: // Kafka trả lời trước
case <-ctx.Done(): // hết hạn trước: thôi chờ, coi như chưa ghi
	err = ctx.Err()
}
```

Bộ đệm 1 là điểm chính. Nếu `done` không có bộ đệm mà ta đã rời `select`, goroutine sẽ kẹt mãi ở câu gửi: rò goroutine. Có một chỗ trống thì nó gửi xong rồi tự thoát.

Trong TypeScript đây là `Promise.race([produce(), timeout()])`: promise thua cuộc vẫn chạy tiếp. Go cũng vậy, chỉ là bạn nhìn thấy nó.

### "Quá hạn" không có nghĩa là "chưa ghi"

Nhánh `ctx.Done()` coi là chưa ghi, nhưng bản đó vẫn có thể tới Kafka sau. Không sao, vì lần sau ghi cùng mã. Cứ chỗ nào có hạn chờ trên một lệnh ghi thì phải trả lời được câu này.

## 4. Vì sao không làm cách khác

- **`jobs` ghi thẳng ClickHouse.** Thành đường thứ hai vào kho: đối soát và bản lưu đọc theo `events.norm` nên không thấy tín hiệu.
- **Ghi lại tín hiệu mỗi lần số đếm đổi.** Một cửa sổ dài bị dò liên tục ra hàng nghìn dòng cho một tín hiệu. "Gấp đôi mới ghi" giữ số dòng ở cỡ log₂ của số đếm; giá phải trả là tín hiệu có thể ghi số thấp hơn thật (gần một nửa). Số đúng nằm ở cảnh báo.
- **Cho luật đọc cả tín hiệu.** Một luật lọc rộng sẽ đếm chính những lần khớp của nó. Câu của luật chạy với "mọi nguồn trừ `findings`".
- **Phạm vi nguồn theo `source_id` như log thường.** Mọi tín hiệu cùng nguồn `findings`, nên người chỉ được xem `web` sẽ hoặc không thấy tín hiệu nào, hoặc thấy cả chuyện của `bastion`. Vì vậy mỗi tín hiệu mang `origin_source_ids`, và phải đọc được **mọi** nguồn gốc mới thấy.

## 5. Thử phá

Đã chạy cả bốn, rồi trả mã về như cũ.

1. `internal/detect/evaluate.go`, trong `NewEvaluator`: đổi `query.AllSources(query.FindingsSource)` thành `query.AllSources()`. Đỏ: `TestRule_IgnoresFindings_INV05`, `sau mười lượt, cảnh báo = map[10.7.7.7:3], muốn map[10.7.7.7:2]`.
2. `internal/detect/scheduler.go`: đổi `res.Signals, err = s.emit(…)` thành `res.Signals, _ = s.emit(…)`. Đỏ: `TestRule_SignalsBlocked_INV06`, vì mốc vẫn dời và lỗi không được ghi.
3. `internal/storage/filter.go`: ở nhánh "trừ nguồn", bỏ `notEmpty(origin_source_ids) AND`. Đỏ: `TestSignal_ScopeByOrigin_Nano16`, người bị trừ `bastion` thấy tín hiệu không ghi nguồn gốc.
4. `internal/platform/kafkax/fill.go`: bỏ `int64(max(f.cfg.Writers, 1)) *`. Đỏ: `TestFill_TwoWriters_TD37`, hàng đợi đầy thật 105% và mất phần chưa đọc.

Phép phá 1 lần đầu **không** làm test đỏ. Test chỉ chờ số 3 sau khi thêm log thứ ba, mà bản bị phá cũng ra 3 (2 log và 1 tín hiệu). Thêm phép kiểm "vẫn là 2" trước khi thêm log thì mới đỏ. Một test chưa từng thấy đỏ thì chưa biết nó kiểm được gì.

## 6. Tự kiểm

1. `jobs` bị giết sau khi Kafka xác nhận, trước `COMMIT`. Kho có mấy dòng, người tìm thấy mấy?
2. Một cửa sổ lần lượt đếm được 10, 15, 25, 30, 60. Tín hiệu được ghi mấy lần?
3. Người chỉ được xem `web` có thấy tín hiệu của một lần khớp gồm cả `web` lẫn `bastion` không?
4. Vì sao `done` phải có bộ đệm?

<details>
<summary>Đáp án</summary>

1. Hai dòng giống hệt (cùng mã, cùng phiên bản) sau khi chạy lại; người tìm thấy một.
2. Ba lần: ở 10 (lần đầu), ở 25 (≥ 20), ở 60 (≥ 50). 15 và 30 chưa gấp đôi.
3. Không. Phải đọc được mọi nguồn trong `origin_source_ids`.
4. Khi `ctx` hết hạn, không còn ai nhận trên `done`; không có bộ đệm thì goroutine gửi kẹt mãi.

</details>
