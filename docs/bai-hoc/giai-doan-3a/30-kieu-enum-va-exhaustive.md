# Bài 30: Kiểu riêng cho trạng thái, và một bảng chuyển

## 1. Ticket này làm gì

Luật giờ có bốn chế độ: `draft` (đang viết), `record` (chỉ ghi nhận: có tín hiệu, không cảnh báo), `alert`, `paused`. Có thêm `POST /v1/rules` để tạo luật và `POST /v1/rules/{id}/mode` để đổi chế độ. Chạy thử (cần lab đang bật):

```bash
go test -count=1 -run TestRuleMode -v ./internal/detect/
go test -count=1 -tags integration -run TestRuleMode_ResumeAfterDowntime_INV06 -v ./internal/detect/
# --- PASS: TestRuleMode_ResumeAfterDowntime_INV06
```

## 2. Đi theo một đầu vào

Đầu vào: luật `do-mat-khau` đang `alert`, bản 2, mốc 09:00. Một `admin` bấm tạm dừng lúc 09:05, bật lại lúc 11:00. `jobs` chết từ 09:00 tới 11:10.

**09:05** `POST /v1/rules/do-mat-khau/mode` với `{"mode":"paused"}`, trong `detect.SetMode`:

```go
tx.QueryRow(ctx, lockRule, id).Scan(&current, &from) // current = 2, from = "alert"; hàng bị khoá
if expect != 0 && expect != current { /* … */ }      // REST gửi 0 → không hỏi; nút trên trang gửi bản đang nhìn
from.CanBecome(to)                                   // alert → paused: true
source, err := rewrite(source, next, to)             // chỉ đổi "version: 2" → 3 và "mode: alert" → paused
resumed := !from.Runs() && to.Runs()                 // false: đang dừng lại, không phải bật lên
```

**11:00** `{"mode":"alert"}`: `from = "paused"`, bản 4, `resumed = true` nên `resumed_at = 11:00`.

**11:10** `jobs` sống lại. Nó chưa bao giờ thấy chế độ `paused`. Trong `attempt`:

```go
from, paused := resume(rule, l.Mark)   // ResumedAt 11:00 > mốc 09:00
                                       // from = 11:00, paused = [{event_window, paused, 09:00 → 11:00}]
res, err = s.cfg.Evaluator.Evaluate(held, rule, from, now)  // chỉ tính từ 11:00
res.Signals, err = s.emit(held, res.Firings)                // mọi lần khớp đều có tín hiệu
res.Gaps = append(paused, res.Gaps...)                      // khoảng hở ghi cùng giao dịch dời mốc
res.Firings = alerting(rule, res.Firings)                   // chỉ cửa sổ kết thúc sau mode_since = 11:00
```

Việc canh `rule-check` cũng tính trễ từ 11:00, không từ mốc 09:00: không thì vừa bật lại đã kêu `rule-late:` cho đúng quãng người vận hành cố ý tạm dừng.

Nếu chế độ là `record`: `alerting` trả `nil`, còn `emit` vẫn chạy. Nếu là `draft` hay `paused`: `load` đã bỏ luật từ trước, `attempt` không được gọi.

Một lần đăng nhập hỏng lúc 10:00 vẫn nằm trong kho và tìm được, nhưng không bao giờ thành cảnh báo của luật này: đoạn đó nằm trong khoảng hở, `siemctl rule status` in ra nó.

## 3. Khái niệm Go mới

### Enum là một kiểu chuỗi có tên

Go không có `enum`. Cách quen dùng là một kiểu riêng kèm vài hằng:

```go
type Mode string

const (
	ModeDraft  Mode = "draft"
	ModeRecord Mode = "record"
	ModeAlert  Mode = "alert"
	ModePaused Mode = "paused"
)
```

So với TypeScript `type Mode = 'draft' | 'record' | 'alert' | 'paused'`, có hai chỗ khác:

- **Kiểu Go không chặn giá trị lạ.** `Mode("enabled")` biên dịch được. Vì vậy chữ từ ngoài vào phải đi qua `ParseMode`.
- **Giá trị zero `""` luôn tồn tại.** Một `Rule` quên đặt `Mode` không phải luật đang chạy: `Runs()` trả `false`. Hỏng theo hướng không làm gì, và test thấy ngay (bài test cũ của vòng lập lịch đỏ đúng vì vậy khi trường này ra đời).

Ticket này thay `Paused bool` bằng `Mode`. Hai `bool` (`Paused`, `RecordOnly`) sẽ cho bốn tổ hợp mà một tổ hợp vô nghĩa; một kiểu có bốn giá trị thì không.

### `exhaustive`: `switch` phải đủ nhánh

```go
func (m Mode) Runs() bool {
	switch m {
	case ModeRecord, ModeAlert:
		return true
	case ModeDraft, ModePaused:
		return false
	}
	return false // chỉ tới đây khi m là "" hay chữ lạ
}
```

Trình biên dịch Go không đòi đủ nhánh. Linter `exhaustive` đòi, và có `default` cũng không tính. Cố ý liệt kê cả nhánh `false`: thêm chế độ thứ năm thì `make check` đỏ ở mọi chỗ phải quyết định. TypeScript làm việc này bằng `const _: never = mode`.

### Bảng chuyển trạng thái ở một chỗ

`CanBecome(to)` là cả bảng. API, `siemctl` hay trang web sau này đều qua `SetMode`, nên không đường nào tự có luật riêng. `draft → alert` không có: phải đi qua `record` để người bật thấy luật kêu bao nhiêu.

### Sửa một tệp mà không in lại nó

`yaml.Node` cho biết mỗi giá trị đứng ở **dòng và cột** nào. `rewrite` chỉ thay hai chữ ở đó, nên chú thích của người viết còn nguyên. Hai bẫy:

- Cột của yaml đếm theo **ký tự**, chuỗi Go đánh chỉ số theo **byte**. `name: Dò mật khẩu` có 17 ký tự mà 22 byte, nên phải đi từng rune (`utf8.DecodeRuneInString`).
- Sau khi sửa thì đọc lại và kiểm hai giá trị. Không chắc thì trả lỗi, không đoán.

## 4. Vì sao không làm cách khác

- **Đổi mỗi cột `mode` trong bảng, giữ YAML.** Nguyên văn nói `alert`, luật thật đang `paused`. `GET` rồi `PUT` lại là bị từ chối hay bật nhầm.
- **`Unmarshal` rồi `Marshal` lại YAML.** Mất chú thích và cách viết; so hai phiên bản thì dòng nào cũng khác.
- **Bật lại thì chạy bù đoạn đã dừng.** Người tạm dừng một luật ồn sẽ nhận cả đống cảnh báo đúng lúc bật lại. Đoạn đó ghi thành khoảng hở.
- **`jobs` tự nhớ "lần trước thấy đang tạm dừng".** Chết trong lúc đó là không nhớ gì, và đoạn đã dừng bị chạy bù. `resumed_at` nằm trong bảng nên không phụ thuộc `jobs` sống hay chết.
- **Một quyền riêng cho mỗi lần chuyển.** Quyền đã là `rules.publish`; chia nhỏ hơn thì chưa có ai cần.

## 5. Thử phá

Đã chạy cả năm, rồi trả mã về như cũ.

1. `mode.go`: thêm `ModeShadow Mode = "shadow"`. `golangci-lint` đỏ bốn chỗ: `ParseMode`, `Runs`, `CanBecome`, `alerting`.
2. `mode.go`: cho `ModeDraft` đi thẳng sang `ModeAlert`. Đỏ: `TestRuleMode_Transitions/draft_sang_alert`.
3. `scheduler.go`, `alerting`: bỏ điều kiện `mode_since`. Đỏ: `TestRuleMode_Alerting/alert`.
4. `catalog.go`: đặt `resumed := false`. Đỏ: `TestRules_SetMode_INV05` và `TestRuleMode_ResumeAfterDowntime_INV06`.
5. `api/ruledesk.go`, `RuleDesk.Create`: bỏ đòi `rules.publish`. Đỏ: `TestRules_Create_T56/analyst_không_ghi_nhận_được`.

## 6. Tự kiểm

1. Một `Rule{}` dựng trong test mà không đặt `Mode` thì `jobs` làm gì với nó?
2. Luật đang `record` được bật lên `alert` lúc 10:02, cửa sổ 09:55–10:00 đã khớp trước đó và còn được tính lại lúc 10:03. Có cảnh báo không?
3. Tạm dừng 10 giây rồi bật lại có mất gì không?
4. Vì sao `rewrite` không dùng `line[e.node.Column-1:]`?

<details>
<summary>Đáp án</summary>

1. Không chạy. `""` không phải chế độ nào, `Runs()` trả `false`.
2. Không. Cửa sổ kết thúc lúc 10:00, trước `mode_since`. Tín hiệu của nó đã có từ lúc còn `record`.
3. Có: đoạn từ mốc của luật tới lúc bật lại (cỡ một chu kỳ `every`) không được xét, và hiện thành khoảng hở `paused`.
4. `Column` đếm ký tự, còn cắt chuỗi đếm byte. Dòng có chữ tiếng Việt đứng trước sẽ bị cắt lệch.

</details>
