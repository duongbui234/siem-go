# Bài 38: Biết luật nào đang mù

## 1. Ticket này làm gì

Một luật hỏng không kêu. Im lặng của nó trông hệt im lặng của một mạng yên ổn. Giờ `GET /v1/rules` trả thêm `health` cho từng luật: đang ra sao, chạy và khớp lần cuối lúc nào, hỏng từ bao giờ và vì loại lỗi gì, quãng nào không được xét.

```bash
curl -sk -H "Authorization: Bearer $KEY" https://127.0.0.1:8443/v1/rules/do-mat-khau | jq .health
```

```json
{
  "state": "partial",
  "last_run_at": "2026-12-28T09:00:00Z",
  "last_ok_at": "2026-12-28T08:55:00Z",
  "last_match_at": "2026-12-28T09:00:00Z",
  "partial_at": "2026-12-28T09:00:00Z",
  "matches": 8,
  "empty_entity": { "ratio": 0.25, "sample": 8 },
  "gaps": [{ "kind": "cut", "reason": "too_many_results", "from": "…", "to": "…" }]
}
```

```bash
go test -count=1 -run 'HealthState|GapCause' -v ./internal/detect/
go test -count=1 -tags integration -run 'Rules_OnePoisonedRule|Rules_HealthCounts' -v ./internal/detect/   # cần lab
# --- PASS: TestRules_OnePoisonedRule_T16
# --- PASS: TestRules_HealthCounts
```

## 2. Đi theo một đầu vào

Đầu vào của `TestRules_OnePoisonedRule_T16`: ba luật chạy cạnh nhau. `lanh` bình thường, `nem-panic` cứ tính là `panic`, `qua-nang` cứ tính là hết giờ. Giá trị panic và lỗi đều là chuỗi `GIA-TRI-BI-MAT-7f3a`, đóng vai một mảnh log.

### Bước 1: lần chạy đầu (`internal/detect/scheduler.go` → `state.go`)

```go
// lanh: tính được → Commit
//   covered_until dời, last_run_at = last_ok_at = now(), error_since = NULL
//   lần chạy có bỏ nhóm ("một phần") thì last_ok_at đứng yên: nó là lần chạy TRỌN gần nhất

// qua-nang: *query.LimitError{Limit: LimitTime, Err: errors.New("GIA-TRI-…")}
f.LastError = kindTimeout          // "timeout": CHỮ CỦA MÃ, không phải err.Error()
// Release: timeouts = 1, error_since = coalesce(error_since, now()), mốc đứng

// nem-panic: recover() ở đầu goroutine
f := Failure{LastError: kindPanic, Crash: true}   // "panic"
// log ghi kiểu của giá trị ("string") và stack, không ghi giá trị
```

`Err` mang chuỗi bí mật nhưng không đường nào đưa nó vào bảng: `last_error` chỉ nhận một trong mười một hằng.

### Bước 2: hết giờ lần thứ ba

```text
qua-nang: timeouts 1 → 2 → 3  →  disabled_at = now(), log ERROR, không tự chạy lại
nem-panic: crashes 1 → lùi 5 phút → 30 phút → 6 giờ     (không bao giờ bị tắt hẳn)
lanh:      vẫn mỗi nhịp một lần
```

### Bước 3: đọc (`health.go`, `healthState`)

Một luật có thể đúng nhiều điều cùng lúc (tạm dừng **và** đang hỏng), nên thứ tự xét là một phần của thiết kế: cái đầu tiên đúng thắng.

```go
switch {
case mode == ModeDraft:      return HealthDraft
case mode == ModePaused:     return HealthPaused
case !h.DisabledAt.IsZero(): return HealthDisabled   // qua-nang dừng ở đây
case !h.ErrorSince.IsZero(): return HealthBroken     // nem-panic dừng ở đây
case h.LastRun.IsZero():     return HealthNeverRan
case …PartialAt trong 24 giờ: return HealthPartial
case …30 ngày không khớp:    return HealthSilent
}
return HealthOK                                      // lanh
```

Hàm này không đọc database, không đọc đồng hồ (`now` là tham số), nên `TestHealthState` phủ hết mười ba tình huống trong một phần nghìn giây.

`qua-nang` và `nem-panic` còn nhận thêm một khoảng hở **chưa có dòng nào trong bảng**: từ mốc đang đứng tới bây giờ, `kind = "broken"`. Khoảng hở ghi sẵn (`rule_gaps`) chỉ được ghi khi luật chạy, mà luật này đang không chạy.

### Bước 4: báo động

Sức khoẻ là thứ phải đi hỏi. Người trực không hỏi thì vẫn có sự cố:

```text
rule-disabled:qua-nang  (gấp)  … đã bị ngắt … (timeout)
rule-late:nem-panic            … chậm 20m …; lỗi gần nhất: panic
```

### Tỉ lệ và cỡ mẫu

`TestRules_HealthCounts` ghi bốn tín hiệu, hai cái không có giá trị thực thể nào:

```go
matches = 4, empty_entities = 2      → "empty_entity": {"ratio": 0.5, "sample": 4}
matches = 0                          → không có ô "empty_entity"
```

"100% thực thể rỗng" của **một** tín hiệu và của một vạn tín hiệu là hai chuyện khác nhau. Đưa tỉ lệ mà không đưa cỡ mẫu là mời người đọc kết luận từ một điểm.

## 3. Khái niệm Go mới

### `omitzero`: bỏ giá trị zero, kể cả struct

`time.Time` là struct. `omitempty` không coi struct nào là "rỗng":

```go
json.Marshal(struct {
	A time.Time `json:"a,omitempty"`
	B time.Time `json:"b,omitzero"`
}{})
// → {"a":"0001-01-01T00:00:00Z"}     A vẫn hiện, một ngày vô nghĩa; B biến mất
```

`omitzero` (Go 1.24) hỏi `IsZero()` nếu kiểu có, không thì so với giá trị zero. So với TypeScript: `JSON.stringify` bỏ `undefined` nhưng giữ `null` và `0`; Go không có `undefined`, nên phải nói bằng thẻ.

### Danh sách đóng

```go
const (
	kindTimeout = "timeout"
	kindPanic   = "panic"
	…
)
```

Go không có union `"timeout" | "panic"` của TypeScript. Thứ giữ danh sách đóng là **chỗ ghi**: mọi đường đều gán một hằng, không đường nào gán `err.Error()`.

Chiều đọc thì ngược lại, phải chịu được giá trị chưa biết:

```go
func gapCause(reason string) string {
	switch reason {
	case reasonPaused:              return causePaused
	case reasonCatchUp, reasonTooOld, contract.ReasonEventsLost, contract.ReasonAlertLost: return causeLate // hai cái sau từ 3B
	case contract.ReasonMatcherPanic, contract.ReasonMatcherCPU: return causeBroken                        // từ 3B (bài 3B/28)
	}
	return causeCut   // lý do mới ai đó thêm mà quên xếp: tính là "bị cắt", không biến mất
}
```

## 4. Vì sao không làm cách khác

- **Cột `last_error` chứa thông điệp lỗi.** Gỡ lỗi sướng hơn, nhưng lỗi của ClickHouse hay chép lại một đoạn dữ liệu, và cột này ai có `rules.read` cũng xem. Chi tiết ở log của `jobs`.
- **Tính trạng thái rồi ghi vào một cột `state`.** "Một phần trong 24 giờ" và "30 ngày không khớp" đổi theo thời gian mà không có sự kiện nào xảy ra: phải có việc nền cập nhật, và `jobs` chết thì cột đứng ở `ok`. Tính lúc đọc thì không.
- **Tắt hẳn luật sau ba lần panic.** ADR-0041 đã chọn lùi dần, vì một lần sập có thể do máy chứ không do luật. Cái mất: luật panic hiện `broken` chứ không `disabled`, và thử lại 6 giờ một lần.
- **Ghi số liệu sức khoẻ bằng một câu riêng sau khi dời mốc.** Chết giữa hai câu thì mốc đã đi mà sức khoẻ còn "hỏng". Ghi trong cùng câu, cùng giao dịch.

Một điều vẫn phải tự nhìn: `jobs` chết hẳn thì không ai ghi gì, và mọi luật giữ trạng thái cũ. `last_run_at` cũ là dấu hiệu; báo động cho chuyện đó nằm ở chỗ khác (không có nhịp của `jobs`).

## 5. Thử phá

Đã chạy cả mười hai, rồi trả mã về như cũ.

| Phá | Test đỏ |
|---|---|
| xét `broken` trước `disabled` | `TestHealthState` |
| luật vừa viết, chưa khớp, bị gọi là im | `TestHealthState` |
| không mở quãng `broken` | `TestRules_OnePoisonedRule_T16` |
| trả quyền kèm lỗi mà không ghi `error_since` | `TestRules_HealthCounts` |
| chạy được mà không xoá `error_since` | `TestRules_HealthCounts` |
| "một phần" chỉ theo `Limited`, quên khoảng hở bị cắt | `TestRules_HealthCounts` |
| không đếm thực thể rỗng | `TestRules_HealthCounts` |
| đếm cả tín hiệu ghi lại | `TestRules_HealthCounts` |
| luật `stats` không đánh dấu thực thể rỗng | `TestRules_HealthCounts` |
| luật từng sự kiện không đánh dấu | `TestRule_Evaluate_Instant_MarksEmptyEntity` |
| phiên bản mới giữ số đếm cũ | `TestRules_HealthCounts` |
| đưa tỉ lệ khi cỡ mẫu bằng 0 | `TestRules_Read` |

## 6. Tự kiểm

1. Luật đang tạm dừng, lần chạy cuối trước đó bị lỗi. `state` là gì?
2. Vì sao luật lọc theo `entity: [src_endpoint.ip]` mà `empty_entity.ratio` gần 1 là đáng sửa, dù luật vẫn `ok`?
3. Một tín hiệu được ghi lại vì số đếm gấp đôi. `matches` tăng không?
4. Vì sao đăng ký phiên bản mới xoá `error_since` nhưng giữ `last_match_at`?

<details>
<summary>Đáp án</summary>

1. `paused`: nó đứng trước `broken` trong thứ tự xét, và điều người đọc cần biết trước là luật không chạy.
2. Log không có trường đó (parser không điền, hay nguồn không gửi). Mọi tín hiệu "không rõ ai", cảnh báo không gộp được theo máy và thời gian nguội không áp.
3. Không. Chỉ tín hiệu **mới** được đếm; nếu không, một đợt kéo dài tự làm số khớp phồng lên.
4. Lỗi là chuyện của câu cũ; câu mới chưa chạy nên chưa hỏng. "Lâu chưa khớp" hỏi về luật như một mối canh: vừa sửa một chữ mà quên lần khớp hôm qua thì luật bị gọi là im oan.

</details>
