# 28b. Đánh dấu "đếm thiếu": hai bên tới trước sau đều được

## Ticket này làm gì

Luật tức thời chạm trần tín hiệu thì `matcher` bỏ bớt lần khớp ([bài 28](28-recover-quanh-tung-luat.md)), nên số sự kiện trên cảnh báo thấp hơn sự thật. Giờ cảnh báo đó mang dấu "số sự kiện có thể thiếu: luật chạm trần tín hiệu" trên trang web, trong API (`count_incomplete`) và trong tin báo (ADR-0055, nợ TD-91).

```bash
make lab-up
rtk proxy go test -race -count=1 -tags integration ./internal/detect/ -run 'TestRealtime_CountIncomplete' -v
```

Hai bài xanh: `TestRealtime_CountIncomplete_INV10` (bản tin tới trước, tới sau, và `matcher` bản cũ) và `TestRealtime_CountIncompleteRace_INV10` (hai bản `jobs` chạy chen nhau).

## Đi theo một đầu vào

Luật `a` có cửa sổ 5 phút, thời gian nguội 1 giờ. `an` khớp lúc 09:00, `xa` khớp lúc 06:00. Trong phút đang ngập, `matcher` bỏ một sự kiện có giờ 09:00 và gửi bản tin "bị cắt".

**Ở `matcher`** (`breaker.admit` trong `internal/match/breaker.go`): nhánh bỏ giữ thêm hai mốc giờ sự kiện của phút đó.

```go
if m.dropped == 0 {                              // lần bỏ đầu của phút → vào
    m.first = b.received
    m.eventFrom, m.eventTo = row.Time, row.Time  // cả hai = 09:00
}
m.dropped++                                      // 0 → 1
// …
if row.Time.Before(m.eventFrom) {                // không
    m.eventFrom = row.Time
}
```

Không giữ thực thể nào: đúng lúc bị dội thì danh sách thực thể là thứ phình ra. `reports()` chép hai mốc vào `event_from`, `event_to`.

**Ở `jobs`, phía bản tin** (`Realtime.report` trong `internal/detect/report.go`):

```go
tx.Exec(ctx, lockState, r.RuleID)            // khoá dòng rule_state của luật "a"
// …
err := tx.QueryRow(ctx, insertMatcherGap, …).
    Scan(&storedFrom, &storedTo, &widened)   // khoảng hở mới: 09:00, 09:00, widened = true
if widened {
    marked, err := alert.NewStore(tx).MarkIncomplete(ctx, r.RuleID, *storedFrom, *storedTo)
```

`MarkIncomplete` so quãng bị bỏ với **quãng phủ** của từng cảnh báo. Thời gian nguội 1 giờ là 12 cửa sổ, nên:

| Cảnh báo | Cửa sổ | Quãng phủ | Giao với [09:00, 09:00] | Dấu |
|---|---|---|---|---|
| `an` | [09:00, 09:05) | [08:00, 10:05) | có | bật |
| `xa` | [06:00, 06:05) | [05:00, 07:05) | không | không |

**Ở `jobs`, phía tín hiệu** (`PostgresState.record` trong `internal/detect/state.go`): nếu bản tin tới **trước**, lúc trên chưa có cảnh báo nào để đánh dấu. Vì vậy lúc ghi cảnh báo phải tự nhìn ngược lại:

```go
if f.Additive {                              // luật tức thời → vào
    instant = append(instant, id.String())
}
// …
alerts.MarkFromGaps(ctx, instant)            // so với các khoảng hở đã cất
// …
changed, err := alerts.ByID(ctx, told)       // đọc SAU khi đánh dấu, nên tin báo cũng mang dấu
```

Nếu bản tin tới **sau**, tin báo đã xếp vào hộp thư chờ không đổi: đó là nợ TD-101.

Sau đó `matcher` bỏ thêm một sự kiện giờ 06:00 trong cùng phút nhận. Câu chèn gặp khoá cũ, `least(09:00, 06:00) = 06:00`, `widened = true`, và `xa` được bật dấu. Gửi lại đúng bản tin đó: `widened = false`, không câu đánh dấu nào chạy.

## Khái niệm mới

### `old` và `new` trong `RETURNING`: biết upsert có đổi gì không

`widened` không phải tính trong Go. PostgreSQL 18 cho `RETURNING` đọc cả dòng trước và sau câu ([bài giai đoạn 2, 27](../giai-doan-2/27-cte-mot-cau.md)):

```sql
ON CONFLICT (…) DO UPDATE SET event_from = least(g.event_from, excluded.event_from), …
RETURNING new.event_from, new.event_to,
    old.event_from IS DISTINCT FROM new.event_from OR old.event_to IS DISTINCT FROM new.event_to
```

Chèn mới thì `old.*` là `NULL`, và `IS DISTINCT FROM` coi `NULL` khác một giá trị (`<>` thì trả `NULL`). `least` và `greatest` bỏ qua `NULL`, nên bản tin không có quãng không xoá quãng đã cất.

### Khoá một dòng để hai việc không cùng "chưa thấy"

Hai giao dịch chạy song song ở mức `READ COMMITTED` không thấy dòng chưa commit của nhau. Bản tin đánh dấu "những cảnh báo đã có", bên tín hiệu đánh dấu "theo khoảng hở đã có": chen đúng lúc thì cả hai cùng thấy rỗng. Cả hai lấy `SELECT … FOR UPDATE` trên **cùng một dòng** `rule_state`, nên bên sau chỉ chạy câu của nó khi bên trước đã commit. Dòng đó không chứa gì liên quan tới việc đánh dấu; nó chỉ là chỗ xếp hàng.

So với NestJS: một `Mutex` trong tiến trình không làm được việc này, vì hai bên là hai tiến trình `jobs`.

### `tstzmultirange`: gộp nhiều quãng rồi hỏi một lần

`MarkFromGaps` cần "cảnh báo này có giao với **quãng bị bỏ nào đó** không". Viết tự nhiên là `EXISTS (SELECT FROM rule_gaps WHERE …)`. Đo ngày 30/12/2026 với 500 cảnh báo và 10.000 khoảng hở: 6 tới 13 giây, vì mỗi cặp phải tính lại quãng phủ, và chỉ mục thêm vào không được dùng.

```sql
WITH gaps AS MATERIALIZED (
    SELECT g.rule_id, range_agg(tstzrange(g.event_from, g.event_to, '[]')) AS dropped
    FROM siem.rule_gaps AS g … GROUP BY g.rule_id)
UPDATE siem.alerts AS a … FROM gaps WHERE … AND gaps.dropped && <quãng phủ>
```

`range_agg` gộp mọi quãng thành một giá trị kiểu `tstzmultirange` (các quãng rời nhau, đã xếp), và `&&` hỏi "có giao không" một lần cho mỗi cảnh báo. Cùng dữ liệu: dưới 100 ms. [Bài 28 của giai đoạn 2](../giai-doan-2/28-tstzrange.md) đã giới thiệu `tstzrange`; `'[]'` là kín hai đầu, mặc định là `[)`.

## Vì sao không làm cách khác

**So quãng bị bỏ với đúng cửa sổ của cảnh báo** (`window_start`, `window_end`). Gọn hơn nhiều, nhưng một cảnh báo còn nhận các cửa sổ gộp vào trong thời gian nguội. Dội log suốt một giờ thì cảnh báo mở lúc 09:00 nhận sự kiện tới hơn 10:00, mà cửa sổ của nó dừng ở 09:05: phần thiếu nhiều nhất lại là phần không được đánh dấu.

**Hãm bản tin ở `matcher`** (gửi 5 giây một lần) để `jobs` đỡ việc. `matcher` commit offset sau mỗi lô; nó chết khi còn giữ một bản tin chưa gửi thì khoảng hở đó mất luôn. Nên `jobs` gộp ở phía đọc (`mergeTruncated`): không mất gì, và càng tồn thì lô càng to, gộp càng nhiều.

## Thử phá

1. Trong `record`, bỏ lời gọi `MarkFromGaps`. `TestRealtime_CountIncomplete_INV10` đỏ ở "bản tin tới trước" (cả cảnh báo lẫn tin báo không mang dấu) và ở "cảnh báo mở trong quãng đã nới".
2. Trong `internal/alert/incomplete.go`, đổi `reach` thành `tstzrange(a.window_start, a.window_end)`. `TestAlert_MarkIncomplete` đỏ, và `TestAlert_MarkIncompleteReach_INV10` đỏ ở bốn ca có thời gian nguội.
3. Trong `report`, bỏ câu `lockState`. **Không bài nào đỏ.** Bỏ thêm câu `createRealtimeState` thì `TestRealtime_CountIncompleteRace_INV10` mới đỏ. Lý do: `CommitMatched` đã `UPDATE` dòng `rule_state` trước khi ghi cảnh báo, và `INSERT … ON CONFLICT DO NOTHING` gặp một dòng đang bị giao dịch khác sửa thì đứng chờ. Khoá tường minh đang là lớp thứ hai; giữ nó để việc đổi thứ tự câu ở `CommitMatched` không mở lại cuộc đua mà không bài nào thấy.

## Tự kiểm

1. Vì sao quãng bị bỏ tính theo giờ sự kiện, không dùng luôn `from_time`, `to_time` có sẵn của khoảng hở?

<details><summary>Đáp án</summary>

`from_time`, `to_time` là giờ kho nhận, còn cửa sổ cảnh báo là giờ sự kiện. Máy gửi bù log của hôm qua thì hai giờ cách nhau cả ngày. Tệ hơn: 1.000 tín hiệu đầu của một phút nhận đi hết rồi mới bỏ, nên so bằng giờ nhận của tín hiệu thì quãng của cảnh báo kết thúc trước khi khoảng hở bắt đầu.
</details>

2. Kẻ tấn công khai giờ sự kiện tuỳ ý trong log. Họ làm cảnh báo **mất** dấu được không?

<details><summary>Đáp án</summary>

Không. Giờ sự kiện chỉ làm quãng đã cất rộng ra (`least`, `greatest`), và dấu chỉ bật. Họ chỉ làm được nhiều cảnh báo bị đánh dấu thừa. `normalizer` cũng đã kẹp giờ sự kiện trong [giờ nhận − 365 ngày, giờ nhận + 15 phút].
</details>

3. `jobs` chết sau khi commit khoảng hở mà trước khi commit offset Kafka. Đọc lại thì sao?

<details><summary>Đáp án</summary>

Khoảng hở và dấu nằm cùng một giao dịch, nên đã có cả hai. Đọc lại: câu upsert không đổi gì, `widened = false`.
</details>
