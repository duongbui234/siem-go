# Bài 37: Chạy thử và chạy thật là một

## 1. Ticket này làm gì

Viết luật xong thì câu đầu tiên là: **bật lên thì mỗi ngày nó kêu mấy lần?** Giờ hỏi được, trên log của tối đa 30 ngày qua:

```bash
curl -sk -H "Authorization: Bearer $KEY" \
  -d '{"days": 3}' https://127.0.0.1:8443/v1/rules/do-mat-khau/test
# 202, Location: /v1/searches/<mã>
```

Lần thử là một **câu tìm loại `backtest`**: chạy nền, có tiến độ, huỷ được, chỉ thấy đúng nguồn bạn được xem. Nó không ghi tín hiệu, cảnh báo, tin gửi đi hay số lần chặn nào. Muốn thử bản nháp chưa lưu thì gửi thêm `"source": "<YAML>"`.

Cái khó không phải là chạy câu trên log cũ. Cái khó là con số phải **giống** con số sẽ ra khi chạy thật. Nếu viết riêng một bộ tính cho "chạy thử" thì sớm muộn hai bên lệch nhau, và người viết luật tin một con số sai.

```bash
go test -count=1 -run Backtest -v ./internal/detect/
go test -count=1 -tags integration -run Backtest_SameAsLive -v ./internal/detect/   # cần lab
# --- PASS: TestBacktest_SameAsLive/do-mat-khau
# --- PASS: TestBacktest_SameAsLive/moi-lan
go test -count=1 -tags integration -run Search_Backtest -v ./internal/search/       # cần lab
```

## 2. Đi theo một đầu vào

Đầu vào của `TestBacktest_Days`. Người bấm ở giờ Hà Nội, bấm lúc 12:00 ngày 25/12, thử 3 ngày. Luật: đăng nhập hỏng, `where lan >= 2`, `window: 5m`, `step: 5m`, `cooldown: 1h`.

```text
23/12 01:00  10.0.0.1  3 lần      ← theo UTC là 18:00 ngày 22
25/12 09:00  10.0.0.1  2 lần
25/12 09:05  10.0.0.1  2 lần
25/12 10:00  10.0.0.2  2 lần
```

### Bước 1: api đặt câu (`internal/api/ruledesk.go` → `internal/search/backtest.go`)

```go
job, _ := json.Marshal(detect.BacktestJob{RuleID: id, Source: source})  // source = tệp YAML được thử
searches.CreateBacktest(ctx, who, search.Backtest{Rule: id, Days: 3, Job: job, …}, from)
// Earliest = time.Date(2026, 12, 25-(3-1), 0,0,0,0, Hà Nội)  → 23/12 00:00
// Latest   = lúc bấm                                        → 25/12 12:00
// ghi một dòng searches: kind='backtest', state='queued', params={rule, job, warnings}
```

Gói `search` không biết luật là gì. Với nó `Job` chỉ là một khúc JSON (`json.RawMessage`) để đưa cho một hàm mà `internal/app` đã nối vào:

```go
Backtest: detect.NewBacktester(kept, db).Run,   // app/targets.go
```

### Bước 2: tìm cửa sổ cần tính (`internal/detect/backtest.go`, `starts`)

```go
steps := events.TouchedWindows(ctx, filter, ingest, in.From, r.step())  // MỘT câu cho cả ba ngày
// → [23/12 01:00, 25/12 09:00, 25/12 09:05, 25/12 10:00]
covering(r, steps)   // đúng hàm jobs dùng; window = step nên ra y nguyên
```

Ngày 24 không có sự kiện nào khớp nên không tốn câu nào.

### Bước 3: tính từng ngày, mới nhất trước

```go
for day := midnight(r.To…); !day.Before(first); day = day.AddDate(0, 0, -1) {
	i, _ := slices.BinarySearchFunc(starts, day, time.Time.Compare)
	for _, start := range starts[i:] {             // các cửa sổ của ngày này
		got, err := w.one(bounded, rule, start)    // gọi đúng w.windows / w.matched của jobs
		today.add(rule, got)
	}
	starts = starts[:i]                            // phần còn lại là các ngày cũ hơn
}
// lượt 1: day=25/12, i=1 → tính 09:00, 09:05, 10:00 → today: signals=3; starts còn [23/12 01:00]
// lượt 2: day=24/12, i=1 → starts[1:] rỗng         → today: signals=0
// lượt 3: day=23/12, i=0 → tính 01:00              → today: signals=1
```

Nhánh hết giờ và nhánh chạm trần không chạy ở ví dụ này. Nếu hết 5 phút giữa ngày 24 thì ngày 24 **bị bỏ cả**, trả ngày 25 kèm cờ `backtest-time`.

### Bước 4: quyết cảnh báo, cũ nhất trước (`newAlerts`)

```go
alert.SortByWindow(firings)        // 23/12 01:00, 25/12 09:00, 25/12 09:05, 25/12 10:00
for _, f := range firings {
	if f.Exception != uuid.Nil { continue }            // không có ngoại lệ ở ví dụ này
	if alert.Decide(f, own, live) < 0 {                // đúng hàm quyết định của jobs
		live = append(live, alert.NewCandidate(own, f))
		out[ngày của f.WindowStart]++
	}
}
// 23/12 01:00 .1 → mới        out[23]=1
// 25/12 09:00 .1 → mới (cái ngày 23 đã nguội từ lâu)   out[25]=1
// 25/12 09:05 .1 → còn nguội → gộp, không đếm
// 25/12 10:00 .2 → thực thể khác → mới                 out[25]=2
```

### Kết quả

```text
day         signals  entities  suppressed  alerts
2026-12-23        1         1           0       1
2026-12-24        0         0           0       0
2026-12-25        3         2           0       2
```

Ba tín hiệu nhưng hai cảnh báo: đó là con số bạn cần biết trước khi bật.

## 3. Khái niệm Go mới

### `break` có nhãn

```go
days:
	for day := …; … {
		for _, start := range starts[i:] {
			switch {
			case bounded.Err() != nil:
				cut(query.FlagBacktestTime)
				break days        // thoát CẢ HAI vòng
			}
		}
		done = append(done, today)   // ngày dở không bao giờ tới được dòng này
	}
```

`break` trần ở đây chỉ thoát `switch`, không thoát vòng nào: đó là chỗ người mới hay sai. JavaScript cũng có nhãn (`days: for (…) { break days; }`) nhưng ít ai dùng, và `break` trong `switch` của JS cũng chỉ thoát `switch`.

### `AddDate` đi theo lịch, `Add` đi theo đồng hồ

```go
day = day.AddDate(0, 0, -1)            // 0 giờ hôm trước, theo múi giờ của day
day = day.Add(-24 * time.Hour)         // lùi đúng 24 giờ: sai ở ngày đổi giờ mùa hè (dài 23 hay 25 giờ)
time.Date(2026, 12, 1-3, 0,0,0,0, loc) // ngày -2 của tháng 12 → tự thành 28/11
```

Giống `new Date(2026, 11, -2)` trong JS. Việt Nam không đổi giờ, nhưng múi giờ là của người bấm.

### Trường là hàm

```go
type Backtester struct {
	Events     EventStore
	Exceptions func(ctx context.Context, ruleID string, at time.Time) ([]Exception, error)
}
```

`NewBacktester` gắn hàm đọc PostgreSQL; test gắn một hàm trả slice có sẵn. Không cần khai interface một phương thức. So với NestJS: đây là tiêm một provider, nhưng "provider" chỉ là một hàm và "container" là vài dòng trong `app`.

## 4. Vì sao không làm cách khác

- **Một câu ClickHouse riêng gom theo ngày.** Nhanh hơn nhiều, nhưng là bộ tính thứ hai: cửa sổ gối nhau, ngoại lệ, nguội, "ít hơn N" đều phải viết lại và sẽ lệch dần. Cái mất của cách đã chọn: một câu cho mỗi cửa sổ, nên luật khớp dày trên log lớn có thể hết 5 phút trước khi đủ 30 ngày (TD-56).
- **Chạy jobs thật trên bảng tạm.** Phải dựng lại cả tín hiệu, cảnh báo, tin gửi đi, rồi dọn; sót một đường là người trực nhận cảnh báo giả.
- **`search` import `detect`.** Chiều phụ thuộc bị khoá (`search` là hàng chờ chung). Đưa hàm vào qua `Config` giữ được điều đó.
- **Trả số của ngày đang dở.** "Ngày 24: 3 cảnh báo" trong khi mới tính nửa ngày là số sai mà trông như đúng.
- **Ngoại lệ theo đúng lịch sử** (ngày nào dùng ngoại lệ của ngày đó). Câu người ta hỏi là "bật **bây giờ** thì sao", nên dùng ngoại lệ đang bật lúc bấm.

Khoá điều "hai bên là một" bằng **một** bài: `TestBacktest_SameAsLive` cho `jobs` chạy thật trên ba ngày log, rồi thử cùng tệp luật trên cùng log và so từng ngày. Ai sửa đường chạy thật mà quên đường thử thì bài này đỏ.

## 5. Thử phá

Đã chạy, rồi trả mã về như cũ.

| Phá | Test đỏ |
|---|---|
| luật "ít hơn N" tính cả cửa sổ chưa đóng | `TestBacktest_ClosedWindowsOnly` |
| lần khớp bị ngoại lệ chặn vẫn thành cảnh báo | `TestBacktest_Days` |
| không áp ngoại lệ cho luật `stats` | `TestBacktest_Days` |
| hết giờ vẫn tính tiếp | `TestBacktest_StopsAtADayBoundary` |
| bỏ trần số lần khớp | `TestBacktest_StopsAtADayBoundary` |
| chia ngày theo UTC | `TestBacktest_Days` |
| mỗi lần khớp một cảnh báo (bỏ thời gian nguội) | `TestBacktest_Days` |
| đọc cả nguồn người bấm không được xem | `TestBacktest_Days` |
| đếm cả tín hiệu | `TestSearch_Backtest` |
| `Sources.Allows` quên `SkipsFindings` | `TestSources_Findings_Nano16` |
| kho quên `SkipsFindings` | `TestSourcesCondition` |
| không đòi `events.search` | `TestRules_TestNeedsSearch_T56` |
| quên nhắc luật mới ghi nhận | `TestRules_Test` |
| lần thử lẫn vào "câu gần đây" | `TestSearch_Backtest` |
| huỷ không tới bộ tính | `TestSearch_BacktestCanceled` |

Hai phép phá (kho quên `SkipsFindings`, huỷ không tới bộ tính) lần đầu **sống**: test vẫn xanh. Phải sửa test cho chặt hơn rồi chúng mới đỏ.

Test cũng lôi ra một lỗi thật: người chỉ được xem một nguồn vẫn **thấy tín hiệu** làm từ nguồn đó dù câu đã "trừ `findings`". Cùng gốc đó, số đếm lại của cảnh báo đã đóng (ticket 32) đếm luôn cả tín hiệu. Cả hai sửa trong ticket này: `Sources.Without` và `countedSources`; `TestRule_Recount_ClosedSkipsSignals` canh chỗ đếm lại.

## 6. Tự kiểm

1. Vì sao tính ngày **mới** nhất trước, nhưng quyết cảnh báo từ lần khớp **cũ** nhất?
2. Sáng nay bạn thêm ngoại lệ cho máy quét. Lần thử 30 ngày ra ít cảnh báo hơn số thật của tuần trước. Lỗi?
3. Người chỉ được xem nguồn `web` thử một luật, ra 0. Chạy thật có 12 cảnh báo. Lỗi?
4. Người trực đóng sớm một cảnh báo là "đúng là tấn công", máy đó tấn công tiếp. Số thử và số thật khác nhau thế nào?

<details>
<summary>Đáp án</summary>

1. Phải dừng giữa chừng thì những ngày còn lại là những ngày đáng xem nhất. Còn gộp và nguội chỉ đúng khi đi theo thời gian: cảnh báo trước quyết định lần sau.
2. Không. Lần thử dùng ngoại lệ đang bật **lúc bấm**, trả lời câu "bật bây giờ thì sao".
3. Không. Lần thử đọc đúng những nguồn người bấm được xem; `jobs` đọc mọi nguồn. Cho đọc rộng hơn thì thử luật thành đường xem log ngoài quyền.
4. Chạy thật tạo cảnh báo **mới** cho lần khớp sau lúc đóng (hết nguội ngay). Lần thử không biết ai đóng gì, chỉ gộp theo thời gian nguội, nên số thật có thể **nhiều hơn** số thử.

</details>
