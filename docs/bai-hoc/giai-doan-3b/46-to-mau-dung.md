# Bài 46: Tô màu đúng, độ phủ tính từ luật đang chạy và trường đã thấy

## 1. Ticket này làm gì

Trang `/coverage` tô một kỹ thuật ATT&CK chỉ khi có luật đang chạy **và** log luật đó cần đã tới trong 24 giờ. Có luật mà thiếu log thì gạch chéo "có luật, không có dữ liệu". Kèm theo là bảng kênh Windows mà luật đọc (kênh nào collector chưa thu thì hiện "không thấy") và hai trang dashboard Mạng, Windows.

```sh
go test -race -run 'TestCompute' ./internal/coverage/
go test -tags integration -run 'TestCoverage_SilentSource' ./internal/coverage/   # cần lab (make lab-up)
```

`TestCoverage_SilentSource` làm đúng phép "kiểm nhanh" của ticket: nguồn Windows gửi một tiến trình thì T1105 có phủ; đẩy `last_seen` lùi 25 giờ thì T1105 thành `no_data`, và kênh Sysmon mất giờ thấy lần cuối.

## 2. Đi theo một đầu vào

Đầu vào: một nhóm sự kiện mà việc `field-seen` đã ghi (máy Windows gửi Sysmon), và một luật cần kênh PowerShell, thứ máy đó không gửi.

```go
// internal/coverage/compute_test.go
ps := coverage.Group{SourceID: "win", Parser: "windows", Class: 1007,
	Channel: "Microsoft-Windows-Sysmon/Operational",
	Fields:  []string{"process.cmd_line", "unmapped.Channel", "unmapped.EventID"}}
rule(t, "ps4104", `unmapped.Channel="Microsoft-Windows-PowerShell/Operational" unmapped.EventID=4104`,
	[]string{"T1059.001"}, nil)
```

```go
// internal/coverage/compute.go, hàm satisfies
for _, name := range r.Requires {                    // nil → vòng không chạy
	// …
}
known := map[string]string{"source_id": g.SourceID}  // {"source_id": "win"}
if g.Channel != "" {
	known[channelField] = g.Channel                  // thêm "unmapped.Channel": "…Sysmon/Operational"
}
return r.Plan.CanMatch(query.Group{
	Class: g.Class, Parser: g.Parser,                // 1007, "windows"
	Value: func(name string) (string, bool) {        // "giá trị cả nhóm cùng mang"
		v, ok := known[name]
		return v, ok
	},
	Has: func(name string) bool { return has[name] },
})
```

`CanMatch` đi trên cây của bộ lọc và trả ba giá trị, không phải hai:

```go
// internal/query/canmatch.go, hàm leafTruth, cho lá unmapped.Channel="…PowerShell/Operational"
row := &Row{extra: make([][]string, len(p.Extra))}   // một dòng rỗng
if v, ok := p.known(f, g); ok {                      // hỏi g.Value("unmapped.Channel") → "…Sysmon/Operational", true
	row.put(f, v)                                    // dòng chỉ có đúng giá trị đã biết
} else {
	// …                                                nhánh này không chạy: giá trị đã biết
}
if match(e, row) {                                   // "…Sysmon…" = "…PowerShell…" → sai
	return always
}
return never                                         // cả nhóm không có sự kiện nào khớp được lá này
```

Nút `And` lấy `min` của các vế, nên chỉ một vế `never` là cả luật `never` trên nhóm này: `HasData` vẫn `false`. Trong `Compute`, luật mang `T1059.001` nên được tính cả cho `T1059`, và cả hai thành `no_data`.

Đổi luật thành `unmapped.Channel="microsoft-windows-sysmon/operational" unmapped.EventID=1` thì:

- lá `Channel`: giá trị đã biết, phép `=` gập A–Z → `always`;
- lá `EventID`: nhóm **có** trường đó nhưng không biết giá trị → `maybe`;
- `min(always, maybe) = maybe`, khác `never` → `HasData = true` → `covered`.

`maybe` là chỗ trang cố ý lạc quan: nó chỉ nói "trường từng tới", không nói `EventID=1` từng xuất hiện.

Nhóm lấy từ đâu? Việc `field-seen` của `jobs` (`internal/coverage/job.go`) chạy năm phút một lần. Ví dụ giờ kho là 09:00, mốc lượt trước là 08:54:

```go
end := now.Add(-ingestLag)         // 08:59: chừa một phút cho INSERT đang dở
from := old.Until                  // 08:54
if from.Before(end.Add(-Window)) { // 08:54 không cũ hơn 24 giờ → không vào nhánh này
	from = end.Add(-Window)
}
to := from.Add(maxSlice)           // 09:54
if to.After(end) {
	to = end                       // 08:59 → đọc đúng [08:54, 08:59)
}
// …
return outcome(report, to.Before(end)), report, nil // Again=false: đã đuổi kịp
```

Mới cài thì chưa có mốc: `from` là 24 giờ trước, mỗi lượt đọc một giờ và `Again=true` cho tới khi đuổi kịp. Trong lúc đó `Snapshot.Fresh` sai và trang ghi "Chưa đo", không tô màu nào.

## 3. Khái niệm Go mới

### Nhúng struct để mang dữ liệu đi kèm

```go
type TechniqueState struct {
	Technique          // nhúng: không đặt tên trường
	State State
	Rules []RuleState
}

t.ID, t.Name, t.Tactics // đọc thẳng, như thể khai trong TechniqueState
t.Technique.ID          // cũng được
```

Trong TypeScript gần nhất là `interface TechniqueState extends Technique`. Khác ở chỗ Go vẫn là **một trường chứa một struct**, nên khi dựng phải gọi tên nó: `TechniqueState{Technique: t, State: None}`.

### Nhúng con trỏ làm bộ chuyển, và đè một phương thức

`coverage.Warehouse` cần `Now` và `FieldsSeen` trả `[]coverage.Group`. `storage.Events` có `Now` đúng chữ ký, còn `FieldsSeen` trả `[]storage.SeenGroup` (hai gói không import nhau).

```go
// internal/app/jobs.go
type seenWarehouse struct{ *storage.Events } // Now được "đẩy lên" từ Events

func (w seenWarehouse) FieldsSeen(ctx context.Context, ingest query.TimeRange) ([]coverage.Group, error) {
	groups, err := w.Events.FieldsSeen(ctx, ingest) // gọi bản gốc, phải nêu tên Events
	// …
		out[i] = coverage.Group(g)                  // hai struct cùng trường, cùng thứ tự → đổi kiểu được
}
```

Phương thức khai ở `seenWarehouse` nằm nông hơn bản của `Events` nên thắng. Đây **không** phải ghi đè kiểu class của TypeScript: nếu một phương thức của `Events` tự gọi `FieldsSeen`, nó gọi bản của chính nó, không bao giờ gọi bản của `seenWarehouse`. ([Bài 1/31](../giai-doan-1/31-slog-logvaluer.md) đã dùng nhúng interface để thay một phần của parser.)

### `pgx.ForEachRow` dùng lại biến đích

```go
_, err = pgx.ForEachRow(rows, []any{&g.SourceID, …, &g.Fields, &g.LastSeen}, func() error {
	row := g          // chép struct: chép cả đầu slice của Fields, chưa chép mảng
	out = append(out, row)
	g.Fields = nil    // bắt lượt Scan sau cấp mảng mới, không ghi đè mảng row đang giữ
	return nil
})
```

Cùng cái bẫy "slice dùng chung mảng" của [bài 0/16](../giai-doan-0/16-mang-va-slice.md), ở một chỗ khó thấy hơn.

## 4. Vì sao không làm cách khác

- **Đọc khoá của `unmapped` trong ClickHouse lúc mở trang.** Đo được 22 giây cho 10 triệu sự kiện. Đọc lát mới năm phút một lần tốn 0,14 giây cho 35.000 sự kiện, và trang chỉ đọc một bảng nhỏ ([ADR-0059](../../adr/0059-truong-da-thay-cho-trang-do-phu.md)).
- **Gom trường theo (nguồn, parser, lớp), bỏ kênh.** Máy Windows gửi Sysmon sẽ làm luật PowerShell "có dữ liệu", vì `unmapped.EventID` và `unmapped.Channel` đều có trong nhóm. Đúng ca TD-110 cần thấy. Cái giá: bảng phải giữ giá trị của `unmapped.Channel`, là chữ lấy từ log ([ADR-0067](../../adr/0067-kenh-windows-trong-truong-da-thay.md)).
- **Chạy thử từng luật trên kho 24 giờ.** Luật không kêu là chuyện bình thường; "không có kết quả" không phân biệt được "không có gì xảy ra" với "không có log".

## 5. Thử phá

1. Trong `satisfies`, xoá ba dòng thêm `known[channelField]`. `TestCompute/kênh_chưa_thu_thì_trường_cùng_tên_của_kênh_khác_không_tính` đỏ: `no_data` thành `covered`.
2. Trong `Compute`, thay `ids[parent] = true` bằng `_ = parent`. Hai ca đỏ: `T1059` thành `none` dù `T1059.001` có luật.
3. Trong `satisfies`, xoá đoạn `continue` cho trường không bao giờ thiếu. Ca "trường sự kiện nào cũng mang không cần thấy" đỏ: `covered` thành `no_data`, vì `field-seen` không ghi `source_id` hay `class_uid`.

## 6. Tự kiểm

1. Vì sao lát đọc dừng trước giờ kho một phút?
2. Một lượt `field-seen` lỗi giữa chừng thì mốc ra sao, và lượt sau đọc gì?
3. `NOT unmapped.OriginalFileName=*` trên nhóm không có trường đó trả `never`, `maybe` hay `always`?
4. Vì sao đọc `field_seen` hỏng thì trang ghi "chưa đo" thay vì tô mọi ô là "không có dữ liệu"?

<details><summary>Đáp án</summary>

1. Kho đóng dấu `ingest_time` lúc INSERT bắt đầu, còn dòng hiện ra lúc INSERT xong. Đọc sát giờ hiện tại thì sót những dòng đang ghi dở, và mốc đã qua chúng.
2. Mốc nằm trong báo cáo của lượt **tốt** cuối, lượt lỗi không đụng tới, nên lượt sau đọc lại đúng quãng đó. Ghi lại một quãng chỉ đẩy `last_seen`, không sinh dòng mới.
3. `always`: lá `=*` trên trường nhóm không có là `never`, và `NOT` lật thành `always`.
4. "Không có dữ liệu" là một khẳng định về log của bạn. Không đọc được bảng thì không có khẳng định nào để nói.

</details>
