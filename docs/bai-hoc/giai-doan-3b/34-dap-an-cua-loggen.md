# Bài 34: Đáp án của loggen

## 1. Ticket này làm gì

`loggen` có chín kịch bản tấn công, mỗi kịch bản kèm **đáp án**: luật nào phải kêu và chỉ ra thực thể nào. `make rules-check` chạy mọi luật đi kèm trên chín kịch bản và trên nhiễu nền, rồi in ba số cho từng luật: bắt đúng, bỏ sót, kêu nhầm.

```bash
make rules-check
# luật                       bắt đúng  bỏ sót  kêu nhầm  cỡ mẫu kêu nhầm
# dns-du-lieu-qua-ten-mien   20/20     0/20    0         292
# web-shell                  chưa đo   chưa đo 0         10579
# windows-tao-tai-khoan      20/20     0/20    chưa đo   0
```

Đây là số trên **log giả**. Người viết luật cũng là người viết kịch bản, nên `20/20` chỉ nói rằng parser, câu luật và đáp án còn khớp nhau. Nó không nói gì về tỉ lệ báo sai trên mạng thật.

Để loggen nói được chuyện với parser đi kèm, Sysmon của nó đổi từ JSON trong syslog sang đúng XML mà Windows phát ra ([`windows.go`](../../../internal/loggen/windows.go)). Vì vậy dòng Sysmon giờ phải đi vào một nguồn dùng parser `windows`.

## 2. Đi theo một đầu vào

Đợt `lsass-dump` với hạt giống 0:

```go
recs := sc.Build(scenarioStart, rand.New(rand.NewPCG(0, 0))) // 2 bản ghi Sysmon trên WS-009, người trang
sc.Answer(recs)
// [{Rule: "windows-lenh-dump-lsass", Entity: [WS-009 trang]},
//  {Rule: "windows-doc-lsass",       Entity: [WS-009]}]
```

Bản ghi thứ nhất là sự kiện mã 1 (tiến trình mới) với dòng lệnh `rundll32.exe …comsvcs.dll, MiniDump 603 …dmp full`; bản ghi thứ hai là mã 10, `rundll32.exe` mở `lsass.exe` với quyền `0x1fffff`.

`parseRecords` ([`scenarios_test.go`](../../../internal/rulesample/scenarios_test.go)) đưa chúng qua parser thật:

```go
for _, r := range records {
	if parser := r.Kind.Parser(); parser != "" { // KindSysmon → "windows"; tường lửa → "cef"
		lines[parser] = append(lines[parser], loggen.RFC5424{}.Encode(nil, r))
		// Encode thấy r.Kind.windowsXML() nên trả nguyên <Event>…</Event>, không header syslog
	}
}
// TrialShipped: mã 1  → class_uid=1007, process.cmd_line, user.name=trang
//               mã 10 → class_uid=0, unmapped.TargetImage=…\lsass.exe
```

Rồi `replay.alerts` chạy luật. Cả hai luật lsass là luật tức thời, nên đi qua `match.Set`, đúng thứ `matcher` dùng:

```go
for _, m := range p.realtime.Match(uint32(class), &row, nil) { // dòng 1 khớp luật dòng lệnh, dòng 2 khớp luật bộ nhớ
	out[alertKey(m.ID, entityOf(p.byID[m.ID], &row))] = true
}
// out = {"windows-lenh-dump-lsass WS-009 | trang", "windows-doc-lsass WS-009"}
```

`entityOf` bỏ `source_id` khỏi thực thể, vì nguồn do bên nhận đặt theo token (INV-03), `loggen` không biết.

Cuối cùng so hai tập:

```go
for _, d := range sc.Answer(records) {
	key := alertKey(d.Rule, d.Entity)
	if got[key] { // có: bắt đúng
		tl.caught++
		delete(got, key) // lấy ra khỏi got
	} else {
		t.Errorf("… bỏ sót %s", key)
	}
}
for key := range got { // còn lại là thứ kêu mà đáp án không đòi: kêu nhầm. Ở đợt này vòng rỗng.
	stats[keyRule(key)].wrong++
}
```

### Vì sao còn bài thứ hai, chạy `jobs` thật

Bảng ba số đếm **tập** (luật, thực thể). Nó không trả lời được "mỗi đợt có **đúng một** cảnh báo không": luật theo lịch dùng cửa sổ gối nhau, một đợt đạt ngưỡng ở mấy cửa sổ liền, và việc gộp chúng lại nằm ở PostgreSQL. `TestScenarios_OneAlertRightIP_NFR13` ([`scenarios_integration_test.go`](../../../internal/rulesample/scenarios_integration_test.go)) chạy `jobs` thật trên ClickHouse và PostgreSQL thật, rồi đếm cảnh báo:

```go
want[scenarioKey(d.Rule, d.Entity)] = 1 // mỗi dòng đáp án đúng một cảnh báo
// …
if diff := cmp.Diff(want, got); diff != "" { // got có thêm khoá nào, hay đếm 2, đều đỏ
```

## 3. Khái niệm Go: sinh ca thử từ dữ liệu bằng `t.Run`

`DefaultScenarios()` là một slice. Bài thử lặp trên nó và tạo mỗi phần tử một **bài con**:

```go
for _, sc := range DefaultScenarios() {
	t.Run(sc.Name, func(t *testing.T) { // t mới: hỏng ở đây chỉ hỏng bài con này
		t.Parallel()
		recs := runOnce(sc, time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC), 7)
		// …
	})
}
```

Tên bài con là tên kịch bản, nên chạy riêng được: `go test -run 'TestScenarios_SrcIP_NFR13/dns-exfil' ./internal/loggen/`.

Trong Jest bạn viết `it.each(scenarios)(…)`. Go không có cú pháp riêng: chỉ là một vòng `for` và một lời gọi hàm. Trước Go 1.22 phải viết thêm `sc := sc`, vì mọi closure dùng chung một biến lặp; giờ mỗi vòng có biến của nó.

Bẫy của ca thử sinh từ dữ liệu: thêm kịch bản thứ mười mà quên bảng `want`, thì `want[sc.Name]` trả `false` một cách lặng lẽ. Bài đếm trước:

```go
if len(want) != len(DefaultScenarios()) {
	t.Fatalf("bảng muốn có %d kịch bản, DefaultScenarios có %d", len(want), len(DefaultScenarios()))
}
```

## 4. Vì sao không làm cách khác

- **Đáp án viết trong bài thử, không nằm trong `loggen`:** IP, máy, người được rút ngẫu nhiên, bài thử phải đoán lại từ dòng log. Đáp án đi cùng `Build` thì đọc từ đúng bản ghi vừa sinh.
- **Luật chưa đo thì in `0`:** người đọc hiểu là "không bỏ sót lần nào". Bảng in "chưa đo" (mục 3B.8 của kế hoạch 3B). Cột kêu nhầm cũng vậy: luật `windows-tao-tai-khoan` chưa thấy sự kiện nào cùng loại ngoài đợt của nó, nên 0 lần kêu nhầm không phải là một con số.
- **Chỉ giữ bài integration:** nó cần lab và mất 25 giây. Bảng trong bộ nhớ mất hai giây, nên CI in nó ở mỗi lần đẩy.

## 5. Thử phá

Đã chạy cả ba.

1. Trong `dnsExfil` ([`scenario.go`](../../../internal/loggen/scenario.go)) đổi nhãn 52 ký tự thành 30. `TestScenarios_Report` đỏ: `dns-exfil hạt giống 0: bỏ sót dns-du-lieu-qua-ten-mien WS-009`, vì luật đòi nhãn từ 40 ký tự.
2. Trong `xmlText` ([`windows.go`](../../../internal/loggen/windows.go)) ghi thẳng `s` thay cho `xml.EscapeText`. `TestWinEvent_Escapes` đỏ: `XML có xuống dòng`.
3. Trong `Decide` ([`cooldown.go`](../../../internal/alert/cooldown.go)) bỏ việc gộp theo thực thể (chỉ giữ gộp theo mã của chính cửa sổ). `TestScenarios_OneAlertRightIP_NFR13` đỏ: `web-chen-ma 171.244.253.88` thành 2 cảnh báo. `TestScenarios_Report` không gọi `Decide` nên không thể thấy lỗi này.

## 6. Tự kiểm

1. Đáp án của `port-scan` lấy địa chỉ máy bị quét từ đâu, và sao không thêm trường `DstIP` vào `Record`?
2. `bad-ip` dùng `203.0.113.66`. Muốn nó kêu trên một bản đang chạy thì làm gì?
3. Bài integration chờ mọi luật theo lịch chạy xong một lượt rồi mới so. So ngay khi đủ cảnh báo đáp án thì mất gì?

<details>
<summary>Đáp án</summary>

1. Từ khoá `dst=` của dòng CEF đầu tiên (`portScanAnswer`). Chỉ một kịch bản cần máy đích, còn `Record` thì mọi bộ sinh dùng chung. Trước ticket 62 đáp án này rỗng vì chưa luật đi kèm nào xét kết nối mạng ([bài 62](62-luat-quet-cong.md)).
2. Địa chỉ thuộc dải tài liệu (RFC 5737) nên không danh sách thật nào có. Nạp nó vào bảng `ip_xau` bằng `siemctl lookup load`.
3. Cảnh báo **thừa** tới sau sẽ không được thấy: bài xanh trước khi luật kêu nhầm kịp kêu.

</details>
