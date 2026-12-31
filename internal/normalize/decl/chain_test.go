package decl_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// chainHead dựng phần đầu của một tệp đọc bằng chuỗi bộ đọc read.
func chainHead(read string) string {
	return "id: thu\nversion: 1.0.0\nauthor: a\nlicense: MIT\nread: " + read + "\n"
}

// anyLine là ca lớp 0 nhận mọi dòng có trường field, để xem bộ đọc cho ra gì.
func anyLine(field string) string {
	return "cases:\n  - name: moi\n    when: {field: " + field + ", exists: true}\n    class: 0\n"
}

// parse biên dịch src rồi đọc một dòng.
func parse(t *testing.T, src, line string) (ocsf.Event, error) {
	t.Helper()
	return compile(t, src).Parse(t.Context(), input(line))
}

// TestDecl_DottedKeyConflict (ca nano 3): khoá có dấu chấm và đối tượng lồng cùng tên không đè nhau; cả hai giá trị còn
// trong sự kiện, và ca đọc được đúng giá trị đứng trước.
func TestDecl_DottedKeyConflict(t *testing.T) {
	t.Parallel()
	src := chainHead("[json]") + `cases:
  - name: ca
    when: {field: a.b, exists: true}
    class: 4001
    activity: 6
    set:
      dst_endpoint.ip: {from: ip, as: ip}
`
	ev, err := parse(t, src, `{"a.b":"1","a":{"b":"2"},"ip":"10.0.0.9"}`)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]string{"a.b": "1", "a.b_2": "2"}, ev.Unmapped); diff != "" {
		t.Errorf("unmapped sai (-muốn +được):\n%s", diff)
	}
}

// TestChain_SyslogHeader: máy của header vào device, header không chép vào unmapped, khoá của người gửi trùng tên header
// mang "_2", và khoá "msg" của người gửi giữ được tên msg vì msg của syslog đã làm đầu vào.
func TestChain_SyslogHeader(t *testing.T) {
	t.Parallel()
	src := chainHead("[syslog, kv]") + anyLine("action")
	ev, err := parse(t, src, "<134>Jan  2 03:04:05 fw01 pf[7]: app=https msg=hi action=deny siem.x=1")
	if err != nil {
		t.Fatal(err)
	}
	if ev.Device == nil || ev.Device.Hostname != "fw01" {
		t.Errorf("device = %+v", ev.Device)
	}
	want := map[string]string{
		"app_name": "pf", "proc_id": "7", "app_2": "https", "msg": "hi", "action": "deny", "x_siem.x": "1",
	}
	if diff := cmp.Diff(want, ev.Unmapped); diff != "" {
		t.Errorf("unmapped sai (-muốn +được):\n%s", diff)
	}
}

// TestChain_SecondReader: bộ đọc thứ hai nhận giá trị một trường của bộ trước (kiểu auditd); trường vắng thì bỏ qua,
// trường có mà không đọc được thì cả dòng là lỗi và chỉ còn phần header.
func TestChain_SecondReader(t *testing.T) {
	t.Parallel()
	src := chainHead("[syslog, kv, {kv: {from: msg_2}}]") + anyLine("type")
	ev, err := parse(t, src, `type=USER_LOGIN msg=audit(1:2): pid=3 msg='op=login acct=an res=failed'`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"type": "USER_LOGIN", "msg": "audit(1:2):", "pid": "3", "op": "login", "acct": "an", "res": "failed",
	}
	if diff := cmp.Diff(want, ev.Unmapped); diff != "" {
		t.Errorf("unmapped sai (-muốn +được):\n%s", diff)
	}
	if ev, err = parse(t, src, "type=DAEMON_START ver=3"); err != nil || ev.Unmapped["ver"] != "3" {
		t.Errorf("không có msg_2: %+v, %v", ev.Unmapped, err)
	}
	ev, err = parse(t, src, "<13>Jan  2 03:04:05 h a: type=X msg=1 msg='bimat'")
	if !errors.Is(err, parsers.ErrSyntax) || ev.Device == nil || ev.Unmapped["type"] != "" {
		t.Errorf("msg_2 hỏng: %+v, %v", ev, err)
	}
	if strings.Contains(err.Error(), "bimat") {
		t.Errorf("lỗi chép chữ của dòng: %v", err)
	}
}

// TestChain_CEFHeaders: cef tìm header trong cả dòng, dù header syslog đủ, thiếu tên máy, không đọc được, hay không có.
func TestChain_CEFHeaders(t *testing.T) {
	t.Parallel()
	src := chainHead("[syslog, cef]") + anyLine("signatureId")
	const body = "CEF:0|SiemGo|vFW|1.0|100|deny|5|src=10.0.0.1 dst=10.0.0.2"
	for name, tc := range map[string]struct{ line, host string }{
		"rfc5424":              {"<134>1 2026-01-02T03:04:05Z fw01 vfw - - - " + body, "fw01"},
		"rfc3164 đủ":           {"<134>Jan  2 03:04:05 fw01 " + body, "fw01"},
		"rfc3164 không có máy": {"<134>Jan  2 03:04:05 " + body, ""},
		"chỉ PRI":              {"<134>" + body, ""},
		"trần":                 {body, ""},
		"giờ hỏng":             {"<134>Jan xx " + body, ""},
	} {
		ev, err := parse(t, src, tc.line)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		host := ""
		if ev.Device != nil {
			host = ev.Device.Hostname
		}
		if host != tc.host || ev.Unmapped["signatureId"] != "100" || ev.Unmapped["dst"] != "10.0.0.2" || ev.Unmapped["msg"] != "" {
			t.Errorf("%s: máy %q, unmapped %v", name, host, ev.Unmapped)
		}
	}
}

// TestChain_KVHeaders: [syslog, kv] đọc được cả bốn cách một thiết bị k=v (FortiGate) tới nơi: không header, header RFC
// 5424, header của bộ chuyển log mà không đúng RFC 3164, và trần. Khoá msg của thiết bị giữ đúng tên msg: ô msg của
// header đã làm đầu vào cho kv nên được dùng lại.
func TestChain_KVHeaders(t *testing.T) {
	t.Parallel()
	src := chainHead("[syslog, kv]") + anyLine("type")
	const body = `date=2026-01-02 type=event msg="admin login failed" srcip=10.0.0.9`
	for name, tc := range map[string]struct{ line, host string }{
		"chỉ PRI":           {"<189>" + body, ""},
		"trần":              {body, ""},
		"rfc5424":           {"<189>1 2026-01-02T03:04:05Z fw01 - - - - " + body, "fw01"},
		"header của relay":  {"Jan  2 03:04:05 10.0.0.1 " + body, ""},
		"relay, có PRI đầu": {"<189>Jan  2 03:04:05 10.0.0.1 " + body, ""},
	} {
		ev, err := parse(t, src, tc.line)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		host := ""
		if ev.Device != nil {
			host = ev.Device.Hostname
		}
		want := map[string]string{"date": "2026-01-02", "type": "event", "msg": "admin login failed", "srcip": "10.0.0.9"}
		if diff := cmp.Diff(want, ev.Unmapped); diff != "" || host != tc.host {
			t.Errorf("%s: máy %q; unmapped (-muốn +được):\n%s", name, host, diff)
		}
	}
}

// TestChain_WhenList: danh sách điều kiện đòi mọi điều kiện đúng, và nhóm regex của một ca khớp nửa chừng không lọt sang
// ca sau.
func TestChain_WhenList(t *testing.T) {
	t.Parallel()
	src := chainHead("[{csv: {columns: [proto, port]}}]") + `cases:
  - name: tcp-22
    when:
      - {field: proto, regex: '^(?P<p>tcp)$'}
      - {field: port, eq: "22"}
    class: 4001
    activity: 1
    set:
      connection_info.protocol_name: {from: p}
      dst_endpoint.port: {from: port, as: port}
  - name: con-lai
    when: [{field: proto, exists: true}]
    class: 0
`
	ev, err := parse(t, src, "tcp,22")
	if err != nil || ev.ConnectionInfo == nil || ev.ConnectionInfo.ProtocolName != "tcp" {
		t.Fatalf("tcp 22: %+v, %v", ev, err)
	}
	if diff := cmp.Diff(map[string]string{"proto": "tcp"}, ev.Unmapped); diff != "" {
		t.Errorf("unmapped sai (-muốn +được):\n%s", diff)
	}
	if ev, err = parse(t, src, "tcp,23"); err != nil || ev.ClassUID != 0 || ev.Unmapped["port"] != "23" {
		t.Errorf("tcp 23: %+v, %v", ev, err)
	}
}

// TestDecl_TimeForms: as: time nhận mọi dạng trong danh sách đóng; dạng không ghi múi giờ lấy múi của nguồn; số epoch
// suy đơn vị từ số chữ số.
func TestDecl_TimeForms(t *testing.T) {
	t.Parallel()
	program := compile(t, chainHead("[json]")+`cases:
  - name: ca
    when: {field: t, exists: true}
    class: 4001
    activity: 6
    set:
      time: {from: t, as: time}
      dst_endpoint.port: {const: 1}
`)
	zone := time.FixedZone("ict", 7*3600)
	want := time.Date(2026, 1, 2, 3, 4, 5, 0, zone).UnixMilli()
	for text, offset := range map[string]int64{
		"2026-01-02T03:04:05+07:00":                     0,
		"02/Jan/2026:03:04:05 +0700":                    0,
		"2026-01-02T03:04:05.250000+0700":               250,
		"Jan 02 2026 03:04:05":                          0,
		"Jan  2 2026 03:04:05":                          0,
		"02-Jan-2026 03:04:05.125":                      125,
		strconv.FormatInt(want/1000, 10):                0,
		strconv.FormatInt(want/1000, 10) + ".5":         500,
		strconv.FormatInt(want+7, 10):                   7,
		strconv.FormatInt(want*1000+7000, 10):           7,
		strconv.FormatInt(want*1_000_000+7_000_000, 10): 7,
	} {
		in := input(`{"t":"` + text + `"}`)
		in.Location = zone
		ev, err := program.Parse(t.Context(), in)
		if err != nil || ev.Time != want+offset {
			t.Errorf("%q: %d (lệch %d), %v", text, ev.Time, ev.Time-want, err)
		}
	}
	for _, text := range []string{"0", "12345678", "12345678901234567890", "1.2.3", "1700000000.", "1700000000.x", "-1700000000", "hôm qua"} {
		if _, err := program.Parse(t.Context(), input(`{"t":"`+text+`"}`)); !errors.Is(err, parsers.ErrSyntax) {
			t.Errorf("%q: lỗi = %v", text, err)
		}
	}
}

// TestDecl_ClasslessTime: ca lớp 0 đặt time (ADR-0065) ra Base Event mang giờ của dòng, ở cả ba đường đọc; trường giờ
// vẫn nằm ở unmapped, đích khác không được ghi. Trường vắng hay rỗng thì giữ giờ header; trường có mà không đọc được là
// lỗi (normalizer ghi parse_error) và Base Event chỉ còn phần header, để thiết bị đổi dạng giờ không trôi qua im lặng.
func TestDecl_ClasslessTime(t *testing.T) {
	t.Parallel()
	const (
		caseJSON = "cases:\n  - name: ca\n    when: {field: kind, exists: true}\n    class: 0\n    set:\n      time: {from: at, as: time}\n"
		caseText = "cases:\n  - name: ca\n    when: {field: msg, regex: '^x(?: at=(?P<at>\\S*))?$'}\n    class: 0\n    set:\n      time: {from: at, as: time}\n"
		caseWin  = "cases:\n  - name: ca\n    when: {field: event_key, eq: Security/P/1}\n    class: 0\n    set:\n      time: {from: At, as: time}\n"
		// Giờ header của mọi dòng syslog dưới đây, khác giờ trong dòng để thấy giờ nào được lấy.
		head = "<86>1 2026-12-30T09:00:00Z web-01 app - - - "
	)
	lineTime := time.Date(2026, 12, 30, 7, 30, 0, 0, time.UTC).UnixMilli()
	headTime := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC).UnixMilli()
	window := func(at string) string {
		return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='P'/>` +
			`<EventID>1</EventID><Channel>Security</Channel><TimeCreated SystemTime='2026-12-30T09:00:00Z'/></System>` +
			`<EventData><Data Name='At'>` + at + `</Data></EventData></Event>`
	}
	tests := []struct {
		name, src, line string
		want            int64 // giờ của sự kiện, 0 khi dòng không có giờ nào
		broken          bool
		kept            string // khoá unmapped còn giữ trường giờ, rỗng khi không xét
	}{
		{
			name: "json đặt giờ của dòng", src: chainHead("[syslog, json]") + caseJSON,
			line: head + `{"kind":"a","at":"2026-12-30T07:30:00Z"}`, want: lineTime, kept: "at",
		},
		{
			name: "json không header", src: chainHead("[json]") + caseJSON,
			line: `{"kind":"a","at":"2026-12-30T07:30:00Z"}`, want: lineTime, kept: "at",
		},
		{name: "trường vắng giữ giờ header", src: chainHead("[syslog, json]") + caseJSON, line: head + `{"kind":"a"}`, want: headTime},
		{name: "trường rỗng giữ giờ header", src: chainHead("[syslog, json]") + caseJSON, line: head + `{"kind":"a","at":""}`, want: headTime},
		{name: "trường vắng, không header", src: chainHead("[json]") + caseJSON, line: `{"kind":"a"}`},
		{
			name: "giờ hỏng", src: chainHead("[syslog, json]") + caseJSON,
			line: head + `{"kind":"a","at":"hôm qua"}`, want: headTime, broken: true, kept: "at",
		},
		{name: "chỉ syslog, nhóm regex", src: header + caseText, line: head + "x at=2026-12-30T07:30:00Z", want: lineTime},
		{name: "chỉ syslog, nhóm không khớp", src: header + caseText, line: head + "x", want: headTime},
		{name: "chỉ syslog, giờ hỏng", src: header + caseText, line: head + "x at=sai", want: headTime, broken: true},
		{name: "windows_event", src: chainHead("[windows_event]") + caseWin, line: window("2026-12-30T07:30:00Z"), want: lineTime, kept: "At"},
		{name: "windows_event, trường rỗng giữ TimeCreated", src: chainHead("[windows_event]") + caseWin, line: window("-"), want: headTime},
		{name: "windows_event, giờ hỏng", src: chainHead("[windows_event]") + caseWin, line: window("sai"), want: headTime, broken: true, kept: "At"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev, err := parse(t, tt.src, tt.line)
			if broken := errors.Is(err, parsers.ErrSyntax); broken != tt.broken || (err != nil && !broken) {
				t.Fatalf("lỗi = %v, muốn hỏng = %v", err, tt.broken)
			}
			if ev.ClassUID != ocsf.ClassBase || ev.Time != tt.want || ev.User != nil {
				t.Errorf("lớp %d, giờ %d, người %v; muốn lớp 0, giờ %d, không người", ev.ClassUID, ev.Time, ev.User, tt.want)
			}
			if tt.kept != "" && ev.Unmapped[tt.kept] == "" {
				t.Errorf("trường giờ %q không còn ở unmapped: %v", tt.kept, ev.Unmapped)
			}
		})
	}
}

// TestProgram_CaseOf: cổng kiểm hỏi một nhánh có phải ca lớp 0 đặt time không; nhánh khác trả ok = false.
func TestProgram_CaseOf(t *testing.T) {
	t.Parallel()
	p := compile(t, chainHead("[json]")+`mask: ['pw=(\S+)']
cases:
  - name: co-gio
    when: {field: a, eq: x}
    class: 0
    set:
      time: {from: t, as: time}
  - name: khong
    when: {field: a, eq: y}
    class: 0
  - name: bo
    when: {field: a, eq: z}
    drop: true
  - name: co-lop
    when: {field: a, exists: true}
    class: 4001
    activity: 6
    set:
      time: {from: t, as: time}
      dst_endpoint.port: {from: p, map: {"1": 1}}
`)
	got := map[string][2]bool{}
	for _, branch := range append(p.Branches(), "case \"khong-co\"") {
		deviceTime, ok := p.CaseOf(branch)
		got[branch] = [2]bool{deviceTime, ok}
	}
	want := map[string][2]bool{
		`mask 1`: {}, `case "co-gio"`: {true, true}, `case "khong"`: {false, true}, `case "bo"`: {false, true},
		`case "co-lop"`: {false, true}, `case "co-lop": map value "1" of dst_endpoint.port`: {}, `case "khong-co"`: {},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("CaseOf sai (-muốn +được):\n%s", diff)
	}
}

// splitSource là parser tách mảng Records: một ca 6003, một ca bỏ, một ca lấy mẫu.
func splitSource(read string) string {
	return chainHead(read) + `split_array: Records
cases:
  - name: bo
    when: {field: eventName, eq: Ping}
    drop: true
  - name: it
    when: {field: eventName, eq: Rare}
    class: 6003
    activity: 99
    sample: {one_in: 2}
    set: {}
  - name: goi
    when: {field: eventName, exists: true}
    class: 6003
    activity: 99
    keeps: [eventName, account]
    set:
      severity_id: {const: 1}
      src_endpoint.ip: {from: ip, as: ip}
      device.hostname: {from: host}
`
}

// split đọc một dòng bằng parser tách của read và trả các phần.
func split(t *testing.T, read, line string, sample func(int) uint32) ([]parsers.Part, bool) {
	t.Helper()
	return compile(t, splitSource(read)).Split(t.Context(), input(line), sample)
}

// TestSplit: mỗi phần tử là một sự kiện, raw là đúng byte của phần tử, trường ngoài mảng chép vào từng con, và drop,
// sample, lỗi đổi giá trị xét theo từng phần tử.
func TestSplit(t *testing.T) {
	t.Parallel()
	line := `<134>Jan  2 03:04:05 aws01 trail: {"account":"111","Records":[{"eventName":"A","ip":"10.0.0.1"}, ` +
		`{"eventName":"Ping"},{"eventName":"Rare"},{"eventName":"B","ip":"bimat"},{"other":1}]}`
	parts, ok := split(t, "[syslog, json]", line, func(i int) uint32 { return uint32(i) + 1 }) //nolint:gosec // G115: chỉ số phần tử nhỏ
	if !ok || len(parts) != 5 {
		t.Fatalf("ok=%v, %d phần", ok, len(parts))
	}
	for i, raw := range []string{
		`{"eventName":"A","ip":"10.0.0.1"}`, `{"eventName":"Ping"}`, `{"eventName":"Rare"}`,
		`{"eventName":"B","ip":"bimat"}`, `{"other":1}`,
	} {
		if string(parts[i].Raw) != raw {
			t.Errorf("phần %d raw = %q", i, parts[i].Raw)
		}
	}
	first := parts[0]
	if first.Err != nil || first.Event.SrcEndpoint.IP != "10.0.0.1" || first.Event.Device.Hostname != "aws01" {
		t.Errorf("phần 0: %+v, %v", first.Event, first.Err)
	}
	if diff := cmp.Diff(map[string]string{"eventName": "A", "account": "111"}, first.Event.Unmapped); diff != "" {
		t.Errorf("unmapped phần 0 (-muốn +được):\n%s", diff)
	}
	if !errors.Is(parts[1].Err, parsers.ErrDropped) || !errors.Is(parts[2].Err, parsers.ErrSampled) {
		t.Errorf("drop, sample: %v, %v", parts[1].Err, parts[2].Err)
	}
	for _, i := range []int{3, 4} {
		if !errors.Is(parts[i].Err, parsers.ErrSyntax) || strings.Contains(parts[i].Err.Error(), "bimat") {
			t.Errorf("phần %d: %v", i, parts[i].Err)
		}
		if parts[i].Event.Unmapped["account"] != "111" {
			t.Errorf("Base Event phần %d mất trường ngoài mảng: %v", i, parts[i].Event.Unmapped)
		}
	}
}

// TestSplit_Limits khoá ba trần của việc tách ở đúng biên; quá trần thì đúng một phần mang cả dòng.
func TestSplit_Limits(t *testing.T) {
	t.Parallel()
	records := func(n int) string {
		return `{"Records":[` + strings.TrimSuffix(strings.Repeat(`{"eventName":"A"},`, n), ",") + `]}`
	}
	// outer dựng dòng có phần ngoài mảng đúng n byte, tính cả tên trường "o".
	outer := func(n int) string {
		return `{"o":"` + strings.Repeat("x", n-1) + `","Records":[{"eventName":"A"}]}`
	}
	for name, tc := range map[string]struct {
		line  string
		parts int
		limit bool
	}{
		"1000 phần tử": {records(1000), 1000, false},
		"1001 phần tử": {records(1001), 1, true},
		"ngoài 4 KiB":  {outer(4 << 10), 1, false},
		"ngoài quá":    {outer(4<<10 + 1), 1, true},
		"mảng rỗng":    {`{"Records":[]}`, 1, true},
	} {
		parts, ok := split(t, "[json]", tc.line, nil)
		if !ok || len(parts) != tc.parts {
			t.Errorf("%s: ok=%v, %d phần", name, ok, len(parts))
			continue
		}
		if limit := errors.Is(parts[0].Err, parsers.ErrSplitLimit); limit != tc.limit || (limit && string(parts[0].Raw) != tc.line) {
			t.Errorf("%s: lỗi %v", name, parts[0].Err)
		}
	}
}

// TestSplit_NotSplittable: trường vắng, không phải mảng, dòng hỏng, header hỏng, hay parser không tách thì ok = false,
// và Parse vẫn đọc dòng như thường.
func TestSplit_NotSplittable(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"vắng":        `{"eventName":"A"}`,
		"không mảng":  `{"eventName":"A","Records":"x"}`,
		"hỏng":        `{"Records":[`,
		"header hỏng": "<134>Jan  2 03:04:05 h {",
	} {
		if parts, ok := split(t, "[syslog, json]", line, nil); ok {
			t.Errorf("%s: tách thành %d phần", name, len(parts))
		}
	}
	if _, ok := compile(t, chainHead("[json]")+anyLine("a")).Split(t.Context(), input(`{"a":[1]}`), nil); ok {
		t.Error("parser không khai split_array mà vẫn tách")
	}
	ev, err := parse(t, splitSource("[json]"), `{"eventName":"A","Records":"x"}`)
	if err != nil || ev.ClassUID != 6003 {
		t.Errorf("Parse dòng không tách: %+v, %v", ev, err)
	}
}

// TestProgram_Schema: hình của từng ca gồm lớp, trường set ghi và unmapped của keeps; ca drop không có mặt. Format là
// JSON chỉ khi bộ đọc đầu là json, và kv, csv không tính là đọc cấu trúc.
func TestProgram_Schema(t *testing.T) {
	t.Parallel()
	p := compile(t, splitSource("[json]"))
	want := []decl.CaseSchema{
		{Case: "it", Class: 6003},
		{Case: "goi", Class: 6003, Fields: []string{"device.hostname", "severity_id", "src_endpoint.ip", "unmapped.account", "unmapped.eventName"}},
	}
	if diff := cmp.Diff(want, p.Schema()); diff != "" {
		t.Errorf("Schema sai (-muốn +được):\n%s", diff)
	}
	for read, tc := range map[string]struct {
		format    parsers.Format
		structure bool
	}{
		"[json]":          {parsers.JSON, true},
		"[syslog, json]":  {parsers.Text, true},
		"[cef]":           {parsers.Text, true},
		"[syslog, leef]":  {parsers.Text, true},
		"[syslog, kv]":    {parsers.Text, false},
		"[csv]":           {parsers.Text, false},
		"[syslog]":        {parsers.Text, false},
		"[windows_event]": {parsers.Text, true},
	} {
		p := compile(t, chainHead(read)+anyLine("msg"))
		if p.Format() != tc.format || p.ReadsStructure() != tc.structure {
			t.Errorf("%s: format %d, structure %v", read, p.Format(), p.ReadsStructure())
		}
	}
}

// TestCompile_Chain: chỗ đứng và tham số của bộ đọc, keeps, split_array và when dạng danh sách sai thì lộ lúc biên dịch.
func TestCompile_Chain(t *testing.T) {
	t.Parallel()
	ca := anyLine("msg")
	keeps := func(list string) string { return ca + "    keeps: " + list + "\n" }
	cond := "{field: a, eq: x}"
	for name, tc := range map[string]struct{ src, want string }{
		"windows không đứng một mình": {chainHead("[windows_event, json]") + ca, "windows_event is the only reader"},
		"syslog đứng sau":             {chainHead("[json, syslog]") + ca, "syslog can only be the first"},
		"bộ đầu có from":              {chainHead("[{json: {from: a}}]") + ca, "takes no from"},
		"bộ sau thiếu from":           {chainHead("[json, kv]") + ca, "reader 2 needs from"},
		"tham số lạ":                  {chainHead("[{kv: {columns: [a]}}]") + ca, `unknown key "columns"`},
		"syslog có tham số":           {chainHead("[{syslog: {from: a}}]") + ca, "takes no options"},
		"sep dài":                     {chainHead(`[{kv: {sep: "ab"}}]`) + ca, "sep must be one"},
		"sep là dấu bằng":             {chainHead(`[{kv: {sep: "="}}]`) + ca, "sep must be one"},
		"cột trùng":                   {chainHead("[{csv: {columns: [a, a]}}]") + ca, "a column name"},
		"tên from lạ":                 {chainHead("[json, {kv: {from: 'a b'}}]") + ca, "is not a field name"},
		"mục không hiểu":              {chainHead("[[kv]]") + ca, "a reader is a name"},
		"split không phải json":       {chainHead("[json, {kv: {from: a}}]") + "split_array: a\n" + ca, "split_array needs"},
		"split sau kv":                {chainHead("[kv, {json: {from: a}}]") + "split_array: a\n" + ca, "split_array needs"},
		"split tên lạ":                {chainHead("[json]") + "split_array: 'a b'\n" + ca, "is not a field name"},
		"when rỗng":                   {chainHead("[json]") + "cases:\n  - name: c\n    when: []\n    class: 0\n", "1 to 8 conditions"},
		"when quá dài": {
			chainHead("[json]") + "cases:\n  - name: c\n    when: [" + strings.Repeat(cond+",", 9) + "]\n    class: 0\n",
			"1 to 8 conditions",
		},
		"keeps ở syslog":        {chainHead("[syslog]") + keeps("[a]"), "keeps needs a reader"},
		"keeps trùng":           {chainHead("[json]") + keeps("[a, a]"), "appears twice in keeps"},
		"keeps tên lạ":          {chainHead("[json]") + keeps("['a b']"), "is not a field name"},
		"keeps không danh sách": {chainHead("[json]") + keeps("a"), "keeps must be a list"},
		"keeps trường set đã lấy": {
			chainHead("[json]") + "cases:\n  - name: c\n    when: " + cond + "\n    class: 4001\n    activity: 1\n" +
				"    keeps: [a]\n    set:\n      dst_endpoint.ip: {from: a, as: ip}\n",
			`set reads "a"`,
		},
		"drop có keeps": {
			chainHead("[json]") + "cases:\n  - name: c\n    when: " + cond + "\n    drop: true\n    keeps: [a]\n",
			`cannot have "keeps"`,
		},
		"include khác chuỗi": {chainHead("[json]") + "cases:\n  - include: sshd\n", "does not read the same way"},
	} {
		if _, err := decl.Compile([]byte(tc.src)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: lỗi = %v, muốn chứa %q", name, err, tc.want)
		}
	}
}
